"""
Active Response Auto-Blocker (Fail2ban Style).
Tự động kích hoạt khi phát hiện tấn công, gọi API sang Module 1 để chặn IP tại tầng Proxy,
đồng thời quản lý vòng đời TTL và cơ chế tự động mở chặn (Auto-Unblock).
"""

import datetime
import logging
import os
import time
from ipaddress import ip_address, ip_network
from threading import RLock
from typing import Any, Dict, List, Optional
import requests

logger = logging.getLogger(__name__)

DEFAULT_MODULE1_API_URL = "http://m1_proxy_core:8001/api/v1/blacklist"
MODULE1_API_URL = os.getenv("MODULE1_API_URL", DEFAULT_MODULE1_API_URL)
MODULE1_API_KEY = os.getenv("MODULE1_API_KEY", "")
DEFAULT_BLOCK_DURATION = int(os.getenv("DEFAULT_BLOCK_DURATION", "3600"))  # 1 hour
PRIVATE_NETWORKS = tuple(
    ip_network(cidr) for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
)
MAX_BLOCK_HISTORY_IN_RAM = 500


def can_block_ip(ip: str) -> bool:
    try:
        address = ip_address(ip)
    except ValueError:
        return False
    address = getattr(address, "ipv4_mapped", None) or address
    if (
        address.is_loopback
        or address.is_unspecified
        or address.is_link_local
        or address.is_multicast
        or getattr(address, "scope_id", None)
    ):
        return False
    return os.getenv("ALLOW_PRIVATE_BLOCKS") == "true" or not any(
        address in network for network in PRIVATE_NETWORKS
    )


class BlockEntry:
    def __init__(
        self,
        ip: str,
        attack_type: str,
        severity: str,
        rule_id: str,
        reason: str,
        evidence: Dict[str, Any],
        duration_seconds: int = DEFAULT_BLOCK_DURATION,
        blocked_at: Optional[float] = None,
        expires_at: Optional[float] = None,
    ):
        self.ip = ip
        self.attack_type = attack_type
        self.severity = severity
        self.rule_id = rule_id
        self.reason = reason
        self.evidence = evidence
        self.duration_seconds = duration_seconds
        self.blocked_at = blocked_at if blocked_at is not None else time.time()
        if duration_seconds <= 0:
            self.expires_at = float("inf")
        else:
            self.expires_at = expires_at if expires_at is not None else (self.blocked_at + duration_seconds)

    def is_expired(self) -> bool:
        if self.duration_seconds <= 0:
            return False  # Khóa vĩnh viễn
        return time.time() >= self.expires_at

    def remaining_seconds(self) -> int:
        if self.duration_seconds <= 0:
            return 999999
        rem = int(self.expires_at - time.time())
        return max(0, rem)

    def to_storage_record(self) -> Dict[str, Any]:
        return {
            "ip": self.ip,
            "attack_type": self.attack_type,
            "severity": self.severity,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "evidence": self.evidence,
            "duration_seconds": self.duration_seconds,
            "blocked_at": self.blocked_at,
            "expires_at": None if self.duration_seconds <= 0 else self.expires_at,
        }

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ip": self.ip,
            "attack_type": self.attack_type,
            "severity": self.severity,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "evidence": self.evidence,
            "duration_seconds": self.duration_seconds,
            "blocked_at": datetime.datetime.fromtimestamp(
                self.blocked_at, tz=datetime.timezone.utc
            ).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "expires_at": datetime.datetime.fromtimestamp(
                self.expires_at, tz=datetime.timezone.utc
            ).strftime("%Y-%m-%dT%H:%M:%SZ")
            if self.duration_seconds > 0
            else "NEVER",
            "remaining_seconds": self.remaining_seconds(),
            "status": "ACTIVE",
        }


class AutoBlocker:
    def __init__(
        self,
        module1_url: Optional[str] = None,
        api_key: Optional[str] = None,
        store: Optional[Any] = None,
    ):
        self.module1_url = (
            module1_url if module1_url is not None else os.getenv("MODULE1_API_URL", DEFAULT_MODULE1_API_URL)
        )
        self._explicit_api_key = api_key
        self._warned_missing_key = False
        self.store = store
        # Lưu trữ trạng thái Blacklist: {ip: BlockEntry}
        self.active_blocks: Dict[str, BlockEntry] = {}
        # Lịch sử chặn để phục vụ thống kê
        self.block_history: List[Dict[str, Any]] = []
        self.lock = RLock()
        self.reload_from_store()

    @property
    def api_key(self) -> str:
        if self._explicit_api_key is not None:
            return self._explicit_api_key
        return os.getenv("MODULE1_API_KEY", "")

    @api_key.setter
    def api_key(self, value: str) -> None:
        self._explicit_api_key = value

    def reload_from_store(self) -> None:
        """Hydrate active_blocks and block_history from persistent store if configured."""
        if self.store is None:
            return
        with self.lock:
            self.active_blocks = {}
            for row in self.store.load_active_blocks():
                entry = BlockEntry(
                    ip=row["ip"],
                    attack_type=row["attack_type"],
                    severity=row["severity"],
                    rule_id=row["rule_id"],
                    reason=row["reason"],
                    evidence=row["evidence"],
                    duration_seconds=row["duration_seconds"],
                    blocked_at=row["blocked_at"],
                    expires_at=row["expires_at"],
                )
                self.active_blocks[entry.ip] = entry
            self.block_history = self.store.load_block_history(limit=MAX_BLOCK_HISTORY_IN_RAM)

    def _auth_headers(self, include_json: bool = False) -> Optional[Dict[str, str]]:
        headers: Dict[str, str] = {"Content-Type": "application/json"} if include_json else {}
        key = self.api_key
        if key:
            headers["X-API-Key"] = key
            return headers
        if not self._warned_missing_key:
            logger.warning(
                "[AutoBlocker] MODULE1_API_KEY is not set; outbound Module 1 requests will omit X-API-Key."
            )
            self._warned_missing_key = True
        if os.getenv("REQUIRE_MODULE1_API_KEY", "false").lower() == "true":
            logger.error(
                "[AutoBlocker] Refusing Module 1 request because REQUIRE_MODULE1_API_KEY=true and MODULE1_API_KEY is empty."
            )
            return None
        return headers

    def is_blocked(self, ip: str) -> bool:
        """Kiểm tra IP có đang bị chặn hay không"""
        with self.lock:
            entry = self.active_blocks.get(ip)
            return entry is not None and not entry.is_expired()

    def block_ip(
        self,
        ip: str,
        attack_type: str,
        severity: str,
        rule_id: str,
        reason: str,
        evidence: Dict[str, Any],
        duration_seconds: int = DEFAULT_BLOCK_DURATION,
    ) -> bool:
        """
        Gửi lệnh chặn sang Module 1 và lưu blacklist sau khi API xác nhận.
        """
        if not can_block_ip(ip) or duration_seconds < 0:
            return False
        ip = str(ip_address(ip))

        headers = self._auth_headers(include_json=True)
        if headers is None:
            return False

        payload = {
            "ip": ip,
            "action": "block",
            "attack_type": attack_type,
            "severity": severity,
            "rule_id": rule_id,
            "reason": reason,
            "evidence": evidence,
            "duration_seconds": duration_seconds,
            "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }

        with self.lock:
            if self.is_blocked(ip):
                return True
            try:
                response = requests.post(self.module1_url, json=payload, headers=headers, timeout=3.0)
                if not 200 <= response.status_code < 300:
                    print(f"[AutoBlocker] Module 1 rejected block for {ip}: HTTP {response.status_code}")
                    return False
            except requests.RequestException as error:
                print(f"[AutoBlocker] Could not block {ip}: {error}")
                return False
            entry = BlockEntry(ip, attack_type, severity, rule_id, reason, evidence, duration_seconds)
            self.active_blocks[ip] = entry
            entry_dict = entry.to_dict()
            self.block_history.append(entry_dict)
            if len(self.block_history) > MAX_BLOCK_HISTORY_IN_RAM:
                self.block_history = self.block_history[-MAX_BLOCK_HISTORY_IN_RAM:]
            if self.store is not None:
                self.store.upsert_active_block(entry.to_storage_record(), entry_dict)
            return True

    def unblock_ip(self, ip: str, reason: str = "MANUAL_UNBLOCK") -> bool:
        """
        Mở chặn IP (Unblock) và thông báo sang Module 1
        """
        try:
            ip = str(ip_address(ip))
        except ValueError:
            return False
        headers = self._auth_headers(include_json=False)
        if headers is None:
            return False
        with self.lock:
            try:
                response = requests.delete(f"{self.module1_url}/{ip}", headers=headers, timeout=3.0)
                if response.status_code != 404 and not 200 <= response.status_code < 300:
                    return False
            except requests.RequestException as error:
                print(f"[AutoBlocker] Could not unblock {ip} ({reason}): {error}")
                return False
            self.active_blocks.pop(ip, None)
            if self.store is not None:
                self.store.delete_active_block(ip, reason)
            return True

    def cleanup_expired(self) -> List[str]:
        """Duyệt tìm các IP đã hết hạn TTL để tự động mở chặn"""
        with self.lock:
            expired_ips = [ip for ip, entry in self.active_blocks.items() if entry.is_expired()]
            return [ip for ip in expired_ips if self.unblock_ip(ip, reason="TTL_EXPIRED")]

    def get_active_blacklist(self) -> List[Dict[str, Any]]:
        with self.lock:
            return [entry.to_dict() for entry in self.active_blocks.values() if not entry.is_expired()]
