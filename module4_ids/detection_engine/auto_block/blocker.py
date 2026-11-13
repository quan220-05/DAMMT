"""
Active Response Auto-Blocker (Fail2ban Style).
Tự động kích hoạt khi phát hiện tấn công, gọi API sang Module 1 để chặn IP tại tầng Proxy,
đồng thời quản lý vòng đời TTL và cơ chế tự động mở chặn (Auto-Unblock).
"""

import os
import time
import datetime
from ipaddress import ip_address, ip_network
from threading import RLock
import requests
from typing import Dict, Any, List

MODULE1_API_URL = os.getenv("MODULE1_API_URL", "http://localhost:8001/api/v1/blacklist")
MODULE1_API_KEY = os.getenv("MODULE1_API_KEY", "m4-secret-token-key")
DEFAULT_BLOCK_DURATION = int(os.getenv("DEFAULT_BLOCK_DURATION", "3600")) # 1 hour
PRIVATE_NETWORKS = tuple(
    ip_network(cidr) for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
)


def can_block_ip(ip: str) -> bool:
    try:
        address = ip_address(ip)
    except ValueError:
        return False
    address = getattr(address, "ipv4_mapped", None) or address
    if (address.is_loopback or address.is_unspecified or address.is_link_local
            or address.is_multicast or getattr(address, "scope_id", None)):
        return False
    return os.getenv("ALLOW_PRIVATE_BLOCKS") == "true" or not any(address in network for network in PRIVATE_NETWORKS)

class BlockEntry:
    def __init__(
        self,
        ip: str,
        attack_type: str,
        severity: str,
        rule_id: str,
        reason: str,
        evidence: Dict[str, Any],
        duration_seconds: int = DEFAULT_BLOCK_DURATION
    ):
        self.ip = ip
        self.attack_type = attack_type
        self.severity = severity
        self.rule_id = rule_id
        self.reason = reason
        self.evidence = evidence
        self.duration_seconds = duration_seconds
        self.blocked_at = time.time()
        self.expires_at = self.blocked_at + duration_seconds if duration_seconds > 0 else float("inf")

    def is_expired(self) -> bool:
        if self.duration_seconds <= 0:
            return False # Khóa vĩnh viễn
        return time.time() >= self.expires_at

    def remaining_seconds(self) -> int:
        if self.duration_seconds <= 0:
            return 999999
        rem = int(self.expires_at - time.time())
        return max(0, rem)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ip": self.ip,
            "attack_type": self.attack_type,
            "severity": self.severity,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "evidence": self.evidence,
            "duration_seconds": self.duration_seconds,
            "blocked_at": datetime.datetime.fromtimestamp(self.blocked_at, tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "expires_at": datetime.datetime.fromtimestamp(self.expires_at, tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if self.duration_seconds > 0 else "NEVER",
            "remaining_seconds": self.remaining_seconds(),
            "status": "ACTIVE"
        }


class AutoBlocker:
    def __init__(self, module1_url: str = MODULE1_API_URL, api_key: str = MODULE1_API_KEY):
        self.module1_url = module1_url
        self.api_key = api_key
        # Lưu trữ trạng thái Blacklist: {ip: BlockEntry}
        self.active_blocks: Dict[str, BlockEntry] = {}
        # Lịch sử chặn để phục vụ thống kê
        self.block_history: List[Dict[str, Any]] = []
        self.lock = RLock()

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
        duration_seconds: int = DEFAULT_BLOCK_DURATION
    ) -> bool:
        """
        Gửi lệnh chặn sang Module 1 và lưu blacklist sau khi API xác nhận.
        """
        if not can_block_ip(ip) or duration_seconds < 0:
            return False
        ip = str(ip_address(ip))

        # Gửi API Contract sang Module 1
        headers = {
            "Content-Type": "application/json",
            "X-API-Key": self.api_key
        }
        payload = {
            "ip": ip,
            "action": "block",
            "attack_type": attack_type,
            "severity": severity,
            "rule_id": rule_id,
            "reason": reason,
            "evidence": evidence,
            "duration_seconds": duration_seconds,
            "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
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
            self.block_history.append(entry.to_dict())
            return True

    def unblock_ip(self, ip: str, reason: str = "MANUAL_UNBLOCK") -> bool:
        """
        Mở chặn IP (Unblock) và thông báo sang Module 1
        """
        try:
            ip = str(ip_address(ip))
        except ValueError:
            return False
        with self.lock:
            try:
                response = requests.delete(f"{self.module1_url}/{ip}", headers={"X-API-Key": self.api_key}, timeout=3.0)
                if response.status_code != 404 and not 200 <= response.status_code < 300:
                    return False
            except requests.RequestException as error:
                print(f"[AutoBlocker] Could not unblock {ip} ({reason}): {error}")
                return False
            self.active_blocks.pop(ip, None)
            return True

    def cleanup_expired(self) -> List[str]:
        """Duyệt tìm các IP đã hết hạn TTL để tự động mở chặn"""
        with self.lock:
            expired_ips = [ip for ip, entry in self.active_blocks.items() if entry.is_expired()]
            return [ip for ip in expired_ips if self.unblock_ip(ip, reason="TTL_EXPIRED")]

    def get_active_blacklist(self) -> List[Dict[str, Any]]:
        with self.lock:
            return [entry.to_dict() for entry in self.active_blocks.values() if not entry.is_expired()]
