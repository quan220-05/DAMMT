"""
Active Response Auto-Blocker (Fail2ban Style).
Tự động kích hoạt khi phát hiện tấn công, gọi API sang Module 1 để chặn IP tại tầng Proxy,
đồng thời quản lý vòng đời TTL và cơ chế tự động mở chặn (Auto-Unblock).
"""

import os
import time
import datetime
import requests
from typing import Dict, Any, Optional, List

MODULE1_API_URL = os.getenv("MODULE1_API_URL", "http://localhost:8001/api/v1/blacklist")
MODULE1_API_KEY = os.getenv("MODULE1_API_KEY", "m4-secret-token-key")
DEFAULT_BLOCK_DURATION = int(os.getenv("DEFAULT_BLOCK_DURATION", "3600")) # 1 hour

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

    def is_blocked(self, ip: str) -> bool:
        """Kiểm tra IP có đang bị chặn hay không"""
        entry = self.active_blocks.get(ip)
        if not entry:
            return False
        if entry.is_expired():
            self.unblock_ip(ip, reason="TTL_EXPIRED")
            return False
        return True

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
        Kích hoạt cơ chế chặn IP (Fail2ban style):
        1. Cập nhật In-memory Blacklist
        2. Gửi bản tin API sang Module 1 để chặn tại tầng Traefik Proxy
        """
        # Nếu IP đang bị chặn và chưa hết hạn, chỉ cập nhật thêm bằng chứng
        if ip in self.active_blocks and not self.active_blocks[ip].is_expired():
            return True

        entry = BlockEntry(
            ip=ip,
            attack_type=attack_type,
            severity=severity,
            rule_id=rule_id,
            reason=reason,
            evidence=evidence,
            duration_seconds=duration_seconds
        )
        self.active_blocks[ip] = entry
        self.block_history.append(entry.to_dict())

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

        try:
            resp = requests.post(self.module1_url, json=payload, headers=headers, timeout=3.0)
            if resp.status_code in (200, 201):
                print(f"[AutoBlocker SUCCESS] IP {ip} successfully blacklisted at Proxy layer.")
                return True
            else:
                print(f"[AutoBlocker WARNING] Module 1 API returned {resp.status_code}: {resp.text}")
                return True # Vẫn lưu trạng thái tại Module 4
        except Exception as e:
            print(f"[AutoBlocker ERROR] Failed to connect to Module 1 API ({self.module1_url}): {e}")
            # Vẫn duy trì local block để phòng thủ nội bộ
            return True

    def unblock_ip(self, ip: str, reason: str = "MANUAL_UNBLOCK") -> bool:
        """
        Mở chặn IP (Unblock) và thông báo sang Module 1
        """
        if ip in self.active_blocks:
            del self.active_blocks[ip]

        # Gửi DELETE sang Module 1
        url = f"{self.module1_url}/{ip}"
        headers = {"X-API-Key": self.api_key}
        try:
            resp = requests.delete(url, headers=headers, timeout=3.0)
            print(f"[AutoBlocker UNBLOCK] IP {ip} unblocked ({reason}). Status: {resp.status_code}")
            return True
        except Exception as e:
            print(f"[AutoBlocker UNBLOCK WARNING] Failed to call Module 1 unblock for {ip}: {e}")
            return True

    def cleanup_expired(self) -> List[str]:
        """Duyệt tìm các IP đã hết hạn TTL để tự động mở chặn"""
        expired_ips = [ip for ip, entry in self.active_blocks.items() if entry.is_expired()]
        for ip in expired_ips:
            self.unblock_ip(ip, reason="TTL_EXPIRED")
        return expired_ips

    def get_active_blacklist(self) -> List[Dict[str, Any]]:
        self.cleanup_expired()
        return [entry.to_dict() for entry in self.active_blocks.values()]
