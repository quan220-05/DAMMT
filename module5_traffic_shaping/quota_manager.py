"""
Module 5: Bandwidth Control & Quota Management.
Theo dõi dung lượng download/upload (GB/ngày, tuần, tháng) theo User ID / IP
và chặn khi vượt hạn ngạch cho phép.
"""

import time
import threading
from typing import Dict, Any, Tuple

# Cấu hình Quota mẫu (tính theo Bytes)
MB = 1024 * 1024
GB = 1024 * MB

DEFAULT_QUOTAS = {
    "free": {
        "daily_limit_bytes": 50 * MB,      # 50 MB / ngày
        "monthly_limit_bytes": 1 * GB      # 1 GB / tháng
    },
    "standard": {
        "daily_limit_bytes": 2 * GB,       # 2 GB / ngày
        "monthly_limit_bytes": 30 * GB
    },
    "vip": {
        "daily_limit_bytes": 50 * GB,      # 50 GB / ngày
        "monthly_limit_bytes": 500 * GB
    },
    "unlimited": {
        "daily_limit_bytes": float("inf"),
        "monthly_limit_bytes": float("inf")
    }
}

class UserQuotaAccount:
    def __init__(self, user_id: str, tier: str = "free"):
        self.user_id = user_id
        self.tier = tier.lower()
        self.bytes_downloaded = 0
        self.bytes_uploaded = 0
        self.last_reset_day = time.strftime("%Y-%m-%d")

    def reset_if_new_day(self):
        current_day = time.strftime("%Y-%m-%d")
        if current_day != self.last_reset_day:
            self.bytes_downloaded = 0
            self.bytes_uploaded = 0
            self.last_reset_day = current_day

    @property
    def total_bytes(self) -> int:
        return self.bytes_downloaded + self.bytes_uploaded


class QuotaManager:
    def __init__(self):
        self.accounts: Dict[str, UserQuotaAccount] = {}
        self._lock = threading.Lock()

    def record_usage(self, user_id: str, downloaded_bytes: int, uploaded_bytes: int, tier: str = "free"):
        if not user_id:
            user_id = "anonymous"

        with self._lock:
            if user_id not in self.accounts:
                self.accounts[user_id] = UserQuotaAccount(user_id, tier)
            elif tier:
                self.accounts[user_id].tier = tier.lower()

            account = self.accounts[user_id]
            account.reset_if_new_day()
            account.bytes_downloaded += downloaded_bytes
            account.bytes_uploaded += uploaded_bytes

    def check_quota(self, user_id: str, tier: str = "free") -> Tuple[bool, str, int]:
        """
        Kiểm tra xem User có còn dung lượng Quota để truy cập không.
        Trả về (is_allowed, reason, retry_after_seconds)
        """
        if not user_id or user_id == "anonymous":
            return True, "OK", 0

        with self._lock:
            if user_id not in self.accounts:
                self.accounts[user_id] = UserQuotaAccount(user_id, tier)
            elif tier:
                self.accounts[user_id].tier = tier.lower()

            account = self.accounts[user_id]
            account.reset_if_new_day()

            limit_config = DEFAULT_QUOTAS.get(tier.lower(), DEFAULT_QUOTAS["free"])
            daily_limit = limit_config["daily_limit_bytes"]

            if account.total_bytes >= daily_limit:
                # Tính thời gian còn lại đến hết ngày
                now = time.localtime()
                seconds_left_in_day = (24 - now.tm_hour - 1) * 3600 + (60 - now.tm_min) * 60 + (60 - now.tm_sec)
                return False, f"QUOTA_EXCEEDED (Used {account.total_bytes // MB}MB of {daily_limit // MB}MB daily limit)", max(60, seconds_left_in_day)

            return True, "OK", 0

    def get_account_usage(self, user_id: str) -> Dict[str, Any]:
        with self._lock:
            acc = self.accounts.get(user_id)
            if not acc:
                return {"user_id": user_id, "download_bytes": 0, "upload_bytes": 0, "total_mb": 0}
            acc.reset_if_new_day()
            return {
                "user_id": acc.user_id,
                "tier": acc.tier,
                "download_bytes": acc.bytes_downloaded,
                "upload_bytes": acc.bytes_uploaded,
                "total_mb": round(acc.total_bytes / MB, 2)
            }
