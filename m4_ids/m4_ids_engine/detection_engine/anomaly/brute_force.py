"""
Statistical & Sliding Window Anomaly Detection for Brute-Force Attacks.
Theo dõi các lần đăng nhập thất bại theo IP trong khung thời gian trượt (Sliding Window).
"""

import time
from typing import Dict, List, Optional, Any
from collections import deque

from .event_time import event_time, record_in_window

DEFAULT_SENSITIVE_ENDPOINTS = [
    "/login", "/auth", "/api/v1/auth", "/api/v1/login", "/wp-login.php",
    "/admin", "/administrator", "/signin", "/user/login",
    "/api/auth/login", "/token", "/session"
]


class BruteForceDetector:
    def __init__(
        self,
        window_seconds: int = 30,
        max_failures: int = 5,
        sensitive_endpoints: Optional[List[str]] = None,
    ):
        self.window_seconds = window_seconds
        self.max_failures = max_failures
        # Cấu trúc lưu trữ: {ip: deque([timestamp1, timestamp2, ...])}
        self.failure_history: Dict[str, deque] = {}
        # Danh sách các endpoint nhạy cảm thường là đích của brute-force
        self.sensitive_endpoints = (
            list(sensitive_endpoints) if sensitive_endpoints is not None else list(DEFAULT_SENSITIVE_ENDPOINTS)
        )

    def _is_login_endpoint(self, path: str) -> bool:
        lowered = path.partition("?")[0].lower().rstrip("/")
        return any(lowered == endpoint or lowered.startswith(endpoint + "/")
                   for endpoint in self.sensitive_endpoints)

    def record_and_evaluate(self, normalized_event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        Gửi cảnh báo khi số lỗi trên endpoint xác thực vừa chạm ngưỡng.
        """
        client_ip = normalized_event.get("client_ip", "")
        status_code = normalized_event.get("status_code", 0)
        path = normalized_event.get("uri_stem", normalized_event.get("decoded_request_path", ""))
        if not client_ip or not 400 <= status_code < 600 or not self._is_login_endpoint(path):
            return None

        # Khởi tạo deque cho IP nếu chưa có
        if client_ip not in self.failure_history:
            self.failure_history[client_ip] = deque()

        history = self.failure_history[client_ip]
        current_time = event_time(normalized_event, time.time)
        if record_in_window(history, current_time, self.window_seconds, self.max_failures):
            # Phát hiện tấn công Brute Force
            return {
                "is_attack": True,
                "attack_type": "BRUTE_FORCE",
                "rule_id": "STAT-BF-001",
                "rule_name": "STATISTICAL_BRUTE_FORCE_EXCEEDED",
                "severity": "CRITICAL",
                "target_field": "status_code",
                "matched_value": f"{len(history)} failed auth requests in {self.window_seconds}s (HTTP {status_code})",
                "description": (
                    f"Phát hiện hành vi dò quét mật khẩu (Brute-Force): IP {client_ip} "
                    f"có {len(history)} lần thử xác thực thất bại liên tiếp trong {self.window_seconds} giây."
                ),
                "attempt_count": len(history),
                "window_seconds": self.window_seconds
            }

        return None

    def reset_ip(self, ip: str):
        """Xóa lịch sử khi IP được unblock hoặc admin reset"""
        if ip in self.failure_history:
            del self.failure_history[ip]
