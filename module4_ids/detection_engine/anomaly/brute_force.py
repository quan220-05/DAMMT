"""
Statistical & Sliding Window Anomaly Detection for Brute-Force Attacks.
Theo dõi các lần đăng nhập thất bại theo IP trong khung thời gian trượt (Sliding Window).
"""

import time
from typing import Dict, List, Optional, Any
from collections import deque

class BruteForceDetector:
    def __init__(self, window_seconds: int = 30, max_failures: int = 5):
        self.window_seconds = window_seconds
        self.max_failures = max_failures
        # Cấu trúc lưu trữ: {ip: deque([timestamp1, timestamp2, ...])}
        self.failure_history: Dict[str, deque] = {}
        # Danh sách các endpoint nhạy cảm thường là đích của brute-force
        self.sensitive_endpoints = [
            "/login", "/auth", "/api/v1/auth", "/wp-login.php",
            "/admin", "/administrator", "/signin", "/user/login",
            "/api/auth/login", "/token", "/session"
        ]

    def _is_login_endpoint(self, path: str) -> bool:
        lowered = path.lower()
        return any(endpoint in lowered for endpoint in self.sensitive_endpoints)

    def record_and_evaluate(self, normalized_event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        Ghi nhận request và đánh giá xem có phải tấn công Brute-force không.
        Điều kiện:
        - IP gửi request nhận mã trạng thái 401 Unauthorized hoặc 403 Forbidden
        - Hoặc gửi request liên tục đến các endpoint xác thực/đăng nhập
        - Vượt quá `max_failures` lần trong vòng `window_seconds` giây
        """
        client_ip = normalized_event.get("client_ip", "")
        status_code = normalized_event.get("status_code", 0)
        path = normalized_event.get("uri_stem", normalized_event.get("decoded_request_path", ""))
        current_time = time.time()

        if not client_ip:
            return None

        # Kiểm tra điều kiện thất bại
        is_failure = False
        if status_code in (401, 403):
            is_failure = True
        elif self._is_login_endpoint(path) and status_code >= 400:
            is_failure = True

        if not is_failure:
            return None

        # Khởi tạo deque cho IP nếu chưa có
        if client_ip not in self.failure_history:
            self.failure_history[client_ip] = deque()

        history = self.failure_history[client_ip]
        history.append(current_time)

        # Loại bỏ các mốc thời gian ngoài khung trượt (sliding window)
        threshold_time = current_time - self.window_seconds
        while history and history[0] < threshold_time:
            history.popleft()

        # Kiểm tra ngưỡng vi phạm
        if len(history) >= self.max_failures:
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
