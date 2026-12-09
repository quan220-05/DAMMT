"""
Statistical Rate Anomaly & Directory Scanning Detector.
Phát hiện hành vi gửi quá nhiều request lỗi (400, 404, 500) hoặc quét thư mục trong thời gian ngắn.
"""

import time
from typing import Dict, Optional, Any
from collections import deque

from .event_time import event_time, record_in_window

class RateAnomalyDetector:
    def __init__(self, window_seconds: int = 20, max_error_requests: int = 10):
        self.window_seconds = window_seconds
        self.max_error_requests = max_error_requests
        # Lưu trữ mốc thời gian các request lỗi: {ip: deque([t1, t2, ...])}
        self.error_history: Dict[str, deque] = {}

    def record_and_evaluate(self, normalized_event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        client_ip = normalized_event.get("client_ip", "")
        status_code = normalized_event.get("status_code", 0)
        if not client_ip:
            return None

        # Chỉ ghi nhận các mã trạng thái lỗi của client hoặc server (4xx, 5xx)
        if not 400 <= status_code < 600:
            return None

        if client_ip not in self.error_history:
            self.error_history[client_ip] = deque()

        history = self.error_history[client_ip]
        current_time = event_time(normalized_event, time.time)
        if record_in_window(history, current_time, self.window_seconds, self.max_error_requests):
            return {
                "is_attack": True,
                "attack_type": "RATE_ANOMALY",
                "rule_id": "STAT-RATE-002",
                "rule_name": "RATE_ANOMALY_DIRECTORY_FUZZING",
                "severity": "HIGH",
                "target_field": "status_code",
                "matched_value": f"{len(history)} error responses (HTTP 4xx/5xx) in {self.window_seconds}s",
                "description": (
                    f"Phát hiện quét bất thường (Rate Anomaly / Directory Fuzzing): IP {client_ip} "
                    f"tạo ra {len(history)} request lỗi trong {self.window_seconds} giây."
                ),
                "error_count": len(history),
                "window_seconds": self.window_seconds
            }

        return None

    def reset_ip(self, ip: str):
        if ip in self.error_history:
            del self.error_history[ip]
