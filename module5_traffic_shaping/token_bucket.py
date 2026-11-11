"""
Module 5: Rate Limiter Algorithms (Token Bucket & Leaky Bucket).
Hỗ trợ kiểm soát tần suất truy cập đa chiều: theo IP, theo User ID (sau Auth) và theo Endpoint.
"""

import time
import threading
from typing import Dict, Any, Tuple, Optional

class TokenBucket:
    def __init__(self, rate: float, capacity: float):
        self.rate = float(rate) # Tokens added per second
        self.capacity = float(capacity) # Max bucket size (Burst limit)
        self.tokens = float(capacity)
        self.last_update = time.time()
        self._lock = threading.Lock()

    def consume(self, amount: float = 1.0) -> Tuple[bool, float]:
        """
        Tiêu thụ tokens. Trả về (is_allowed, retry_after_seconds)
        """
        with self._lock:
            now = time.time()
            elapsed = now - self.last_update
            self.last_update = now

            # Bơm thêm token theo thời gian đã trôi qua
            self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)

            if self.tokens >= amount:
                self.tokens -= amount
                return True, 0.0
            else:
                # Tính thời gian cần chờ đến khi có đủ token
                needed = amount - self.tokens
                retry_after = needed / self.rate if self.rate > 0 else 1.0
                return False, max(1.0, retry_after)


class LeakyBucket:
    def __init__(self, leak_rate: float, capacity: float):
        self.leak_rate = float(leak_rate) # Water leaked per second
        self.capacity = float(capacity) # Bucket capacity
        self.water = 0.0
        self.last_leak = time.time()
        self._lock = threading.Lock()

    def add(self, amount: float = 1.0) -> Tuple[bool, float]:
        with self._lock:
            now = time.time()
            elapsed = now - self.last_leak
            self.last_leak = now

            # Rò rỉ nước theo thời gian
            self.water = max(0.0, self.water - elapsed * self.leak_rate)

            if self.water + amount <= self.capacity:
                self.water += amount
                return True, 0.0
            else:
                overflow = (self.water + amount) - self.capacity
                retry_after = overflow / self.leak_rate if self.leak_rate > 0 else 1.0
                return False, max(1.0, retry_after)


class RateLimiterRegistry:
    def __init__(self):
        # Lưu trữ buckets: {key: TokenBucket}
        self.buckets: Dict[str, TokenBucket] = {}
        # Quy tắc endpoint mẫu: /api/* -> 5 req/s, /static/* -> 100 req/s
        self.endpoint_rules = [
            {"prefix": "/api/", "rate": 5.0, "burst": 8.0},
            {"prefix": "/static/", "rate": 100.0, "burst": 150.0}
        ]
        # Quy tắc theo User Tier (từ Module 3)
        self.user_tier_rules = {
            "free": {"rate": 5.0, "burst": 8.0},
            "standard": {"rate": 20.0, "burst": 30.0},
            "vip": {"rate": 100.0, "burst": 150.0},
            "unlimited": {"rate": 99999.0, "burst": 99999.0}
        }
        # Mặc định theo IP và quy tắc IP tùy biến
        self.custom_ip_rules: Dict[str, Dict[str, float]] = {}
        self.default_ip_rule = {"rate": 2.0, "burst": 5.0}

    def set_rule(self, rule_type: str, key: str, rate: float, burst: float):
        if rule_type == "ip":
            if key == "default":
                self.default_ip_rule = {"rate": rate, "burst": burst}
            else:
                self.custom_ip_rules[key] = {"rate": rate, "burst": burst}
                ip_key = f"ip:{key}"
                self.buckets[ip_key] = TokenBucket(rate=rate, capacity=burst)
        elif rule_type == "user_tier":
            self.user_tier_rules[key.lower()] = {"rate": rate, "burst": burst}
        elif rule_type == "endpoint":
            self.endpoint_rules.append({"prefix": key, "rate": rate, "burst": burst})

    def check_limit(self, ip: str, user_id: Optional[str] = None, endpoint: str = "/", user_tier: str = "free") -> Tuple[bool, float, str]:
        """
        Kiểm tra Rate Limit theo thứ tự ưu tiên:
        1. User ID (nếu đã xác thực qua Module 3)
        2. Endpoint cụ thể (/api/*, /static/*)
        3. Client IP
        """
        # 1. Kiểm tra theo User ID nếu user khác anonymous
        if user_id and user_id != "anonymous":
            key = f"user:{user_id}"
            rule = self.user_tier_rules.get(user_tier.lower(), self.user_tier_rules["free"])
            if key not in self.buckets:
                self.buckets[key] = TokenBucket(rate=rule["rate"], capacity=rule["burst"])
            allowed, retry = self.buckets[key].consume(1.0)
            if not allowed:
                return False, retry, f"USER_TIER_LIMIT_EXCEEDED ({user_tier})"

        # 2. Kiểm tra theo Endpoint cụ thể
        for ep_rule in self.endpoint_rules:
            if endpoint.startswith(ep_rule["prefix"]):
                key = f"endpoint:{ep_rule['prefix']}:{ip}"
                if key not in self.buckets:
                    self.buckets[key] = TokenBucket(rate=ep_rule["rate"], capacity=ep_rule["burst"])
                allowed, retry = self.buckets[key].consume(1.0)
                if not allowed:
                    return False, retry, f"ENDPOINT_LIMIT_EXCEEDED ({ep_rule['prefix']})"
                break

        # 3. Kiểm tra theo IP
        rule = self.custom_ip_rules.get(ip, self.default_ip_rule)
        ip_key = f"ip:{ip}"
        if ip_key not in self.buckets:
            self.buckets[ip_key] = TokenBucket(rate=rule["rate"], capacity=rule["burst"])
        allowed, retry = self.buckets[ip_key].consume(1.0)
        if not allowed:
            return False, retry, "IP_RATE_LIMIT_EXCEEDED"

        return True, 0.0, "OK"

