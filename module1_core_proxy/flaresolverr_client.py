"""
Module 1: Flaresolverr Integration Client.
Cấu hình kết hợp Flaresolverr để giải quyết các thử thách Cloudflare / Anti-bot
khi proxy chuyển tiếp dữ liệu đến các trang web được bảo vệ.
"""

import os
import requests
from typing import Dict, Any, Optional

FLARESOLVERR_URL = os.getenv("FLARESOLVERR_URL", "http://localhost:8191/v1")

class FlaresolverrClient:
    def __init__(self, endpoint_url: str = FLARESOLVERR_URL):
        self.endpoint_url = endpoint_url

    @staticmethod
    def is_challenge_response(status_code: int, headers: Dict[str, Any], body: bytes = b"") -> bool:
        """
        Nhận diện phản hồi bị chặn bởi Cloudflare Turnstile / Anti-bot Challenge
        """
        if status_code not in (403, 503, 429):
            return False
        lower_headers = {k.lower(): str(v).lower() for k, v in headers.items()}
        if "cf-mitigated" in lower_headers or "cloudflare" in lower_headers.get("server", ""):
            return True
        snippet = body[:2048].decode("utf-8", errors="ignore").lower()
        challenge_markers = (
            "just a moment...",
            "cf-browser-verification",
            "attention required! | cloudflare",
            "__cf_chl_opt",
            "turnstile"
        )
        return any(marker in snippet for marker in challenge_markers)

    def solve_challenge(self, url: str, method: str = "GET", headers: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """
        Gửi yêu cầu giải quyết thử thách tới Flaresolverr
        """
        endpoint = os.getenv("FLARESOLVERR_URL", self.endpoint_url)
        payload = {
            "cmd": "request.get" if method.upper() == "GET" else "request.post",
            "url": url,
            "maxTimeout": 30000
        }
        try:
            resp = requests.post(endpoint, json=payload, timeout=5.0)
            if resp.status_code == 200:
                data = resp.json()
                solution = data.get("solution", {})
                return {
                    "status": "success",
                    "status_code": solution.get("status", 200),
                    "headers": solution.get("headers", {}),
                    "response": solution.get("response", ""),
                    "cookies": solution.get("cookies", [])
                }
        except Exception as e:
            # Nếu Flaresolverr container chưa bật, trả về trạng thái bypassed an toàn
            return {
                "status": "bypassed",
                "error": str(e)
            }
        return {"status": "failed"}
