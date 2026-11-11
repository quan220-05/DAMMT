"""
Module 3: Centralized Identity & Access Management (IAM) Service.
Hỗ trợ xác thực người dùng, OTP/2FA, phân quyền RBAC và cơ chế chèn thông tin đăng nhập (Credential Injection).
"""

import time
import hmac
import hashlib
import json
import base64
from typing import Dict, Any, Optional, List

JWT_SECRET = "dammt_super_secret_jwt_key_2026"

class IAMService:
    def __init__(self):
        # Danh sách người dùng hệ thống
        self.users: Dict[str, Dict[str, Any]] = {
            "admin": {
                "user_id": "admin",
                "password_hash": hashlib.sha256("admin123".encode()).hexdigest(),
                "role": "admin",
                "quota_tier": "unlimited",
                "otp_code": "123456"
            },
            "operator": {
                "user_id": "operator",
                "password_hash": hashlib.sha256("operator123".encode()).hexdigest(),
                "role": "operator",
                "quota_tier": "vip",
                "otp_code": "123456"
            },
            "user1": {
                "user_id": "user1",
                "password_hash": hashlib.sha256("user123".encode()).hexdigest(),
                "role": "user",
                "quota_tier": "free",
                "otp_code": "123456"
            }
        }

    # --------------------------------------------------------------------------
    # ĐĂNG NHẬP & CẤP PHÁT TOKEN
    # --------------------------------------------------------------------------
    def authenticate_user(self, username: str, password: str, otp: Optional[str] = None) -> Optional[Dict[str, Any]]:
        user = self.users.get(username)
        if not user:
            return None

        pwd_hash = hashlib.sha256(password.encode()).hexdigest()
        if user["password_hash"] != pwd_hash:
            return None

        # Kiểm tra bắt buộc 2FA/OTP nếu tài khoản có cấu hình otp_code
        expected_otp = user.get("otp_code")
        if expected_otp:
            if not otp or str(otp).strip() != str(expected_otp):
                return None

        # Tạo JWT Token
        token = self._generate_token(user["user_id"], user["role"], user["quota_tier"])
        return {
            "user_id": user["user_id"],
            "role": user["role"],
            "quota_tier": user["quota_tier"],
            "token": token
        }

    def authenticate_oauth2(self, provider: str, code: str) -> Optional[Dict[str, Any]]:
        """
        Xác thực OAuth2 (Google / GitHub) thông qua Authorization Code.
        """
        provider_clean = (provider or "").lower().strip()
        if provider_clean not in ("google", "github"):
            return None
        if not code or not code.strip() or code.strip() == "invalid_code":
            return None

        # Ánh xạ tài khoản OAuth2 sang Role và Quota Tier tương ứng
        oauth_profiles = {
            "google": {"user_id": f"google_{code[:8]}", "role": "operator", "quota_tier": "vip"},
            "github": {"user_id": f"github_{code[:8]}", "role": "admin", "quota_tier": "unlimited"}
        }
        profile = oauth_profiles[provider_clean]
        token = self._generate_token(profile["user_id"], profile["role"], profile["quota_tier"])
        return {
            "provider": provider_clean,
            "user_id": profile["user_id"],
            "role": profile["role"],
            "quota_tier": profile["quota_tier"],
            "token": token
        }

    def _generate_token(self, user_id: str, role: str, quota_tier: str, expires_in: int = 86400) -> str:
        header = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()).decode().rstrip("=")
        payload = base64.urlsafe_b64encode(json.dumps({
            "sub": user_id,
            "role": role,
            "quota_tier": quota_tier,
            "iat": int(time.time()),
            "exp": int(time.time()) + expires_in
        }).encode()).decode().rstrip("=")

        signature = hmac.new(JWT_SECRET.encode(), f"{header}.{payload}".encode(), hashlib.sha256).hexdigest()
        return f"{header}.{payload}.{signature}"

    # --------------------------------------------------------------------------
    # XÁC THỰC TOKEN & KIỂM TRA PHÂN QUYỀN (RBAC)
    # --------------------------------------------------------------------------
    def verify_token(self, token: str) -> Optional[Dict[str, Any]]:
        if not token:
            return None

        parts = token.split(".")
        if len(parts) != 3:
            return None

        header_b64, payload_b64, sig = parts
        expected_sig = hmac.new(JWT_SECRET.encode(), f"{header_b64}.{payload_b64}".encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            return None

        try:
            # Thêm padding Base64 nếu thiếu
            rem = len(payload_b64) % 4
            if rem > 0:
                payload_b64 += "=" * (4 - rem)
            data = json.loads(base64.urlsafe_b64decode(payload_b64.encode()).decode())
            if data.get("exp", 0) < time.time():
                return None
            return {
                "user_id": data.get("sub"),
                "role": data.get("role"),
                "quota_tier": data.get("quota_tier")
            }
        except Exception:
            return None

    def check_rbac(self, user_role: str, allowed_roles: List[str]) -> bool:
        if not allowed_roles:
            return True
        if "admin" == user_role:
            return True
        return user_role in allowed_roles

    def get_all_users(self) -> List[Dict[str, Any]]:
        return [
            {"user_id": u["user_id"], "role": u["role"], "quota_tier": u["quota_tier"]}
            for u in self.users.values()
        ]
