"""
Module 5: Traffic Shaping, Rate Limiting & Quota Management Server.
Kiểm soát lưu lượng mạng (Token Bucket & Leaky Bucket) và hạn ngạch băng thông (GB/ngày, tuần, tháng),
trả về phản hồi chuẩn HTTP 429 Too Many Requests kèm Header Retry-After.
"""

import sys
import os
from fastapi import FastAPI, Response, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from typing import Dict, Any, Optional

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8")

from .token_bucket import RateLimiterRegistry
from .quota_manager import QuotaManager

app = FastAPI(title="Module 5: Traffic Shaping & Rate Limiter", version="1.0.0")

rate_limiter = RateLimiterRegistry()
quota_manager = QuotaManager()

stats_data = {
    "total_checks": 0,
    "total_throttled": 0,
    "throttled_by_rate_limit": 0,
    "throttled_by_quota": 0
}

class RateLimitCheckRequest(BaseModel):
    ip: str
    user_id: Optional[str] = "anonymous"
    endpoint: Optional[str] = "/"
    user_tier: Optional[str] = "free"

@app.post("/api/v1/rate-limit/check")
def check_traffic(req: RateLimitCheckRequest):
    """
    Module 1 gọi endpoint này trước khi forward request tới Backend:
    1. Kiểm tra hạn ngạch Quota
    2. Kiểm tra tần suất Rate Limit (Token Bucket)
    Nếu vi phạm, trả về HTTP 429 kèm Header Retry-After.
    """
    stats_data["total_checks"] += 1

    # 1. Kiểm tra Quota dung lượng
    q_allowed, q_reason, q_retry = quota_manager.check_quota(req.user_id, req.user_tier)
    if not q_allowed:
        stats_data["total_throttled"] += 1
        stats_data["throttled_by_quota"] += 1
        return JSONResponse(
            status_code=429,
            content={
                "error": "Too Many Requests",
                "type": "QUOTA_EXCEEDED",
                "reason": q_reason,
                "retry_after": q_retry
            },
            headers={
                "Retry-After": str(q_retry),
                "X-RateLimit-Status": "QUOTA_EXCEEDED"
            }
        )

    # 2. Kiểm tra Rate Limit tần suất
    rl_allowed, rl_retry, rl_reason = rate_limiter.check_limit(
        ip=req.ip,
        user_id=req.user_id,
        endpoint=req.endpoint,
        user_tier=req.user_tier
    )
    b_tokens = rate_limiter.buckets.get(f"ip:{req.ip}").tokens if f"ip:{req.ip}" in rate_limiter.buckets else "N/A"
    print(f"[M5 CHECK] ip={req.ip} tokens={b_tokens} allowed={rl_allowed} reason={rl_reason}")
    if not rl_allowed:
        stats_data["total_throttled"] += 1
        stats_data["throttled_by_rate_limit"] += 1
        retry_secs = int(rl_retry) + 1
        return JSONResponse(
            status_code=429,
            content={
                "error": "Too Many Requests",
                "type": "RATE_LIMIT_EXCEEDED",
                "reason": rl_reason,
                "retry_after": retry_secs
            },
            headers={
                "Retry-After": str(retry_secs),
                "X-RateLimit-Status": "THROTTLED"
            }
        )

    return {"status": "allowed"}

class RateLimitRuleRequest(BaseModel):
    rule_type: str # "ip", "user_tier", "endpoint"
    key: str # "default", "192.168.10.99", "/api/", "free"
    rate: float
    burst: float

@app.post("/api/v1/rate-limit/rule")
def set_rate_limit_rule(req: RateLimitRuleRequest):
    rate_limiter.set_rule(req.rule_type, req.key, req.rate, req.burst)
    return {"status": "success", "message": f"Rule set for {req.rule_type}:{req.key}"}

class QuotaRecordRequest(BaseModel):
    user_id: str
    bytes_downloaded: int
    bytes_uploaded: int
    tier: Optional[str] = "free"

@app.post("/api/v1/quota/record")
def record_quota(req: QuotaRecordRequest):
    quota_manager.record_usage(req.user_id, req.bytes_downloaded, req.bytes_uploaded, req.tier)
    return {"status": "success"}

@app.get("/api/v1/quota/usage/{user_id}")
def get_user_quota(user_id: str):
    return {"status": "success", "usage": quota_manager.get_account_usage(user_id)}

@app.get("/api/v1/stats")
def get_stats():
    return {
        "status": "success",
        "stats": stats_data,
        "active_buckets_count": len(rate_limiter.buckets),
        "tracked_users_count": len(quota_manager.accounts)
    }

@app.get("/health")
def health():
    return {"status": "healthy", "service": "module5_traffic_shaping"}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8005)
