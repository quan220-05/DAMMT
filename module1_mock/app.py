"""
Module 1 (Core Proxy) Mock API & ForwardAuth Server.
Mô phỏng máy chủ quản lý Blacklist và kiểm tra IP tại tầng Proxy của Module 1.
"""

from fastapi import FastAPI, Header, HTTPException, Request, Response
from pydantic import BaseModel
from typing import Dict, Any, Optional
import time

app = FastAPI(title="Module 1 Core Proxy & Dynamic Router - Mock Server")

# In-memory Blacklist store của Proxy
blacklist_db: Dict[str, Dict[str, Any]] = {}

class BlacklistRequest(BaseModel):
    ip: str
    action: str
    attack_type: str
    severity: str
    rule_id: str
    reason: str
    evidence: Optional[Dict[str, Any]] = None
    duration_seconds: int = 3600
    timestamp: Optional[str] = None

@app.post("/api/v1/blacklist")
def add_to_blacklist(req: BlacklistRequest, x_api_key: Optional[str] = Header(None)):
    """
    API tiếp nhận gói tin từ Module 4 để cập nhật danh sách đen IP tại tầng Proxy
    """
    now = time.time()
    expires_at = now + req.duration_seconds if req.duration_seconds > 0 else float("inf")
    
    blacklist_db[req.ip] = {
        "ip": req.ip,
        "attack_type": req.attack_type,
        "severity": req.severity,
        "rule_id": req.rule_id,
        "reason": req.reason,
        "evidence": req.evidence,
        "blocked_at": now,
        "expires_at": expires_at,
        "duration_seconds": req.duration_seconds
    }
    
    print(f"[MODULE 1 PROXY] >>> IP BLOCKED: {req.ip} | Type: {req.attack_type} | Reason: {req.reason}")
    return {
        "status": "success",
        "code": 200,
        "message": f"IP {req.ip} successfully added to proxy blacklist",
        "data": {
            "ip": req.ip,
            "blocked_at": now,
            "expires_at": expires_at,
            "active_blacklist_count": len(blacklist_db)
        }
    }

@app.get("/api/v1/blacklist")
def get_blacklist():
    """Lấy danh sách các IP đang bị chặn tại tầng Proxy"""
    now = time.time()
    # Lọc các IP còn hiệu lực
    active = {}
    for ip, data in blacklist_db.items():
        if now < data["expires_at"]:
            active[ip] = data
    return {"status": "success", "count": len(active), "blacklist": list(active.values())}

@app.delete("/api/v1/blacklist/{ip}")
def unblock_ip(ip: str):
    """Mở chặn IP khỏi danh sách đen"""
    if ip in blacklist_db:
        del blacklist_db[ip]
        print(f"[MODULE 1 PROXY] <<< IP UNBLOCKED: {ip}")
        return {"status": "success", "message": f"IP {ip} unblocked"}
    return {"status": "error", "message": f"IP {ip} not found in blacklist"}

import urllib.parse
from fastapi.responses import JSONResponse

@app.get("/api/v1/check-ip")
def check_ip(request: Request):
    """
    ForwardAuth Middleware Endpoint cho Traefik v3.2:
    Traefik gọi endpoint này trước mỗi request của client.
    Nếu IP nằm trong blacklist => Trả về HTTP 403 Forbidden.
    Nếu IP sạch => Trả về HTTP 200 OK.
    """
    client_ip = request.headers.get("X-Forwarded-For", request.client.host if request.client else "127.0.0.1")
    if "," in client_ip:
        client_ip = client_ip.split(",")[0].strip()

    now = time.time()
    if client_ip in blacklist_db:
        entry = blacklist_db[client_ip]
        if now < entry["expires_at"]:
            # Từ chối truy cập (Mã hóa Header bằng ASCII an toàn theo RFC 7230)
            reason_safe = urllib.parse.quote(str(entry.get("reason", "Malicious IP")))
            return JSONResponse(
                status_code=403,
                content={"error": "Access Denied: Your IP has been blacklisted by Module 4 IDS"},
                headers={
                    "X-Block-Reason": reason_safe,
                    "X-Blacklist-Status": "BLOCKED"
                }
            )
        else:
            # Hết hạn block
            del blacklist_db[client_ip]

    return JSONResponse(status_code=200, content={"status": "allowed"})

@app.get("/health")
def health():
    return {"status": "healthy", "service": "module1_mock"}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8001)
