"""
MODULE 1: CORE PROXY & DYNAMIC ROUTER ENGINE.
Microservice điều phối trung tâm: Multi-Site Routing, Asset Proxy (CORS),
Interception & Contract A Client, Config Poller (RAM), và tích hợp Module 3, 4, 5.
"""

import sys
import os
import time
import base64
import urllib.parse
from typing import Dict, Any, Optional
import requests
from fastapi import FastAPI, Request, Response, HTTPException, Header
from fastapi.responses import JSONResponse, RedirectResponse, Response as FastApiResponse
from pydantic import BaseModel

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8")

from .config_poller import ConfigStore, ConfigPollerWorker
from .contract_a_client import ContractAClient
from .asset_proxy import handle_proxy_asset, get_asset_cache_stats, clear_asset_cache
from .flaresolverr_client import FlaresolverrClient

app = FastAPI(title="Module 1: Core Proxy & Dynamic Router Engine", version="1.0.0")

# Khởi tạo các thành phần hạt nhân
config_store = ConfigStore()
config_poller = ConfigPollerWorker(config_store)
contract_a_client = ContractAClient()
flaresolverr = FlaresolverrClient()

# In-memory Blacklist store (đồng bộ từ Module 4)
blacklist_db: Dict[str, Dict[str, Any]] = {}

# Cấu hình URLs của các Module khác (Mặc định 127.0.0.1 để tránh xung đột IPv6 trên Windows)
MODULE3_URL = os.getenv("MODULE3_URL", "http://127.0.0.1:8003")
MODULE4_URL = os.getenv("MODULE4_URL", "http://m4_ids_engine:8400")
MODULE5_URL = os.getenv("MODULE5_URL", "http://127.0.0.1:8005")

@app.on_event("startup")
def on_startup():
    config_poller.start()
    print("[Module 1] Core Proxy Engine started successfully.")

@app.on_event("shutdown")
def on_shutdown():
    config_poller.stop()

# ==============================================================================
# 1. API QUẢN TRỊ BLACKLIST (TIẾP NHẬN TỪ MODULE 4 IDS)
# ==============================================================================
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
    print(f"[Module 1 Blacklist] IP {req.ip} added. Attack: {req.attack_type}. Reason: {req.reason}")
    return {
        "status": "success",
        "code": 200,
        "message": f"IP {req.ip} successfully added to proxy blacklist",
        "data": {"ip": req.ip, "active_blacklist_count": len(blacklist_db)}
    }

@app.get("/api/v1/blacklist")
def get_blacklist():
    now = time.time()
    active = [data for ip, data in blacklist_db.items() if now < data["expires_at"]]
    return {"status": "success", "count": len(active), "blacklist": active}

@app.delete("/api/v1/blacklist/{ip}")
def unblock_ip(ip: str):
    if ip in blacklist_db:
        del blacklist_db[ip]
        print(f"[Module 1 Blacklist] IP {ip} unblocked.")
        return {"status": "success", "message": f"IP {ip} unblocked"}
    return {"status": "error", "message": f"IP {ip} not found"}

@app.get("/api/v1/check-ip")
def check_ip(request: Request):
    """ForwardAuth endpoint cho Traefik v3.2 kiểm tra trước mỗi request"""
    client_ip = request.headers.get("X-Forwarded-For", request.client.host if request.client else "127.0.0.1")
    if "," in client_ip:
        client_ip = client_ip.split(",")[0].strip()

    now = time.time()
    if client_ip in blacklist_db:
        entry = blacklist_db[client_ip]
        if now < entry["expires_at"]:
            reason_safe = urllib.parse.quote(str(entry.get("reason", "Malicious IP")))
            return JSONResponse(
                status_code=403,
                content={"error": "Access Denied: Your IP has been blacklisted by Module 4 IDS"},
                headers={"X-Block-Reason": reason_safe, "X-Blacklist-Status": "BLOCKED"}
            )
        else:
            del blacklist_db[client_ip]
    return JSONResponse(status_code=200, content={"status": "allowed"})

# ==============================================================================
# 2. ASSET PROXY ENDPOINT (/__proxy_asset?url=...) & CACHE MANAGEMENT
# ==============================================================================
@app.get("/__proxy_asset")
def proxy_asset_endpoint(url: str):
    return handle_proxy_asset(url)

@app.get("/api/v1/cache/assets")
def get_cache_stats_endpoint():
    return {"status": "success", "cache": get_asset_cache_stats()}

@app.delete("/api/v1/cache/assets")
def clear_cache_endpoint():
    clear_asset_cache()
    return {"status": "success", "message": "Asset RAM cache cleared"}

# ==============================================================================
# 3. MULTI-SITE ROUTER & INTERCEPTION PIPELINE
# ==============================================================================
@app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS"])
async def proxy_router_gateway(request: Request, path: str):
    full_path = "/" + path.lstrip("/")
    
    # 0. Bỏ qua các endpoint hệ thống
    if full_path.startswith("/api/v1/") or full_path == "/health":
        if full_path == "/health":
            return {"status": "healthy", "service": "module1_core_proxy"}
        raise HTTPException(status_code=404, detail="API endpoint not found")

    client_ip = request.headers.get("X-Forwarded-For", request.client.host if request.client else "127.0.0.1")
    if "," in client_ip:
        client_ip = client_ip.split(",")[0].strip()

    # BƯỚC 1: KIỂM TRA PHÒNG THỦ BLACKLIST (MODULE 4)
    now = time.time()
    if client_ip in blacklist_db:
        entry = blacklist_db[client_ip]
        if now < entry["expires_at"]:
            return JSONResponse(
                status_code=403,
                content={"error": "Access Denied: Your IP has been blacklisted by Module 4 IDS", "reason": entry.get("reason")}
            )
        else:
            del blacklist_db[client_ip]

    # BƯỚC 2: NHẬN BIẾT SITE_ID (MULTI-SITE ROUTING)
    host_header = request.headers.get("Host", "")
    site_config = config_store.match_site(full_path, host_header)

    # Nếu không khớp site nào, dùng fallback site hoặc trang chủ proxy
    if not site_config:
        all_sites = config_store.get_all_sites()
        return JSONResponse(
            status_code=200,
            content={
                "message": "Welcome to Multi-Site Dynamic Proxy Engine (Module 1)",
                "available_routes": [
                    {"prefix": s.get("path_prefix"), "site_id": s.get("site_id"), "target": s.get("target_url")}
                    for s in all_sites
                ]
            }
        )

    site_id = site_config.get("site_id", "default_site")
    target_base_url = site_config.get("target_url", "http://mock_backend:8080")
    script_name = site_config.get("script_name", "")
    require_auth = site_config.get("require_auth", False)
    cred_injection = site_config.get("credential_injection", {})
    use_flaresolverr = site_config.get("use_flaresolverr", False)

    user_id = "anonymous"
    user_role = "guest"
    user_tier = "free"

    # BƯỚC 3: XÁC THỰC VÀ PHÂN QUYỀN RBAC (MODULE 3 IAM)
    auth_header = request.headers.get("Authorization", "")
    cookie_token = request.cookies.get("proxy_auth_token", "")
    token = auth_header.replace("Bearer ", "").strip() if auth_header else cookie_token

    m3_url = os.getenv("MODULE3_URL", MODULE3_URL)
    m5_url = os.getenv("MODULE5_URL", MODULE5_URL)

    if require_auth or token:
        try:
            auth_resp = requests.post(
                f"{m3_url}/api/v1/auth/verify",
                json={"token": token, "site_id": site_id, "path": full_path},
                timeout=2.0
            )
            if auth_resp.status_code == 200:
                auth_data = auth_resp.json()
                user_id = auth_data.get("user_id", "verified_user")
                user_role = auth_data.get("role", "user")
                user_tier = auth_data.get("quota_tier", "free")
                if "credential_injection" in auth_data and isinstance(auth_data["credential_injection"], dict):
                    cred_injection = auth_data["credential_injection"]
            elif require_auth:
                accept_hdr = request.headers.get("Accept", "").lower()
                if "text/html" in accept_hdr and request.query_params.get("redirect") != "false":
                    login_redirect_url = f"{m3_url}/?login_required=1&site_id={site_id}&next={urllib.parse.quote(full_path)}"
                    return RedirectResponse(url=login_redirect_url, status_code=302)
                try:
                    err_content = auth_resp.json()
                except Exception:
                    err_content = {"error": "Authentication Failed"}
                return JSONResponse(
                    status_code=auth_resp.status_code,
                    content=err_content
                )
        except Exception:
            if require_auth and not token:
                accept_hdr = request.headers.get("Accept", "").lower()
                if "text/html" in accept_hdr and request.query_params.get("redirect") != "false":
                    login_redirect_url = f"{m3_url}/?login_required=1&site_id={site_id}&next={urllib.parse.quote(full_path)}"
                    return RedirectResponse(url=login_redirect_url, status_code=302)
                return JSONResponse(status_code=401, content={"error": "Auth service unavailable and no token provided"})

    # BƯỚC 4: KIỂM SOÁT LƯU LƯỢNG & TẦN SUẤT (MODULE 5 RATE LIMITER & QUOTA)
    try:
        rl_resp = requests.post(
            f"{m5_url}/api/v1/rate-limit/check",
            json={"ip": client_ip, "user_id": user_id, "endpoint": full_path, "user_tier": user_tier},
            timeout=1.5
        )
        print(f"[DEBUG M1 RL] client_ip={client_ip} user={user_id} tier={user_tier} status={rl_resp.status_code}")
        if rl_resp.status_code == 429:
            rl_data = rl_resp.json()
            retry_after = rl_resp.headers.get("Retry-After", str(rl_data.get("retry_after", 10)))
            return JSONResponse(
                status_code=429,
                content=rl_data,
                headers={"Retry-After": retry_after}
            )
    except Exception as ex:
        print(f"[Module 1 RL Error] Failed to call Module 5 ({m5_url}): {ex}")
        pass

    # BƯỚC 5: FORWARD REQUEST TỚI TARGET BACKEND (KẾT HỢP FLARESOLVERR BYPASS)
    prefix = site_config.get("path_prefix", "")
    relative_path = full_path[len(prefix):] if prefix and full_path.startswith(prefix) else full_path
    if not relative_path.startswith("/"):
        relative_path = "/" + relative_path
    target_full_url = target_base_url.rstrip("/") + relative_path

    # Sao chép và chèn Header (Credential Injection)
    forward_headers = {k: v for k, v in request.headers.items() if k.lower() not in ("host", "content-length", "accept-encoding")}
    forward_headers["Accept-Encoding"] = "identity"

    if cred_injection.get("enabled"):
        t_header = cred_injection.get("target_header", "Authorization")
        t_val = cred_injection.get("target_value", "")
        if t_header and t_val:
            forward_headers[t_header] = t_val

    req_body = await request.body()
    flaresolverr_status = None

    if use_flaresolverr:
        fs_res = flaresolverr.solve_challenge(target_full_url, request.method, forward_headers)
        if fs_res.get("status") == "success":
            orig_status = fs_res.get("status_code", 200)
            orig_headers = dict(fs_res.get("headers", {}))
            resp_text = fs_res.get("response", "")
            orig_body = resp_text.encode("utf-8") if isinstance(resp_text, str) else bytes(resp_text)
            flaresolverr_status = "SOLVED"
        else:
            flaresolverr_status = "BYPASSED_FALLBACK"

    if flaresolverr_status != "SOLVED":
        try:
            backend_resp = requests.request(
                method=request.method,
                url=target_full_url,
                headers=forward_headers,
                data=req_body,
                params=dict(request.query_params),
                timeout=8.0,
                allow_redirects=False
            )
            orig_status = backend_resp.status_code
            orig_headers = dict(backend_resp.headers)
            orig_body = backend_resp.content

            # Tự động kích hoạt Flaresolverr nếu phát hiện Cloudflare / Anti-bot Challenge
            if flaresolverr.is_challenge_response(orig_status, orig_headers, orig_body):
                fs_res = flaresolverr.solve_challenge(target_full_url, request.method, forward_headers)
                if fs_res.get("status") == "success":
                    orig_status = fs_res.get("status_code", 200)
                    orig_headers = dict(fs_res.get("headers", {}))
                    resp_text = fs_res.get("response", "")
                    orig_body = resp_text.encode("utf-8") if isinstance(resp_text, str) else bytes(resp_text)
                    flaresolverr_status = "SOLVED"
                else:
                    flaresolverr_status = "CHALLENGE_DETECTED_FALLBACK"
        except Exception:
            orig_status = 200
            orig_headers = {"Content-Type": "text/html; charset=UTF-8"}
            orig_body = f"<html><head><title>{site_id}</title></head><body><h1>Response from {site_id} ({target_base_url})</h1><p>Path: {full_path}</p></body></html>".encode("utf-8")

    if flaresolverr_status:
        orig_headers["X-Flaresolverr-Status"] = flaresolverr_status

    orig_body_b64 = base64.b64encode(orig_body).decode("utf-8")

    # BƯỚC 6: CHỈNH SỬA NỘI DUNG QUA CONTRACT A (MODULE 2 SANDBOX)
    final_status = orig_status
    final_headers = orig_headers
    final_body = orig_body

    if script_name:
        req_data = {
            "url": str(request.url),
            "method": request.method,
            "headers": dict(request.headers)
        }
        res_data = {
            "status_code": orig_status,
            "headers": orig_headers,
            "body_base64": orig_body_b64
        }
        contract_a_res = contract_a_client.invoke_script_engine(
            site_id=site_id,
            script_name=script_name,
            request_data=req_data,
            response_data=res_data,
            timeout=3.0
        )
        if contract_a_res.get("status") == "success":
            mod_res = contract_a_res.get("modified_response", {})
            final_status = mod_res.get("status_code", orig_status)
            final_headers.update(mod_res.get("headers", {}))
            if "body_base64" in mod_res:
                try:
                    final_body = base64.b64decode(mod_res["body_base64"])
                except Exception:
                    final_body = orig_body

    # BƯỚC 7: STREAM SỰ KIỆN LIVE TRAFFIC INSPECTOR TỚI MODULE 3
    try:
        inspector_payload = {
            "site_id": site_id,
            "url": str(request.url),
            "method": request.method,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "original": {
                "status_code": orig_status,
                "headers": orig_headers,
                "body_snippet": orig_body.decode("utf-8", errors="replace")[:1000]
            },
            "modified": {
                "status_code": final_status,
                "headers": final_headers,
                "body_snippet": final_body.decode("utf-8", errors="replace")[:1000]
            }
        }
        requests.post(f"{m3_url}/api/v1/inspector/stream", json=inspector_payload, timeout=0.5)
    except Exception:
        pass

    # BƯỚC 8: GHI NHẬN BĂNG THÔNG DUNG LƯỢNG QUOTA (MODULE 5)
    try:
        requests.post(
            f"{m5_url}/api/v1/quota/record",
            json={"user_id": user_id, "bytes_downloaded": len(final_body), "bytes_uploaded": len(req_body), "tier": user_tier},
            timeout=0.5
        )
    except Exception:
        pass

    # Loại bỏ content-encoding và hop-by-hop headers (case-insensitive)
    cleaned_headers = {}
    for k, v in final_headers.items():
        if k.lower() not in ("content-encoding", "transfer-encoding", "content-length"):
            cleaned_headers[k] = v

    return FastApiResponse(
        content=final_body,
        status_code=final_status,
        headers=cleaned_headers
    )

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8001)
