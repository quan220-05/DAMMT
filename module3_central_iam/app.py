"""
Module 3: Central Config Server, Web UI & Centralized IAM.
Microservice quản lý cấu hình Multi-Site, kho script Contract B, Identity Provider (RBAC),
Credential Injection, và màn hình Live Traffic Inspector.
"""

import os
import time
from typing import Dict, Any, List, Optional
from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel

from .config_manager import CentralConfigManager
from .iam_service import IAMService

app = FastAPI(title="Module 3: Central Config & IAM Server", version="1.0.0")

config_manager = CentralConfigManager()
iam_service = IAMService()

# Bộ nhớ đệm lưu trữ sự kiện Live Traffic Inspector
traffic_inspector_history: List[Dict[str, Any]] = []
MAX_TRAFFIC_HISTORY = 100

# WebSocket Manager cho Live Traffic Inspector
class InspectorWSManager:
    def __init__(self):
        self.active_connections: List[WebSocket] = []

    async def connect(self, ws: WebSocket):
        await ws.accept()
        self.active_connections.append(ws)

    def disconnect(self, ws: WebSocket):
        if ws in self.active_connections:
            self.active_connections.remove(ws)

    async def broadcast(self, data: Dict[str, Any]):
        for ws in list(self.active_connections):
            try:
                await ws.send_json(data)
            except Exception:
                self.disconnect(ws)

ws_manager = InspectorWSManager()

# ==============================================================================
# 1. CENTRAL CONFIG API (CHO MODULE 1 ĐỒNG BỘ MỖI 5s)
# ==============================================================================
@app.get("/api/v1/config/sites")
def get_sites():
    """Module 1 gọi endpoint này mỗi 5 giây để nạp cấu hình vào RAM"""
    return {
        "status": "success",
        "timestamp": time.time(),
        "sites": config_manager.get_all_sites()
    }

class SiteConfigModel(BaseModel):
    site_id: str
    path_prefix: str
    host_header: Optional[str] = ""
    target_url: str
    script_name: Optional[str] = ""
    require_auth: bool = False
    use_flaresolverr: bool = False
    allowed_roles: Optional[List[str]] = ["admin", "operator", "user"]
    credential_injection: Optional[Dict[str, Any]] = {"enabled": False}

@app.post("/api/v1/config/sites")
def save_site(site: SiteConfigModel):
    config_manager.upsert_site(site.dict())
    return {"status": "success", "message": f"Site {site.site_id} updated successfully"}

@app.delete("/api/v1/config/sites/{site_id}")
def delete_site(site_id: str):
    if config_manager.delete_site(site_id):
        return {"status": "success", "message": f"Site {site_id} deleted"}
    raise HTTPException(status_code=404, detail="Site not found")

# ==============================================================================
# 2. CONTRACT B API & SCRIPT VERSIONING (CHO MODULE 2 VÀ WEB UI)
# ==============================================================================
@app.get("/api/v1/contracts/scripts/{script_name}")
def get_contract_b_script(script_name: str, version: Optional[str] = "latest"):
    """Module 2 gọi endpoint này để nạp script động theo phiên bản"""
    script_entry = config_manager.get_script(script_name, version)
    if not script_entry:
        raise HTTPException(status_code=404, detail=f"Script '{script_name}' not found")
    return {
        "status": "success",
        "script_name": script_name,
        "version": script_entry["version"],
        "script_content": script_entry["script_content"],
        "author": script_entry["author"]
    }

class ScriptUploadModel(BaseModel):
    script_name: str
    script_content: str
    author: Optional[str] = "admin"

@app.post("/api/v1/config/scripts")
def upload_script(data: ScriptUploadModel):
    entry = config_manager.save_script_version(data.script_name, data.script_content, data.author)
    return {"status": "success", "data": entry}

@app.get("/api/v1/config/scripts/{script_name}/history")
def get_script_history(script_name: str):
    return {"status": "success", "history": config_manager.get_script_history(script_name)}

class RollbackModel(BaseModel):
    script_name: str
    target_version: int

@app.post("/api/v1/config/scripts/rollback")
def rollback_script(data: RollbackModel):
    res = config_manager.rollback_script(data.script_name, data.target_version)
    if res:
        return {"status": "success", "message": f"Rolled back {data.script_name} to v{data.target_version}", "new_version": res}
    raise HTTPException(status_code=400, detail="Rollback failed: target version not found")

# ==============================================================================
# 3. IDENTITY PROVIDER & AUTH VERIFY (IAM & RBAC)
# ==============================================================================
class LoginModel(BaseModel):
    username: str
    password: str
    otp: Optional[str] = None

@app.post("/api/v1/auth/login")
def login(data: LoginModel):
    res = iam_service.authenticate_user(data.username, data.password, data.otp)
    if res:
        return {"status": "success", "auth": res}
    raise HTTPException(status_code=401, detail="Invalid username, password, or OTP code")

class OAuth2LoginModel(BaseModel):
    provider: str  # "google" or "github"
    code: Optional[str] = None
    oauth_token: Optional[str] = None
    email: Optional[str] = None

@app.post("/api/v1/auth/oauth2")
def oauth2_login(data: OAuth2LoginModel):
    auth_code = data.code or data.oauth_token or ""
    res = iam_service.authenticate_oauth2(data.provider, auth_code)
    if res:
        return {"status": "success", "auth": res}
    raise HTTPException(status_code=401, detail="Invalid OAuth2 provider or authorization code")

class AuthVerifyModel(BaseModel):
    token: Optional[str] = None
    site_id: str
    path: str

@app.post("/api/v1/auth/verify")
def verify_auth_for_proxy(data: AuthVerifyModel):
    """
    Module 1 gọi endpoint này để kiểm tra quyền truy cập và nhận Credential Injection
    """
    site = config_manager.get_site(data.site_id)
    if not site:
        if data.token:
            claims = iam_service.verify_token(data.token)
            if claims:
                return {
                    "status": "allowed",
                    "user_id": claims["user_id"],
                    "role": claims["role"],
                    "quota_tier": claims.get("quota_tier", "free")
                }
        return {"status": "allowed", "user_id": "anonymous", "role": "guest", "quota_tier": "free"}

    cred_inj = site.get("credential_injection", {})

    if not site.get("require_auth", False):
        if data.token:
            claims = iam_service.verify_token(data.token)
            if claims:
                return {
                    "status": "allowed",
                    "user_id": claims["user_id"],
                    "role": claims["role"],
                    "quota_tier": claims.get("quota_tier", "free"),
                    "credential_injection": cred_inj
                }
        return {"status": "allowed", "user_id": "anonymous", "role": "guest", "quota_tier": "free", "credential_injection": cred_inj}

    if not data.token:
        raise HTTPException(status_code=401, detail="Missing authorization token")

    claims = iam_service.verify_token(data.token)
    if not claims:
        raise HTTPException(status_code=401, detail="Invalid or expired token")

    allowed_roles = site.get("allowed_roles", ["admin", "operator", "user"])
    if not iam_service.check_rbac(claims["role"], allowed_roles):
        raise HTTPException(status_code=403, detail=f"RBAC Denied: Role '{claims['role']}' not allowed on site '{data.site_id}'")

    return {
        "status": "allowed",
        "user_id": claims["user_id"],
        "role": claims["role"],
        "quota_tier": claims.get("quota_tier", "free"),
        "credential_injection": cred_inj
    }

@app.get("/api/v1/auth/users")
def get_users():
    return {"status": "success", "users": iam_service.get_all_users()}

# ==============================================================================
# 4. LIVE TRAFFIC INSPECTOR (MODULE 1 STREAM VÀO WEBSOCKET)
# ==============================================================================
@app.post("/api/v1/inspector/stream")
async def receive_inspector_event(event: Dict[str, Any]):
    traffic_inspector_history.insert(0, event)
    if len(traffic_inspector_history) > MAX_TRAFFIC_HISTORY:
        traffic_inspector_history.pop()

    await ws_manager.broadcast({"type": "TRAFFIC_EVENT", "event": event})
    return {"status": "received"}

@app.get("/api/v1/inspector/history")
def get_inspector_history():
    return {"status": "success", "history": traffic_inspector_history[:30]}

@app.websocket("/ws/inspector")
async def websocket_inspector(ws: WebSocket):
    await ws_manager.connect(ws)
    try:
        await ws.send_json({"type": "INIT_HISTORY", "history": traffic_inspector_history[:20]})
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(ws)
    except Exception:
        ws_manager.disconnect(ws)

# ==============================================================================
# 5. PHỤC VỤ WEB DASHBOARD UI
# ==============================================================================
static_dir = os.path.join(os.path.dirname(__file__), "static")
if os.path.exists(static_dir):
    app.mount("/static", StaticFiles(directory=static_dir), name="static")

@app.get("/", response_class=HTMLResponse)
def serve_dashboard():
    index_file = os.path.join(static_dir, "index.html")
    if os.path.exists(index_file):
        with open(index_file, "r", encoding="utf-8") as f:
            return f.read()
    return "<h1>Module 3 Central Config & IAM Web UI loading...</h1>"

@app.get("/health")
def health():
    return {"status": "healthy", "service": "module3_central_iam"}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8003)
