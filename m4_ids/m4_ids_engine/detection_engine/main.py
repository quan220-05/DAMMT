"""
Central Detection Engine & Security Dashboard Microservice.
Module 4: Log-Based Intrusion Detection System & Active Response.
"""

import asyncio
import copy
import datetime
import hmac
import os
import time
from contextlib import asynccontextmanager, suppress
from ipaddress import ip_address
from threading import RLock
from typing import Any, Dict, List, Optional
from fastapi import Depends, FastAPI, Header, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .anomaly.brute_force import BruteForceDetector
from .anomaly.rate_anomaly import RateAnomalyDetector
from .auto_block.blocker import AutoBlocker, can_block_ip
from .config_loader import load_config
from .geo_resolver import resolve_ip_geo
from .rules.regex_engine import PatternMatcher
from .storage import IDSStateStore

engine_config = load_config()
MAX_ALERTS_STORED = int(engine_config["engine"]["max_alerts_stored"])
CLEANUP_INTERVAL_SECONDS = max(1, int(engine_config["engine"]["cleanup_interval_seconds"]))
DEFAULT_BLOCK_DURATION = int(engine_config["auto_block"]["default_block_duration"])


def _default_stats_template() -> Dict[str, Any]:
    return {
        "total_requests": 0,
        "total_attacks": 0,
        "attacks_by_type": {
            "SQL_INJECTION": 0,
            "XSS": 0,
            "PATH_TRAVERSAL": 0,
            "BRUTE_FORCE": 0,
            "RATE_ANOMALY": 0,
        },
        "attacks_by_severity": {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0,
        },
    }


async def expire_blocks():
    while True:
        await asyncio.sleep(CLEANUP_INTERVAL_SECONDS)
        await asyncio.to_thread(auto_blocker.cleanup_expired)


@asynccontextmanager
async def lifespan(app):
    cleanup_task = asyncio.create_task(expire_blocks())
    try:
        yield
    finally:
        cleanup_task.cancel()
        with suppress(asyncio.CancelledError):
            await cleanup_task
        if state_store.is_file_backed:
            state_store.close()


app = FastAPI(
    title="Module 4: IDS & Security Dashboard",
    description="Real-time Log-Based Intrusion Detection System & Active Response",
    version="1.0.0",
    lifespan=lifespan,
)

# Khởi tạo các thành phần hạt nhân từ cấu hình read-only và persistent store
state_lock = RLock()
state_store = IDSStateStore.from_env()

pattern_matcher = PatternMatcher()
bf_cfg = engine_config["brute_force"]
brute_force_detector = BruteForceDetector(
    window_seconds=int(bf_cfg["window_seconds"]),
    max_failures=int(bf_cfg["max_failures"]),
    sensitive_endpoints=bf_cfg.get("sensitive_endpoints"),
)
ra_cfg = engine_config["rate_anomaly"]
rate_anomaly_detector = RateAnomalyDetector(
    window_seconds=int(ra_cfg["window_seconds"]),
    max_error_requests=int(ra_cfg["max_error_requests"]),
)
auto_blocker = AutoBlocker(store=state_store)

# Bộ nhớ lưu trữ cảnh báo và thống kê (hydrated từ ./data/ids_state.db nếu file-backed)
alerts_history: List[Dict[str, Any]] = state_store.load_alerts(limit=MAX_ALERTS_STORED)
stats_data: Dict[str, Any] = state_store.load_stats(_default_stats_template())


# ==============================================================================
# WEBSOCKET MANAGER CHO REAL-TIME ALERT STREAMING TRÊN DASHBOARD
# ==============================================================================
class ConnectionManager:
    def __init__(self):
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast(self, message: Dict[str, Any]):
        for connection in list(self.active_connections):
            try:
                await connection.send_json(message)
            except Exception:
                self.disconnect(connection)


ws_manager = ConnectionManager()


# ==============================================================================
# DATA MODELS
# ==============================================================================
class ManualBlockPayload(BaseModel):
    ip: str
    attack_type: str = "MANUAL_BLOCK"
    severity: str = "HIGH"
    reason: str = "Blocked manually by Security Administrator"
    duration_seconds: int = Field(default=DEFAULT_BLOCK_DURATION, ge=0)


def require_admin_key(x_api_key: Optional[str] = Header(None)):
    admin_key = os.getenv("MODULE4_ADMIN_API_KEY", "")
    if not admin_key or not x_api_key or not hmac.compare_digest(x_api_key.encode(), admin_key.encode()):
        raise HTTPException(status_code=401, detail="Valid Module 4 admin API key required")


# ==============================================================================
# LOG INGESTION & DETECTION LOGIC
# ==============================================================================
def process_log_event(event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """
    Xử lý một sự kiện log theo 2 giai đoạn:
    1. Pattern Matching (SQLi, XSS, Path Traversal)
    2. Statistical & Anomaly Detection (Brute Force, Rate Anomaly)
    Nếu phát hiện vi phạm, kích hoạt Auto-Block và tạo Alert.
    """
    with state_lock:
        stats_data["total_requests"] += 1
        # A request rejected by ForwardAuth has already been handled by the blacklist.
        if event.get("proxy_blocked") is True and event.get("status_code") == 403:
            state_store.save_stats(stats_data)
            return None

    try:
        client_ip = str(ip_address(str(event.get("client_ip", ""))))
    except ValueError:
        client_ip = ""
    event = {**event, "client_ip": client_ip}

    # 1. Quét khớp mẫu RegEx (ModSecurity CRS Rules)
    match_result = pattern_matcher.scan_request(event)
    alert = None

    if match_result:
        alert = {
            "id": f"ALT-{int(time.time()*1000)}",
            "timestamp": event.get(
                "timestamp", datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            ),
            "client_ip": client_ip,
            "attack_type": match_result.attack_type,
            "rule_id": match_result.rule_id,
            "rule_name": match_result.rule_name,
            "severity": match_result.severity,
            "description": match_result.description,
            "evidence": {
                "target_field": match_result.target_field,
                "matched_value": match_result.matched_value,
                "url": event.get("decoded_request_path", event.get("raw_request_path", "")),
                "method": event.get("method", "GET"),
                "status_code": event.get("status_code", 200),
                "user_agent": event.get("user_agent", ""),
            },
            "geo": resolve_ip_geo(client_ip),
        }
    else:
        # 2. Quét thống kê Brute-force
        bf_result = brute_force_detector.record_and_evaluate(event)
        if bf_result:
            alert = {
                "id": f"ALT-{int(time.time()*1000)}",
                "timestamp": event.get(
                    "timestamp", datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                ),
                "client_ip": client_ip,
                "attack_type": bf_result["attack_type"],
                "rule_id": bf_result["rule_id"],
                "rule_name": bf_result["rule_name"],
                "severity": bf_result["severity"],
                "description": bf_result["description"],
                "evidence": {
                    "target_field": bf_result["target_field"],
                    "matched_value": bf_result["matched_value"],
                    "url": event.get("decoded_request_path", event.get("raw_request_path", "")),
                    "method": event.get("method", "POST"),
                    "status_code": event.get("status_code", 401),
                    "user_agent": event.get("user_agent", ""),
                },
                "geo": resolve_ip_geo(client_ip),
            }
        else:
            # 3. Quét thống kê Rate Anomaly / Directory Fuzzing
            rate_result = rate_anomaly_detector.record_and_evaluate(event)
            if rate_result:
                alert = {
                    "id": f"ALT-{int(time.time()*1000)}",
                    "timestamp": event.get(
                        "timestamp", datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                    ),
                    "client_ip": client_ip,
                    "attack_type": rate_result["attack_type"],
                    "rule_id": rate_result["rule_id"],
                    "rule_name": rate_result["rule_name"],
                    "severity": rate_result["severity"],
                    "description": rate_result["description"],
                    "evidence": {
                        "target_field": rate_result["target_field"],
                        "matched_value": rate_result["matched_value"],
                        "url": event.get("decoded_request_path", event.get("raw_request_path", "")),
                        "method": event.get("method", "GET"),
                        "status_code": event.get("status_code", 404),
                        "user_agent": event.get("user_agent", ""),
                    },
                    "geo": resolve_ip_geo(client_ip),
                }

    if alert:
        alert["blocked"] = auto_blocker.block_ip(
            ip=client_ip,
            attack_type=alert["attack_type"],
            severity=alert["severity"],
            rule_id=alert["rule_id"],
            reason=alert["description"],
            evidence=alert["evidence"],
            duration_seconds=DEFAULT_BLOCK_DURATION,
        )
        with state_lock:
            stats_data["total_attacks"] += 1
            atk_type = alert["attack_type"]
            if atk_type in stats_data["attacks_by_type"]:
                stats_data["attacks_by_type"][atk_type] += 1

            sev = alert["severity"]
            if sev in stats_data["attacks_by_severity"]:
                stats_data["attacks_by_severity"][sev] += 1

            alerts_history.insert(0, alert)
            if len(alerts_history) > MAX_ALERTS_STORED:
                alerts_history.pop()

            state_store.record_alert_and_stats(alert, stats_data, max_alerts=MAX_ALERTS_STORED)

        return alert

    with state_lock:
        state_store.save_stats(stats_data)
    return None


# ==============================================================================
# API ENDPOINTS
# ==============================================================================


@app.get("/health")
def health_check():
    """Container healthcheck endpoint (no auth, no external dependency)."""
    if not state_store.ping():
        raise HTTPException(status_code=503, detail="Persistent storage unavailable")
    return {"status": "healthy", "service": "m4_ids_engine", "storage": "ok"}


@app.post("/api/v1/logs/ingest")
async def ingest_log(event: Dict[str, Any]):
    """
    Tiếp nhận sự kiện log đã chuẩn hóa từ Logstash Pipeline
    """
    alert = process_log_event(event)
    if alert:
        # Broadcast cảnh báo thời gian thực tới tất cả các Dashboard đang mở
        await ws_manager.broadcast(
            {
                "type": "NEW_ALERT",
                "alert": alert,
                "stats": get_stats_summary(),
            }
        )
        return {"status": "attack_detected", "alert": alert}
    return {"status": "clean"}


@app.get("/api/v1/stats")
def get_stats():
    """Lấy số liệu thống kê an ninh tổng thể"""
    return get_stats_summary()


def get_stats_summary():
    blacklist = auto_blocker.get_active_blacklist()
    with state_lock:
        return {
            "total_requests": stats_data["total_requests"],
            "total_attacks": stats_data["total_attacks"],
            "active_blocked_ips": len(blacklist),
            "attacks_by_type": copy.deepcopy(stats_data["attacks_by_type"]),
            "attacks_by_severity": copy.deepcopy(stats_data["attacks_by_severity"]),
        }


@app.get("/api/v1/alerts")
def get_alerts(limit: int = 50):
    """Lấy danh sách các cảnh báo an ninh gần nhất"""
    with state_lock:
        sliced = list(alerts_history[:limit])
    return {"status": "success", "count": len(sliced), "alerts": sliced}


@app.get("/api/v1/blacklist")
def get_blacklist():
    """Lấy danh sách các IP đang bị chặn (Blacklist)"""
    blacklist = auto_blocker.get_active_blacklist()
    return {"status": "success", "count": len(blacklist), "blacklist": blacklist}


@app.post("/api/v1/blacklist", dependencies=[Depends(require_admin_key)])
async def manual_block(req: ManualBlockPayload):
    """Chặn IP thủ công từ Security Dashboard"""
    if not can_block_ip(req.ip):
        raise HTTPException(status_code=422, detail="IP address is invalid or excluded from blocking")
    success = auto_blocker.block_ip(
        ip=req.ip,
        attack_type=req.attack_type,
        severity=req.severity,
        rule_id="MANUAL-001",
        reason=req.reason,
        evidence={"target_field": "manual", "matched_value": "Admin Block"},
        duration_seconds=req.duration_seconds,
    )
    if not success:
        raise HTTPException(status_code=502, detail="Module 1 did not confirm the block")
    # Broadcast cập nhật
    await ws_manager.broadcast(
        {
            "type": "BLACKLIST_UPDATED",
            "blacklist": auto_blocker.get_active_blacklist(),
            "stats": get_stats_summary(),
        }
    )
    return {"status": "success", "message": f"IP {req.ip} has been blocked"}


@app.delete("/api/v1/blacklist/{ip}", dependencies=[Depends(require_admin_key)])
async def manual_unblock(ip: str):
    """Mở chặn IP thủ công từ Security Dashboard"""
    try:
        ip = str(ip_address(ip))
    except ValueError as error:
        raise HTTPException(status_code=422, detail="Invalid IP address") from error
    if not auto_blocker.unblock_ip(ip, reason="ADMIN_DASHBOARD_UNBLOCK"):
        raise HTTPException(status_code=502, detail="Module 1 did not confirm the unblock")
    brute_force_detector.reset_ip(ip)
    rate_anomaly_detector.reset_ip(ip)

    await ws_manager.broadcast(
        {
            "type": "BLACKLIST_UPDATED",
            "blacklist": auto_blocker.get_active_blacklist(),
            "stats": get_stats_summary(),
        }
    )
    return {"status": "success", "message": f"IP {ip} has been unblocked"}


@app.get("/api/v1/attack-map")
def get_attack_map():
    """Danh sách các điểm tấn công trên bản đồ thế giới"""
    geo_points = []
    seen_ips = set()
    with state_lock:
        snapshot = list(alerts_history)
    for alert in snapshot:
        ip = alert.get("client_ip")
        if ip and ip not in seen_ips:
            seen_ips.add(ip)
            geo = alert.get("geo")
            if geo:
                geo_points.append(
                    {
                        "ip": ip,
                        "attack_type": alert.get("attack_type"),
                        "severity": alert.get("severity"),
                        "country": geo.get("country"),
                        "city": geo.get("city"),
                        "lat": geo.get("lat"),
                        "lng": geo.get("lng"),
                        "timestamp": alert.get("timestamp"),
                    }
                )
    return {"status": "success", "count": len(geo_points), "points": geo_points}


# ==============================================================================
# WEBSOCKET ENDPOINT
# ==============================================================================
@app.websocket("/ws/alerts")
async def websocket_alerts(websocket: WebSocket):
    await ws_manager.connect(websocket)
    try:
        with state_lock:
            init_alerts = list(alerts_history[:20])
        await websocket.send_json(
            {
                "type": "INIT_DATA",
                "stats": get_stats_summary(),
                "alerts": init_alerts,
                "blacklist": auto_blocker.get_active_blacklist(),
            }
        )
        while True:
            # Giữ kết nối lắng nghe ping/pong
            await websocket.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
    except Exception:
        ws_manager.disconnect(websocket)


# ==============================================================================
# STATIC FILES CHO FRONTEND SECURITY DASHBOARD
# ==============================================================================
static_dir = os.path.join(os.path.dirname(__file__), "..", "dashboard", "static")
if os.path.exists(static_dir):
    app.mount("/static", StaticFiles(directory=static_dir), name="static")


@app.get("/", response_class=HTMLResponse)
def serve_dashboard():
    index_file = os.path.join(static_dir, "index.html")
    if os.path.exists(index_file):
        with open(index_file, "r", encoding="utf-8") as f:
            return f.read()
    return "<h1>Module 4 Security Dashboard loading...</h1>"


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=int(os.getenv("M4_IDS_PORT", "8400")))
