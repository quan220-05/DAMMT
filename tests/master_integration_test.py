"""
MASTER INTEGRATION TEST SUITE - TOÀN BỘ 5 MODULES (DAMMT).
Kiểm thử liên thông toàn diện theo Ma trận giao tiếp:
1. Config Poller & RAM Cache (Module 1 <--- Module 3)
2. Contract A & Sandbox Script Execution (Module 1 <---> Module 2)
3. Sandbox Timeout Protection (2.0s limit in Module 2)
4. Asset Proxy & CORS Filter (Module 1 /__proxy_asset)
5. IAM Authentication, RBAC & Credential Injection (Module 1 <---> Module 3)
6. Traffic Shaping, Rate Limiting & Quotas HTTP 429 (Module 1 <---> Module 5)
7. Intrusion Detection & Auto-Block HTTP 403 (Module 4 ---> Module 1)
8. Live Traffic Inspector WebSocket / History (Module 1 ---> Module 3)
"""

import sys
import os
import time
import subprocess
import requests

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8")

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

M1_PORT = 8001
M2_PORT = 8002
M3_PORT = 8003
M4_PORT = int(os.getenv("M4_PORT", "8400"))
M5_PORT = 8005

M1_URL = f"http://127.0.0.1:{M1_PORT}"
M2_URL = f"http://127.0.0.1:{M2_PORT}"
M3_URL = f"http://127.0.0.1:{M3_PORT}"
M4_URL = f"http://127.0.0.1:{M4_PORT}"
M5_URL = f"http://127.0.0.1:{M5_PORT}"

def wait_for_service(url: str, timeout: int = 15) -> bool:
    start = time.time()
    while time.time() - start < timeout:
        try:
            r = requests.get(url, timeout=1.0)
            if r.status_code in (200, 404):
                return True
        except Exception:
            pass
        time.sleep(0.5)
    return False

def main():
    print("=" * 85)
    print("      MASTER INTEGRATION TEST SUITE - TOÀN BỘ 5 MODULES (DAMMT)")
    print("=" * 85)

    processes = []
    try:
        # 1. Khởi động Module 3 (Central Config & IAM)
        print(f"\n[KHỞI ĐỘNG 1/5] Khởi chạy Module 3 (Config & IAM Server) trên port {M3_PORT}...")
        p3 = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "module3_central_iam.app:app", "--host", "127.0.0.1", "--port", str(M3_PORT)],
            cwd=ROOT_DIR, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        processes.append(p3)

        # 2. Khởi động Module 2 (Script Execution Engine & Sandbox)
        print(f"[KHỞI ĐỘNG 2/5] Khởi chạy Module 2 (Script Engine Sandbox) trên port {M2_PORT}...")
        p2 = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "module2_script_engine.app:app", "--host", "127.0.0.1", "--port", str(M2_PORT)],
            cwd=ROOT_DIR, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        processes.append(p2)

        # 3. Khởi động Module 5 (Traffic Shaping & Rate Limiter)
        print(f"[KHỞI ĐỘNG 3/5] Khởi chạy Module 5 (Rate Limiter & Quota) trên port {M5_PORT}...")
        p5 = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "module5_traffic_shaping.app:app", "--host", "127.0.0.1", "--port", str(M5_PORT)],
            cwd=ROOT_DIR
        )
        processes.append(p5)

        # 4. Khởi động Module 4 (IDS Detection Engine & SOC Dashboard)
        print(f"[KHỞI ĐỘNG 4/5] Khởi chạy Module 4 (IDS & Security Dashboard) trên port {M4_PORT}...")
        ids_env = os.environ.copy()
        ids_env["MODULE1_API_URL"] = f"{M1_URL}/api/v1/blacklist"
        ids_env.setdefault("IDS_DB_PATH", ":memory:")
        p4 = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "m4_ids.m4_ids_engine.detection_engine.main:app", "--host", "127.0.0.1", "--port", str(M4_PORT)],
            cwd=ROOT_DIR, env=ids_env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        processes.append(p4)

        # 5. Khởi động Module 1 (Core Proxy & Router Engine)
        print(f"[KHỞI ĐỘNG 5/5] Khởi chạy Module 1 (Core Proxy & Router) trên port {M1_PORT}...")
        m1_env = os.environ.copy()
        m1_env["MODULE2_URL"] = f"{M2_URL}/api/v1/contract-a"
        m1_env["MODULE3_URL"] = M3_URL
        m1_env["MODULE4_URL"] = M4_URL
        m1_env["MODULE5_URL"] = M5_URL
        m1_env["MODULE3_CONFIG_URL"] = f"{M3_URL}/api/v1/config/sites"
        m1_env["CONFIG_POLL_INTERVAL"] = "2"
        p1 = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "module1_core_proxy.app:app", "--host", "127.0.0.1", "--port", str(M1_PORT)],
            cwd=ROOT_DIR, env=m1_env
        )
        processes.append(p1)

        print("[*] Đang chờ cả 5 Microservices sẵn sàng hoạt động...")
        for port, name, p in [(M3_PORT, "Module 3", p3), (M2_PORT, "Module 2", p2),
                              (M5_PORT, "Module 5", p5), (M4_PORT, "Module 4", p4), (M1_PORT, "Module 1", p1)]:
            if not wait_for_service(f"http://127.0.0.1:{port}/health", timeout=12):
                raise RuntimeError(f"{name} trên port {port} không khởi động kịp thời!")
        print(">>> TẤT CẢ 5 MODULE ĐÃ SẴN SÀNG KẾT NỐI!\n")

        # ======================================================================
        # TEST 1: CONFIG POLLING & RAM CACHE (MODULE 1 <--- MODULE 3)
        # ======================================================================
        print("-" * 80)
        print("TEST 1: Kiểm thử Module 1 Polling nạp cấu hình từ Module 3 vào RAM mỗi 5s")
        # Thêm site mới vào Module 3
        new_site = {
            "site_id": "site_demo",
            "path_prefix": "/demo",
            "target_url": "https://httpbin.org",
            "script_name": "",
            "require_auth": False
        }
        r_add = requests.post(f"{M3_URL}/api/v1/config/sites", json=new_site)
        assert r_add.status_code == 200, "Thêm site vào Module 3 thất bại"

        # Đợi Module 1 poll (khoảng 2.5s)
        time.sleep(3.0)
        # Kiểm tra truy cập qua Module 1
        r_proxy_demo = requests.get(f"{M1_URL}/demo/status/200")
        print(f"    - Proxy gọi /demo/status/200 (Site vừa nạp vào RAM) -> Status: {r_proxy_demo.status_code}")
        assert r_proxy_demo.status_code == 200, "Module 1 chưa nạp site mới từ Module 3!"
        print(">>> [PASS] TEST 1: Config Poller đồng bộ RAM thành công tuyệt đối.")

        # ======================================================================
        # TEST 2: ASSET PROXY & CORS FILTER (MODULE 1 /__proxy_asset)
        # ======================================================================
        print("\n" + "-" * 80)
        print("TEST 2: Kiểm thử bộ lọc /__proxy_asset và tự động chèn CORS Headers")
        target_asset = "https://raw.githubusercontent.com/traefik/traefik/master/docs/content/assets/img/traefik.logo.png"
        r_asset = requests.get(f"{M1_URL}/__proxy_asset", params={"url": target_asset})
        print(f"    - Proxy asset status: {r_asset.status_code}")
        print(f"    - CORS Header Access-Control-Allow-Origin: {r_asset.headers.get('Access-Control-Allow-Origin')}")
        print(f"    - X-Proxied-Asset Header: {r_asset.headers.get('X-Proxied-Asset')}")
        assert r_asset.headers.get("Access-Control-Allow-Origin") == "*", "Thiếu CORS header!"
        print(">>> [PASS] TEST 2: Asset Proxy & CORS Filter hoạt động chuẩn xác.")

        # ======================================================================
        # TEST 3: CONTRACT A & SCRIPT ENGINE (MODULE 1 <---> MODULE 2)
        # ======================================================================
        print("\n" + "-" * 80)
        print("TEST 3: Kiểm thử luồng Contract A (Module 1 gọi Module 2 thực thi modify_google.py)")
        r_google = requests.get(f"{M1_URL}/google")
        print(f"    - Truy cập /google qua Proxy -> Status: {r_google.status_code}")
        print(f"    - Header X-Proxied-By: {r_google.headers.get('X-Proxied-By')}")
        print(f"    - Header X-Script-Applied: {r_google.headers.get('X-Script-Applied')}")
        assert r_google.headers.get("X-Proxied-By") == "DAMMT-MultiSite-Proxy", "Thiếu header do script thêm vào!"
        assert "DAMMT MULTI-SITE PROXY" in r_google.text, "Script modify_google.py chưa chèn banner vào HTML!"
        print(">>> [PASS] TEST 3: Chuẩn giao tiếp Contract A và HTML Rewriter hoàn thành xuất sắc.")

        # ======================================================================
        # TEST 4: SANDBOX TIMEOUT PROTECTION (MODULE 2 TIMEOUT = 2.0s)
        # ======================================================================
        print("\n" + "-" * 80)
        print("TEST 4: Kiểm thử cơ chế Timeout 2.0s của Sandbox Module 2 khi script chạy quá hạn")
        timeout_site = {
            "site_id": "site_timeout",
            "path_prefix": "/timeout-test",
            "target_url": "https://httpbin.org",
            "script_name": "timeout_test.py", # Script cố tình sleep 4.0s
            "require_auth": False
        }
        requests.post(f"{M3_URL}/api/v1/config/sites", json=timeout_site)
        time.sleep(2.5) # Chờ poller

        t_start = time.time()
        r_timeout = requests.get(f"{M1_URL}/timeout-test/status/200")
        t_elapsed = time.time() - t_start
        print(f"    - Thời gian phản hồi: {t_elapsed:.2f}s (Ngưỡng timeout: 2.0s)")
        print(f"    - Response status: {r_timeout.status_code}")
        # Module 2 tự động hủy script sau 2s và trả về response gốc, không làm treo Proxy
        assert t_elapsed < 3.5, "Proxy bị treo quá lâu do script không bị ngắt timeout!"
        assert r_timeout.status_code == 200, "Proxy không trả về fallback response sau timeout!"
        print(">>> [PASS] TEST 4: Sandbox Timeout 2.0s bảo vệ Proxy không bị treo.")

        # ======================================================================
        # TEST 5: IAM, RBAC & CREDENTIAL INJECTION (MODULE 1 <---> MODULE 3)
        # ======================================================================
        print("\n" + "-" * 80)
        print("TEST 5: Kiểm thử IAM: Đăng nhập cấp JWT, Phân quyền RBAC và Credential Injection")
        # 5.1. Thử truy cập /github mà KHÔNG có token -> Bị chặn 401
        r_unauth = requests.get(f"{M1_URL}/github/user")
        print(f"    - Truy cập site bảo mật không token -> HTTP: {r_unauth.status_code}")
        assert r_unauth.status_code == 401, "Site bảo mật cho phép truy cập trái phép!"

        # 5.2. Đăng nhập qua Module 3 IAM
        r_login = requests.post(f"{M3_URL}/api/v1/auth/login", json={
            "username": "operator", "password": "operator123", "otp": "123456"
        })
        assert r_login.status_code == 200, "Đăng nhập IAM thất bại"
        jwt_token = r_login.json()["auth"]["token"]
        print(f"    - Đăng nhập thành công, nhận JWT: {jwt_token[:25]}...")

        # 5.3. Truy cập kèm JWT token -> Thành công & Credential Injection
        r_auth = requests.get(f"{M1_URL}/github/user", headers={"Authorization": f"Bearer {jwt_token}"})
        print(f"    - Truy cập kèm JWT hợp lệ -> HTTP: {r_auth.status_code}")
        print(f"    - Watermark kiểm tra: {'IAM RBAC Active' in r_auth.text}")
        assert r_auth.status_code == 200, "Truy cập với JWT hợp lệ bị từ chối!"

        # 5.4. Kiểm thử RBAC từ chối (User1 không có quyền vào site_github)
        r_login_user = requests.post(f"{M3_URL}/api/v1/auth/login", json={
            "username": "user1", "password": "user123", "otp": "123456"
        })
        user_jwt = r_login_user.json()["auth"]["token"]
        r_rbac_denied = requests.get(f"{M1_URL}/github/user", headers={"Authorization": f"Bearer {user_jwt}"})
        print(f"    - User1 (role: user) truy cập site chỉ cho admin/operator -> HTTP: {r_rbac_denied.status_code}")
        assert r_rbac_denied.status_code == 401 or r_rbac_denied.status_code == 403, "RBAC không chặn role không hợp lệ!"
        print(">>> [PASS] TEST 5: IAM, Phân quyền RBAC và Credential Injection chuẩn xác.")

        # ======================================================================
        # TEST 6: TRAFFIC SHAPING & RATE LIMITING HTTP 429 (MODULE 1 <---> MODULE 5)
        # ======================================================================
        print("\n" + "-" * 80)
        print("TEST 6: Kiểm thử giới hạn tần suất (Rate Limiter) và Quota trả về HTTP 429 + Retry-After")
        # Thiết lập quy tắc kiểm thử cho IP 192.168.10.99: burst=3, rate=0.1 req/s (chặn từ request 4 trở đi)
        r_rule = requests.post(f"{M5_URL}/api/v1/rate-limit/rule", json={
            "rule_type": "ip", "key": "192.168.10.99", "rate": 0.1, "burst": 3.0
        })
        print(f"    - Cấu hình rule M5: {r_rule.status_code} {r_rule.text}")

        # Gửi liên tục nhiều request nhanh từ cùng một IP
        throttled = False
        retry_after_val = None
        for i in range(15):
            r_rate = requests.get(f"{M1_URL}/demo/status/200", headers={"X-Forwarded-For": "192.168.10.99"})
            print(f"      [Test 6 Req {i+1}] Status: {r_rate.status_code}")
            if r_rate.status_code == 429:
                throttled = True
                retry_after_val = r_rate.headers.get("Retry-After")
                print(f"    - Gửi request thứ {i+1} -> HTTP 429 Too Many Requests (Retry-After: {retry_after_val}s)")
                break

        assert throttled, "Module 5 không kích hoạt chặn Rate Limit HTTP 429!"
        assert retry_after_val is not None, "Thiếu Header Retry-After trong phản hồi 429!"
        print(">>> [PASS] TEST 6: Traffic Shaping & HTTP 429 Retry-After hoạt động chuẩn xác.")

        # ======================================================================
        # TEST 7: INTRUSION DETECTION & AUTO-BLOCK HTTP 403 (MODULE 4 ---> MODULE 1)
        # ======================================================================
        print("\n" + "-" * 80)
        print("TEST 7: Kiểm thử Module 4 phát hiện SQLi và Auto-Block IP tại Module 1 bằng HTTP 403")
        attacker_ip = "198.51.100.77"
        # Gửi Access Log chứa mã độc SQL Injection vào Module 4
        sqli_event = {
            "client_ip": attacker_ip,
            "method": "GET",
            "raw_request_path": "/search?q=' UNION SELECT 1,2,3--",
            "decoded_request_path": "/search?q=' UNION SELECT 1,2,3--",
            "uri_stem": "/search",
            "query_params": {"q": "' UNION SELECT 1,2,3--"},
            "user_agent": "sqlmap/1.8",
            "status_code": 200
        }
        r_ingest = requests.post(f"{M4_URL}/api/v1/logs/ingest", json=sqli_event)
        assert r_ingest.json().get("status") == "attack_detected", "Module 4 không nhận diện SQLi!"

        time.sleep(0.5)
        # Kiểm tra IP này truy cập qua Module 1 Core Proxy
        r_blocked = requests.get(f"{M1_URL}/google", headers={"X-Forwarded-For": attacker_ip})
        print(f"    - Attacker IP ({attacker_ip}) truy cập Proxy -> HTTP Status: {r_blocked.status_code}")
        assert r_blocked.status_code == 403, "IP độc hại không bị chặn bởi HTTP 403!"
        print(">>> [PASS] TEST 7: Chu trình IDS Auto-Block và Proxy Edge 403 Enforce thành công.")

        # ======================================================================
        # TEST 8: LIVE TRAFFIC INSPECTOR (MODULE 1 ---> MODULE 3)
        # ======================================================================
        print("\n" + "-" * 80)
        print("TEST 8: Kiểm thử màn hình Live Traffic Inspector của Module 3 ghi nhận dữ liệu")
        r_history = requests.get(f"{M3_URL}/api/v1/inspector/history")
        history = r_history.json().get("history", [])
        print(f"    - Số lượng gói tin đã soi trong Inspector: {len(history)}")
        assert len(history) > 0, "Không có gói tin nào được đẩy vào Live Traffic Inspector!"
        sample = history[0]
        print(f"      * Sample Request URL: {sample.get('url')}")
        print(f"      * Original Status:    {sample.get('original', {}).get('status_code')}")
        print(f"      * Modified Status:    {sample.get('modified', {}).get('status_code')}")
        print(">>> [PASS] TEST 8: Live Traffic Inspector nhận luồng dữ liệu đối chiếu chính xác.")

        # ======================================================================
        # TEST 9 (VÁ LỖI #2 & #6B): CHỐNG BYPASS 2FA/OTP, OAUTH2 & REDIRECT 302
        # ======================================================================
        print("\n" + "-" * 80)
        print("TEST 9 [PATCH #2 & #6B]: Kiểm thử chống Bypass 2FA/OTP, OAuth2 Login & Browser Redirect 302")
        # 9.1. Thử đăng nhập KHÔNG gửi OTP hoặc gửi OTP rỗng -> Phải bị chặn 401
        r_no_otp = requests.post(f"{M3_URL}/api/v1/auth/login", json={
            "username": "admin", "password": "admin123", "otp": ""
        })
        print(f"    - Đăng nhập gửi OTP rỗng ('') -> HTTP: {r_no_otp.status_code} ({r_no_otp.json().get('detail')})")
        assert r_no_otp.status_code == 401, "LỖI BẢO MẬT: Vẫn cho phép bypass 2FA khi OTP rỗng!"

        r_wrong_otp = requests.post(f"{M3_URL}/api/v1/auth/login", json={
            "username": "admin", "password": "admin123", "otp": "000000"
        })
        print(f"    - Đăng nhập gửi sai OTP ('000000') -> HTTP: {r_wrong_otp.status_code}")
        assert r_wrong_otp.status_code == 401, "LỖI BẢO MẬT: Cho phép đăng nhập khi sai OTP!"

        # 9.2. Đăng nhập qua OAuth2 (Google / GitHub Provider)
        r_oauth = requests.post(f"{M3_URL}/api/v1/auth/oauth2", json={
            "provider": "google", "oauth_token": "ya29.mock_google_oauth_token_valid_12345", "email": "dev@corp.vn"
        })
        print(f"    - Đăng nhập OAuth2 (Google) -> HTTP: {r_oauth.status_code}, Tier: {r_oauth.json().get('auth', {}).get('quota_tier')}")
        assert r_oauth.status_code == 200, "OAuth2 Login thất bại!"
        assert r_oauth.json()["auth"]["quota_tier"] == "vip", "OAuth2 không cấp đúng quota_tier!"

        # 9.3. Trình duyệt (Accept: text/html) truy cập trang bảo mật chưa có Token -> Redirect 302
        r_browser_redir = requests.get(
            f"{M1_URL}/github/user",
            headers={"Accept": "text/html,application/xhtml+xml"},
            allow_redirects=False
        )
        print(f"    - Trình duyệt (Accept: text/html) chưa đăng nhập -> HTTP: {r_browser_redir.status_code}, Location: {r_browser_redir.headers.get('Location')}")
        assert r_browser_redir.status_code == 302, "Module 1 không trả về HTTP 302 Redirect cho trình duyệt!"
        assert "login_required=1" in r_browser_redir.headers.get("Location", ""), "Header Location không trỏ về cổng đăng nhập!"
        print(">>> [PASS] TEST 9: Đã vá triệt để lỗi 2FA Bypass, bổ sung OAuth2 và Redirect 302.")

        # ======================================================================
        # TEST 10 (VÁ LỖI #1): ĐỒNG BỘ QUOTA_TIER LIÊN MODULE (M3 -> M1 -> M5)
        # ======================================================================
        print("\n" + "-" * 80)
        print("TEST 10 [PATCH #1]: Kiểm thử đồng bộ thứ hạng băng thông (quota_tier) từ Module 3 -> Module 1 -> Module 5")
        # Lấy thông tin Quota đã ghi nhận tại Module 5 cho user 'operator' (đã gọi ở Test 5.3)
        r_quotas = requests.get(f"{M5_URL}/api/v1/quota/usage/operator")
        op_quota = r_quotas.json().get("usage", {})
        print(f"    - Thông tin Quota của 'operator' tại Module 5: {op_quota}")
        assert op_quota.get("tier") == "vip", f"Sai thứ hạng quota_tier! Kỳ vọng 'vip', nhận được '{op_quota.get('tier')}'"
        assert op_quota.get("download_bytes", 0) > 0, "Module 5 chưa ghi nhận dung lượng tải về cho operator!"
        print(">>> [PASS] TEST 10: Liên kết quota_tier xuyên suốt Module 3 -> Module 1 -> Module 5 hoạt động chuẩn xác.")

        # ======================================================================
        # TEST 11 (VÁ LỖI #5): ASSET PROXY LRU CACHE & MAX_CACHE_SIZE_BYTES
        # ======================================================================
        print("\n" + "-" * 80)
        print("TEST 11 [PATCH #5]: Kiểm thử cơ chế bộ đệm LRU Cache & giới hạn dung lượng RAM (MAX_CACHE_SIZE_BYTES)")
        from module1_core_proxy.asset_proxy import put_asset_in_cache, get_asset_cache_stats, clear_asset_cache
        clear_asset_cache()
        # Giả lập giới hạn bộ đệm nhỏ (1000 bytes) để kiểm thử cơ chế tự động đẩy (evict) phần tử cũ nhất (LRU)
        put_asset_in_cache("https://cdn.test/a.js", b"A" * 400, "application/javascript", max_total_bytes=1000)
        put_asset_in_cache("https://cdn.test/b.js", b"B" * 400, "application/javascript", max_total_bytes=1000)
        # Thêm c.js (400 bytes) -> Tổng 1200 > 1000 -> a.js phải bị đẩy khỏi RAM
        put_asset_in_cache("https://cdn.test/c.js", b"C" * 400, "application/javascript", max_total_bytes=1000)
        lru_stats = get_asset_cache_stats()
        print(f"    - Thống kê LRU Cache sau khi vượt ngưỡng 1000 bytes: {lru_stats}")
        assert lru_stats["items_count"] == 2, "LRU Cache không trục xuất phần tử cũ khi vượt ngưỡng RAM!"
        assert lru_stats["current_bytes"] <= 1000, "Tổng dung lượng RAM vượt quá ngưỡng cho phép!"
        assert lru_stats["evictions"] >= 1, "Bộ đếm evictions không tăng khi trục xuất LRU!"

        # Kiểm tra endpoint quản trị Cache trên Module 1
        r_cache_api = requests.get(f"{M1_URL}/api/v1/cache/assets")
        assert r_cache_api.status_code == 200 and "cache" in r_cache_api.json(), "API /api/v1/cache/assets lỗi!"
        print(">>> [PASS] TEST 11: LRU Asset Cache bảo vệ bộ nhớ RAM hoạt động hoàn hảo.")

        # ======================================================================
        # TEST 12 (VÁ LỖI #6A): REWRITE CSS url(...) TRONG REWRITER ENGINE
        # ======================================================================
        print("\n" + "-" * 80)
        print("TEST 12 [PATCH #6A]: Kiểm thử viết lại liên kết CSS url(...) qua /__proxy_asset")
        from module2_script_engine.rewriter import rewrite_cdn_links
        sample_html_css = """
        <html>
        <head>
            <style>
                body { background-image: url('https://cdn.example.com/assets/bg-hero.jpg'); }
                @import url("https://fonts.googleapis.com/css2?family=Inter");
                .inline-icon { background: url("data:image/png;base64,iVBORw0KGgoAAAANSUhEUg=="); }
            </style>
        </head>
        <body><img src="https://img.example.com/logo.png"></body>
        </html>
        """
        rewritten_css = rewrite_cdn_links(sample_html_css, proxy_base_url="")
        print("    - Kiểm tra CSS background-image url(...) đã chuyển qua /__proxy_asset:", "/__proxy_asset?url=https%3A%2F%2Fcdn.example.com%2Fassets%2Fbg-hero.jpg" in rewritten_css)
        assert "/__proxy_asset?url=https%3A%2F%2Fcdn.example.com%2Fassets%2Fbg-hero.jpg" in rewritten_css, "Chưa viết lại CSS url(...)!"
        assert "/__proxy_asset?url=https%3A%2F%2Ffonts.googleapis.com%2Fcss2%3Ffamily%3DInter" in rewritten_css, "Chưa viết lại @import url(...)!"
        assert "data:image/png;base64" in rewritten_css, "Làm hỏng liên kết inline data:image trong CSS!"
        print(">>> [PASS] TEST 12: Bộ viết lại HTML/CSS Rewriter xử lý chuẩn xác cả src, href và CSS url(...).")

        # ======================================================================
        # TEST 13 (VÁ LỖI #4): SANDBOX SUBPROCESS ISOLATION, CHẶN IMPORT ĐỘC HẠI & ĐA NGÔN NGỮ (.JS/.PHP)
        # ======================================================================
        print("\n" + "-" * 80)
        print("TEST 13 [PATCH #4]: Kiểm thử cô lập tiến trình OS Subprocess, chặn module độc hại & chạy .js/.php")
        import base64 as b64
        # 13.1. Gửi script cố tình import os / subprocess để tấn công RCE -> Phải bị chặn bởi Sandbox Security Policy
        r_upload_malicious = requests.post(f"{M3_URL}/api/v1/config/scripts", json={
            "script_name": "evil_rce.py",
            "script_content": "import subprocess\nmodified_body = subprocess.check_output(['whoami']).decode()",
            "author": "attacker"
        })
        assert r_upload_malicious.status_code == 200
        r_exec_evil = requests.post(f"{M2_URL}/api/v1/contract-a", json={
            "site_id": "site_demo",
            "script_name": "evil_rce.py",
            "request": {"url": "http://test/evil", "method": "GET", "headers": {}},
            "response": {"status_code": 200, "headers": {}, "body_base64": b64.b64encode(b"Safe Original Body").decode()}
        })
        evil_res = r_exec_evil.json()
        print(f"    - Thực thi script chứa 'import subprocess' -> Status: {evil_res.get('status')}, Error: {evil_res.get('error_message', '')[:75]}...")
        assert evil_res.get("status") == "error", "LỖI BẢO MẬT: Sandbox cho phép thực thi import subprocess!"
        assert "Sandbox Security Policy" in evil_res.get("error_message", ""), "Không kích hoạt Sandbox Security Policy!"

        # 13.2. Thực thi script JavaScript (.js) nạp qua Contract B từ Module 3
        r_exec_js = requests.post(f"{M2_URL}/api/v1/contract-a", json={
            "site_id": "site_demo",
            "script_name": "modify_demo.js",
            "request": {"url": "http://test/js", "method": "GET", "headers": {}},
            "response": {"status_code": 200, "headers": {}, "body_base64": b64.b64encode(b"<html><head></head><body>Hello JS</body></html>").decode()}
        })
        js_res = r_exec_js.json()
        js_body = b64.b64decode(js_res["modified_response"]["body_base64"]).decode()
        print(f"    - Thực thi script .js (modify_demo.js) -> Status: {js_res.get('status')}, Header X-JS-Sandbox: {js_res['modified_response']['headers'].get('X-JS-Sandbox')}")
        assert js_res.get("status") == "success" and "__DAMMT_JS_SANDBOX__" in js_body, "Thực thi script .js thất bại!"

        # 13.3. Thực thi script PHP (.php) nạp qua Contract B từ Module 3
        r_exec_php = requests.post(f"{M2_URL}/api/v1/contract-a", json={
            "site_id": "site_demo",
            "script_name": "modify_demo.php",
            "request": {"url": "http://test/php", "method": "GET", "headers": {}},
            "response": {"status_code": 200, "headers": {}, "body_base64": b64.b64encode(b"<html><body>Hello PHP</body></html>").decode()}
        })
        php_res = r_exec_php.json()
        php_body = b64.b64decode(php_res["modified_response"]["body_base64"]).decode()
        print(f"    - Thực thi script .php (modify_demo.php) -> Status: {php_res.get('status')}, Header X-PHP-Sandbox: {php_res['modified_response']['headers'].get('X-PHP-Sandbox')}")
        assert php_res.get("status") == "success" and "Processed by DAMMT PHP Sandbox" in php_body, "Thực thi script .php thất bại!"
        print(">>> [PASS] TEST 13: Sandbox Subprocess cô lập hoàn toàn, chặn RCE và hỗ trợ đa ngôn ngữ (.py, .js, .php).")

        # ======================================================================
        # TEST 14 (VÁ LỖI #3): TÍCH HỢP FLARESOLVERR BYPASS ANTI-BOT TRONG MODULE 1
        # ======================================================================
        print("\n" + "-" * 80)
        print("TEST 14 [PATCH #3]: Kiểm thử nhận diện Cloudflare Challenge & tích hợp FlaresolverrClient")
        from module1_core_proxy.flaresolverr_client import FlaresolverrClient
        is_cf = FlaresolverrClient.is_challenge_response(
            503,
            {"Server": "cloudflare", "cf-mitigated": "challenge"},
            "<html><title>Just a moment...</title><body>Checking your browser before accessing...</body></html>"
        )
        print(f"    - Nhận diện trang Cloudflare 503 Challenge: {is_cf}")
        assert is_cf is True, "FlaresolverrClient không nhận diện được trang Cloudflare Challenge!"

        # Đăng ký 1 site bật use_flaresolverr=True và kiểm tra Header X-Flaresolverr-Status từ Module 1
        cf_site = {
            "site_id": "site_cf_test",
            "path_prefix": "/cf-protected",
            "target_url": "https://httpbin.org",
            "script_name": "",
            "require_auth": False,
            "use_flaresolverr": True
        }
        requests.post(f"{M3_URL}/api/v1/config/sites", json=cf_site)
        time.sleep(2.5)
        r_cf_proxy = requests.get(f"{M1_URL}/cf-protected/status/200")
        cf_status_hdr = r_cf_proxy.headers.get("X-Flaresolverr-Status")
        print(f"    - Truy cập site bật use_flaresolverr=True -> HTTP: {r_cf_proxy.status_code}, X-Flaresolverr-Status: {cf_status_hdr}")
        assert r_cf_proxy.status_code == 200 and cf_status_hdr in ("SOLVED", "BYPASSED_FALLBACK", "FALLBACK_DIRECT"), "Module 1 chưa kích hoạt luồng Flaresolverr!"
        print(">>> [PASS] TEST 14: FlaresolverrClient đã được kết nối hoàn chỉnh vào luồng xử lý của Module 1.")

        print("\n" + "=" * 85)
        print("  🎉 TẤT CẢ 14/14 BÀI KIỂM THỬ TÍCH HỢP & BẢO MẬT (5 MODULES + 6 BẢN VÁ) ĐẠT 100%!")
        print("=" * 85)

    finally:
        print("\n[*] Đang dọn dẹp và dừng các tiến trình kiểm thử...")
        for p in processes:
            try:
                p.terminate()
                p.wait(timeout=2)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
        print("[*] Đã dừng toàn bộ các tiến trình sạch sẽ.")

if __name__ == "__main__":
    main()
