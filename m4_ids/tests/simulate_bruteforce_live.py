"""
Live Brute-Force Attack Simulation and IDS Auto-Block Verification.
Chạy kịch bản tấn công Brute-force thực tế để kiểm tra khả năng phát hiện
và tự động chặn IP của hệ thống DAMMT.
"""

import os
import sys
import time
import requests

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8")

PROXY_GATEWAY_URL = os.getenv("TRAEFIK_URL", "http://127.0.0.1:8100")
MODULE1_URL = os.getenv("MODULE1_URL", "http://127.0.0.1:8001")
MODULE4_IDS_URL = os.getenv("MODULE4_IDS_URL", "http://127.0.0.1:8400")

ATTACKER_IP = "203.0.113.188"

def run_bruteforce_test():
    print("=" * 80)
    print("    DEMO TẤN CÔNG BRUTE-FORCE VÀ KIỂM TRA PHẢN ỨNG TỰ ĐỘNG CỦA HỆ THỐNG")
    print("=" * 80)
    print(f"[*] Attacker IP giả lập: {ATTACKER_IP}")
    print(f"[*] Mục tiêu tấn công:  API Xác thực (/api/v1/auth/login)")
    print(f"[*] Công cụ giả lập:   Hydra v9.5 (Từ điển mật khẩu)")
    print("-" * 80)

    # 1. Khởi tạo & Kiểm tra trạng thái IP trước khi tấn công
    try:
        admin_key = os.getenv("MODULE4_ADMIN_API_KEY", "")
        headers = {"X-API-Key": admin_key} if admin_key else {}
        requests.delete(f"{MODULE4_IDS_URL}/api/v1/blacklist/{ATTACKER_IP}", headers=headers, timeout=2.0)
        requests.delete(f"{MODULE1_URL}/api/v1/blacklist/{ATTACKER_IP}", timeout=2.0)
    except Exception:
        pass
    time.sleep(0.5)

    print("\n[BƯỚC 1] Kiểm tra trạng thái IP của Attacker trước khi tấn công...")
    r_check_before = requests.get(
        f"{PROXY_GATEWAY_URL}/",
        headers={"X-Forwarded-For": ATTACKER_IP},
        timeout=3.0
    )
    print(f"    - Truy cập qua Traefik Gateway ({PROXY_GATEWAY_URL}): HTTP {r_check_before.status_code} (Bình thường)")

    # 2. Thực hiện 6 đợt gửi thử sai mật khẩu liên tiếp
    print(f"\n[BƯỚC 2] Bắt đầu gửi 6 lần đăng nhập sai liên tiếp từ IP {ATTACKER_IP}...")
    passwords = ["123456", "admin123", "password", "qwerty", "letmein", "secret2026"]
    
    alert_detected = False
    for i, pwd in enumerate(passwords, start=1):
        event = {
            "client_ip": ATTACKER_IP,
            "method": "POST",
            "raw_request_path": "/api/v1/auth/login",
            "decoded_request_path": "/api/v1/auth/login",
            "uri_stem": "/api/v1/auth/login",
            "query_params": {"username": "admin", "password": pwd},
            "user_agent": "Hydra/9.5 (Security Audit)",
            "status_code": 401, # Xác thực thất bại
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        }
        res = requests.post(f"{MODULE4_IDS_URL}/api/v1/logs/ingest", json=event, timeout=3.0)
        data = res.json()
        status_str = data.get("status")

        if status_str == "attack_detected":
            alert_detected = True
            alert_info = data.get("alert", {})
            print(f"  🔥 [Lần {i}/6] Thử mật khẩu '{pwd}' -> HTTP 401 Unauthorized")
            print(f"     >>> 🚨 PHÁT HIỆN TẤN CÔNG BRUTE-FORCE! (Rule: {alert_info.get('rule_id')})")
            print(f"     >>> Mức độ nguy hiểm:  {alert_info.get('severity')}")
            print(f"     >>> Hành động kích hoạt: {data.get('action')}")
            print(f"     >>> Lý do: {alert_info.get('description')}")
        else:
            print(f"  ⚠️  [Lần {i}/6] Thử mật khẩu '{pwd}' -> HTTP 401 Unauthorized (Chưa đủ ngưỡng 5 lần)")

        time.sleep(0.3)

    assert alert_detected, "Lỗi: Hệ thống không phát hiện đợt Brute-force!"

    # 3. Kiểm tra thông báo cảnh báo trên Module 4 IDS & SOC Dashboard
    print("\n[BƯỚC 3] Kiểm tra thông tin ghi nhận trên Module 4 IDS...")
    r_stats = requests.get(f"{MODULE4_IDS_URL}/api/v1/stats", timeout=2.0).json()
    brute_count = r_stats.get("attacks_by_type", {}).get("BRUTE_FORCE", 0)
    print(f"    - Tổng số cuộc tấn công Brute-Force ghi nhận trên Dashboard: {brute_count}")
    
    r_alerts = requests.get(f"{MODULE4_IDS_URL}/api/v1/alerts?limit=1", timeout=2.0).json()
    latest_alert = r_alerts.get("alerts", [])[0] if r_alerts.get("alerts") else {}
    print(f"    - Cảnh báo mới nhất: ID {latest_alert.get('id')} | Loại: {latest_alert.get('attack_type')} | IP: {latest_alert.get('client_ip')}")

    # 4. Kiểm tra danh sách đen Blacklist trên Module 1
    print("\n[BƯỚC 4] Kiểm tra Blacklist trên Module 1 Core Proxy (Auto-Block Fail2ban)...")
    r_bl = requests.get(f"{MODULE1_URL}/api/v1/blacklist", timeout=2.0).json()
    blocked_ips = [b["ip"] for b in r_bl.get("blacklist", [])]
    print(f"    - Danh sách IP bị chặn tại Proxy: {blocked_ips}")
    assert ATTACKER_IP in blocked_ips, f"IP {ATTACKER_IP} chưa được đưa vào Blacklist của Proxy!"

    # 5. Kiểm tra thực tế: Attacker truy cập lại qua Traefik Gateway & Proxy
    print(f"\n[BƯỚC 5] Attacker ({ATTACKER_IP}) cố gắng gửi request mới qua Proxy...")
    r_blocked_gateway = requests.get(
        f"{PROXY_GATEWAY_URL}/google",
        headers={"X-Forwarded-For": ATTACKER_IP},
        timeout=3.0
    )
    print(f"    - Traefik Gateway ({PROXY_GATEWAY_URL}) phản hồi: HTTP {r_blocked_gateway.status_code}")
    print(f"    - Nội dung chặn: {r_blocked_gateway.text[:120]}")
    assert r_blocked_gateway.status_code == 403, "Lỗi: IP độc hại không bị chặn bởi HTTP 403!"

    print("\n" + "=" * 80)
    print("  🎉 KẾT QUẢ: HỆ THỐNG PHÁT HIỆN BRUTE-FORCE VÀ TỰ ĐỘNG CHẶN IP 100% THÀNH CÔNG!")
    print("=" * 80)
    print("\n👉 BẠN CÓ THỂ MỞ TRÌNH DUYỆT ĐỂ XEM TRỰC QUAN:")
    print(f"   1. Module 4 Cyber SOC Dashboard: {MODULE4_IDS_URL}")
    print(f"      (Xem cột 'BRUTE Brute-Force Auth' tăng số lượng, xem bảng Real-Time Alert Stream và Proxy Blacklist)")
    print(f"   2. Thử truy cập bằng Header giả lập IP trên Postman/cURL:")
    print(f"      curl.exe -i -H \"X-Forwarded-For: {ATTACKER_IP}\" {PROXY_GATEWAY_URL}/")
    print(f"      -> Sẽ bị trả về HTTP 403 Forbidden lập tức!")

if __name__ == "__main__":
    run_bruteforce_test()
