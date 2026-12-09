"""
Attack Simulation Script for Module 4.
Giả lập gửi các request chứa mã độc (SQL Injection, XSS, Path Traversal)
và giả lập gửi hàng loạt request thất bại (Brute Force, Rate Anomaly).
"""

import sys
import os
import time
import requests
from typing import List, Dict, Any

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8")

IDS_INGEST_URL = os.getenv("IDS_INGEST_URL", "http://127.0.0.1:8400/api/v1/logs/ingest")


def get_ingest_url() -> str:
    return os.getenv("IDS_INGEST_URL", IDS_INGEST_URL)

ATTACK_SCENARIOS: List[Dict[str, Any]] = [
    # --------------------------------------------------------------------------
    # KỊCH BẢN 1: TẤN CÔNG SQL INJECTION (SQLi)
    # --------------------------------------------------------------------------
    {
        "name": "SQLi Union-Based Data Exfiltration",
        "client_ip": "198.51.100.10",
        "method": "GET",
        "raw_request_path": "/products?category=phones'%20UNION%20SELECT%20username,password%20FROM%20users--",
        "decoded_request_path": "/products?category=phones' UNION SELECT username,password FROM users--",
        "uri_stem": "/products",
        "query_string": "category=phones' UNION SELECT username,password FROM users--",
        "query_params": {"category": "phones' UNION SELECT username,password FROM users--"},
        "user_agent": "sqlmap/1.8.2#stable",
        "status_code": 200
    },
    {
        "name": "SQLi Tautology Authentication Bypass",
        "client_ip": "198.51.100.11",
        "method": "POST",
        "raw_request_path": "/login",
        "decoded_request_path": "/login",
        "uri_stem": "/login",
        "query_params": {"username": "admin' OR '1'='1", "password": "x"},
        "user_agent": "Mozilla/5.0",
        "status_code": 200
    },

    # --------------------------------------------------------------------------
    # KỊCH BẢN 2: TẤN CÔNG CROSS-SITE SCRIPTING (XSS)
    # --------------------------------------------------------------------------
    {
        "name": "Reflected XSS via Script Tag",
        "client_ip": "203.0.113.20",
        "method": "GET",
        "raw_request_path": "/search?q=%3Cscript%3Ealert('XSS_PAYLOAD')%3C/script%3E",
        "decoded_request_path": "/search?q=<script>alert('XSS_PAYLOAD')</script>",
        "uri_stem": "/search",
        "query_string": "q=<script>alert('XSS_PAYLOAD')</script>",
        "query_params": {"q": "<script>alert('XSS_PAYLOAD')</script>"},
        "user_agent": "Mozilla/5.0",
        "status_code": 200
    },
    {
        "name": "Stored/DOM XSS via Event Handler",
        "client_ip": "203.0.113.21",
        "method": "POST",
        "raw_request_path": "/profile/update",
        "decoded_request_path": "/profile/update",
        "uri_stem": "/profile/update",
        "query_params": {"bio": "<img src=x onerror=alert(document.cookie)>"},
        "user_agent": "Mozilla/5.0",
        "status_code": 200
    },

    # --------------------------------------------------------------------------
    # KỊCH BẢN 3: TẤN CÔNG PATH TRAVERSAL / LFI
    # --------------------------------------------------------------------------
    {
        "name": "Path Traversal Linux /etc/passwd Leak",
        "client_ip": "192.0.2.30",
        "method": "GET",
        "raw_request_path": "/download?file=../../../../etc/passwd",
        "decoded_request_path": "/download?file=../../../../etc/passwd",
        "uri_stem": "/download",
        "query_string": "file=../../../../etc/passwd",
        "query_params": {"file": "../../../../etc/passwd"},
        "user_agent": "curl/7.88.1",
        "status_code": 200
    },
    {
        "name": "Path Traversal Sensitive File .env Leak",
        "client_ip": "192.0.2.31",
        "method": "GET",
        "raw_request_path": "/.env",
        "decoded_request_path": "/.env",
        "uri_stem": "/.env",
        "query_params": {},
        "user_agent": "Nikto/2.1.6",
        "status_code": 404
    }
]

def simulate_brute_force(attacker_ip: str = "192.0.2.88", attempts: int = 6):
    """Giả lập đợt tấn công dò quét mật khẩu (Brute-Force)"""
    print(f"\n[*] Bắt đầu kịch bản tấn công Brute-Force từ IP {attacker_ip} ({attempts} lần thử sai)...")
    for i in range(1, attempts + 1):
        event = {
            "client_ip": attacker_ip,
            "method": "POST",
            "raw_request_path": "/api/v1/auth/login",
            "decoded_request_path": "/api/v1/auth/login",
            "uri_stem": "/api/v1/auth/login",
            "query_params": {},
            "user_agent": "Hydra/9.5",
            "status_code": 401, # Unauthorized
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        }
        res = requests.post(get_ingest_url(), json=event, timeout=2.0)
        data = res.json()
        status_tag = "🚨 CHẶN IP & PHÁT HIỆN BRUTE-FORCE!" if data.get("status") == "attack_detected" else "TIẾP TỤC THỬ"
        print(f"    - Lần thử {i}/{attempts}: HTTP 401 Unauthorized -> IDS phản hồi: {status_tag}")
        time.sleep(0.1)

def simulate_rate_anomaly(attacker_ip: str = "198.51.100.99", requests_count: int = 12):
    """Giả lập quét thư mục & lỗ hổng tốc độ cao (Directory Fuzzing / Rate Anomaly)"""
    print(f"\n[*] Bắt đầu kịch bản quét thư mục/lỗ hổng bất thường (Rate Anomaly) từ IP {attacker_ip}...")
    fuzz_paths = [
        "/admin.php", "/wp-admin", "/phpmyadmin", "/backup.sql",
        "/config.json", "/.git/HEAD", "/v1/test", "/server-status",
        "/actuator/health", "/console", "/shell.php", "/api/debug"
    ]
    for i in range(min(requests_count, len(fuzz_paths))):
        p = fuzz_paths[i]
        event = {
            "client_ip": attacker_ip,
            "method": "GET",
            "raw_request_path": p,
            "decoded_request_path": p,
            "uri_stem": p,
            "query_params": {},
            "user_agent": "Gobuster/3.5",
            "status_code": 404,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        }
        res = requests.post(get_ingest_url(), json=event, timeout=2.0)
        data = res.json()
        status_tag = "🚨 CHẶN IP & PHÁT HIỆN RATE ANOMALY!" if data.get("status") == "attack_detected" else "QUÉT TIẾP"
        print(f"    - Quét path '{p}': HTTP 404 Not Found -> IDS phản hồi: {status_tag}")
        time.sleep(0.1)

def run_simulation():
    print("=" * 75)
    print("     KHỞI CHẠY BỘ GIẢ LẬP TẤN CÔNG AN NINH MẠNG - MODULE 4 IDS")
    print("=" * 75)

    # 1. Gửi các cuộc tấn công theo chữ ký mẫu
    for sc in ATTACK_SCENARIOS:
        print(f"\n[*] Đang gửi kịch bản: {sc['name']} từ IP {sc['client_ip']}...")
        event = {
            "client_ip": sc["client_ip"],
            "method": sc["method"],
            "raw_request_path": sc["raw_request_path"],
            "decoded_request_path": sc["decoded_request_path"],
            "uri_stem": sc["uri_stem"],
            "query_string": sc.get("query_string", ""),
            "query_params": sc["query_params"],
            "user_agent": sc["user_agent"],
            "status_code": sc["status_code"],
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        }
        try:
            res = requests.post(get_ingest_url(), json=event, timeout=2.0)
            data = res.json()
            if data.get("status") == "attack_detected":
                alert = data["alert"]
                print(f"    >>> KẾT QUẢ: PHÁT HIỆN TẤN CÔNG THÀNH CÔNG!")
                print(f"        * Loại tấn công: {alert['attack_type']}")
                print(f"        * Mã quy tắc:    {alert['rule_id']} - {alert['rule_name']}")
                print(f"        * Mức độ:        {alert['severity']}")
                print(f"        * Bằng chứng:    {alert['evidence']['matched_value']}")
                print(f"        * Phản ứng:      TỰ ĐỘNG GỌI API CHẶN IP (AUTO-BLOCK SUCCESS)")
            else:
                print(f"    >>> KẾT QUẢ: Không phát hiện (Bình thường)")
        except Exception as e:
            print(f"    [!] Lỗi khi gửi request: {e}")
        time.sleep(0.2)

    # 2. Gửi kịch bản Brute-force
    simulate_brute_force("192.0.2.88", attempts=6)

    # 3. Gửi kịch bản Rate Anomaly
    simulate_rate_anomaly("198.51.100.99", requests_count=12)

    print("\n" + "=" * 75)
    print("     HOÀN THÀNH TOÀN BỘ CÁC KỊCH BẢN GIẢ LẬP TẤN CÔNG")
    print("=" * 75)

if __name__ == "__main__":
    run_simulation()
