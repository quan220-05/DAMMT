"""
End-to-End Automated Integration Test Runner for Module 4.
Khởi động hệ thống, giả lập các đợt tấn công thực tế và kiểm tra toàn bộ chu trình khép kín:
Ghi log -> Phân tích IDS -> Auto-Block gọi Module 1 -> Proxy chặn HTTP 403 -> Dashboard đồng bộ.
"""

import sys
import os
import time
import subprocess
import secrets
import requests

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8")

root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if root_dir not in sys.path:
    sys.path.insert(0, root_dir)

# Cấu hình cổng và URL
M1_PORT = int(os.getenv("M4_TEST_M1_PORT", "8001"))
IDS_PORT = int(os.getenv("M4_TEST_IDS_PORT", "8400"))
M1_URL = f"http://127.0.0.1:{M1_PORT}"
IDS_URL = f"http://127.0.0.1:{IDS_PORT}"

def wait_for_service(url: str, timeout: int = 15) -> bool:
    start = time.time()
    while time.time() - start < timeout:
        try:
            r = requests.get(url, timeout=1.0)
            if r.status_code == 200:
                return True
        except Exception:
            pass
        time.sleep(0.5)
    return False

def main():
    print("=" * 80)
    print("      KIỂM THỬ TÍCH HỢP API MODULE 4 VỚI MODULE 1 MOCK")
    print("=" * 80)

    # 1. Khởi động Module 1 Mock Server
    print(f"\n[BƯỚC 1] Khởi chạy Module 1 Proxy Mock Server trên port {M1_PORT}...")
    child_env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
    m1_proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "module1_mock.app:app", "--host", "127.0.0.1", "--port", str(M1_PORT)],
        cwd=root_dir,
        env=child_env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL
    )

    # 2. Khởi động Module 4 Detection Engine & Dashboard
    print(f"[BƯỚC 2] Khởi chạy Module 4 Detection Engine & Dashboard trên port {IDS_PORT}...")
    ids_env = child_env.copy()
    admin_key = secrets.token_urlsafe()
    ids_env["MODULE4_ADMIN_API_KEY"] = admin_key
    ids_env["MODULE1_API_KEY"] = secrets.token_urlsafe()
    ids_env["MODULE1_API_URL"] = f"{M1_URL}/api/v1/blacklist"
    ids_env["IDS_INGEST_URL"] = f"{IDS_URL}/api/v1/logs/ingest"
    ids_env["IDS_DB_PATH"] = ":memory:"
    os.environ["IDS_INGEST_URL"] = f"{IDS_URL}/api/v1/logs/ingest"
    ids_proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "m4_ids.m4_ids_engine.detection_engine.main:app", "--host", "127.0.0.1", "--port", str(IDS_PORT)],
        cwd=root_dir,
        env=ids_env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL
    )

    try:
        # Chờ 2 dịch vụ sẵn sàng
        print("[*] Đang chờ Module 1 và Module 4 khởi động sẵn sàng...")
        if not wait_for_service(f"{M1_URL}/health", timeout=10):
            raise RuntimeError("Module 1 server không phản hồi!")
        if not wait_for_service(f"{IDS_URL}/health", timeout=10):
            raise RuntimeError("Module 4 IDS server không phản hồi!")
        print(">>> Cả 2 dịch vụ đã sẵn sàng hoạt động!\n")

        # 3. Chạy Unit Tests của Detection Engine
        print("[BƯỚC 3] Chạy kiểm thử Unit Tests tập luật ModSecurity CRS & Bộ phát hiện Anomaly...")
        res = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "m4_ids/tests"], cwd=root_dir)
        if res.returncode != 0:
            raise RuntimeError("Unit test thất bại!")
        print(">>> Unit tests đã chạy thành công.\n")

        # 4. Chạy Giả lập tấn công thực tế
        print("[BƯỚC 4] Gửi event tấn công giả lập đến API ingest...")
        from m4_ids.tests.simulate_attacks import run_simulation
        run_simulation()

        # 5. Kiểm chứng trạng thái Blacklist trên Module 1
        print("\n[BƯỚC 5] Kiểm chứng danh sách Blacklist tại tầng Proxy (Module 1)...")
        bl_resp = requests.get(f"{M1_URL}/api/v1/blacklist")
        bl_data = bl_resp.json()
        blocked_count = bl_data.get("count", 0)
        print(f"    - Tổng số IP độc hại đã bị Module 1 chặn: {blocked_count}")
        for entry in bl_data.get("blacklist", []):
            print(f"      * Blocked IP: {entry['ip']:15} | Type: {entry['attack_type']:15} | Severity: {entry['severity']}")

        assert blocked_count >= 5, f"Mong đợi ít nhất 5 IP bị chặn, thực tế có {blocked_count}"
        print(">>> KIỂM TRA ĐẠT: Toàn bộ IP tấn công đã được đưa vào Blacklist của Module 1!")

        # 6. Kiểm chứng cơ chế Chặn tại tầng Proxy (ForwardAuth HTTP 403 Forbidden)
        print("\n[BƯỚC 6] Kiểm tra phản hồi của Proxy khi Client gửi request...")
        
        # Test IP độc hại
        malicious_ip = "198.51.100.10" # Đã gửi SQLi
        check_malicious = requests.get(f"{M1_URL}/api/v1/check-ip", headers={"X-Forwarded-For": malicious_ip})
        print(f"    - IP Độc hại ({malicious_ip}) truy cập Proxy -> HTTP Status: {check_malicious.status_code}")
        assert check_malicious.status_code == 403, "Lỗi: IP độc hại không bị chặn bởi mã 403!"
        print("    >>> ĐẠT: Proxy từ chối truy cập bằng HTTP 403 Forbidden!")

        # Test IP sạch
        clean_ip = "10.0.0.123"
        check_clean = requests.get(f"{M1_URL}/api/v1/check-ip", headers={"X-Forwarded-For": clean_ip})
        print(f"    - IP Sạch ({clean_ip}) truy cập Proxy -> HTTP Status: {check_clean.status_code}")
        assert check_clean.status_code == 200, "Lỗi: IP sạch bị chặn nhầm!"
        print("    >>> ĐẠT: Proxy cho phép IP sạch truy cập bình thường (HTTP 200)!")

        # 7. Kiểm chứng dữ liệu trên Security Dashboard
        print("\n[BƯỚC 7] Kiểm chứng dữ liệu hiển thị trên Security Dashboard...")
        stats_resp = requests.get(f"{IDS_URL}/api/v1/stats")
        stats = stats_resp.json()
        assert stats["active_blocked_ips"] == blocked_count, (
            f"Blacklist Module 4 ({stats['active_blocked_ips']}) và mock Module 1 ({blocked_count}) không khớp"
        )
        print(f"    - Total Requests Analyzed:  {stats['total_requests']}")
        print(f"    - Total Attacks Detected:   {stats['total_attacks']}")
        print(f"    - Active Blacklisted IPs:   {stats['active_blocked_ips']}")
        print(f"    - Attacks by Category:      {stats['attacks_by_type']}")
        print(f"    - Severity Breakdown:       {stats['attacks_by_severity']}")

        # 8. Kiểm chứng tính năng Bản đồ tấn công
        print("\n[BƯỚC 8] Kiểm chứng World Attack Map GeoIP API...")
        map_resp = requests.get(f"{IDS_URL}/api/v1/attack-map")
        map_points = map_resp.json().get("points", [])
        print(f"    - Số điểm tọa độ tấn công trên bản đồ: {len(map_points)}")
        for pt in map_points[:3]:
            print(f"      * {pt['ip']} ({pt['city']}, {pt['country']}) -> Lat: {pt['lat']}, Lng: {pt['lng']}")

        # 9. Kiểm chứng chức năng Mở chặn (Unblock)
        print("\n[BƯỚC 9] Kiểm chứng chức năng Mở chặn IP (Unblock)...")
        unblock_ip_target = "198.51.100.10"
        unblock_url = f"{IDS_URL}/api/v1/blacklist/{unblock_ip_target}"
        assert requests.delete(unblock_url, timeout=3).status_code == 401
        unblock_resp = requests.delete(unblock_url, headers={"X-API-Key": admin_key}, timeout=3)
        unblock_resp.raise_for_status()
        print(f"    - Gửi lệnh Unblock IP {unblock_ip_target}: {unblock_resp.json()}")
        time.sleep(0.5)

        # Kiểm tra lại trên Proxy
        recheck = requests.get(f"{M1_URL}/api/v1/check-ip", headers={"X-Forwarded-For": unblock_ip_target})
        print(f"    - IP {unblock_ip_target} sau khi Unblock truy cập Proxy -> HTTP Status: {recheck.status_code}")
        assert recheck.status_code == 200, "Lỗi: IP chưa được mở chặn trên Module 1!"
        print("    >>> ĐẠT: Mở chặn thành công, IP có thể truy cập trở lại!")

        print("\n" + "=" * 80)
        print("  TẤT CẢ 9 BƯỚC KIỂM THỬ TÍCH HỢP API ĐÃ HOÀN TẤT")
        print("=" * 80)

    finally:
        # Dọn dẹp tiến trình
        print("\n[*] Đang dừng các server kiểm thử...")
        m1_proc.terminate()
        ids_proc.terminate()
        m1_proc.wait()
        ids_proc.wait()
        print("[*] Đã dọn dẹp xong tiến trình kiểm thử.")

if __name__ == "__main__":
    main()
