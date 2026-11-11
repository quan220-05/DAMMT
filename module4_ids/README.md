# MODULE 4: LOG-BASED INTRUSION DETECTION SYSTEM (IDS) & ACTIVE RESPONSE

> **Đầu ra Module:** Giải pháp phân tích toàn bộ file log (Access Log) và lưu lượng đi qua Proxy theo thời gian thực để phát hiện các cuộc tấn công mạng (SQL Injection, XSS, Path Traversal, Brute Force) và tự động phản ứng bằng cách chặn IP tại tầng Proxy.

---

## 1. CẤU TRÚC THƯ MỤC MODULE 4

```
d:\DAMMT\
├── docs/
│   └── ARCHITECTURE_SPEC.md            # Tài liệu đặc tả kỹ thuật, Data Flow & API Contract
├── module1_mock/                       # Server Mock Module 1 (Proxy Blacklist & ForwardAuth)
│   ├── app.py
│   └── Dockerfile
├── module4_ids/
│   ├── traefik_config/                 # Giai đoạn 2: Cấu hình Traefik v3.2 xuất Access Log JSON chuẩn
│   │   ├── traefik.yml                 # Access log không buffering, trích xuất headers
│   │   └── dynamic_conf.yml            # ForwardAuth Middleware tích hợp kiểm tra Blacklist
│   ├── logstash/                       # Giai đoạn 2: Logstash Pipeline thu thập & chuẩn hóa
│   │   ├── pipeline/
│   │   │   └── traefik_access_log.conf # Ruby filter URL decode, tách query params, client IP
│   │   ├── logstash.yml
│   │   ├── pipelines.yml
│   │   └── pipeline_runner.py          # Python Log Pipeline Streamer (Logstash compatible)
│   ├── detection_engine/               # Giai đoạn 3 & 4: Detection Microservice & Auto-Block
│   │   ├── rules/
│   │   │   ├── sqli_rules.py           # Bộ luật ModSecurity CRS cho SQL Injection (CRS 942xxx)
│   │   │   ├── xss_rules.py            # Bộ luật ModSecurity CRS cho XSS (CRS 941xxx)
│   │   │   ├── traversal_rules.py      # Bộ luật Path Traversal & LFI (CRS 930xxx)
│   │   │   └── regex_engine.py         # Multi-field Pattern Matcher
│   │   ├── anomaly/
│   │   │   ├── brute_force.py          # Sliding Window Brute-Force Auth Detector
│   │   │   └── rate_anomaly.py         # Sliding Window Rate Anomaly & Fuzzing Detector
│   │   ├── auto_block/
│   │   │   └── blocker.py              # Fail2ban-style Auto-Blocker gọi API Module 1
│   │   ├── geo_resolver.py             # Phân giải tọa độ GeoIP cho bản đồ tấn công
│   │   ├── main.py                     # Central FastAPI Engine & WebSocket Streaming Server
│   │   └── requirements.txt
│   ├── dashboard/                      # Giai đoạn 4: Security Operations Center Dashboard
│   │   └── static/
│   │       ├── index.html              # Cyber SOC Dark Theme UI
│   │       ├── app.js                  # Real-time WebSocket streaming, Threat Map & Console
│   │       └── style.css
│   ├── tests/                          # Giai đoạn 5: Kiểm thử tự động & Giả lập tấn công
│   │   ├── test_detection_engine.py    # 10 Unit Tests kiểm tra rules & zero false-positives
│   │   ├── simulate_attacks.py         # Giả lập SQLi, XSS, Path Traversal, Brute Force, Fuzzing
│   │   └── run_all_tests.py            # End-to-end automated test runner (9 bước tích hợp)
│   ├── Dockerfile
│   └── docker-compose.yml              # Đóng gói toàn bộ hệ sinh thái (Traefik, Logstash, Engine)
└── README.md
```

---

## 2. NĂNG LỰC NHẬN DIỆN TẤN CÔNG (DETECTION CAPABILITIES)

### 2.1. SQL Injection (SQLi) - ModSecurity CRS 942xxx
- **Boolean-based / Tautology:** `' OR '1'='1`, `OR 1=1`, `admin'--` (CRS-942100).
- **Union-based Exfiltration:** `UNION SELECT username, password FROM users--` (CRS-942110).
- **Database Schema Probing:** Thăm dò bảng hệ thống `information_schema.tables`, `sqlite_master` (CRS-942120).
- **Time-based Blind SQLi:** `sleep(5)`, `benchmark()`, `waitfor delay` (CRS-942130).
- **Stacked Execution:** `xp_cmdshell`, `; DROP TABLE`, `; EXEC` (CRS-942140).

### 2.2. Cross-Site Scripting (XSS) - ModSecurity CRS 941xxx
- **Script Tag Injection:** `<script>alert(1)</script>`, `<script src=...>` (CRS-941100).
- **Event Handler Injection:** `<img src=x onerror=alert(1)>`, `onload=`, `onclick=` (CRS-941110).
- **Pseudo-protocol Execution:** `javascript:eval(...)`, `vbscript:`, `data:text/html` (CRS-941120).
- **DOM Sink Exploitation:** `document.cookie`, `eval()`, `window.location` (CRS-941130).

### 2.3. Path Traversal & LFI - ModSecurity CRS 930xxx
- **Directory Jumping:** `../`, `..\`, `..;/`, `%2e%2e%2f` (CRS-930100).
- **Linux Sensitive Files:** `/etc/passwd`, `/etc/shadow`, `/proc/self` (CRS-930110).
- **Windows Sensitive Files:** `win.ini`, `boot.ini`, `system32\cmd.exe` (CRS-930120).
- **Configuration Leaks:** `.env`, `.git/config`, `web.config`, `wp-config.php` (CRS-930130).

### 2.4. Statistical & Anomaly Detection
- **Brute-Force Authentication:** Cửa sổ trượt (Sliding Window: 30s). Nếu một IP nhận quá 5 mã lỗi 401/403 nhắm vào các endpoint xác thực (`/login`, `/auth`, `/admin`), hệ thống tự động gắn cờ tấn công `BRUTE_FORCE` và đưa vào Blacklist.
- **Rate Anomaly / Directory Fuzzing:** Giám sát các request lỗi 404/400/500 liên tiếp. Nếu vượt quá 10 request lỗi trong 20s (dấu vết của gobuster, ffuf, dirb, nikto), hệ thống tự động kích hoạt `RATE_ANOMALY` block.

---

## 3. CƠ CHẾ PHẢN ỨNG CHỦ ĐỘNG (ACTIVE RESPONSE - FAIL2BAN STYLE)

1. Khi Detection Engine phát hiện mối nguy hại:
   - Ghi nhận bằng chứng (`target_field`, `matched_value`, `url`, `user_agent`).
   - Tạo bản tin API gửi sang **Module 1**:
     ```http
     POST /api/v1/blacklist
     Content-Type: application/json
     X-API-Key: m4-secret-token-key

     {
       "ip": "198.51.100.10",
       "action": "block",
       "attack_type": "SQL_INJECTION",
       "severity": "CRITICAL",
       "rule_id": "CRS-942110",
       "reason": "Detected SQL Injection payload in query parameters",
       "duration_seconds": 3600
     }
     ```
2. **Module 1 (Core Proxy):** Lưu IP vào bộ nhớ RAM Blacklist.
3. Khi IP độc hại tiếp tục gửi bất kỳ request nào đến Traefik:
   - Middleware `ForwardAuth` hỏi Module 1 (`GET /api/v1/check-ip`).
   - Module 1 phản hồi **HTTP 403 Forbidden** ngay lập tức, chặn đứng lưu lượng tại biên mạng mà không để request lọt vào Backend.
4. **Auto-Unblock:** Sau khi hết thời gian khóa (TTL, mặc định 3600s), hệ thống tự động dỡ bỏ IP khỏi Blacklist.

---

## 4. HƯỚNG DẪN KHỞI CHẠY VÀ KIỂM THỬ

### Cách 1: Chạy toàn bộ bài Kiểm thử Tích hợp Tự động (End-to-End Test Suite)
```powershell
python module4_ids/tests/run_all_tests.py
```
> Script sẽ tự động khởi động các microservice, thực thi 10 unit tests, giả lập 8 kịch bản tấn công qua proxy, kiểm tra việc chặn 403, kiểm tra Security Dashboard và kiểm tra chức năng unblock. Kết quả đạt 100%.

### Cách 2: Khởi chạy thủ công các dịch vụ để xem Dashboard
1. Khởi động Module 1 Mock Proxy:
   ```powershell
   python -m uvicorn module1_mock.app:app --host 0.0.0.0 --port 8001
   ```
2. Khởi động Module 4 IDS & Dashboard:
   ```powershell
   $env:MODULE1_API_URL="http://localhost:8001/api/v1/blacklist"
   python -m uvicorn module4_ids.detection_engine.main:app --host 0.0.0.0 --port 8085
   ```
3. Mở trình duyệt truy cập Security Dashboard:
   👉 **http://localhost:8085**

4. Chạy script giả lập tấn công để quan sát Dashboard cập nhật trực tiếp thời gian thực:
   ```powershell
   $env:IDS_INGEST_URL="http://localhost:8085/api/v1/logs/ingest"
   python module4_ids/tests/simulate_attacks.py
   ```

### Cách 3: Khởi chạy bằng Docker Compose
```powershell
cd module4_ids
docker compose up -d
```
