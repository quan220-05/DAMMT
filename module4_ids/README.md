# MODULE 4: LOG-BASED INTRUSION DETECTION SYSTEM (IDS) & ACTIVE RESPONSE

> **Đầu ra Module:** Giải pháp phân tích toàn bộ file log (Access Log) và lưu lượng đi qua Proxy theo thời gian thực để phát hiện các cuộc tấn công mạng (SQL Injection, XSS, Path Traversal, Brute Force) và tự động phản ứng bằng cách chặn IP tại tầng Proxy.

## Vì sao có nhánh `codex/module4-log-pipeline`?

Nhánh này tách phần sửa `module4_ids` khỏi `main` để cả nhóm có thể đọc diff, chạy lại testcase và duyệt thay đổi trước khi merge. Bản demo dùng Module 1 mock trong repo để kiểm tra luồng chặn IP trong lúc chờ định dạng JSON chính thức từ nhóm Module 1. [So sánh với `main`](https://github.com/quan220-05/DAMMT/compare/main...codex/module4-log-pipeline)

## Đọc luồng xử lý và các thay đổi

1. **Traefik nhận request và ghi log.** [`traefik.yml`](traefik_config/traefik.yml) ghi access log JSON vào `/var/log/traefik/access.log` với `bufferingSize: 0`. [`dynamic_conf.yml`](traefik_config/dynamic_conf.yml) gọi `/api/v1/check-ip` của Module 1 qua ForwardAuth trước khi chuyển request đến backend. Traefik được cấu hình để bỏ qua các header chuyển tiếp do client tự gửi. [Cấu hình forwarded headers của Traefik](https://doc.traefik.io/traefik/v3.2/routing/entrypoints/#forwarded-headers)
2. **Logstash biến một dòng log thành một event cho IDS.** [`traefik_access_log.conf`](logstash/pipeline/traefik_access_log.conf) đọc file, bỏ dòng JSON lỗi và gửi event tới `http://module4_ids:8085/api/v1/logs/ingest`. [`docker-compose.yml`](docker-compose.yml) dùng đúng tên service và cổng này. [`normalize_traefik.rb`](logstash/pipeline/normalize_traefik.rb) tách path và các cặp query trước khi giải mã để `%26` vẫn thuộc giá trị của tham số và `id=1&id=2` giữ được cả hai giá trị. Parser ưu tiên `ClientAddr` để lấy IP kết nối, bỏ cổng và giữ nguyên địa chỉ IPv6. Log thiếu status hợp lệ dùng `0`. [`pipeline_runner.py`](logstash/pipeline_runner.py) thực hiện chuẩn hóa tương ứng bằng Python và có thể chạy riêng để theo dõi file log. Compose chạy Logstash với parser Ruby.
3. **IDS phân tích event.** [`main.py`](detection_engine/main.py) kiểm tra regex trước, sau đó đến brute-force và rate anomaly. Hai detector dùng `timestamp` trong log khi hợp lệ, chỉ cảnh báo lúc chạm ngưỡng và bỏ qua `403` đã được đánh dấu là phản hồi do blacklist. Ví dụ, `UNION/**/SELECT` được nhận diện là SQLi, còn `/tokenomics` không được tính là endpoint đăng nhập. Alert ghi loại tấn công, mã luật và bằng chứng để nhóm kiểm tra lý do phát hiện.
4. **Module 1 thực thi chặn, dashboard hiển thị kết quả.** [`blocker.py`](detection_engine/auto_block/blocker.py) gọi API blacklist kèm `X-API-Key`, ghi trạng thái chặn sau khi Module 1 xác nhận và gọi gỡ chặn khi hết TTL. Vì IDS đọc access log sau request, request gây cảnh báo có thể đã đến backend. Request tiếp theo từ cùng IP nhận `403` nếu vẫn đang bị chặn. [`app.js`](dashboard/static/app.js) nhận alert qua WebSocket, hiển thị IP dưới dạng dữ liệu và yêu cầu khóa quản trị khi người dùng chặn hoặc gỡ chặn thủ công.

Ví dụ, gửi `/?q=1%20UNION%20SELECT%20password` qua Traefik. Logstash giải mã query, IDS phát cảnh báo `CRS-942110`, và Module 1 mock lưu IP kết nối. Trong bài chạy Docker đã kiểm tra, request tiếp theo nhận `403`, sau đó truy cập lại được khi TTL 15 giây kết thúc. Phân tích request body trên luồng thực tế còn cần nguồn cấp `body` vào event. [Cách chạy lại](#cách-3-kiểm-thử-qua-traefik-bằng-docker-compose)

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
│   │   │   ├── traefik_access_log.conf # Đọc log và gửi event đến IDS
│   │   │   └── normalize_traefik.rb    # Giải mã URL, tách query và lấy IP kết nối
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
│   │   │   ├── rate_anomaly.py         # Sliding Window Rate Anomaly & Fuzzing Detector
│   │   │   └── event_time.py           # Timestamp và cửa sổ trượt dùng chung
│   │   ├── auto_block/
│   │   │   └── blocker.py              # Fail2ban-style Auto-Blocker gọi API Module 1
│   │   ├── geo_resolver.py             # Tọa độ mô phỏng cho bản đồ tấn công
│   │   ├── main.py                     # Central FastAPI Engine & WebSocket Streaming Server
│   │   └── requirements.txt
│   ├── dashboard/                      # Giai đoạn 4: Security Operations Center Dashboard
│   │   └── static/
│   │       ├── index.html              # Cyber SOC Dark Theme UI
│   │       ├── app.js                  # Real-time WebSocket streaming, Threat Map & Console
│   │       └── style.css
│   ├── tests/                          # Giai đoạn 5: Kiểm thử tự động & Giả lập tấn công
│   │   ├── test_tv1_log_pipeline.py    # Thuận: Log Pipeline, Parser và cấu hình (10 test)
│   │   ├── test_rules.py               # Tâm: luật regex SQLi, XSS, Path Traversal (24 test)
│   │   ├── test_anomaly_flow.py        # Quân: Brute-force, Rate Anomaly, process_log_event (31 test)
│   │   ├── test_auto_block_dashboard.py # Thăng: Auto-Block, API, WebSocket, Dashboard (16 test)
│   │   ├── test_detection_engine.py    # Test tổng hợp luật, anomaly và blocker (13 test)
│   │   ├── simulate_attacks.py         # Giả lập SQLi, XSS, Path Traversal, Brute Force, Fuzzing
│   │   └── run_all_tests.py            # Unit test và tích hợp API với Module 1 mock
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
- **Brute-force:** Cảnh báo khi một IP chạm 5 phản hồi lỗi 4xx/5xx trên endpoint xác thực trong 30 giây.
- **Rate anomaly:** Cảnh báo khi một IP chạm 10 phản hồi lỗi 4xx/5xx trong 20 giây.
- Hai detector dùng `timestamp` của access log khi hợp lệ và phát cảnh báo khi vừa chạm ngưỡng.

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

### Cách 1: Kiểm thử API với Module 1 mock
```powershell
python -m pip install -r module4_ids/detection_engine/requirements.txt
python module4_ids/tests/run_all_tests.py
```
Script khởi động IDS và Module 1 mock, chạy `unittest`, gửi event giả lập vào API ingest rồi kiểm tra blacklist, dashboard API và mở chặn. Dùng cổng khác qua `M4_TEST_M1_PORT` và `M4_TEST_IDS_PORT` khi các cổng mặc định đã có dịch vụ sử dụng.

#### Test theo từng phần

Mỗi người có một file test riêng. Chạy từ thư mục gốc repo:

| Phần | Người phụ trách | File test | Lệnh chạy |
|---|---|---|---|
| Log Pipeline & Parser | Trần Thuận | `test_tv1_log_pipeline.py` (10 test) | `python -m unittest module4_ids.tests.test_tv1_log_pipeline -v` |
| Luật regex SQLi, XSS, Traversal | Trần Tâm | `test_rules.py` (24 test) | `python -m unittest module4_ids.tests.test_rules -v` |
| Brute-force, Rate Anomaly, luồng xử lý | Tôn Thất Minh Quân | `test_anomaly_flow.py` (31 test) | `python -m unittest module4_ids.tests.test_anomaly_flow -v` |
| Auto-Block & Dashboard | Lê Hữu Thăng | `test_auto_block_dashboard.py` (16 test) | `python -m unittest module4_ids.tests.test_auto_block_dashboard -v` |

`run_all_tests.py` tự nạp mọi file `test_*.py` trong thư mục `tests/`. Test cấu hình của Thuận cần PyYAML và test hàm `escapeHtml` của Thăng cần Node.js; thiếu công cụ nào thì test tương ứng được bỏ qua (skip).

#### Log Pipeline & Parser (Thuận)

| Mã | Điều kiện kiểm tra | Kết quả mong đợi |
|---|---|---|
| TV1-01 | URL chứa `%27`, `%3D`, `+`, `%26` hoặc `%252e` | Query được giải mã đúng từng giá trị, `%26` nằm trong giá trị và `%252e` thành `%2e` sau một lần giải mã. |
| TV1-02 | Query có `id=1&id=2` | `query_params["id"]` là `["1", "2"]`. |
| TV1-03 | Log thiếu trường hoặc status sai kiểu | Event có đủ trường chuẩn, status thiếu hoặc sai kiểu dùng `0`, chuỗi `"401"` thành số `401` và giữ `StartUTC` khi có. |
| TV1-04 | IPv4 có cổng, IPv6 hoặc `X-Forwarded-For` giả | `client_ip` lấy từ địa chỉ kết nối và bỏ cổng nếu có. |
| TV1-05 | File có dòng JSON lỗi và API ingest mất kết nối tạm thời | Bỏ dòng hỏng, gửi lại event hợp lệ khi kết nối phục hồi và tiếp tục gửi event kế tiếp. |
| TV1-06 | `traefik.yml` | Access log JSON, `bufferingSize: 0`, ghi vào `/var/log/traefik/access.log`; giữ User-Agent, Referer, X-Forwarded-For; bỏ Authorization, Cookie; không tin header chuyển tiếp do client gửi. |
| TV1-07 | `dynamic_conf.yml` | Mọi router qua `module1-blacklist-check`; ForwardAuth gọi `module1_core_proxy:8001/api/v1/check-ip` với `trustForwardHeader: false`. |
| TV1-08 | `traefik_access_log.conf`, `pipelines.yml` | Logstash đọc đúng file Traefik ghi, bỏ dòng JSON lỗi, nạp `normalize_traefik.rb` và gửi về `module4_ids:8085/api/v1/logs/ingest`. |
| TV1-09 | `docker-compose.yml` riêng và tổng | Traefik và Logstash dùng chung volume log; có service `module4_ids` cổng 8085 và `module1_core_proxy`. |
| TV1-10 | `pipeline_runner.py` | Đường dẫn log và URL ingest mặc định khớp cấu hình Logstash. |

TV1-01 đến TV1-05 dùng parser Python và HTTP mô phỏng; parser Ruby `normalize_traefik.rb` chưa có unit test riêng. Bài chạy Docker ở Cách 3 kiểm tra luồng Traefik → Logstash Ruby → IDS → Module 1 mock.

#### Brute-force, Rate Anomaly và luồng xử lý (Quân)

Thời gian được giả lập bằng trường `timestamp` của event, không dùng `sleep`.

- Dưới ngưỡng không có alert; chạm ngưỡng ra đúng loại và severity (`BRUTE_FORCE`/`CRITICAL`, `RATE_ANOMALY`/`HIGH`).
- Lỗi cũ hết hạn khi cửa sổ trượt qua; mỗi IP đếm riêng; `reset_ip` xóa lịch sử.
- `/login` trả 200, 204, 302 và các đường dẫn như `/products`, `/tokenomics` không bị tính là brute-force; mã 2xx/3xx không tính vào rate.
- Đọc lại log cũ tính theo `timestamp` trong log; event đến lệch thứ tự vẫn được đếm.
- `process_log_event()` kiểm tra regex trước brute-force; alert có đủ trường chung; 10 lần login sai chỉ ra 1 alert; request đã bị proxy chặn (403) được bỏ qua.

#### Auto-Block và Dashboard (Thăng)

Module 1 được giả lập bằng mock, không cần chạy proxy thật.

- Payload gửi Module 1 đúng contract kèm `X-API-Key`; chặn trùng IP không gọi lại; hết TTL thì gọi `DELETE`; `duration_seconds=0` chặn vĩnh viễn.
- Module 1 mất kết nối, timeout hoặc trả 500: không ghi IP vào blacklist, khi gỡ chặn lỗi thì giữ IP để thử lại.
- Không chặn loopback, IP nội bộ, link-local, multicast hoặc chuỗi không phải IP; IP nội bộ chỉ chặn được khi bật `ALLOW_PRIVATE_BLOCKS`.
- API chặn/gỡ chặn thủ công trả `401` khi thiếu khóa, sai khóa hoặc server chưa đặt `MODULE4_ADMIN_API_KEY`.
- API ingest, stats, alerts, blacklist, attack-map; WebSocket gửi `INIT_DATA` và `NEW_ALERT`; cùng IP luôn ra cùng tọa độ.
- `client_ip` chứa script không lọt vào alert; dữ liệu chèn vào bảng Dashboard đều đi qua `escapeHtml`.

#### Vấn đề chờ nhóm chốt

Cùng một IP login sai từ 11 lần trở lên đang sinh 2 alert: `BRUTE_FORCE` ở lần thứ 5 và `RATE_ANOMALY` ở lần thứ 11, vì các lần thất bại sau đó vẫn được cộng vào bộ đếm rate. Khi chạy thật, IP thường đã bị chặn sau alert đầu nên ít gặp; nếu Module 1 chặn không thành công thì thống kê bị đếm hai lần. Chưa có test cho trường hợp này cho tới khi nhóm chốt hành vi mong muốn.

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

### Cách 3: Kiểm thử qua Traefik bằng Docker Compose

Compose riêng chạy Traefik ở cổng `8088`, IDS/dashboard ở `8085`, Module 1 mock và backend demo. Khi thử từ máy chạy Docker, Traefik có thể thấy địa chỉ mạng riêng của Docker. Bật `ALLOW_PRIVATE_BLOCKS` cho bài chạy demo này để kiểm tra chặn theo địa chỉ đó. Đặt khóa quản trị riêng qua `MODULE4_ADMIN_API_KEY` nếu cần thử chặn/gỡ chặn thủ công trên dashboard.

```powershell
$env:ALLOW_PRIVATE_BLOCKS = 'true'
$env:DEFAULT_BLOCK_DURATION = '15'
docker compose -f module4_ids/docker-compose.yml up -d --build
curl.exe -i http://localhost:8088/
curl.exe -i 'http://localhost:8088/?q=1%20UNION%20SELECT%20password' -H 'X-Forwarded-For: 198.51.100.9'
curl.exe -s http://localhost:8085/api/v1/alerts
curl.exe -i http://localhost:8088/
```

Chờ IDS ghi nhận cảnh báo SQLi trước khi thử request tiếp theo. Cảnh báo phải dùng IP kết nối mà Traefik thấy. Request tiếp theo nhận `403` trong TTL và nhận `200` khi thử lại sau 15 giây. Nếu cổng dashboard Traefik `8080` đang bận, đặt `$env:TRAEFIK_DASHBOARD_PORT = '18080'` trước khi chạy Compose.

Access log Traefik trong bản demo cung cấp URL, query, header và status. Engine hỗ trợ quét `body` khi trường này có trong event ingest. Tích hợp body qua lưu lượng thật cần nguồn cấp dữ liệu và định dạng thống nhất với Module 1. Tọa độ trên dashboard là dữ liệu mô phỏng.
