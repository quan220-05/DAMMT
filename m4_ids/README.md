# MODULE 4: LOG-BASED INTRUSION DETECTION SYSTEM (IDS) & ACTIVE RESPONSE (`m4_ids`)

> **Đầu ra Module:** Giải pháp phân tích toàn bộ file log (Access Log) và lưu lượng đi qua Proxy theo thời gian thực để phát hiện các cuộc tấn công mạng (SQL Injection, XSS, Path Traversal, Brute Force, Rate Anomaly) và tự động phản ứng bằng cách chặn IP tại tầng Proxy, đóng gói tuân thủ chuẩn `web_proxy_requirement.pdf`.

---

## 1. CẤU TRÚC THƯ MỤC CHUẨN HÓA (`m4_ids/`)

```text
DAMMT/ (PROXY_SYSTEM root)
├── .env.global                             # Biến môi trường dùng chung (phi-bí-mật)
├── .env.global.example                     # Mẫu biến môi trường dùng chung
├── docs/MODULE4_INTEGRATION_GUIDE.md       # Nguyên tắc & hợp đồng ghép nối với Module 1, 2, 3, 5
├── module1_mock/                           # Mock Module 1 phục vụ dev/E2E test cục bộ
└── m4_ids/
    ├── docker-compose.yml                  # Compose chuẩn tự chứa của Module 4 (m4_ids_engine, m4_logstash)
    ├── docker-compose.dev.yml              # Overlay dev E2E (m1_traefik, m1_proxy_core mock, mock_backend)
    ├── .env.example                        # Mẫu biến nhạy cảm cho Module 4 (copy sang m4_ids/.env)
    ├── README.md
    ├── m4_ids_engine/                      # Container 1: Detection Engine & Cyber SOC Dashboard
    │   ├── Dockerfile                      # python:3.11.11-slim-bookworm, non-root UID/GID 1000
    │   ├── .dockerignore
    │   ├── requirements-dev.txt
    │   ├── config/
    │   │   └── ids_config.json             # Bind mount :ro -> /app/config:ro
    │   ├── data/                           # Bind mount rw -> /app/data (SQLite ids_state.db)
    │   ├── logs/                           # Bind mount rw -> /app/logs
    │   ├── detection_engine/
    │   │   ├── main.py                     # FastAPI (:8400), /health, WebSocket /ws/alerts
    │   │   ├── config_loader.py            # Nạp ids_config.json (:ro) + override env
    │   │   ├── storage.py                  # Lưu trữ bền vững SQLite (alerts, stats, blacklist, history)
    │   │   ├── geo_resolver.py
    │   │   ├── requirements.txt            # Pin cố định bằng ==
    │   │   ├── rules/                      # ModSecurity CRS 942xxx / 941xxx / 930xxx
    │   │   ├── anomaly/                    # Brute-Force & Rate Anomaly Sliding Window
    │   │   └── auto_block/blocker.py       # Auto-Blocker gọi Module 1 qua mạng proxy_system
    │   └── dashboard/static/               # Cyber SOC Dark Theme UI
    ├── m4_logstash/                        # Container 2: Logstash 8.15.0 Real-Time Pipeline
    │   ├── config/                         # Bind mount :ro
    │   │   ├── logstash.yml                # API :9600 loopback; healthcheck qua HTTP input :8088
    │   │   ├── pipelines.yml
    │   │   └── pipeline/
    │   │       ├── traefik_access_log.conf # Nhận file access.log (:ro) & HTTP :8088 -> đẩy về :8400
    │   │       └── normalize_traefik.rb
    │   ├── data/                           # Bind mount rw -> /usr/share/logstash/data (.sincedb_traefik)
    │   ├── logs/
    │   │   ├── logstash/                   # Bind mount rw -> /usr/share/logstash/logs
    │   │   └── traefik/                    # Bind mount :ro -> /var/log/traefik:ro
    │   └── pipeline_runner.py              # Fallback Python pipeline runner
    ├── dev/traefik_config/                 # Cấu hình Traefik mẫu phục vụ dev/tổng
    └── tests/                              # Bộ unit test (116 test), run_all_tests.py & simulate_bruteforce_live.py
```

---

## 2. QUY HOẠCH MẠNG, CỔNG & BẢO MẬT

- **Mạng dùng chung:** `proxy_system` (khai báo `external: true` trong `m4_ids/docker-compose.yml`; chạy `docker network create --driver bridge proxy_system` trước khi khởi chạy độc lập).
- **Dải cổng Module 4 (`8400–8499`):** `m4_ids_engine` mở `127.0.0.1:8400:8400`; `m4_logstash` không mở port ra host (chỉ expose nội bộ `8088` và `9600`).
- **Quản lý Secrets:** Không hardcode API key. Sao chép mẫu biến trước khi chạy Docker:
  ```powershell
  Copy-Item m4_ids/.env.example m4_ids/.env
  # Thay MODULE1_API_KEY và MODULE4_ADMIN_API_KEY bằng chuỗi ngẫu nhiên:
  # python -c "import secrets; print(secrets.token_hex(32))"
  ```
- **Tích hợp đa module:** Xem hướng dẫn hợp đồng log, API Blacklist và checklist ghép nối với các nhóm Module 1, 2, 3, 5 tại [docs/MODULE4_INTEGRATION_GUIDE.md](../docs/MODULE4_INTEGRATION_GUIDE.md).

---

## 3. HƯỚNG DẪN KHỞI CHẠY & KIỂM THỬ

### Cách 1: Chạy toàn bộ Unit Test & API Integration Test
```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r m4_ids/m4_ids_engine/requirements-dev.txt
.venv\Scripts\python.exe -m unittest discover -s m4_ids/tests -p "test_*.py" -v
.venv\Scripts\python.exe m4_ids/tests/run_all_tests.py
```

### Cách 2: Chạy sản phẩm Module 4 độc lập trên mạng `proxy_system`
```powershell
docker network create --driver bridge proxy_system
docker compose --env-file .env.global --env-file m4_ids/.env -f m4_ids/docker-compose.yml up -d --build
```

### Cách 3: Kiểm thử E2E qua Traefik & Module 1 Mock (`docker-compose.dev.yml`)
```powershell
$env:ALLOW_PRIVATE_BLOCKS = 'true'
$env:DEFAULT_BLOCK_DURATION = '15'
docker compose --env-file .env.global --env-file m4_ids/.env -f m4_ids/docker-compose.yml -f m4_ids/docker-compose.dev.yml up -d --build
curl.exe -i http://127.0.0.1:8100/
curl.exe -i "http://127.0.0.1:8100/?q=1%20UNION%20SELECT%20password" -H "X-Forwarded-For: 198.51.100.9"
curl.exe -s http://127.0.0.1:8400/api/v1/alerts
```
*(Có thể chạy thêm demo Brute-Force live sau khi stack dev đã healthy: `.venv\Scripts\python.exe m4_ids/tests/simulate_bruteforce_live.py`)*

Truy cập Cyber SOC Dashboard tại **http://127.0.0.1:8400**.
