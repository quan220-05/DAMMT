# NGUYÊN TẮC & HỢP ĐỒNG GHÉP NỐI MODULE 4 (`m4_ids`) VỚI CÁC MODULE 1, 2, 3, 5

Tài liệu này quy định chuẩn kiến trúc, cấu trúc thư mục, mạng dùng chung, hợp đồng API/Log, quản lý bí mật và quy trình nghiệm thu khi ghép **Module 4 (`m4_ids` — Log-Based IDS & Active Response)** vào hệ thống chung `PROXY_SYSTEM` cùng các nhóm phát triển **Module 1, 2, 3, 5**, tuân thủ đầy đủ `web_proxy_requirement.pdf`.

---

## 1. Tổng quan & Kiến trúc tích hợp 5 Module

Module 4 hoạt động theo mô hình **tách rời (loosely coupled microservices)** trên Docker bridge network dùng chung `proxy_system`:
- **Chiều thu thập log (Passive Telemetry):** Module 1 (Proxy / Traefik) đẩy access log JSON về `m4_logstash` qua cổng HTTP nội bộ `:8088` hoặc chia sẻ file `access.log` (mount `:ro` phía `m4_logstash`).
- **Chiều phản ứng chủ động (Active Response):** `m4_ids_engine` phân tích theo tập luật ModSecurity CRS & Anomaly (Brute-Force, Rate Anomaly); khi phát hiện tấn công sẽ tự động gọi `POST /api/v1/blacklist` sang Module 1 qua mạng `proxy_system`.
- **Chiều quản trị & giám sát (SOC Portal):** Module 3 (Web UI / Central IAM) đọc cảnh báo/thống kê/WebSocket trực tiếp từ `http://m4_ids_engine:8400` và gửi lệnh chặn/mở chặn thủ công kèm `X-API-Key`.
- **Module 2 & Module 5:** Không có phụ thuộc API trực tiếp với Module 4; chỉ cần tuân thủ không gian tên, dải cổng, mạng `proxy_system` và `.env.global`.

```mermaid
flowchart LR
    C["Client Traffic"] --> M1P["Module 1: Traefik / Proxy Core"]
    M1P -- "1a. HTTP POST :8088 (Khuyến nghị)\nhoặc 1b. access.log JSON (:ro)" --> M4L["m4_logstash:8088"]
    M4L -- "2. POST /api/v1/logs/ingest" --> M4E["m4_ids_engine:8400"]
    M4E -- "3. POST/DELETE /api/v1/blacklist\n(Header: X-API-Key)" --> M1B["Module 1 Blacklist API"]
    M1B -. "4. ForwardAuth HTTP 403 +\nX-Blacklist-Status: BLOCKED" .-> M1P
    M3["Module 3: Central Web UI / IAM"] <-- "5. REST + WS /ws/alerts\n(http://m4_ids_engine:8400)" --> M4E
    M2["Module 2: Script Engine"] --- NET(("proxy_system\nbridge network"))
    M5["Module 5: Traffic Shaping"] --- NET
    M1P --- NET
    M4L --- NET
    M4E --- NET
    M3 --- NET
```

---

## 2. Nguyên tắc Cấu trúc Thư mục & Định danh (`web_proxy_requirement.pdf`)

### 2.1. Bố cục thư mục `PROXY_SYSTEM/` khi ghép 5 nhóm

Khi ghép nối toàn hệ thống, đặt nguyên vẹn thư mục `m4_ids/` ngang hàng với thư mục của các module còn lại dưới root chung `PROXY_SYSTEM/`:

```text
PROXY_SYSTEM/
├── .env.global                 # Biến dùng chung PHI-BÍ-MẬT (TZ, APP_UID, APP_GID, PORT...)
├── m1_proxy/                   # Đội Module 1 (Traefik + Proxy Core + Blacklist API)
├── m2_contract/                # Đội Module 2
├── m3_web/                     # Đội Module 3 (Web Portal & IAM)
├── m4_ids/                     # Đội Module 4 (ĐỘC LẬP, TỰ CHỨA)
│   ├── docker-compose.yml      # Chỉ khai báo m4_ids_engine & m4_logstash
│   ├── docker-compose.dev.yml  # CHỈ dùng test dev cục bộ với module1_mock (KHÔNG bật khi ghép thật)
│   ├── .env.example            # Mẫu secrets -> copy thành m4_ids/.env (KHÔNG commit)
│   ├── m4_ids_engine/          # Build context tự chứa (config/, data/, logs/, code)
│   └── m4_logstash/            # Pipeline & config tự chứa (config/, data/, logs/)
└── m5_quota/                   # Đội Module 5
```

> **Quy tắc bắt buộc:**
> - **Không sửa file bên trong `m4_ids/`** khi ghép nối với Module 1/3 thật; toàn bộ cấu hình liên kết chỉ thực hiện qua `.env.global` và `m4_ids/.env`.
> - **Không bật `m4_ids/docker-compose.dev.yml` khi ghép hệ thống thật**, vì file dev này khởi tạo `m1_traefik`, `m1_proxy_core` (mock) và `mock_backend`, sẽ xung đột tên service/port với Module 1 thật.
> - **Tuyệt đối không dùng named volume** và **không mount thư mục chéo từ module này vào source của module khác** (ngoại trừ chia sẻ log read-only nếu chọn Phương án B ở Mục 4).

### 2.2. Quy hoạch định danh & dải cổng Module 4

| Thành phần | `service` / `container_name` | Tiền tố | Cổng Host | Cổng nội bộ (`expose`) | Vai trò |
| :--- | :--- | :--- | :--- | :--- | :--- |
| IDS Engine & SOC UI | `m4_ids_engine` | `m4_` | `127.0.0.1:${M4_IDS_PORT:-8400}:8400` | `8400` | FastAPI phân tích log, SQLite state, Dashboard, WebSocket |
| Logstash Pipeline | `m4_logstash` | `m4_` | **Không mở port host** | `8088`, `9600` | Nhận log HTTP `:8088` / tail file `access.log`, chuẩn hóa & đẩy vào IDS |

- **Dải cổng dành riêng cho Module 4:** `8400–8499`. Các module 1, 2, 3, 5 không được cấp phát port trùng vào dải này.
- **Tài khoản Docker Image:** `m4_ids_engine` gắn tag tường minh `m4_ids_engine:v1.0.0` (Base `python:3.11.11-slim-bookworm`), `m4_logstash` dùng `docker.elastic.co/logstash/logstash:8.15.0`. Không dùng tag `:latest`.

---

## 3. Nguyên tắc Mạng dùng chung & Khởi chạy Multi-Compose

1. **Tạo mạng dùng chung 1 lần duy nhất:**
   `m4_ids/docker-compose.yml` khai báo `networks.proxy_system.external: true`. Trước khi chạy các compose thành phần, tạo mạng bằng lệnh:
   ```powershell
   docker network create --driver bridge proxy_system
   ```
2. **Giao tiếp nội bộ 100% qua Docker Service DNS:**
   - Mọi service gọi nhau qua tên service trên `proxy_system` (ví dụ `http://m4_ids_engine:8400`, `http://m4_logstash:8088`, `http://m1_proxy_core:8001`).
   - **Cấm dùng `localhost` hoặc `127.0.0.1`** cho giao tiếp liên container (đã loại bỏ hoàn toàn trong `blocker.py`, `pipeline_runner.py` và `main.py`).
3. **Lệnh khởi chạy chuẩn:**
   - **Chạy riêng Module 4 (khi ghép theo từng cụm service):**
     ```powershell
     docker compose --env-file .env.global --env-file m4_ids/.env -f m4_ids/docker-compose.yml up -d --build
     ```
   - **Chạy đồng thời 5 module bằng multi-file compose:**
     ```powershell
     docker compose --env-file .env.global `
       -f m1_proxy/docker-compose.yml `
       -f m2_contract/docker-compose.yml `
       -f m3_web/docker-compose.yml `
       -f m4_ids/docker-compose.yml `
       -f m5_quota/docker-compose.yml `
       up -d --build
     ```
     *(Lưu ý kiểm tra file `.env` riêng của từng module nếu module đó dùng biến nhạy cảm; có thể truyền thêm `--env-file m4_ids/.env` hoặc nạp trong cấu hình triển khai của hệ thống).*

---

## 4. Hợp đồng tích hợp Module 1 (Proxy) → Module 4 (`m4_logstash`) — Thu thập Access Log

File cấu hình pipeline tại [traefik_access_log.conf](file:///D:/DAMMT/m4_ids/m4_logstash/config/pipeline/traefik_access_log.conf) mở sẵn **2 cổng đầu vào song song** để nhóm Module 1 linh hoạt chọn 1 trong 2 phương án tích hợp:

### 4.1. Phương án A (Khuyến nghị): Ship JSON Access Log qua HTTP `:8088`
- **Ưu điểm:** Không cần bind mount chéo thư mục log giữa repository/thư mục của Module 1 và Module 4; tách biệt hoàn toàn vòng đời ghi file trên host.
- **Cách thực hiện:** Module 1 (hoặc Fluent Bit / Vector / Filebeat sidecar của Module 1) `POST` từng event access log định dạng **JSON** tới:
  - URL nội bộ: `http://m4_logstash:8088`
  - Header: `Content-Type: application/json`

### 4.2. Phương án B: Chia sẻ Access Log qua Bind Mount (`:ro`) trên cùng Host
- **Cách thực hiện:** Module 1 (ví dụ Traefik) cấu hình ghi access log dạng **JSON**, **không buffer (`bufferingSize: 0`)** vào file `access.log` trong một thư mục host (mặc định trong compose của Module 4 là `./m4_logstash/logs/traefik/access.log` được mount `:ro` vào container tại `/var/log/traefik:ro`).
- Khi ghép với thư mục host của Module 1 (nếu log đặt tại `../m1_proxy/logs/traefik`), chỉ thay phần đường dẫn host bên trái dấu `:` trong `m4_ids/docker-compose.yml` (hoặc đồng bộ Module 1 ghi đúng vào thư mục log chung) với quyền `:ro` phía `m4_logstash` và đồng bộ `UID/GID = 1000:1000`.
- `m4_logstash` lưu vị trí đã đọc (cursor) tại `/usr/share/logstash/data/.sincedb_traefik` (bind mount `./m4_logstash/data`), không đọc lại từ đầu khi container restart.

### 4.3. Schema JSON Access Log đầu vào (`normalize_traefik.rb`)

Bộ chuẩn hóa [normalize_traefik.rb](file:///D:/DAMMT/m4_ids/m4_logstash/config/pipeline/normalize_traefik.rb) trích xuất các trường sau từ mỗi dòng JSON của Traefik/Proxy (dòng lỗi `_jsonparsefailure` sẽ tự động bị loại bỏ):

| Trường JSON nguồn (Traefik/Proxy) | Kiểu | Trường chuẩn hóa gửi sang IDS | Ghi chú xử lý |
| :--- | :--- | :--- | :--- |
| `ClientAddr` (fallback `ClientHost`) | `string` | `client_ip` | Tự tách bỏ `:port`, hỗ trợ IPv4 và IPv6 `[::1]:port` |
| `RequestMethod` | `string` | `method` | Mặc định `"GET"` nếu thiếu |
| `RequestPath` | `string` | `raw_request_path`, `decoded_request_path`, `uri_stem`, `query_string`, `query_params` | Bắt buộc giữ nguyên path + query string (ví dụ `/login?user=admin%27`) để Rule CRS & Brute-Force hoạt động đúng |
| `DownstreamStatus` | `int` | `status_code` | Mã HTTP thực tế trả về cho client (ví dụ `200`, `401`, `403`, `404`) |
| `OriginStatus` | `int` | *(dùng tính `proxy_blocked`)* | Mã HTTP từ backend gốc (`0` nếu bị ForwardAuth/Proxy chặn trước khi tới origin) |
| `StartUTC` (fallback `StartLocal`, `@timestamp`) | `string` (ISO-8601) | `timestamp` | Thời điểm phát sinh request |
| `request_User-Agent` | `string` | `user_agent` | Bóc tách header `User-Agent` |
| `request_Referer` | `string` | `referer` | Bóc tách header `Referer` |
| `downstream_X-Blacklist-Status` | `string` | `proxy_blocked` (`bool`) | `proxy_blocked = true` khi `downstream_X-Blacklist-Status == "BLOCKED"` **và** `OriginStatus == 0` |

> [!IMPORTANT]
> **Quy ước chống sinh cảnh báo trùng lặp (`proxy_blocked`):**  
> Khi Module 1 đã chặn IP ở ForwardAuth/Middleware, Module 1 **phải** trả về response header `X-Blacklist-Status: BLOCKED` (với Traefik cần khai báo giữ header `X-Blacklist-Status` trong `accessLog.fields.headers.names` và `forwardAuth.authResponseHeaders`). Nếu thiếu trường này, các request bị Proxy trả `403` từ IP đã block có thể bị Logstash/IDS phân tích lại thành sự kiện `RATE_ANOMALY`.

*Tham khảo mẫu cấu hình Traefik chuẩn đã kiểm chứng tại [traefik.yml](file:///D:/DAMMT/m4_ids/dev/traefik_config/traefik.yml) và [dynamic_conf.yml](file:///D:/DAMMT/m4_ids/dev/traefik_config/dynamic_conf.yml).*

---

## 5. Hợp đồng tích hợp Module 4 (`m4_ids_engine`) → Module 1 (Blacklist API) — Phản ứng chủ động

`AutoBlocker` trong [blocker.py](file:///D:/DAMMT/m4_ids/m4_ids_engine/detection_engine/auto_block/blocker.py) gọi sang Module 1 hoàn toàn qua cấu hình môi trường trong `m4_ids/.env` — **không cần sửa mã nguồn Module 4**:

```ini
MODULE1_API_URL=http://<ten_service_module1>:<port>/api/v1/blacklist
MODULE1_API_KEY=<SHARED_SECRET_GIUA_M1_VA_M4>
REQUIRE_MODULE1_API_KEY=true
ALLOW_PRIVATE_BLOCKS=false   # Đặt true CHỈ khi test lab nội bộ bằng IP dải RFC1918
```

### 5.1. API mà Module 1 BẮT BUỘC phải cung cấp cho Module 4

#### A. Thêm IP vào Blacklist — `POST <MODULE1_API_URL>`
- **Headers:**
  - `Content-Type: application/json`
  - `X-API-Key: <MODULE1_API_KEY>` (khi `REQUIRE_MODULE1_API_KEY=true`, Module 4 từ chối gửi nếu key rỗng)
- **Request Body (JSON):**
  ```json
  {
    "ip": "198.51.100.10",
    "action": "block",
    "attack_type": "SQLI",
    "severity": "CRITICAL",
    "rule_id": "CRS-942100",
    "reason": "SQL Injection Attack Detected",
    "evidence": {
      "target_field": "query_params.q",
      "matched_value": "1 UNION SELECT password"
    },
    "duration_seconds": 3600,
    "timestamp": "2026-11-29T02:00:00Z"
  }
  ```
- **Phản hồi kỳ vọng:** `HTTP 200` hoặc `201` (mọi mã `2xx` đều được tính là thành công). Nếu Module 1 trả lỗi hoặc timeout (`3.0s`), `m4_ids_engine` **không** ghi nhận active block giả để giữ trạng thái nhất quán giữa Proxy và IDS.

#### B. Gỡ IP khỏi Blacklist — `DELETE <MODULE1_API_URL>/{ip}`
- **Headers:** `X-API-Key: <MODULE1_API_KEY>`
- **Phản hồi kỳ vọng:** `HTTP 200` (hoặc `2xx`), hoặc `HTTP 404` (coi như IP đã hết hạn/đã được gỡ sẵn trên Module 1).
- **Kích hoạt khi:** Quản trị viên bấm Unblock trên Dashboard/API hoặc bộ đếm TTL của IP hết hạn (`Auto-Unblock`).

### 5.2. Yêu cầu thực thi tại tầng Proxy của Module 1
1. Khi IP nằm trong Blacklist (và còn hạn `duration_seconds`), tầng Proxy/ForwardAuth của Module 1 phải chặn ngay trước khi forward về origin:
   - Trả về **HTTP `403 Forbidden`**
   - Đính kèm header **`X-Blacklist-Status: BLOCKED`**
   - *(Khuyến nghị)* Trả thêm `X-Block-Reason` đã mã hóa ASCII an toàn (RFC 7230).
2. `m4_ids_engine` tự động bỏ qua chặn loopback (`127.0.0.1`), unspecified, link-local, multicast; các dải mạng riêng RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`) mặc định bị bảo vệ bởi `ALLOW_PRIVATE_BLOCKS=false` để tránh tự khóa hạ tầng nội bộ Docker.

---

## 6. Hợp đồng tích hợp Module 3 (Web Portal / SOC UI) ↔ Module 4 (`m4_ids_engine`)

Module 3 (và các dashboard tập trung) kết nối tới Module 4 qua địa chỉ DNS nội bộ trên mạng `proxy_system`:
- **Base URL nội bộ:** `http://m4_ids_engine:8400`
- **WebSocket nội bộ:** `ws://m4_ids_engine:8400/ws/alerts`
- **Port host cho quản trị/debug cục bộ:** `http://127.0.0.1:8400`

Danh sách toàn bộ endpoint thực tế trong [main.py](file:///D:/DAMMT/m4_ids/m4_ids_engine/detection_engine/main.py):

| Method / Protocol | Endpoint | Xác thực | Mục đích & Ghi chú |
| :--- | :--- | :--- | :--- |
| `GET` | `/health` | Không | Kiểm tra container & SQLite `ids_state.db` (`200 {"status": "healthy", ...}` hoặc `503`) |
| `POST` | `/api/v1/logs/ingest` | Nội bộ mạng | Logstash (hoặc service khác) đẩy 1 event log đã chuẩn hóa; trả `attack_detected` hoặc `clean` |
| `GET` | `/api/v1/stats` | Không | Thống kê `total_requests`, `total_attacks`, `active_blocked_ips`, `attacks_by_type`, `attacks_by_severity` |
| `GET` | `/api/v1/alerts?limit=50` | Không | Danh sách cảnh báo mới nhất đã lưu bền vững |
| `GET` | `/api/v1/blacklist` | Không | Danh sách các IP đang bị chặn & thời gian còn lại (`remaining_seconds`) |
| `POST` | `/api/v1/blacklist` | **Bắt buộc `X-API-Key`** | Chặn IP thủ công từ SOC UI/Module 3 (dùng `MODULE4_ADMIN_API_KEY`); body gồm `ip`, `reason`, `duration_seconds`, `attack_type`, `severity` |
| `DELETE` | `/api/v1/blacklist/{ip}` | **Bắt buộc `X-API-Key`** | Mở chặn IP thủ công từ SOC UI/Module 3; tự đồng bộ `DELETE` sang Module 1 |
| `GET` | `/api/v1/attack-map` | Không | Dữ liệu tọa độ GeoIP duy nhất theo IP để vẽ bản đồ tấn công |
| `WS` | `/ws/alerts` | Không | Đẩy `INIT_DATA` khi vừa kết nối; tự broadcast `NEW_ALERT` và `BLACKLIST_UPDATED` |
| `GET` | `/` | Không | Giao diện Cyber SOC Dashboard dựng sẵn của Module 4 |

> [!WARNING]
> **Xác thực hành động quản trị (`MODULE4_ADMIN_API_KEY`):**  
> Khi Module 3 gọi `POST /api/v1/blacklist` hoặc `DELETE /api/v1/blacklist/{ip}` sang `m4_ids_engine`, Module 3 bắt buộc phải truyền header `X-API-Key: <MODULE4_ADMIN_API_KEY>` (so khớp thời gian hằng `hmac.compare_digest`). Nếu `MODULE4_ADMIN_API_KEY` không khớp hoặc để trống ở phía server, `m4_ids_engine` trả về `401 Unauthorized` / `503`.

---

## 7. Quan hệ với Module 2 & Module 5

- **Module 2 (Script Execution Engine):** Không gọi trực tiếp `m4_ids_engine`. Nếu Module 2 chạy phía sau Proxy Module 1, lưu lượng đi qua Proxy sẽ được Module 1 ghi access log cho Module 4 phân tích như lưu lượng web thông thường.
- **Module 5 (Traffic Shaping / Rate Limiting):** Thực hiện giới hạn băng thông/quota ở tầng Proxy; khác với Module 4 (chỉ phân tích access log hậu kiểm & kích hoạt chặn IP theo ngưỡng hành vi Brute-Force/Rate Anomaly và ModSecurity CRS).
- **Yêu cầu chung đối với M2 & M5:** Tham gia mạng `proxy_system`, không dùng port trong dải `8400–8499`, không đặt tên container bắt đầu bằng `m4_`, và dùng chung `.env.global` cho cấu hình phi bí mật.

---

## 8. Nguyên tắc Bí mật (Secrets), Phân quyền Linux, Stateless & Vận hành

### 8.1. Tách biệt `.env.global` và `m4_ids/.env`

| File | Phạm vi & Git | Nội dung được phép | Tuyệt đối không đặt |
| :--- | :--- | :--- | :--- |
| [`.env.global`](file:///D:/DAMMT/.env.global) (root) | Dùng chung 5 module, có thể commit template | `COMPOSE_PROJECT_NAME=proxy_system`, `PROXY_NETWORK=proxy_system`, `TZ=Asia/Ho_Chi_Minh`, `APP_UID=1000`, `APP_GID=1000`, `M4_IDS_PORT=8400`, `DOCKER_LOG_MAX_SIZE=10m`, `DOCKER_LOG_MAX_FILE=3` | Mọi API Key, Password, Token |
| `m4_ids/.env` (copy từ [`.env.example`](file:///D:/DAMMT/m4_ids/.env.example)) | Riêng Module 4, **bị `.gitignore` chặn** | `MODULE1_API_KEY`, `MODULE4_ADMIN_API_KEY`, `MODULE1_API_URL`, `REQUIRE_MODULE1_API_KEY`, `ALLOW_PRIVATE_BLOCKS` | Không commit lên Git |

**Ma trận đồng bộ khóa giữa các nhóm:**
- `MODULE1_API_KEY` trong `m4_ids/.env` **phải trùng khớp** với khóa xác thực API Blacklist mà nhóm **Module 1** cấu hình.
- `MODULE4_ADMIN_API_KEY` trong `m4_ids/.env` **phải được chia sẻ an toàn** cho backend **Module 3** nếu Module 3 thực hiện nút Block/Unblock thủ công qua API của Module 4.
- Sinh khóa chuẩn 32-byte hex: `python -c "import secrets; print(secrets.token_hex(32))"`.

### 8.2. Phân quyền Non-Root & Stateless Persistence
- Cả `m4_ids_engine` và `m4_logstash` chạy dưới user không phải root: `user: "${APP_UID:-1000}:${APP_GID:-1000}"`.
- Trên máy Linux triển khai ghép chung, đảm bảo các thư mục host được bind mount (`./m4_ids/m4_ids_engine/data`, `./m4_ids/m4_ids_engine/logs`, `./m4_ids/m4_logstash/data`, `./m4_ids/m4_logstash/logs`, và thư mục log dùng chung nếu dùng Phương án B) thuộc sở hữu `1000:1000` (hoặc đồng bộ `APP_UID`/`APP_GID` trong `.env.global` với `id -u` / `id -g` của host):
  ```bash
  chown -R 1000:1000 m4_ids/m4_ids_engine/data m4_ids/m4_ids_engine/logs m4_ids/m4_logstash/data m4_ids/m4_logstash/logs
  ```
- **Bền vững trạng thái khi restart container (`TC-VOL-01`):**
  - Toàn bộ cảnh báo (`alerts_history`), thống kê (`stats_data`), IP đang bị chặn (`active_blocks`) và lịch sử chặn (`block_history`) được `IDSStateStore` ghi xuống SQLite `/app/data/ids_state.db` (tương ứng `./m4_ids/m4_ids_engine/data/ids_state.db`).
  - Tham số cấu hình ngưỡng IDS nằm tại [ids_config.json](file:///D:/DAMMT/m4_ids/m4_ids_engine/config/ids_config.json) và được mount chế độ chỉ đọc (`/app/config:ro`).

### 8.3. Tài nguyên, Healthcheck & Ghi chú kỹ thuật Logstash
- **Giới hạn tài nguyên (`deploy.resources.limits`):**
  - `m4_ids_engine`: `0.75 CPU / 512M RAM`
  - `m4_logstash`: `1.0 CPU / 1280M RAM` (`LS_JAVA_OPTS=-Xms256m -Xmx512m`)
- **Log rotation:** `driver: json-file`, `max-size: "10m"`, `max-file: "3"`.
- **Restart policy:** `unless-stopped`.
- **Healthcheck `m4_logstash`:** Kiểm tra qua cổng Netty HTTP input `curl -fsS http://127.0.0.1:8088/` thay vì Puma API `:9600`. Lý do kỹ thuật: trên các nhân Linux mới / WSL2 kernel 6.18+, `struct tcp_info` dài 280 bytes khiến JRuby Puma API `:9600` trong Logstash 8.15.0 lỗi `ArrayIndexOutOfBoundsException` khi nhận probe HTTP; trong khi cổng `:8088` chỉ bind sau khi toàn bộ pipeline + Ruby filter khởi động xong và trả `200 ok` với `GET` mà không phát sinh event vào IDS.

---

## 9. Quy trình ghép nối & Checklist nghiệm thu (Integration DoD)

Thực hiện tuần tự các bước sau khi nhận code từ các nhóm Module 1, 2, 3, 5:

1. **Chuẩn bị cấu hình & mạng:**
   - [ ] Tạo mạng chung: `docker network create --driver bridge proxy_system`
   - [ ] Kiểm tra `.env.global` thống nhất `APP_UID`, `APP_GID`, `TZ`, `M4_IDS_PORT=8400`
   - [ ] Tạo `m4_ids/.env` từ `m4_ids/.env.example`, điền đúng `MODULE1_API_URL` trỏ tới container thật của Module 1 và đồng bộ `MODULE1_API_KEY`, `MODULE4_ADMIN_API_KEY`
   - [ ] Đặt `ALLOW_PRIVATE_BLOCKS=false` cho môi trường thật (hoặc `true` nếu kiểm thử trong LAN/Docker private IP)
2. **Khởi động & kiểm tra Healthcheck:**
   - [ ] Khởi chạy toàn hệ thống (không kèm `m4_ids/docker-compose.dev.yml`)
   - [ ] `docker ps` hiển thị `m4_ids_engine` và `m4_logstash` đều ở trạng thái `(healthy)`
   - [ ] `curl -fsS http://127.0.0.1:8400/health` trả `{"status":"healthy","service":"m4_ids_engine","storage":"ok"}`
3. **Kiểm tra thông luồng dữ liệu (E2E Smoke Test):**
   - [ ] Gửi request hợp lệ qua Proxy Module 1 -> `GET http://127.0.0.1:8400/api/v1/stats` có `total_requests` tăng tương ứng (xác nhận M1 → `m4_logstash` → `m4_ids_engine` thông suốt)
   - [ ] Gửi payload SQLi/XSS với IP kiểm thử (`X-Forwarded-For` hợp lệ hoặc test public IP `198.51.100.10`) -> `GET /api/v1/alerts` ghi nhận cảnh báo mới và `GET /api/v1/blacklist` có mặt IP tấn công
   - [ ] Gửi request tiếp theo từ IP đó qua Proxy Module 1 -> Proxy chặn ngay lập tức bằng **HTTP `403`** kèm header `X-Blacklist-Status: BLOCKED`
   - [ ] Kiểm tra Module 3 Web UI đọc được dữ liệu từ `http://m4_ids_engine:8400/api/v1/alerts` và Unblock thủ công kèm `X-API-Key: <MODULE4_ADMIN_API_KEY>` thành công
4. **Kiểm tra bền vững trạng thái (Stateless Check):**
   - [ ] Chạy `docker compose --env-file .env.global --env-file m4_ids/.env -f m4_ids/docker-compose.yml restart m4_ids_engine`
   - [ ] Gọi lại `/api/v1/alerts`, `/api/v1/stats`, `/api/v1/blacklist` xác nhận dữ liệu trước khi restart vẫn được giữ nguyên 100%
