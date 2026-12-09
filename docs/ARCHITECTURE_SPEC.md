# TÀI LIỆU ĐẶC TẢ KIẾN TRÚC & KỸ THUẬT MODULE 4: IDS & ACTIVE RESPONSE
## HỆ THỐNG PHÁT HIỆN XÂM NHẬP DỰA TRÊN LOG VÀ TỰ ĐỘNG PHẢN ỨNG (INTRUSION DETECTION SYSTEM)

---

## 1. MỤC TIÊU ĐẦU RA CỦA HỆ THỐNG (SYSTEM GOAL & SCOPE)

Module 4 là hệ thống bảo mật trung tâm trong giải pháp Proxy đa tầng, có nhiệm vụ:
1. **Phân tích toàn diện và liên tục:** Xử lý toàn bộ dữ liệu Access Log và lưu lượng HTTP/HTTPS đi qua Traefik Proxy theo thời gian thực (real-time stream).
2. **Nhận diện tấn công mạng chính xác:**
   - **SQL Injection (SQLi):** Các chuỗi khai thác SQL (UNION SELECT, OR 1=1, boolean/time-based blind, comment syntax `--`, `/* */`, stacking queries) trong URL path, Query Parameters, Headers, Request Body.
   - **Cross-Site Scripting (XSS):** Mã JavaScript độc hại (`<script>`, event handlers như `onload`, `onerror`, URI schemas `javascript:`, payload injection trong SVG, iframe, v.v.).
   - **Path Traversal / Local File Inclusion (LFI):** Các nỗ lực truy cập file hệ thống trái phép (`../`, `..\`, `%2e%2e%2f`, `/etc/passwd`, `/windows/win.ini`, v.v.).
   - **Brute Force & Credential Stuffing:** Dò quét mật khẩu thông qua việc gửi liên tục các request thất bại (401 Unauthorized, 403 Forbidden) nhắm vào các endpoint xác thực (`/login`, `/auth`, `/admin`).
   - **Rate Anomaly / Directory Fuzzing:** Hành vi bất thường khi một IP gửi số lượng lớn request lỗi (400, 404, 500) trong khoảng thời gian rất ngắn nhằm quét tìm lỗ hổng hoặc tài nguyên ẩn.
3. **Phản ứng chủ động (Active Response - Fail2ban style):**
   - Khi phát hiện mối đe dọa đạt ngưỡng nguy hiểm, hệ thống tự động phát lệnh gọi API đến **Module 1 (Core Proxy)** để đưa IP vi phạm vào danh sách đen (**Blacklist IP**).
   - Tầng Proxy của Module 1 ngay lập tức chặn đứng (HTTP 403 Forbidden) toàn bộ các request tiếp theo từ IP này tại biên mạng (Edge Layer), bảo vệ các dịch vụ backend.
4. **Trực quan hóa và Giám sát tập trung (Security Dashboard):**
   - Cung cấp giao diện Web SOC (Security Operations Center) thời gian thực hiển thị luồng cảnh báo, phân loại loại hình tấn công, bản đồ tọa độ IP tấn công, và bảng điều khiển quản lý Blacklist IP.

---

## 2. SƠ ĐỒ LUỒNG DỮ LIỆU TỔNG THỂ (DATA FLOW ARCHITECTURE)

Hệ thống được thiết kế theo mô hình 3 khối chức năng nối tiếp nhau (Pipelines):

```
+---------------------------------------------------------------------------------------------------+
|                                  LUỒNG TRUY CẬP (CLIENT TRAFFIC)                                 |
+---------------------------------------------------------------------------------------------------+
                                         │
                                         ▼
+---------------------------------------------------------------------------------------------------+
|  MODULE 1: CORE PROXY & DYNAMIC ROUTER (Traefik v3.2 + Blacklist Middleware Plugin)               |
|  - Kiểm tra IP trong In-Memory Blacklist:                                                         |
|    * Nếu IP bị Block  ===> [Trả về HTTP 403 Forbidden ngay lập tức]                               |
|    * Nếu IP hợp lệ    ===> [Cho phép forward tới Backend Service / Module 2 Sandbox]             |
|  - Ghi nhận chi tiết toàn bộ Request/Response thành Access Log định dạng JSON chuẩn hóa           |
+---------------------------------------------------------------------------------------------------+
                                         │
                                         │ (Real-time File Stream / FIFO / Volume)
                                         ▼
=====================================================================================================
KHỐI 1: LOG PIPELINE & PARSER (Logstash Real-time Pipeline)
=====================================================================================================
  [1. Log Ingestion]  : Logstash File Input liên tục tailing access log JSON từ Traefik Proxy.
  [2. Parser & Filter]:
      * JSON filter parse các trường chuẩn của Traefik v3.2.
      * URL Decode (giải mã %20, %27, %3C, %3E...) để bóc tách payload bị mã hóa.
      * Query Parameters extractor: Tách từng cặp key-value từ request_path / query string.
      * Header normalizer: Trích xuất User-Agent, Referer, X-Forwarded-For, Content-Type.
      * Định dạng chuẩn hóa: Đóng gói thành thông điệp chuẩn (Normalized Event Schema).
  [3. Output Forward] : Chuyển luồng log đã chuẩn hóa sang Detection Engine qua HTTP POST / TCP.
                                         │
                                         ▼
=====================================================================================================
KHỐI 2: DETECTION ENGINE & PATTERN MATCHER (Python Microservice)
=====================================================================================================
  [1. Pattern Matcher (RegEx Core)]:
      * Bộ luật ModSecurity CRS Rules (OWASP Top 10 Core Rule Set).
      * Quét đa chiều trên: Path, Query Params, Headers (User-Agent, Referer), Body Payload.
      * Phân loại chữ ký: SQL Injection (SQLi), Cross-Site Scripting (XSS), Path Traversal (LFI).
  [2. Statistical & Anomaly Detection]:
      * Bộ đếm trượt theo thời gian (Sliding Window In-Memory State Store).
      * Brute-Force Tracker: Đếm số lượng request 401/403 trên các login endpoint theo IP.
      * Rate Anomaly Tracker: Đếm tần suất request lỗi 4xx/5xx (404 directory scanning, fuzzing).
  [3. Threat Scorer & Decision Engine]:
      * Tính toán điểm nguy cơ (Severity: LOW, MEDIUM, HIGH, CRITICAL).
      * Nếu vượt ngưỡng vi phạm (vi phạm quy tắc hoặc vượt ngưỡng tần suất) => Kích hoạt Active Response.
                                         │
                                         ▼
=====================================================================================================
KHỐI 3: ACTIVE RESPONSE & DASHBOARD (Automation & SOC UI)
=====================================================================================================
  [1. Auto-Block Module (Fail2ban style)]:
      * Gọi REST API sang Module 1: POST /api/v1/blacklist
      * Cung cấp thông tin: IP, Thời gian chặn (TTL), Lý do, Bằng chứng (Payload), Mức độ nghiêm trọng.
      * Quản lý vòng đời Blacklist: Tự động đếm lùi thời gian mở chặn (Auto-Unblock sau khi hết hạn).
  [2. Security Dashboard & Real-time Alerting]:
      * WebSocket Server phát luồng sự kiện (Alert Stream) trực tiếp lên trình duyệt.
      * World Attack Map: Vẽ vị trí các IP tấn công trên bản đồ toàn cầu (dựa trên GeoIP).
      * Threat Analytics Charts: Biểu đồ tròn/cột phân loại tỷ lệ SQLi, XSS, Path Traversal, Brute Force.
      * Blacklist Management Console: Bảng quản lý IP bị chặn kèm chức năng tìm kiếm và mở chặn (Unblock).
=====================================================================================================
```

---

## 3. ĐẶC TẢ ĐỊNH DẠNG JSON CHO ACCESS LOG (TRAEFIK V3.2)

Để phục vụ tốt nhất việc bóc tách thông tin tấn công, Traefik v3.2 được cấu hình xuất Access Log định dạng JSON bao gồm đầy đủ các trường bắt buộc sau:

| Tên trường (Field Name) | Kiểu dữ liệu | Ý nghĩa & Mục đích sử dụng trong IDS |
|---|---|---|
| `ClientHost` | String | Địa chỉ IP của Client thực hiện request (Key để theo dõi và Block). |
| `ClientPort` | String | Cổng kết nối của Client. |
| `ClientUsername` | String | Tên người dùng nếu có xác thực HTTP Basic Auth. |
| `DownstreamStatus` | Integer | HTTP Status Code trả về cho Client (200, 400, 401, 403, 404, 500...). Dùng cho Brute Force & Rate Anomaly. |
| `Duration` | Integer | Thời gian xử lý request (nanoseconds). Phát hiện Time-based Blind SQLi. |
| `OriginStatus` | Integer | HTTP Status Code phản hồi từ Backend service. |
| `OriginContentSize` | Integer | Kích thước dữ liệu phản hồi từ Backend. |
| `RequestAddr` | String | Địa chỉ đích của request. |
| `RequestHost` | String | Host header (domain) mà client truy vấn. |
| `RequestMethod` | String | HTTP Method (GET, POST, PUT, DELETE, OPTIONS, HEAD). |
| `RequestPath` | String | Toàn bộ đường dẫn URL kèm Query String (chứa payload tấn công tiềm ẩn). |
| `RequestProtocol` | String | Phiên bản giao thức (HTTP/1.1, HTTP/2, HTTP/3). |
| `RequestPort` | String | Cổng dịch vụ Traefik tiếp nhận. |
| `RequestCount` | Integer | Số thứ tự request tăng dần. |
| `StartLocal` / `StartUTC` | String | Thời điểm tiếp nhận request dạng chuẩn ISO 8601 (`YYYY-MM-DDTHH:mm:ss.sssZ`). |
| `request_User-Agent` | String | Header User-Agent của Client (dò quét SQLi/XSS trong header hoặc nhận diện Scanner tools như Sqlmap, Nikto, Nmap). |
| `request_Referer` | String | Header Referer (phát hiện XSS/CSRF payload chèn trong Referer). |
| `request_X-Forwarded-For`| String | IP gốc khi request đi qua proxy/CDN trung gian. |
| `request_Content-Type` | String | Định dạng payload của body (application/json, application/x-www-form-urlencoded). |

### Ví dụ mẫu 1 dòng Access Log JSON do Traefik xuất ra:
```json
{
  "ClientHost": "198.51.100.23",
  "ClientPort": "54234",
  "ClientUsername": "-",
  "DownstreamStatus": 401,
  "Duration": 1542100,
  "OriginContentSize": 85,
  "OriginStatus": 401,
  "RequestAddr": "198.51.100.23:54234",
  "RequestContentSize": 0,
  "RequestCount": 142,
  "RequestHost": "app.internal.proxy",
  "RequestMethod": "POST",
  "RequestPath": "/api/v1/auth/login?redirect=admin&token=invalid",
  "RequestPort": "80",
  "RequestProtocol": "HTTP/1.1",
  "RequestScheme": "http",
  "RetryAttempts": 0,
  "RouterName": "web-router@docker",
  "ServiceAddr": "backend:8080",
  "ServiceName": "backend-service@docker",
  "ServiceURL": "http://backend:8080",
  "StartLocal": "2026-10-14T05:30:15.123456+07:00",
  "StartUTC": "2026-10-13T22:30:15.123456Z",
  "entryPointName": "web",
  "request_Content-Type": "application/x-www-form-urlencoded",
  "request_Referer": "http://app.internal.proxy/login.html",
  "request_User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
  "request_X-Forwarded-For": "198.51.100.23"
}
```

---

## 4. THIẾT KẾ ĐẶC TẢ API CHẶN IP (AUTO-BLOCK API CONTRACT)

Khi Detection Engine phát hiện mối nguy hại, Module 4 gửi bản tin cập nhật danh sách đen tới **Module 1 (Core Proxy)** thông qua chuẩn RESTful API có xác thực.

### 4.1. Endpoint 1: Cập nhật / Thêm IP vào danh sách đen (Blacklist IP)
- **Phương thức:** `POST`
- **Đường dẫn:** `/api/v1/blacklist`
- **Headers:**
  - `Content-Type: application/json`
  - `X-API-Key: <MODULE1_API_KEY>`
- **Cấu trúc gói tin Request Payload:**
```json
{
  "ip": "203.0.113.88",
  "action": "block",
  "attack_type": "SQL_INJECTION",
  "severity": "CRITICAL",
  "rule_id": "CRS-942100",
  "reason": "Detected SQL Injection payload in query parameters: ' UNION SELECT 1,table_name FROM information_schema.tables--",
  "evidence": {
    "target_field": "RequestPath",
    "matched_pattern": "(union(.*?)select)",
    "raw_value": "/products?category=books'%20UNION%20SELECT%201,table_name%20FROM%20information_schema.tables--",
    "http_method": "GET",
    "user_agent": "sqlmap/1.8.2#stable"
  },
  "duration_seconds": 3600,
  "timestamp": "2026-10-14T05:31:00Z"
}
```

- **Mô tả các trường trong gói tin:**
  - `ip` (string, bắt buộc): Địa chỉ IP bị chặn.
  - `action` (string, bắt buộc): Hành động (`block`).
  - `attack_type` (string, bắt buộc): Phân loại tấn công (`SQL_INJECTION`, `XSS`, `PATH_TRAVERSAL`, `BRUTE_FORCE`, `RATE_ANOMALY`).
  - `severity` (string): Mức độ (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`).
  - `rule_id` (string): Mã định danh quy tắc CRS / Anomaly Trigger.
  - `reason` (string): Mô tả tóm tắt nguyên nhân chặn.
  - `evidence` (object): Bằng chứng kỹ thuật chi tiết (field, pattern, raw value).
  - `duration_seconds` (integer): Thời gian bị khóa (TTL) tính bằng giây. Ví dụ: `3600` (1 giờ). Nếu = `0` là khóa vĩnh viễn (Permanent block).
  - `timestamp` (string): Thời gian phát hiện (ISO 8601).

- **Cấu trúc phản hồi từ Module 1 (Response Payload):**
  - **Mã HTTP:** `200 OK` (hoặc `201 Created`)
```json
{
  "status": "success",
  "code": 200,
  "message": "IP 203.0.113.88 successfully added to proxy blacklist",
  "data": {
    "ip": "203.0.113.88",
    "blocked_at": "2026-10-14T05:31:00Z",
    "expires_at": "2026-10-14T06:31:00Z",
    "active_blacklist_count": 4
  }
}
```

### 4.2. Endpoint 2: Lấy danh sách các IP đang bị chặn
- **Phương thức:** `GET`
- **Đường dẫn:** `/api/v1/blacklist`
- **Headers:** `X-API-Key: <MODULE1_API_KEY>`
- **Phản hồi:**
```json
{
  "status": "success",
  "count": 2,
  "blacklist": [
    {
      "ip": "203.0.113.88",
      "attack_type": "SQL_INJECTION",
      "severity": "CRITICAL",
      "reason": "SQL Injection payload in query parameters",
      "blocked_at": "2026-10-14T05:31:00Z",
      "expires_at": "2026-10-14T06:31:00Z",
      "remaining_seconds": 3540
    }
  ]
}
```

### 4.3. Endpoint 3: Xóa / Mở chặn IP (Unblock IP)
- **Phương thức:** `DELETE`
- **Đường dẫn:** `/api/v1/blacklist/{ip}`
- **Headers:** `X-API-Key: <MODULE1_API_KEY>`
- **Phản hồi:**
```json
{
  "status": "success",
  "message": "IP 203.0.113.88 has been removed from blacklist"
}
```
