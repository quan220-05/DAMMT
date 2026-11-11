# TÀI LIỆU THIẾT KẾ KIẾN TRÚC TOÀN HỆ THỐNG VÀ MA TRẬN GIAO TIẾP 5 MODULE
## DỰ ÁN HỆ THỐNG PROXY ĐA TẦNG, SANDBOX THỰC THI SCRIPT, IAM VÀ PHÒNG THỦ MẠNG (DAMMT)

---

## 1. TỔNG QUAN VÀ SƠ ĐỒ LUỒNG ĐI CỦA MỘT REQUEST (REQUEST FLOW ARCHITECTURE)

Hệ thống tích hợp 5 Module chức năng vận hành trên nền tảng **Traefik v3.2** và kiến trúc Microservices phân tán:

```mermaid
sequenceDiagram
    autonumber
    actor Client as Client / User Browser
    participant Traefik as Traefik v3.2 (Port 8088/8080)
    participant M1 as Module 1: Core Proxy & Router (Port 8001)
    participant M4 as Module 4: IDS & Blacklist (Port 8085)
    participant M5 as Module 5: Rate Limiter & Quotas (Port 8005)
    participant M3 as Module 3: Central IAM & Config (Port 8003)
    participant Backend as Target Backend (Google, Github, Web)
    participant M2 as Module 2: Script Engine Sandbox (Port 8002)

    Client->>Traefik: 1. HTTP Request (Path: /google, Host, Query, Headers)
    Traefik->>M1: 2. Proxy chuyển tiếp Request vào Core Router Engine

    Note over M1,M4: Kiểm tra phòng thủ tầng 1 (IDS Blacklist)
    M1->>M1: Kiểm tra Blacklist IP (Đồng bộ từ Module 4)
    alt IP nằm trong Blacklist
        M1-->>Client: Trả về HTTP 403 Forbidden (Blocked by IDS)
    end

    Note over M1,M5: Kiểm tra lưu lượng tầng 2 (Rate Limit & Quota)
    M1->>M5: Gọi check_rate_limit(IP, Endpoint, User-ID)
    alt Vượt quá Rate Limit (Token/Leaky Bucket) hoặc Hết Quota
        M5-->>M1: Từ chối (HTTP 429 Too Many Requests, Retry-After: X)
        M1-->>Client: Trả về HTTP 429 Too Many Requests + Header Retry-After
    end

    Note over M1,M3: Kiểm tra định danh & quyền truy cập (IAM & RBAC)
    M1->>M3: Gọi verify_auth_and_inject(Path, JWT Token, Site_ID)
    alt Chưa đăng nhập & Site yêu cầu bảo mật
        M3-->>M1: Redirect về /login
        M1-->>Client: HTTP 302 Redirect tới Trang đăng nhập của Module 3
    else Hợp lệ: Chèn thông tin đăng nhập đích (Credential Injection)
        M3-->>M1: Trả về User-ID, Role và Injected Target Credentials
    end

    Note over M1,Backend: Chuyển tiếp tới Target Server
    M1->>Backend: Forward Request (Kèm Injected Credentials)
    Backend-->>M1: Response gốc (Status, Headers, HTML/Body)

    Note over M1,M2: Chỉnh sửa nội dung qua Contract A
    M1->>M2: Gửi Contract A Request Payload (site_id, script_name, request, response)
    Note over M2: Chạy Sandbox (Timeout 2s), rewrite_cdn_links, inject_js_css
    M2-->>M1: Trả về Contract A Response Payload (status, modified_response)

    Note over M1,M3: Gửi sự kiện Live Traffic Inspector
    M1--)M3: Stream WebSocket (Original Headers/Body vs Modified Headers/Body)

    Note over M1,M5: Cập nhật dung lượng Quota sử dụng
    M1--)M5: Record Bandwidth (bytes downloaded/uploaded)

    M1-->>Traefik: 3. Modified Response
    Traefik-->>Client: 4. Phản hồi cuối cùng cho Client
    Traefik--)M4: 5. Ghi Access Log JSON -> Logstash -> Module 4 IDS Engine
```

---

## 2. ĐẶC TẢ CÁC CHUẨN GIAO TIẾP VÀ HỢP ĐỒNG (API CONTRACTS)

### 2.1. Chuẩn Contract A (Module 1 <---> Module 2)
- **Giao thức:** HTTP REST / JSON (hoặc gRPC song song).
- **Endpoint:** `POST http://module2_script_engine:8002/api/v1/contract-a`
- **Request Payload (Module 1 gửi sang Module 2):**
```json
{
  "site_id": "site_google",
  "script_name": "modify_google.py",
  "request": {
    "url": "https://www.google.com/search?q=traefik",
    "method": "GET",
    "headers": {
      "User-Agent": "Mozilla/5.0...",
      "Accept": "text/html"
    }
  },
  "response": {
    "status_code": 200,
    "headers": {
      "Content-Type": "text/html; charset=UTF-8"
    },
    "body_base64": "PGh0bWw+R29vZ2xlPC9odG1sPg=="
  }
}
```
- **Response Payload (Module 2 trả về cho Module 1):**
```json
{
  "status": "success",
  "execution_time_ms": 42.5,
  "modified_response": {
    "status_code": 200,
    "headers": {
      "Content-Type": "text/html; charset=UTF-8",
      "X-Proxied-By": "My-MultiSite-Proxy",
      "X-Modified-By-Script": "modify_google.py"
    },
    "body_base64": "PGh0bWw+TXkgUHJveHkgU2l0ZTwvaHRtbD4="
  }
}
```
- **Ràng buộc an toàn Sandbox:** Thời gian timeout tối đa của kịch bản là **2.0 giây**. Nếu kịch bản chạy quá 2s, Module 2 tự động ngắt và trả về `status: "timeout"`, kèm response gốc để tránh làm treo Proxy.

---

### 2.2. Chuẩn Contract B & Config Polling API (Module 3 <---> Module 1 & Module 2)
1. **Config Polling API (Module 1 gọi Module 3):**
   - **Tần suất:** Gọi định kỳ mỗi 5 giây (hoặc qua WebSocket real-time subscription).
   - **Endpoint:** `GET http://module3_central_iam:8003/api/v1/config/sites`
   - **Dữ liệu trả về:** Danh sách Sites, Path Prefix, Target Backend URL, Script Name, Auth Requirement, và Credential Injection Config. Module 1 nạp thẳng vào RAM (In-Memory Cache) mà không cần reload hệ thống.
2. **Contract B API (Module 2 gọi Module 3):**
   - **Endpoint:** `GET http://module3_central_iam:8003/api/v1/contracts/scripts/{script_name}?version={version}`
   - **Mục đích:** Module 2 nạp nội dung script động (.py, .php, .js) từ kho lưu trữ trung tâm của Module 3 có kiểm soát phiên bản (Versioning).

---

### 2.3. Chuẩn Blacklist API (Module 4 <---> Module 1)
- **Endpoint:** `POST http://module1_core_proxy:8001/api/v1/blacklist`
- **Headers:** `X-API-Key: m4-secret-token-key`
- **Mục đích:** Module 4 gọi sang Module 1 khi phát hiện các cuộc tấn công SQLi, XSS, Path Traversal hoặc Brute-Force để đưa IP vào danh sách đen ngay tại tầng Proxy.

---

### 2.4. Chuẩn Rate Limiting & Quota API (Module 5 <---> Module 1 & Module 3)
- **Endpoint kiểm tra Rate Limit:** `POST http://module5_traffic_shaping:8005/api/v1/rate-limit/check`
- **Request:** `{"ip": "...", "user_id": "...", "endpoint": "/api/search"}`
- **Response cho phép:** `{"status": "allowed"}`
- **Response từ chối:**
  - HTTP `429 Too Many Requests`
  - Headers: `Retry-After: 15`, `X-RateLimit-Limit: 10`, `X-RateLimit-Remaining: 0`
  - Body: `{"error": "Too Many Requests", "reason": "RATE_LIMIT_EXCEEDED", "retry_after": 15}`
- **Endpoint ghi nhận băng thông (Quota):** `POST http://module5_traffic_shaping:8005/api/v1/quota/record`
- **Request:** `{"user_id": "...", "bytes_downloaded": 1048576, "bytes_uploaded": 4096}`

---

## 3. MA TRẬN LIÊN HỆ VÀ PHỐI HỢP GIỮA CÁC MODULE (INTER-MODULE MATRIX)

| Module Nguồn | Module Đích | Giao thức / Endpoint | Dữ liệu trao đổi & Mục đích phối hợp |
|---|---|---|---|
| **Module 1** | **Module 2** | HTTP / Contract A `POST /api/v1/contract-a` | Truyền Request/Response payload, nhận lại Response đã chỉnh sửa nội dung trong giới hạn Timeout 2s. |
| **Module 1** | **Module 3** | REST `GET /api/v1/config/sites` (mỗi 5s) | Polling đồng bộ cấu hình Multi-site, Routes, Scripts, và Credentials vào bộ nhớ RAM. |
| **Module 1** | **Module 3** | REST `POST /api/v1/auth/verify` & WebSocket | Xác thực JWT/Session, lấy Credential Injection, và stream dữ liệu sang màn hình Live Traffic Inspector. |
| **Module 1** | **Module 4** | Access Log Stream + Blacklist Check | Ghi log JSON cho Module 4 phân tích; chặn đứng IP vi phạm bằng HTTP 403. |
| **Module 1** | **Module 5** | REST `POST /api/v1/rate-limit/check` | Kiểm tra thuật toán Token/Leaky Bucket và Quota theo IP hoặc User-ID, trả về HTTP 429 nếu vi phạm. |
| **Module 2** | **Module 3** | REST / Contract B `GET /api/v1/contracts/scripts/*` | Tải script động theo phiên bản để đưa vào Sandbox thực thi. |
| **Module 3** | **Module 4** | REST Auth Event Notifications | Cung cấp thông tin đường dẫn đăng nhập và mã lỗi xác thực để Module 4 nhận biết hành vi Brute-force. |
| **Module 3** | **Module 5** | Header Token Claims / User-ID | Chuyển User-ID và cấp độ tài khoản (Free/VIP) sau Auth để Module 5 áp dụng Quota dung lượng tương ứng. |
| **Module 4** | **Module 1** | REST `POST /api/v1/blacklist` | Ra lệnh chặn tự động IP vi phạm (Fail2ban style) kèm thời gian khóa TTL. |
| **Module 5** | **Module 1** | Middleware Rate Limit Response | Trả về chỉ thị chặn HTTP 429 kèm Header Retry-After khi người dùng vượt quá ngưỡng tần suất hoặc hết Quota. |
