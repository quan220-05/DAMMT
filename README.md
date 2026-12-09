# ĐỒ ÁN MẠNG MÁY TÍNH — MODULE 4: LOG-BASED IDS & ACTIVE RESPONSE (`m4_ids`)

Repository này chứa mã nguồn, bộ kiểm thử tự động và cấu hình triển khai độc lập của **Module 4 (`m4_ids`)** cùng mock server phục vụ kiểm thử E2E (`module1_mock`), được đóng gói tuân thủ chuẩn kiến trúc tích hợp đa module `web_proxy_requirement.pdf`.

---

## Cấu trúc Repository

```text
DAMMT/
├── .env.global                         # Biến môi trường dùng chung toàn hệ thống (phi-bí-mật)
├── .env.global.example                 # Mẫu biến môi trường dùng chung
├── README.md
├── docs/
│   ├── ARCHITECTURE_SPEC.md            # Đặc tả kiến trúc kỹ thuật nội bộ Module 4
│   └── MODULE4_INTEGRATION_GUIDE.md    # Nguyên tắc & hợp đồng ghép nối với Module 1, 2, 3, 5
├── m4_ids/                             # Module 4 tự chứa (Deployment, Engine, Logstash, Tests)
│   ├── docker-compose.yml              # Compose chuẩn của Module 4 (m4_ids_engine, m4_logstash)
│   ├── docker-compose.dev.yml          # Overlay dev chạy E2E với Traefik & module1_mock
│   ├── .env.example                    # Mẫu biến môi trường riêng & secrets (copy -> m4_ids/.env)
│   └── ...
└── module1_mock/                       # Mock Module 1 Blacklist & ForwardAuth phục vụ kiểm thử E2E
```

---

## Tài liệu quan trọng

- **Tài liệu Module 4 & Hướng dẫn chạy:** [m4_ids/README.md](m4_ids/README.md)
- **Nguyên tắc ghép nối với Module 1, 2, 3, 5:** [docs/MODULE4_INTEGRATION_GUIDE.md](docs/MODULE4_INTEGRATION_GUIDE.md)
- **Đặc tả kiến trúc kỹ thuật:** [docs/ARCHITECTURE_SPEC.md](docs/ARCHITECTURE_SPEC.md)

---

## Chạy nhanh kiểm thử & Docker

### 1. Chạy toàn bộ Unit Test & API Integration Test
```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r m4_ids/m4_ids_engine/requirements-dev.txt
.venv\Scripts\python.exe -m unittest discover -s m4_ids/tests -p "test_*.py" -v
.venv\Scripts\python.exe m4_ids/tests/run_all_tests.py
```

### 2. Khởi chạy Module 4 độc lập trên mạng `proxy_system`
```powershell
Copy-Item m4_ids/.env.example m4_ids/.env
docker network create --driver bridge proxy_system
docker compose --env-file .env.global --env-file m4_ids/.env -f m4_ids/docker-compose.yml up -d --build
```

### 3. Khởi chạy kiểm thử E2E với Traefik & Module 1 Mock (`docker-compose.dev.yml`)
```powershell
docker compose --env-file .env.global --env-file m4_ids/.env -f m4_ids/docker-compose.yml -f m4_ids/docker-compose.dev.yml up -d --build
```
Truy cập Cyber SOC Dashboard tại **http://127.0.0.1:8400**.
