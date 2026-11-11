# ĐỒ ÁN MẠNG MÁY TÍNH - HỆ THỐNG PROXY ĐA TẦNG VÀ IDS (DAMMT)

## Tổng quan dự án
Dự án bao gồm 5 Module tích hợp:
- **Module 1:** Core Proxy & Dynamic Router Engine (Traefik v3.2 + Blacklist Middleware Plugin)
- **Module 2:** Script Execution Engine & Engine Sandbox
- **Module 3:** Central Config Server, Web UI & Centralized IAM
- **Module 4:** Log-Based Intrusion Detection System (IDS) & Active Response *(Đã hiện thực hoàn chỉnh)*
- **Module 5:** Traffic Shaping, Rate Limiting & Quota Management

---

## Module 4: Log-Based Intrusion Detection System (IDS)
Chi tiết tài liệu và mã nguồn Module 4 nằm tại thư mục [module4_ids/](module4_ids/README.md) và [docs/ARCHITECTURE_SPEC.md](docs/ARCHITECTURE_SPEC.md).

### Lệnh chạy kiểm thử tự động toàn diện:
```powershell
python module4_ids/tests/run_all_tests.py
```
