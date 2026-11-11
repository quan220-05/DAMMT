# ==============================================================================
# SCRIPT CỐ TÌNH CHẠY QUÁ HẠN ĐỂ KIỂM THỬ SANDBOX TIMEOUT (> 2.0s)
# ==============================================================================
import time

# Script chạy quá 2 giây để kích hoạt bộ bảo vệ Sandbox
time.sleep(4.0)

modified_body = "This should never be reached due to 2.0s timeout!"
