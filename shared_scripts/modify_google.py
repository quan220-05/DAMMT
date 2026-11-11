# ==============================================================================
# SCRIPT CHỈNH SỬA NỘI DUNG CHO SITE GOOGLE (modify_google.py)
# ==============================================================================

# 1. Viết lại các liên kết CDN ngoài qua Proxy Asset
body_str = response.get("body", "")
body_rewritten = rewrite_cdn_links(body_str, proxy_base_url="")

# 2. Chèn thanh thông báo (Banner) vào đầu trang
banner_html = """
<div id="proxy-banner" style="background: linear-gradient(90deg, #1e3a8a, #06b6d4); color: white; padding: 10px 16px; font-family: sans-serif; font-size: 14px; font-weight: bold; text-align: center; border-bottom: 2px solid #38bdf8;">
    🛡️ DAMMT MULTI-SITE PROXY: Traffic routed securely via Traefik & Module 2 Sandbox!
</div>
"""
body_final = inject_js_css(body_rewritten, banner_html, position="body")

# 3. Cập nhật kết quả trả về
modified_body = body_final
modified_headers = dict(response.get("headers", {}))
modified_headers["X-Proxied-By"] = "DAMMT-MultiSite-Proxy"
modified_headers["X-Script-Applied"] = "modify_google.py"
modified_status_code = 200
