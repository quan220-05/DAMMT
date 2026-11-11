# ==============================================================================
# SCRIPT CHỈNH SỬA NỘI DUNG CHO SITE GITHUB (modify_github.py)
# ==============================================================================

body_str = response.get("body", "")

# Chèn CSS/JS monitoring watermark
watermark_html = """
<div id="github-proxy-watermark" style="position: fixed; bottom: 10px; right: 10px; background: rgba(0,0,0,0.8); color: #10b981; padding: 6px 12px; font-size: 12px; border-radius: 4px; z-index: 999999; font-family: monospace;">
    [Proxy Verified Session: IAM RBAC Active]
</div>
"""
modified_body = inject_js_css(body_str, watermark_html, position="body")
modified_headers = dict(response.get("headers", {}))
modified_headers["X-Github-Proxied"] = "true"
modified_headers["X-Script-Applied"] = "modify_github.py"
modified_status_code = 200
