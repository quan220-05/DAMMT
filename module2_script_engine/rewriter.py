"""
Module 2: HTML/Asset Rewriter Engine.
Thư viện tiêu chuẩn hỗ trợ chỉnh sửa nội dung HTML/CSS/JS:
- rewrite_cdn_links: Tìm các liên kết CDN ngoài và viết lại thành đường dẫn qua Proxy
- inject_js_css: Chèn thêm script hoặc css vào thẻ <head> hoặc <body>
"""

import re
import urllib.parse
from typing import Union

def rewrite_cdn_links(html_body: Union[str, bytes], proxy_base_url: str = "") -> str:
    """
    Tìm các liên kết CDN/Asset từ domain ngoài (http:// hoặc https://) trong các thuộc tính
    src="...", href="...", url(...) và sửa thành link qua Proxy /__proxy_asset?url=...
    """
    if isinstance(html_body, bytes):
        html_str = html_body.decode("utf-8", errors="replace")
    else:
        html_str = str(html_body)

    asset_prefix = f"{proxy_base_url.rstrip('/')}/__proxy_asset?url=" if proxy_base_url else "/__proxy_asset?url="

    # Regex thay thế src="https://cdn..." hoặc src='https://cdn...'
    def _replace_src(match):
        attr = match.group(1) # src hoặc href
        quote = match.group(2)
        url = match.group(3)
        if url.startswith("http://") or url.startswith("https://"):
            # Bỏ qua nếu đã qua proxy asset
            if "/__proxy_asset" in url:
                return match.group(0)
            encoded = urllib.parse.quote(url, safe="")
            return f'{attr}={quote}{asset_prefix}{encoded}{quote}'
        return match.group(0)

    pattern = re.compile(r'\b(src|href)\s*=\s*(["\'])(https?://[^"\']+)\2', re.IGNORECASE)
    rewritten = pattern.sub(_replace_src, html_str)

    # Regex thay thế url("https://cdn..."), url('https://cdn...'), url(https://cdn...) trong CSS
    def _replace_css_url(match):
        quote = match.group(1) or ""
        url = match.group(2).strip()
        if url.startswith("http://") or url.startswith("https://"):
            if "/__proxy_asset" in url:
                return match.group(0)
            encoded = urllib.parse.quote(url, safe="")
            return f"url({quote}{asset_prefix}{encoded}{quote})"
        return match.group(0)

    css_url_pattern = re.compile(r'url\(\s*(["\']?)(https?://[^"\')]+)\1\s*\)', re.IGNORECASE)
    rewritten = css_url_pattern.sub(_replace_css_url, rewritten)
    return rewritten

def inject_js_css(html_body: Union[str, bytes], custom_code: str, position: str = "head") -> str:
    """
    Chèn thêm mã JavaScript hoặc CSS vào trong thẻ <head> hoặc <body>
    """
    if isinstance(html_body, bytes):
        html_str = html_body.decode("utf-8", errors="replace")
    else:
        html_str = str(html_body)

    pos = position.lower().strip()
    if pos == "head":
        # Chèn trước thẻ đóng </head>
        if "</head>" in html_str:
            return html_str.replace("</head>", f"\n{custom_code}\n</head>", 1)
        elif "<head>" in html_str:
            return html_str.replace("<head>", f"<head>\n{custom_code}\n", 1)
    elif pos == "body":
        # Chèn trước thẻ đóng </body>
        if "</body>" in html_str:
            return html_str.replace("</body>", f"\n{custom_code}\n</body>", 1)
        elif "<body>" in html_str:
            return html_str.replace("<body>", f"<body>\n{custom_code}\n", 1)

    # Fallback chèn ở cuối nếu không tìm thấy tag
    return html_str + f"\n{custom_code}"
