"""
ModSecurity CRS-inspired RegEx Rules for Cross-Site Scripting (XSS) Detection.
Mã quy tắc tương thích OWASP ModSecurity Core Rule Set (CRS 941xxx).
"""

import re
from typing import List, Dict, Any

XSS_RULES: List[Dict[str, Any]] = [
    {
        "id": "CRS-941100",
        "name": "XSS_SCRIPT_TAG_INJECTION",
        "severity": "CRITICAL",
        "description": "Phát hiện chèn thẻ script hoặc mở đóng thẻ script HTML (<script>, </script>, <script src=...)",
        "pattern": re.compile(
            r"(?i)<\s*/?\s*script[\s/>]",
            re.IGNORECASE
        )
    },
    {
        "id": "CRS-941110",
        "name": "XSS_EVENT_HANDLER_INJECTION",
        "severity": "CRITICAL",
        "description": "Phát hiện thuộc tính lắng nghe sự kiện HTML nguy hiểm (onerror=, onload=, onclick=, onmouseover=)",
        "pattern": re.compile(
            r"(?i)\bon(?:load|error|click|dblclick|mouseover|mouseenter|focus|blur|change|submit|keydown|keypress|keyup)\s*=",
            re.IGNORECASE
        )
    },
    {
        "id": "CRS-941120",
        "name": "XSS_JAVASCRIPT_PSEUDO_PROTOCOL",
        "severity": "HIGH",
        "description": "Phát hiện giao thức giả mạo thực thi mã độc trong URI (javascript:, vbscript:, data:text/html)",
        "pattern": re.compile(
            r"(?i)(?:javascript|vbscript|data\s*:\s*text\/html)\s*:",
            re.IGNORECASE
        )
    },
    {
        "id": "CRS-941130",
        "name": "XSS_EXECUTION_DOM_SINK",
        "severity": "HIGH",
        "description": "Phát hiện gọi hàm thực thi JavaScript và truy xuất Cookie (eval, alert, prompt, document.cookie)",
        "pattern": re.compile(
            r"(?i)(?:\b(?:eval|alert|prompt|confirm)\s*\(|document\.(?:cookie|location|write)|window\.location)",
            re.IGNORECASE
        )
    },
    {
        "id": "CRS-941140",
        "name": "XSS_TAG_OBFUSCATION_SVG_IFRAME",
        "severity": "HIGH",
        "description": "Phát hiện nhúng thẻ chứa vector tấn công (svg, iframe, object, embed, base)",
        "pattern": re.compile(
            r"(?i)<\s*(?:svg|iframe|object|embed|base)\b[^>]*>",
            re.IGNORECASE
        )
    }
]
