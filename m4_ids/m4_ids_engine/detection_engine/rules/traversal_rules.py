"""
ModSecurity CRS-inspired RegEx Rules for Path Traversal & LFI Detection.
Mã quy tắc tương thích OWASP ModSecurity Core Rule Set (CRS 930xxx).
"""

import re
from typing import List, Dict, Any

TRAVERSAL_RULES: List[Dict[str, Any]] = [
    {
        "id": "CRS-930100",
        "name": "PATH_TRAVERSAL_DOT_DOT_SLASH",
        "severity": "CRITICAL",
        "description": "Phát hiện chuỗi chuyển hướng thư mục phân cấp (../, ..\\, ..;/, %2e%2e%2f, double url encoded %252e%252e%252f)",
        "pattern": re.compile(
            r"(?i)(?:\.\.(?:\/|\\|%2f|%5c|%252f|%255c)|(?:%2e%2e|%252e%252e)(?:\/|\\|%2f|%5c|%252f|%255c)|\.\.;\/)",
            re.IGNORECASE
        )
    },
    {
        "id": "CRS-930110",
        "name": "PATH_TRAVERSAL_SENSITIVE_FILES_LINUX",
        "severity": "CRITICAL",
        "description": "Phát hiện truy cập file hệ thống nhạy cảm trên Linux (/etc/passwd, /etc/shadow, /proc/self)",
        "pattern": re.compile(
            r"(?i)(?:\/etc\/(?:passwd|shadow|group|hosts|issue|sudoers)|\/proc\/(?:self|version|cmdline)(?:\/[\w\.\-]+)*)",
            re.IGNORECASE
        )
    },
    {
        "id": "CRS-930120",
        "name": "PATH_TRAVERSAL_SENSITIVE_FILES_WINDOWS",
        "severity": "CRITICAL",
        "description": "Phát hiện truy cập file hệ thống nhạy cảm trên Windows (win.ini, boot.ini, system32/cmd.exe)",
        "pattern": re.compile(
            r"(?i)(?:(?:windows|winnt)(?:\/|\\)win\.ini|boot\.ini|system32(?:\/|\\)(?:cmd\.exe|config))",
            re.IGNORECASE
        )
    },
    {
        "id": "CRS-930130",
        "name": "PATH_TRAVERSAL_CONFIG_LEAK",
        "severity": "HIGH",
        "description": "Phát hiện cố gắng đọc file cấu hình nhạy cảm (.env, .git/config, web.config, wp-config.php) - loại trừ các trường hợp tên file hợp lệ như app.environment.js",
        "pattern": re.compile(
            r"(?i)(?:(?<![a-zA-Z0-9_\-\.])\.env(?:\.[\w\-]+)?(?=[^\w\-]|$)|(?<!\w)\.git\/config|web\.config|wp-config\.php|\.htaccess|\.htpasswd)",
            re.IGNORECASE
        )
    },
    {
        "id": "CRS-930140",
        "name": "PATH_TRAVERSAL_NULL_BYTE_TRUNCATION",
        "severity": "HIGH",
        "description": "Phát hiện kỹ thuật ngắt chuỗi đường dẫn Null Byte (%00, \\0, \\x00)",
        "pattern": re.compile(
            r"(?:%00|\\0|\\x00)",
            re.IGNORECASE
        )
    }
]
