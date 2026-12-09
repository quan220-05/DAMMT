"""
ModSecurity CRS-inspired RegEx Rules for SQL Injection (SQLi) Detection.
Mã quy tắc tương thích OWASP ModSecurity Core Rule Set (CRS 942xxx).
"""

import re
from typing import List, Dict, Any

SQLI_RULES: List[Dict[str, Any]] = [
    {
        "id": "CRS-942100",
        "name": "SQL_INJECTION_LIBINJECTION_TAUTOLOGY",
        "severity": "CRITICAL",
        "description": "Phát hiện biểu thức logic luôn đúng (Tautology/Boolean-based SQLi: OR 1=1, ' OR '1'='1)",
        "pattern": re.compile(
            r"(?i)(?:\b(?:or|and)\b(?:\s|/\*.*?\*/)+[\'\"]?\w+[\'\"]?\s*=\s*[\'\"]?\w+[\'\"]?|"
            r"\b(?:or|and)\b(?:\s|/\*.*?\*/)+\d+\s*=\s*\d+|"
            r"\b(?:or|and)\b(?:\s|/\*.*?\*/)+true\b|"
            r"\'(?:\s|/\*.*?\*/)*(?:or|and)(?:\s|/\*.*?\*/)*\'[^\']*\'\s*=\s*\'[^\']*|"
            r"\"(?:\s|/\*.*?\*/)*(?:or|and)(?:\s|/\*.*?\*/)*\"[^\"]*\"\s*=\s*\"[^\"]*)",
            re.IGNORECASE
        )
    },
    {
        "id": "CRS-942110",
        "name": "SQL_INJECTION_UNION_SELECT",
        "severity": "CRITICAL",
        "description": "Phát hiện truy vấn ghép bảng UNION SELECT (Union-based SQLi, hỗ trợ inline comments như UNION/**/SELECT)",
        "pattern": re.compile(
            r"(?i)\bunion(?:\s|/\*.*?\*/)+(?:all(?:\s|/\*.*?\*/)+)?select\b",
            re.IGNORECASE
        )
    },
    {
        "id": "CRS-942120",
        "name": "SQL_INJECTION_SCHEMA_PROBE",
        "severity": "HIGH",
        "description": "Phát hiện truy vấn thăm dò bảng hệ thống (information_schema, sys.databases, sqlite_master)",
        "pattern": re.compile(
            r"(?i)\b(?:from|join)(?:\s|/\*.*?\*/)+(?:information_schema\.|sys\.|mysql\.|pg_catalog\.|sqlite_master\b)",
            re.IGNORECASE
        )
    },
    {
        "id": "CRS-942130",
        "name": "SQL_INJECTION_TIME_BLIND",
        "severity": "CRITICAL",
        "description": "Phát hiện hàm trễ thời gian nhằm khai thác Time-based Blind SQLi (sleep, benchmark, waitfor delay - lọc sạch ngữ cảnh câu thông thường như 'sleep (5 minutes)')",
        "pattern": re.compile(
            r"(?i)(?:\b(?:sleep|pg_sleep)\s*\(\s*(?:\d+(?:\.\d+)?\s*\)|select\b)|"
            r"benchmark\s*\(\s*\d+\s*,|"
            r"\bwaitfor(?:\s|/\*.*?\*/)+delay\s+['\"](?:\d|:))",
            re.IGNORECASE
        )
    },
    {
        "id": "CRS-942140",
        "name": "SQL_INJECTION_STACKED_EXEC",
        "severity": "CRITICAL",
        "description": "Phát hiện thực thi câu lệnh SQL nguy hiểm (EXEC, xp_cmdshell, DROP, ALTER, TRUNCATE)",
        "pattern": re.compile(
            r"(?i)(?:;(?:\s|/\*.*?\*/)*(?:exec|execute|drop(?:\s|/\*.*?\*/)+table|alter(?:\s|/\*.*?\*/)+table|truncate(?:\s|/\*.*?\*/)+table|delete(?:\s|/\*.*?\*/)+from)\b|\bxp_cmdshell\b)",
            re.IGNORECASE
        )
    },
    {
        "id": "CRS-942150",
        "name": "SQL_INJECTION_COMMENT_TRUNCATION",
        "severity": "MEDIUM",
        "description": "Phát hiện ký hiệu comment nhằm ngắt câu lệnh SQL (--, /*, # sau dấu nháy)",
        "pattern": re.compile(
            r"(?i)(?:\'|\")\s*(?:--|#|/\*.*?\*/|/\*)",
            re.IGNORECASE
        )
    }
]
