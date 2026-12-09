"""
Comprehensive Pattern Matcher Engine using ModSecurity CRS Rules.
Quét đa trường (Multi-field inspection): URL, Query Params, Headers, Body.
"""

import urllib.parse
from typing import Dict, Any, List, Optional
from .sqli_rules import SQLI_RULES
from .xss_rules import XSS_RULES
from .traversal_rules import TRAVERSAL_RULES

class PatternMatchResult:
    def __init__(
        self,
        is_attack: bool,
        attack_type: Optional[str] = None,
        rule_id: Optional[str] = None,
        rule_name: Optional[str] = None,
        severity: Optional[str] = None,
        target_field: Optional[str] = None,
        matched_pattern: Optional[str] = None,
        matched_value: Optional[str] = None,
        description: Optional[str] = None
    ):
        self.is_attack = is_attack
        self.attack_type = attack_type
        self.rule_id = rule_id
        self.rule_name = rule_name
        self.severity = severity
        self.target_field = target_field
        self.matched_pattern = matched_pattern
        self.matched_value = matched_value
        self.description = description

    def to_dict(self) -> Dict[str, Any]:
        return {
            "is_attack": self.is_attack,
            "attack_type": self.attack_type,
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "severity": self.severity,
            "target_field": self.target_field,
            "matched_pattern": self.matched_pattern,
            "matched_value": self.matched_value,
            "description": self.description
        }


class PatternMatcher:
    def __init__(self):
        self.rules_registry = [
            ("SQL_INJECTION", SQLI_RULES),
            ("XSS", XSS_RULES),
            ("PATH_TRAVERSAL", TRAVERSAL_RULES)
        ]

    def _get_text_candidates(self, text: str) -> List[str]:
        # %252e%252e%252f -> %2e%2e%2f -> ../
        candidates = [text]
        if "%" in text:
            cur = text
            for _ in range(2):
                try:
                    decoded = urllib.parse.unquote(cur)
                    if decoded != cur:
                        candidates.append(decoded)
                        cur = decoded
                    else:
                        break
                except Exception:
                    break
        return candidates

    def _inspect_text(self, text: Any, field_name: str) -> Optional[PatternMatchResult]:
        # Duyệt theo thứ tự ưu tiên: SQLi -> XSS -> Traversal.
        if text is None:
            return None

        text_str = str(text)
        if not text_str:
            return None

        candidates = self._get_text_candidates(text_str)

        # Quét lần lượt qua từng nhóm luật theo thứ tự ưu tiên
        for attack_type, rules in self.rules_registry:
            for rule in rules:
                for candidate in candidates:
                    match = rule["pattern"].search(candidate)
                    if match:
                        return PatternMatchResult(
                            is_attack=True,
                            attack_type=attack_type,
                            rule_id=rule["id"],
                            rule_name=rule["name"],
                            severity=rule["severity"],
                            target_field=field_name,
                            matched_pattern=rule["pattern"].pattern,
                            matched_value=match.group(0),
                            description=rule["description"]
                        )
        return None

    def scan_request(self, normalized_event: Optional[Dict[str, Any]]) -> Optional[PatternMatchResult]:
        """
        Quét toàn diện các trường dữ liệu của một HTTP request:
        1. raw_request_path (nguyên bản)
        2. decoded_request_path (đã giải mã)
        3. query_string (toàn bộ query)
        4. query_params (từng key và từng value)
        5. user_agent
        6. referer
        7. body_payload (nội dung body POST/PUT)

        Nếu event rỗng hoặc None -> trả về None an toàn (Null-safe).
        """
        if not normalized_event or not isinstance(normalized_event, dict):
            return None

        raw_path = normalized_event.get("raw_request_path")
        if raw_path:
            res = self._inspect_text(raw_path, "raw_request_path")
            if res:
                return res

        decoded_path = normalized_event.get("decoded_request_path")
        if decoded_path and decoded_path != raw_path:
            res = self._inspect_text(decoded_path, "decoded_request_path")
            if res:
                return res

        query_string = normalized_event.get("query_string")
        if query_string:
            res = self._inspect_text(query_string, "query_string")
            if res:
                return res

        query_params = normalized_event.get("query_params")
        if isinstance(query_params, dict):
            for param_key, param_val in query_params.items():
                if param_key is not None:
                    # Parameter key injection
                    res = self._inspect_text(param_key, f"query_param_key[{param_key}]")
                    if res:
                        return res

                if param_val is not None:
                    if isinstance(param_val, list):
                        for v in param_val:
                            if v is not None:
                                res = self._inspect_text(v, f"query_param_val[{param_key}]")
                                if res:
                                    return res
                    else:
                        res = self._inspect_text(param_val, f"query_param_val[{param_key}]")
                        if res:
                            return res

        user_agent = normalized_event.get("user_agent")
        if user_agent:
            res = self._inspect_text(user_agent, "user_agent")
            if res:
                return res

        referer = normalized_event.get("referer")
        if referer:
            res = self._inspect_text(referer, "referer")
            if res:
                return res

        body = normalized_event.get("body")
        if body is None:
            body = normalized_event.get("body_payload")
        if body:
            res = self._inspect_text(body, "body_payload")
            if res:
                return res

        return None
