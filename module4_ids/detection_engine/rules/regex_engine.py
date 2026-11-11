"""
Comprehensive Pattern Matcher Engine using ModSecurity CRS Rules.
Quét đa trường (Multi-field inspection): URL, Query Params, Headers, Body.
"""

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
        # Tập hợp tất cả các luật theo danh mục
        self.rules_registry = [
            ("SQL_INJECTION", SQLI_RULES),
            ("XSS", XSS_RULES),
            ("PATH_TRAVERSAL", TRAVERSAL_RULES)
        ]

    def _inspect_text(self, text: str, field_name: str) -> Optional[PatternMatchResult]:
        if not text:
            return None

        # Quét lần lượt qua từng nhóm luật
        for attack_type, rules in self.rules_registry:
            for rule in rules:
                match = rule["pattern"].search(text)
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

    def scan_request(self, normalized_event: Dict[str, Any]) -> Optional[PatternMatchResult]:
        """
        Quét toàn diện các trường dữ liệu của một request:
        1. Request Path (raw và decoded)
        2. Query String & từng Query Parameter (cả key và value)
        3. Headers (User-Agent, Referer)
        4. Request Body (nếu có)
        """
        # 1. Quét đường dẫn URL
        raw_path = normalized_event.get("raw_request_path", "")
        res = self._inspect_text(raw_path, "raw_request_path")
        if res:
            return res

        decoded_path = normalized_event.get("decoded_request_path", "")
        if decoded_path != raw_path:
            res = self._inspect_text(decoded_path, "decoded_request_path")
            if res:
                return res

        # 2. Quét Query String
        query_string = normalized_event.get("query_string", "")
        if query_string:
            res = self._inspect_text(query_string, "query_string")
            if res:
                return res

        # 3. Quét từng Query Parameter
        query_params = normalized_event.get("query_params", {})
        if isinstance(query_params, dict):
            for param_key, param_val in query_params.items():
                # Quét tên tham số (parameter key injection)
                res = self._inspect_text(str(param_key), f"query_param_key[{param_key}]")
                if res:
                    return res
                # Quét giá trị tham số
                if isinstance(param_val, list):
                    for v in param_val:
                        res = self._inspect_text(str(v), f"query_param_val[{param_key}]")
                        if res:
                            return res
                else:
                    res = self._inspect_text(str(param_val), f"query_param_val[{param_key}]")
                    if res:
                        return res

        # 4. Quét Headers: User-Agent
        user_agent = normalized_event.get("user_agent", "")
        if user_agent:
            res = self._inspect_text(user_agent, "user_agent")
            if res:
                return res

        # 5. Quét Headers: Referer
        referer = normalized_event.get("referer", "")
        if referer:
            res = self._inspect_text(referer, "referer")
            if res:
                return res

        # 6. Quét Body Payload (nếu có)
        body = normalized_event.get("body", "")
        if body:
            res = self._inspect_text(str(body), "body_payload")
            if res:
                return res

        return None
