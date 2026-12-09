"""
Unit & Component Tests for Module 4 Detection Engine.
Kiểm thử bộ luật RegEx ModSecurity CRS, Brute Force Detector, Rate Anomaly, và Auto-Blocker.
"""

import sys
import os
import unittest
from unittest.mock import Mock, patch

# Đưa đường dẫn gốc vào sys.path để import
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from m4_ids.m4_ids_engine.detection_engine.rules.regex_engine import PatternMatcher
from m4_ids.m4_ids_engine.detection_engine.anomaly.brute_force import BruteForceDetector
from m4_ids.m4_ids_engine.detection_engine.anomaly.rate_anomaly import RateAnomalyDetector
from m4_ids.m4_ids_engine.detection_engine.auto_block.blocker import AutoBlocker

class TestDetectionEngine(unittest.TestCase):
    def setUp(self):
        self.matcher = PatternMatcher()
        self.bf_detector = BruteForceDetector(window_seconds=10, max_failures=3)
        self.rate_detector = RateAnomalyDetector(window_seconds=10, max_error_requests=4)

    # --------------------------------------------------------------------------
    # 1. KIỂM THỬ PHÁT HIỆN SQL INJECTION (SQLi)
    # --------------------------------------------------------------------------
    def test_sqli_union_select(self):
        event = {
            "decoded_request_path": "/search?q=apple' UNION SELECT username, password FROM users--",
            "query_string": "q=apple' UNION SELECT username, password FROM users--",
            "query_params": {"q": "apple' UNION SELECT username, password FROM users--"}
        }
        res = self.matcher.scan_request(event)
        self.assertIsNotNone(res)
        self.assertEqual(res.attack_type, "SQL_INJECTION")
        self.assertEqual(res.rule_id, "CRS-942110")
        print(f" [PASS] SQLi Union-based detected: {res.matched_value}")

    def test_sqli_boolean_tautology(self):
        event = {
            "decoded_request_path": "/login?user=admin' OR '1'='1",
            "query_params": {"user": "admin' OR '1'='1"}
        }
        res = self.matcher.scan_request(event)
        self.assertIsNotNone(res)
        self.assertEqual(res.attack_type, "SQL_INJECTION")
        print(f" [PASS] SQLi Tautology detected: {res.matched_value}")

    def test_sqli_time_blind(self):
        event = {
            "decoded_request_path": "/item?id=12 AND sleep(5)",
            "query_params": {"id": "12 AND sleep(5)"}
        }
        res = self.matcher.scan_request(event)
        self.assertIsNotNone(res)
        self.assertEqual(res.attack_type, "SQL_INJECTION")
        self.assertEqual(res.rule_id, "CRS-942130")
        print(f" [PASS] SQLi Time-based Blind detected: {res.matched_value}")

    # --------------------------------------------------------------------------
    # 2. KIỂM THỬ PHÁT HIỆN CROSS-SITE SCRIPTING (XSS)
    # --------------------------------------------------------------------------
    def test_xss_script_tag(self):
        event = {
            "decoded_request_path": "/comment?msg=<script>alert('Hacked')</script>",
            "query_params": {"msg": "<script>alert('Hacked')</script>"}
        }
        res = self.matcher.scan_request(event)
        self.assertIsNotNone(res)
        self.assertEqual(res.attack_type, "XSS")
        self.assertEqual(res.rule_id, "CRS-941100")
        print(f" [PASS] XSS Script Tag detected: {res.matched_value}")

    def test_xss_event_handler(self):
        event = {
            "decoded_request_path": "/profile?avatar=<img src=x onerror=alert(1)>",
            "query_params": {"avatar": "<img src=x onerror=alert(1)>"}
        }
        res = self.matcher.scan_request(event)
        self.assertIsNotNone(res)
        self.assertEqual(res.attack_type, "XSS")
        self.assertEqual(res.rule_id, "CRS-941110")
        print(f" [PASS] XSS Event Handler detected: {res.matched_value}")

    # --------------------------------------------------------------------------
    # 3. KIỂM THỬ PHÁT HIỆN PATH TRAVERSAL / LFI
    # --------------------------------------------------------------------------
    def test_path_traversal_linux(self):
        event = {
            "decoded_request_path": "/download?file=../../../../etc/passwd",
            "query_params": {"file": "../../../../etc/passwd"}
        }
        res = self.matcher.scan_request(event)
        self.assertIsNotNone(res)
        self.assertEqual(res.attack_type, "PATH_TRAVERSAL")
        print(f" [PASS] Path Traversal Linux sensitive file detected: {res.matched_value}")

    def test_path_traversal_windows(self):
        event = {
            "decoded_request_path": "/view?doc=..\\..\\windows\\win.ini",
            "query_params": {"doc": "..\\..\\windows\\win.ini"}
        }
        res = self.matcher.scan_request(event)
        self.assertIsNotNone(res)
        self.assertEqual(res.attack_type, "PATH_TRAVERSAL")
        print(f" [PASS] Path Traversal Windows win.ini detected: {res.matched_value}")

    # --------------------------------------------------------------------------
    # 4. KIỂM THỬ KHÔNG BÁO ĐỘNG GIẢ VỚI REQUEST HỢP LỆ (CLEAN TRAFFIC)
    # --------------------------------------------------------------------------
    def test_clean_requests_no_false_positive(self):
        clean_events = [
            {"decoded_request_path": "/home", "query_params": {}},
            {"decoded_request_path": "/products?category=laptops&sort=price_asc&page=3", "query_params": {"category": "laptops", "sort": "price_asc", "page": "3"}},
            {"decoded_request_path": "/about-us/company", "query_params": {}},
            {"decoded_request_path": "/api/v1/user/profile?lang=vi", "query_params": {"lang": "vi"}},
            {"decoded_request_path": "/assets/app.environment.js"},
            {"query_params": {"q": "sleep (5 minutes)"}, "decoded_request_path": "/search"},
        ]
        for event in clean_events:
            res = self.matcher.scan_request(event)
            self.assertIsNone(res, f"Báo động giả trên URL hợp lệ: {event['decoded_request_path']}")
        print(" [PASS] Clean Traffic Passed - Zero False Positives.")

    # --------------------------------------------------------------------------
    # 5. KIỂM THỬ PHÁT HIỆN BẤT THƯỜNG THỐNG KÊ (BRUTE-FORCE & RATE ANOMALY)
    # --------------------------------------------------------------------------
    def test_brute_force_detection(self):
        ip = "192.0.2.55"
        # 2 lần đầu chưa kích hoạt (ngưỡng là 3)
        self.assertIsNone(self.bf_detector.record_and_evaluate({"client_ip": ip, "status_code": 401, "uri_stem": "/api/v1/login"}))
        self.assertIsNone(self.bf_detector.record_and_evaluate({"client_ip": ip, "status_code": 401, "uri_stem": "/api/v1/login"}))
        # Lần 3 vượt ngưỡng -> Kích hoạt cảnh báo
        alert = self.bf_detector.record_and_evaluate({"client_ip": ip, "status_code": 401, "uri_stem": "/api/v1/login"})
        self.assertIsNotNone(alert)
        self.assertEqual(alert["attack_type"], "BRUTE_FORCE")
        self.assertEqual(alert["severity"], "CRITICAL")
        self.assertIsNone(self.bf_detector.record_and_evaluate({"client_ip": ip, "status_code": 401, "uri_stem": "/api/v1/login"}))
        print(f" [PASS] Brute-force Anomaly successfully detected: {alert['matched_value']}")

    def test_rate_anomaly_detection(self):
        ip = "198.51.100.77"
        # 3 lần lỗi 404 đầu chưa kích hoạt (ngưỡng là 4)
        for i in range(3):
            self.assertIsNone(self.rate_detector.record_and_evaluate({"client_ip": ip, "status_code": 404}))
        # Lần 4 -> Kích hoạt cảnh báo
        alert = self.rate_detector.record_and_evaluate({"client_ip": ip, "status_code": 404})
        self.assertIsNotNone(alert)
        self.assertEqual(alert["attack_type"], "RATE_ANOMALY")
        print(f" [PASS] Rate Anomaly / Fuzzing detected: {alert['matched_value']}")

    def test_sqli_union_with_comment(self):
        result = self.matcher.scan_request({"query_params": {"q": "UnIoN/**/SeLeCt password"}})
        self.assertIsNotNone(result)
        self.assertEqual(result.rule_id, "CRS-942110")

    def test_brute_force_uses_event_time_and_login_endpoint(self):
        event = {"client_ip": "192.0.2.50", "status_code": 403}
        for path in ("/products", "/tokenomics"):
            for _ in range(3):
                self.assertIsNone(self.bf_detector.record_and_evaluate({**event, "uri_stem": path}))

        event["uri_stem"] = "/login"
        for second in (0, 1, 20, 22):
            event["timestamp"] = f"2025-01-01T00:00:{second:02d}Z"
            self.assertIsNone(self.bf_detector.record_and_evaluate(event))
        event["timestamp"] = "2025-01-01T00:00:21Z"
        self.assertEqual(self.bf_detector.record_and_evaluate(event)["attack_type"], "BRUTE_FORCE")

    @patch("m4_ids.m4_ids_engine.detection_engine.auto_block.blocker.requests.post")
    def test_blocker_only_records_confirmed_blocks_and_allows_retry(self, post):
        blocker = AutoBlocker()
        post.side_effect = [Mock(status_code=500), Mock(status_code=201)]
        block = ("198.51.100.10", "XSS", "HIGH", "CRS-941100", "Detected script tag", {})
        self.assertFalse(blocker.block_ip(*block))
        self.assertEqual(blocker.get_active_blacklist(), [])
        self.assertTrue(blocker.block_ip(*block))
        self.assertTrue(blocker.block_ip(*block))
        self.assertEqual(post.call_count, 2)
        self.assertEqual(blocker.get_active_blacklist()[0]["ip"], block[0])


if __name__ == "__main__":
    unittest.main()
