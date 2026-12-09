"""Kiểm thử phần của Tôn Thất Minh Quân: Brute-force, Rate Anomaly và process_log_event().

Chạy từ thư mục gốc repo:
    python -m unittest m4_ids.tests.test_anomaly_flow -v

Thời gian được giả lập bằng trường `timestamp` của event (đồng hồ giả), không dùng sleep.
"""

import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from m4_ids.m4_ids_engine.detection_engine.anomaly.brute_force import BruteForceDetector
from m4_ids.m4_ids_engine.detection_engine.anomaly.rate_anomaly import RateAnomalyDetector
from m4_ids.m4_ids_engine.detection_engine import main as ids_main
from m4_ids.m4_ids_engine.detection_engine.storage import IDSStateStore

BASE_TIME = datetime(2026, 11, 19, 8, 0, 0, tzinfo=timezone.utc)
ATTACKER = "198.51.100.20"
OTHER_IP = "203.0.113.40"


def at(seconds):
    """Đồng hồ giả: trả về timestamp ISO cách BASE_TIME một số giây."""
    return (BASE_TIME + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


def login_failure(second, ip=ATTACKER, status=401, path="/login"):
    return {"client_ip": ip, "status_code": status, "uri_stem": path,
            "decoded_request_path": path, "method": "POST", "timestamp": at(second)}


def error_request(second, ip=ATTACKER, status=404, path="/products"):
    return {"client_ip": ip, "status_code": status, "uri_stem": path,
            "decoded_request_path": path, "method": "GET", "timestamp": at(second)}


class TestBruteForceDetector(unittest.TestCase):
    """Cửa sổ trượt 30 giây, cảnh báo khi chạm 5 lần lỗi trên endpoint đăng nhập."""

    def setUp(self):
        self.detector = BruteForceDetector()

    def feed(self, events):
        return [self.detector.record_and_evaluate(event) for event in events]

    def test_default_threshold_matches_readme(self):
        self.assertEqual((self.detector.window_seconds, self.detector.max_failures), (30, 5))

    def test_below_threshold_no_alert_then_alert_at_threshold(self):
        results = self.feed(login_failure(s) for s in range(4))
        self.assertEqual(results, [None] * 4)

        alert = self.detector.record_and_evaluate(login_failure(4))
        self.assertIsNotNone(alert)
        self.assertEqual(alert["attack_type"], "BRUTE_FORCE")
        self.assertEqual(alert["severity"], "CRITICAL")
        self.assertEqual(alert["rule_id"], "STAT-BF-001")
        self.assertEqual(alert["attempt_count"], 5)

    def test_401_and_403_both_count(self):
        statuses = (401, 403, 401, 403, 401)
        results = self.feed(login_failure(s, status=code) for s, code in enumerate(statuses))
        self.assertIsNotNone(results[-1])

    def test_old_failures_expire_after_window(self):
        self.feed(login_failure(s) for s in range(4))
        # Lỗi thứ 5 đến sau 31 giây: 4 lỗi cũ đã ra khỏi cửa sổ
        self.assertIsNone(self.detector.record_and_evaluate(login_failure(35)))
        self.assertEqual(len(self.detector.failure_history[ATTACKER]), 1)

    def test_each_ip_counted_separately(self):
        for second in range(4):
            self.assertIsNone(self.detector.record_and_evaluate(login_failure(second, ip=ATTACKER)))
            self.assertIsNone(self.detector.record_and_evaluate(login_failure(second, ip=OTHER_IP)))

        alert = self.detector.record_and_evaluate(login_failure(5, ip=ATTACKER))
        self.assertIsNotNone(alert)
        self.assertIn(ATTACKER, alert["description"])
        self.assertEqual(len(self.detector.failure_history[OTHER_IP]), 4)

    def test_successful_login_not_counted(self):
        for status in (200, 204, 302):
            with self.subTest(status=status):
                results = self.feed(login_failure(s, status=status) for s in range(10))
                self.assertEqual(results, [None] * 10)
        self.assertNotIn(ATTACKER, self.detector.failure_history)

    def test_non_login_endpoints_not_counted(self):
        for path in ("/products", "/tokenomics", "/administration-guide", "/blog/login-tips"):
            with self.subTest(path=path):
                results = self.feed(login_failure(s, status=404, path=path) for s in range(10))
                self.assertEqual(results, [None] * 10)

    def test_login_endpoint_variants_counted(self):
        for path in ("/login/", "/LOGIN", "/token/refresh", "/api/v1/auth/login", "/wp-login.php"):
            with self.subTest(path=path):
                detector = BruteForceDetector()
                results = [detector.record_and_evaluate(login_failure(s, path=path)) for s in range(5)]
                self.assertIsNotNone(results[-1])

    def test_missing_ip_ignored(self):
        results = self.feed(login_failure(s, ip="") for s in range(10))
        self.assertEqual(results, [None] * 10)

    def test_reset_ip_clears_history(self):
        self.feed(login_failure(s) for s in range(4))
        self.detector.reset_ip(ATTACKER)
        self.assertNotIn(ATTACKER, self.detector.failure_history)

        self.assertEqual(self.feed(login_failure(s) for s in range(4, 8)), [None] * 4)
        self.assertIsNotNone(self.detector.record_and_evaluate(login_failure(8)))
        self.detector.reset_ip("192.0.2.200")  # IP chưa có lịch sử không gây lỗi

    def test_ten_failures_raise_single_alert(self):
        results = self.feed(login_failure(s) for s in range(10))
        self.assertEqual(sum(result is not None for result in results), 1)
        self.assertIsNotNone(results[4])

    def test_new_alert_after_window_fully_expires(self):
        first = self.feed(login_failure(s) for s in range(5))
        second = self.feed(login_failure(s) for s in range(100, 105))
        self.assertIsNotNone(first[-1])
        self.assertIsNotNone(second[-1])

    def test_replayed_log_uses_log_timestamp(self):
        # Đọc lại log cũ: xử lý liền nhau nhưng thời điểm thật cách nhau 10 giây
        results = self.feed(login_failure(s) for s in range(0, 100, 10))
        self.assertEqual(results, [None] * 10)

    def test_out_of_order_events_still_counted(self):
        results = self.feed(login_failure(s) for s in (4, 1, 3, 0, 2))
        self.assertIsNotNone(results[-1])

    def test_invalid_timestamp_falls_back_to_clock(self):
        fake_clock = iter(range(1000, 1010))
        with patch("m4_ids.m4_ids_engine.detection_engine.anomaly.brute_force.time.time", lambda: next(fake_clock)):
            results = self.feed({**login_failure(0), "timestamp": "not-a-time"} for _ in range(5))
        self.assertIsNotNone(results[-1])


class TestRateAnomalyDetector(unittest.TestCase):
    """Cửa sổ trượt 20 giây, cảnh báo khi chạm 10 phản hồi lỗi 4xx/5xx."""

    def setUp(self):
        self.detector = RateAnomalyDetector()

    def feed(self, events):
        return [self.detector.record_and_evaluate(event) for event in events]

    def test_default_threshold_matches_readme(self):
        self.assertEqual((self.detector.window_seconds, self.detector.max_error_requests), (20, 10))

    def test_below_threshold_no_alert_then_alert_at_threshold(self):
        self.assertEqual(self.feed(error_request(s) for s in range(9)), [None] * 9)

        alert = self.detector.record_and_evaluate(error_request(9))
        self.assertIsNotNone(alert)
        self.assertEqual(alert["attack_type"], "RATE_ANOMALY")
        self.assertEqual(alert["severity"], "HIGH")
        self.assertEqual(alert["rule_id"], "STAT-RATE-002")
        self.assertEqual(alert["error_count"], 10)

    def test_4xx_and_5xx_count(self):
        statuses = (400, 401, 403, 404, 405, 429, 500, 502, 503, 599)
        results = self.feed(error_request(s, status=code) for s, code in enumerate(statuses))
        self.assertIsNotNone(results[-1])

    def test_2xx_3xx_not_counted(self):
        statuses = (200, 201, 204, 301, 302, 304, 399, 0, 600)
        results = self.feed(error_request(s, status=code) for s, code in enumerate(statuses * 3))
        self.assertEqual(results, [None] * len(statuses) * 3)
        self.assertNotIn(ATTACKER, self.detector.error_history)

    def test_old_errors_expire_after_window(self):
        self.feed(error_request(s) for s in range(9))
        self.assertIsNone(self.detector.record_and_evaluate(error_request(30)))
        self.assertEqual(len(self.detector.error_history[ATTACKER]), 1)

    def test_each_ip_counted_separately(self):
        for second in range(9):
            self.detector.record_and_evaluate(error_request(second, ip=ATTACKER))
            self.detector.record_and_evaluate(error_request(second, ip=OTHER_IP))
        self.assertIsNotNone(self.detector.record_and_evaluate(error_request(10, ip=ATTACKER)))
        self.assertEqual(len(self.detector.error_history[OTHER_IP]), 9)

    def test_reset_ip_clears_history(self):
        self.feed(error_request(s) for s in range(9))
        self.detector.reset_ip(ATTACKER)
        self.assertNotIn(ATTACKER, self.detector.error_history)
        self.assertEqual(self.feed(error_request(s) for s in range(9, 18)), [None] * 9)

    def test_many_errors_raise_single_alert(self):
        results = self.feed(error_request(s * 0.5) for s in range(30))
        self.assertEqual(sum(result is not None for result in results), 1)


class TestProcessLogEvent(unittest.TestCase):
    """Luồng regex → brute-force → rate anomaly và cấu trúc Alert dùng chung."""

    def setUp(self):
        quiet_print = patch("builtins.print")
        quiet_print.start()
        self.addCleanup(quiet_print.stop)

        block = patch.object(ids_main.auto_blocker, "block_ip", return_value=True)
        self.block_ip = block.start()
        self.addCleanup(block.stop)

        orig_store = ids_main.state_store
        orig_blocker_store = ids_main.auto_blocker.store
        test_store = IDSStateStore(":memory:")
        ids_main.state_store = test_store
        ids_main.auto_blocker.store = test_store
        self.addCleanup(test_store.close)
        self.addCleanup(setattr, ids_main, "state_store", orig_store)
        self.addCleanup(setattr, ids_main.auto_blocker, "store", orig_blocker_store)

        ids_main.alerts_history.clear()
        ids_main.brute_force_detector.failure_history.clear()
        ids_main.rate_anomaly_detector.error_history.clear()
        ids_main.stats_data["total_requests"] = 0
        ids_main.stats_data["total_attacks"] = 0
        for counters in (ids_main.stats_data["attacks_by_type"], ids_main.stats_data["attacks_by_severity"]):
            for key in counters:
                counters[key] = 0

    def process(self, events):
        return [ids_main.process_log_event(event) for event in events]

    def assert_alert_schema(self, alert):
        for field in ("attack_type", "rule_id", "severity", "description", "evidence", "client_ip", "timestamp"):
            self.assertIn(field, alert)
        for field in ("target_field", "matched_value", "url"):
            self.assertIn(field, alert["evidence"])

    def test_regex_checked_before_brute_force(self):
        event = {**login_failure(0), "decoded_request_path": "/login?user=admin' OR '1'='1",
                 "query_params": {"user": "admin' OR '1'='1"}}
        alert = ids_main.process_log_event(event)

        self.assertEqual(alert["attack_type"], "SQL_INJECTION")
        self.assert_alert_schema(alert)
        self.assertNotIn(ATTACKER, ids_main.brute_force_detector.failure_history)
        self.assertNotIn(ATTACKER, ids_main.rate_anomaly_detector.error_history)

    def test_brute_force_alert_from_pipeline(self):
        results = self.process(login_failure(s) for s in range(5))

        self.assertEqual(results[:4], [None] * 4)
        alert = results[4]
        self.assertEqual(alert["attack_type"], "BRUTE_FORCE")
        self.assertEqual(alert["severity"], "CRITICAL")
        self.assertEqual(alert["evidence"]["url"], "/login")
        self.assert_alert_schema(alert)
        self.block_ip.assert_called_once()
        self.assertEqual(self.block_ip.call_args.kwargs["ip"], ATTACKER)

    def test_rate_anomaly_alert_from_pipeline(self):
        results = self.process(error_request(s) for s in range(10))

        alert = results[-1]
        self.assertEqual(alert["attack_type"], "RATE_ANOMALY")
        self.assertEqual(alert["severity"], "HIGH")
        self.assert_alert_schema(alert)

    def test_ten_failed_logins_do_not_inflate_stats(self):
        alerts = [a for a in self.process(login_failure(s) for s in range(10)) if a]

        self.assertEqual([a["attack_type"] for a in alerts], ["BRUTE_FORCE"])
        self.assertEqual(ids_main.stats_data["total_requests"], 10)
        self.assertEqual(ids_main.stats_data["total_attacks"], 1)
        self.assertEqual(ids_main.stats_data["attacks_by_type"]["BRUTE_FORCE"], 1)
        self.assertEqual(ids_main.stats_data["attacks_by_type"]["RATE_ANOMALY"], 0)
        self.assertEqual(len(ids_main.alerts_history), 1)

    def test_replayed_old_log_uses_log_timestamp(self):
        results = self.process(login_failure(s) for s in range(0, 100, 10))
        self.assertEqual(results, [None] * 10)
        self.assertEqual(ids_main.stats_data["total_attacks"], 0)

    def test_proxy_blocked_403_skipped(self):
        events = [{**login_failure(s, status=403), "proxy_blocked": True} for s in range(20)]
        self.assertEqual(self.process(events), [None] * 20)
        self.assertEqual(ids_main.stats_data["total_requests"], 20)
        self.assertEqual(ids_main.brute_force_detector.failure_history, {})
        self.assertEqual(ids_main.rate_anomaly_detector.error_history, {})

    def test_clean_traffic_no_alert(self):
        events = [error_request(s, status=200, path=f"/products/{s}") for s in range(50)]
        self.assertEqual(self.process(events), [None] * 50)
        self.block_ip.assert_not_called()

    def test_invalid_client_ip_does_not_trigger_detectors(self):
        results = self.process(login_failure(s, ip="not-an-ip") for s in range(10))
        self.assertEqual(results, [None] * 10)


if __name__ == "__main__":
    unittest.main()
