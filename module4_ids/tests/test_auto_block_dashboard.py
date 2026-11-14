"""Các kiểm thử nghiệm thu cho phần tự động chặn IP và Dashboard của Module 4.

Run from the repository root with:
    python -m unittest module4_ids.tests.test_auto_block_dashboard -v

Các kiểm thử giả lập Module 1, không cần khởi chạy dịch vụ proxy thật.
"""

import os
import sys
import unittest
from unittest.mock import patch
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from module4_ids.detection_engine.auto_block.blocker import AutoBlocker
from module4_ids.detection_engine.geo_resolver import resolve_ip_geo
from module4_ids.detection_engine import main as ids_main


class PrettyTestResult(unittest.TextTestResult):
    """In từng ca thành một khối riêng: tên hàm, chức năng và kết quả"""

    def startTest(self, test):
        self.testsRun += 1

    def _write_case(self, test, result, detail=None):
        self.stream.writeln("=" * 80)
        self.stream.writeln(f"Hàm test : {test._testMethodName}")
        self.stream.writeln(f"Chức năng: {test.shortDescription() or 'Không có mô tả'}")
        self.stream.writeln(f"Kết quả  : {result}")
        if detail:
            self.stream.writeln("Chi tiết lỗi:")
            self.stream.writeln(detail.rstrip())
        self.stream.writeln("-" * 80)
        self.stream.flush()

    def addSuccess(self, test):
        self._write_case(test, "PASS")

    def addFailure(self, test, err):
        detail = self._exc_info_to_string(err, test)
        self.failures.append((test, detail))
        self._write_case(test, "FAIL", detail)

    def addError(self, test, err):
        detail = self._exc_info_to_string(err, test)
        self.errors.append((test, detail))
        self._write_case(test, "ERROR", detail)

    def addSkip(self, test, reason):
        self.skipped.append((test, reason))
        self._write_case(test, f"SKIP ({reason})")

    def printErrors(self):
        # lỗi đã được in ngay dưới test tương ứng, không in lặp lại ở cuối
        pass


# unittest tạo runner sau khi import module test, nên thay result class để dùng định dạng trên
unittest.TextTestRunner.resultclass = PrettyTestResult


class TestBlocker(unittest.TestCase):
    def setUp(self):
        # ẩn print trạng thái của AutoBlocker để không chen ngang kết quả unittest
        quiet_print = patch("builtins.print")
        quiet_print.start()
        self.addCleanup(quiet_print.stop)
        self.module1_url = "http://module1.test/api/v1/blacklist"
        self.api_key = "unit-test-api-key"
        self.blocker = AutoBlocker(self.module1_url, self.api_key)
        self.valid_ip = "198.51.100.27"  # địa chỉ TEST-NET dùng an toàn trong kiểm thử giả lập

    def block(self, ip=None, duration=3600):
        return self.blocker.block_ip(
            ip=ip or self.valid_ip,
            attack_type="SQL_INJECTION",
            severity="CRITICAL",
            rule_id="CRS-942110",
            reason="SQL injection test payload",
            evidence={"target_field": "query_params.id", "matched_value": "UNION SELECT", "url": "/items"},
            duration_seconds=duration,
        )

    @patch("module4_ids.detection_engine.auto_block.blocker.requests.post")
    def test_block_contract(self, mocked_post):
        """Kiểm tra payload block gồm đúng IP, action, loại tấn công, severity, rule, reason, evidence, TTL, timestamp; mock POST rồi đối chiếu URL, header X-API-Key và từng trường JSON"""
        mocked_post.return_value = SimpleNamespace(status_code=201, text="created")

        result = self.block()

        self.assertTrue(result)
        mocked_post.assert_called_once()
        kwargs = mocked_post.call_args.kwargs
        self.assertEqual(mocked_post.call_args.args[0], self.module1_url)
        self.assertEqual(kwargs["headers"]["X-API-Key"], self.api_key)
        payload = kwargs["json"]
        self.assertEqual(payload["ip"], self.valid_ip)
        self.assertEqual(payload["action"], "block")
        self.assertEqual(payload["attack_type"], "SQL_INJECTION")
        self.assertEqual(payload["severity"], "CRITICAL")
        self.assertEqual(payload["rule_id"], "CRS-942110")
        self.assertEqual(payload["reason"], "SQL injection test payload")
        self.assertEqual(payload["duration_seconds"], 3600)
        self.assertIn("timestamp", payload)
        self.assertEqual(payload["evidence"]["matched_value"], "UNION SELECT")

    @patch("module4_ids.detection_engine.auto_block.blocker.requests.post")
    def test_no_duplicate_block(self, mocked_post):
        """Kiểm tra block cùng một IP hai lần chỉ gọi POST Module 1 một lần bằng mock và assert_called_once()"""
        mocked_post.return_value = SimpleNamespace(status_code=200, text="ok")

        self.assertTrue(self.block())
        self.assertTrue(self.block())

        mocked_post.assert_called_once()

    @patch("module4_ids.detection_engine.auto_block.blocker.requests.delete")
    @patch("module4_ids.detection_engine.auto_block.blocker.requests.post")
    def test_ttl_delete(self, mocked_post, mocked_delete):
        """Kiểm tra TTL hết hạn bằng cách ép expires_at về 0, gọi cleanup_expired(), rồi xác nhận DELETE đúng URL, có API key và IP bị xóa khỏi bộ nhớ"""
        mocked_post.return_value = SimpleNamespace(status_code=200, text="ok")
        mocked_delete.return_value = SimpleNamespace(status_code=200, text="ok")
        self.assertTrue(self.block(duration=1))
        self.blocker.active_blocks[self.valid_ip].expires_at = 0

        expired_ips = self.blocker.cleanup_expired()

        self.assertIn(self.valid_ip, expired_ips)
        mocked_delete.assert_called_once()
        self.assertEqual(
            mocked_delete.call_args.args[0],
            f"{self.module1_url}/{self.valid_ip}",
        )
        self.assertEqual(mocked_delete.call_args.kwargs["headers"]["X-API-Key"], self.api_key)
        self.assertNotIn(self.valid_ip, self.blocker.active_blocks)

    @patch("module4_ids.detection_engine.auto_block.blocker.requests.post")
    def test_permanent_block(self, mocked_post):
        """Kiểm tra duration_seconds=0 tạo block không hết hạn bằng cách xác nhận is_expired() là False và expires_at là NEVER"""
        mocked_post.return_value = SimpleNamespace(status_code=200, text="ok")

        self.assertTrue(self.block(duration=0))

        entry = self.blocker.active_blocks[self.valid_ip]
        self.assertFalse(entry.is_expired())
        self.assertEqual(entry.to_dict()["expires_at"], "NEVER")

class TestAPI(unittest.TestCase):
    def setUp(self):
        # ẩn log console từ các thành phần được gọi trong test
        quiet_print = patch("builtins.print")
        quiet_print.start()
        self.addCleanup(quiet_print.stop)
        self.client = TestClient(ids_main.app)
        ids_main.alerts_history.clear()
        ids_main.stats_data["total_requests"] = 0
        ids_main.stats_data["total_attacks"] = 0
        for counters in (ids_main.stats_data["attacks_by_type"], ids_main.stats_data["attacks_by_severity"]):
            for key in counters:
                counters[key] = 0
        ids_main.auto_blocker.active_blocks.clear()

    def tearDown(self):
        self.client.close()

    def test_clean_ingest(self):
        """Kiểm tra ingest request sạch bằng POST dữ liệu mẫu; xác nhận HTTP 200, status=clean và total_requests tăng lên 1"""
        response = self.client.post("/api/v1/logs/ingest", json={"client_ip": "198.51.100.40"})

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["status"], "clean")
        self.assertEqual(self.client.get("/api/v1/stats").json()["total_requests"], 1)

    def test_read_api_shapes(self):
        """Kiểm tra GET stats, alerts và blacklist; xác nhận HTTP 200, các khóa bắt buộc có mặt và hai danh sách rỗng khi chưa có dữ liệu"""
        stats = self.client.get("/api/v1/stats")
        alerts = self.client.get("/api/v1/alerts")
        blacklist = self.client.get("/api/v1/blacklist")

        self.assertEqual(stats.status_code, 200)
        self.assertIn("total_requests", stats.json())
        self.assertIn("attacks_by_type", stats.json())
        self.assertEqual(alerts.status_code, 200)
        self.assertEqual(alerts.json()["status"], "success")
        self.assertEqual(alerts.json()["alerts"], [])
        self.assertEqual(blacklist.status_code, 200)
        self.assertEqual(blacklist.json()["status"], "success")
        self.assertEqual(blacklist.json()["blacklist"], [])

    def test_websocket_alerts(self):
        """Kiểm tra WebSocket bằng kết nối test: nhận INIT_DATA đầu tiên, gửi sự kiện XSS giả lập qua ingest, rồi xác nhận nhận NEW_ALERT với attack_type=XSS"""
        match = SimpleNamespace(
            attack_type="XSS",
            rule_id="CRS-941100",
            rule_name="XSS test rule",
            severity="HIGH",
            description="XSS test alert",
            target_field="query_params.q",
            matched_value="<script>alert(1)</script>",
        )
        with patch.object(ids_main.pattern_matcher, "scan_request", return_value=match), \
             patch.object(ids_main.auto_blocker, "block_ip", return_value=True):
            with self.client.websocket_connect("/ws/alerts") as websocket:
                initial = websocket.receive_json()
                self.assertEqual(initial["type"], "INIT_DATA")
                response = self.client.post("/api/v1/logs/ingest", json={
                    "client_ip": "198.51.100.52",
                    "decoded_request_path": "/search?q=test",
                    "method": "GET",
                })
                self.assertEqual(response.status_code, 200)
                pushed = websocket.receive_json()
                self.assertEqual(pushed["type"], "NEW_ALERT")
                self.assertEqual(pushed["alert"]["attack_type"], "XSS")

    def test_attack_map(self):
        """Kiểm tra attack-map trả đúng IP và tọa độ; gọi resolver nhiều lần cho cùng IP rồi so sánh latitude/longitude để xác nhận kết quả ổn định"""
        geo = resolve_ip_geo("198.51.100.60")
        ids_main.alerts_history.append({
            "client_ip": "198.51.100.60", "attack_type": "XSS", "severity": "HIGH",
            "timestamp": "2026-11-14T00:00:00Z", "geo": geo,
        })

        first = self.client.get("/api/v1/attack-map").json()["points"][0]
        second_geo = resolve_ip_geo("198.51.100.60")

        self.assertEqual(first["ip"], "198.51.100.60")
        self.assertEqual((first["lat"], first["lng"]), (second_geo["lat"], second_geo["lng"]))
        self.assertEqual(resolve_ip_geo("198.51.100.60"), second_geo)

if __name__ == "__main__":
    unittest.main()
