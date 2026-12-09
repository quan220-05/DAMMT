"""Các kiểm thử nghiệm thu cho phần tự động chặn IP và Dashboard của Module 4.

Run from the repository root with:
    python -m unittest m4_ids.tests.test_auto_block_dashboard -v

Các kiểm thử giả lập Module 1, không cần khởi chạy dịch vụ proxy thật.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import unittest
from unittest.mock import patch
from pathlib import Path
from types import SimpleNamespace

import requests
from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from m4_ids.m4_ids_engine.detection_engine.auto_block.blocker import AutoBlocker
from m4_ids.m4_ids_engine.detection_engine.geo_resolver import resolve_ip_geo
from m4_ids.m4_ids_engine.detection_engine import main as ids_main
from m4_ids.m4_ids_engine.detection_engine.storage import IDSStateStore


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

    def addSubTest(self, test, subtest, err):
        # in cả lỗi nằm trong self.subTest(), mặc định unittest chỉ ghi ký tự F
        if err is not None:
            detail = self._exc_info_to_string(err, test)
            failed = issubclass(err[0], test.failureException)
            (self.failures if failed else self.errors).append((subtest, detail))
            self._write_case(test, f"{'FAIL' if failed else 'ERROR'} {subtest._subDescription()}", detail)

    def addSkip(self, test, reason):
        self.skipped.append((test, reason))
        self._write_case(test, f"SKIP ({reason})")

    def printErrors(self):
        # lỗi đã được in ngay dưới test tương ứng, không in lặp lại ở cuối
        pass


# Moved runner override inside __main__ so unittest discovery stays standard.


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

    @patch("m4_ids.m4_ids_engine.detection_engine.auto_block.blocker.requests.post")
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

    @patch("m4_ids.m4_ids_engine.detection_engine.auto_block.blocker.requests.post")
    def test_no_duplicate_block(self, mocked_post):
        """Kiểm tra block cùng một IP hai lần chỉ gọi POST Module 1 một lần bằng mock và assert_called_once()"""
        mocked_post.return_value = SimpleNamespace(status_code=200, text="ok")

        self.assertTrue(self.block())
        self.assertTrue(self.block())

        mocked_post.assert_called_once()

    @patch("m4_ids.m4_ids_engine.detection_engine.auto_block.blocker.requests.delete")
    @patch("m4_ids.m4_ids_engine.detection_engine.auto_block.blocker.requests.post")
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

    @patch("m4_ids.m4_ids_engine.detection_engine.auto_block.blocker.requests.post")
    def test_permanent_block(self, mocked_post):
        """Kiểm tra duration_seconds=0 tạo block không hết hạn bằng cách xác nhận is_expired() là False và expires_at là NEVER"""
        mocked_post.return_value = SimpleNamespace(status_code=200, text="ok")

        self.assertTrue(self.block(duration=0))

        entry = self.blocker.active_blocks[self.valid_ip]
        self.assertFalse(entry.is_expired())
        self.assertEqual(entry.to_dict()["expires_at"], "NEVER")

    @patch("m4_ids.m4_ids_engine.detection_engine.auto_block.blocker.requests.post")
    def test_module1_down_on_block(self, mocked_post):
        """Kiểm tra Module 1 mất kết nối hoặc timeout khi chặn: block_ip trả False, IP không bị ghi vào blacklist, lần sau gửi lại được"""
        for error in (requests.ConnectionError("down"), requests.Timeout("slow")):
            with self.subTest(error=type(error).__name__):
                mocked_post.reset_mock()
                mocked_post.side_effect = error
                self.assertFalse(self.block())
                self.assertNotIn(self.valid_ip, self.blocker.active_blocks)

        mocked_post.side_effect = None
        mocked_post.return_value = SimpleNamespace(status_code=200, text="ok")
        self.assertTrue(self.block())
        self.assertIn(self.valid_ip, self.blocker.active_blocks)

    @patch("m4_ids.m4_ids_engine.detection_engine.auto_block.blocker.requests.delete")
    @patch("m4_ids.m4_ids_engine.detection_engine.auto_block.blocker.requests.post")
    def test_module1_down_on_unblock(self, mocked_post, mocked_delete):
        """Kiểm tra Module 1 mất kết nối hoặc trả 500 khi gỡ chặn: unblock_ip trả False và IP vẫn nằm trong blacklist để thử lại khi TTL quét lần sau"""
        mocked_post.return_value = SimpleNamespace(status_code=200, text="ok")
        self.assertTrue(self.block(duration=1))
        self.blocker.active_blocks[self.valid_ip].expires_at = 0

        for failure in (requests.ConnectionError("down"), SimpleNamespace(status_code=500, text="error")):
            with self.subTest(failure=repr(failure)):
                if isinstance(failure, Exception):
                    mocked_delete.side_effect, mocked_delete.return_value = failure, None
                else:
                    mocked_delete.side_effect, mocked_delete.return_value = None, failure
                self.assertFalse(self.blocker.unblock_ip(self.valid_ip))
                self.assertEqual(self.blocker.cleanup_expired(), [])
                self.assertIn(self.valid_ip, self.blocker.active_blocks)

    @patch("m4_ids.m4_ids_engine.detection_engine.auto_block.blocker.requests.post")
    def test_reject_unblockable_ips(self, mocked_post):
        """Kiểm tra không chặn loopback, IP nội bộ, link-local, multicast, chuỗi không phải IP; Module 1 không bị gọi"""
        mocked_post.return_value = SimpleNamespace(status_code=200, text="ok")
        env = {k: v for k, v in os.environ.items() if k != "ALLOW_PRIVATE_BLOCKS"}
        rejected = (
            "127.0.0.1", "::1", "0.0.0.0", "10.0.0.5", "172.16.0.1", "192.168.1.10",
            "169.254.1.1", "224.0.0.1", "fd00::1", "::ffff:127.0.0.1",
            "", "not-an-ip", "<script>alert(1)</script>", "198.51.100.1/24", "999.1.1.1",
        )
        with patch.dict(os.environ, env, clear=True):
            for ip in rejected:
                with self.subTest(ip=ip):
                    self.assertFalse(self.block(ip=ip) if ip else self.blocker.block_ip(
                        "", "XSS", "HIGH", "CRS-941100", "test", {}))
            mocked_post.assert_not_called()
            self.assertEqual(self.blocker.active_blocks, {})

            self.assertTrue(self.block(ip="203.0.113.9"))
            mocked_post.assert_called_once()

    @patch("m4_ids.m4_ids_engine.detection_engine.auto_block.blocker.requests.post")
    def test_private_ip_allowed_only_when_enabled(self, mocked_post):
        """Kiểm tra IP nội bộ chỉ bị chặn khi bật ALLOW_PRIVATE_BLOCKS=true (dùng cho demo Docker); loopback vẫn luôn bị từ chối"""
        mocked_post.return_value = SimpleNamespace(status_code=200, text="ok")
        with patch.dict(os.environ, {"ALLOW_PRIVATE_BLOCKS": "true"}):
            self.assertTrue(self.block(ip="172.18.0.1"))
            self.assertFalse(self.block(ip="127.0.0.1"))

class TestAPI(unittest.TestCase):
    def setUp(self):
        # ẩn log console từ các thành phần được gọi trong test
        quiet_print = patch("builtins.print")
        quiet_print.start()
        self.addCleanup(quiet_print.stop)
        orig_store = ids_main.state_store
        orig_blocker_store = ids_main.auto_blocker.store
        test_store = IDSStateStore(":memory:")
        ids_main.state_store = test_store
        ids_main.auto_blocker.store = test_store
        self.addCleanup(test_store.close)
        self.addCleanup(setattr, ids_main, "state_store", orig_store)
        self.addCleanup(setattr, ids_main.auto_blocker, "store", orig_blocker_store)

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

    @patch("m4_ids.m4_ids_engine.detection_engine.auto_block.blocker.requests.delete")
    @patch("m4_ids.m4_ids_engine.detection_engine.auto_block.blocker.requests.post")
    def test_admin_api_requires_key(self, mocked_post, mocked_delete):
        """Kiểm tra API chặn/gỡ chặn thủ công: thiếu khóa, sai khóa hoặc server chưa cấu hình khóa đều trả 401 và không gọi Module 1; đúng khóa thì thành công"""
        mocked_post.return_value = SimpleNamespace(status_code=200, text="ok")
        mocked_delete.return_value = SimpleNamespace(status_code=200, text="ok")
        ip = "198.51.100.70"
        body = {"ip": ip, "duration_seconds": 60}

        with patch.dict(os.environ, {"MODULE4_ADMIN_API_KEY": ""}):
            self.assertEqual(self.client.post("/api/v1/blacklist", json=body,
                                              headers={"X-API-Key": "anything"}).status_code, 401)

        with patch.dict(os.environ, {"MODULE4_ADMIN_API_KEY": "test-admin-key"}):
            for headers in ({}, {"X-API-Key": "wrong-key"}):
                with self.subTest(headers=headers):
                    self.assertEqual(self.client.post("/api/v1/blacklist", json=body, headers=headers).status_code, 401)
                    self.assertEqual(self.client.delete(f"/api/v1/blacklist/{ip}", headers=headers).status_code, 401)
            mocked_post.assert_not_called()
            mocked_delete.assert_not_called()

            good = {"X-API-Key": "test-admin-key"}
            self.assertEqual(self.client.post("/api/v1/blacklist", json=body, headers=good).status_code, 200)
            self.assertIn(ip, ids_main.auto_blocker.active_blocks)
            self.assertEqual(self.client.delete(f"/api/v1/blacklist/{ip}", headers=good).status_code, 200)
            self.assertNotIn(ip, ids_main.auto_blocker.active_blocks)

    @patch("m4_ids.m4_ids_engine.detection_engine.auto_block.blocker.requests.post")
    def test_ingest_rejects_script_in_client_ip(self, mocked_post):
        """Kiểm tra client_ip chứa script không lọt vào alert: engine chuẩn hóa thành chuỗi rỗng và không gửi lệnh chặn sang Module 1"""
        response = self.client.post("/api/v1/logs/ingest", json={
            "client_ip": "<img src=x onerror=alert(1)>",
            "decoded_request_path": "/?q=1 UNION SELECT password",
        })

        alert = response.json()["alert"]
        self.assertEqual(alert["client_ip"], "")
        self.assertFalse(alert["blocked"])
        mocked_post.assert_not_called()


DASHBOARD_JS = REPO_ROOT / "m4_ids" / "m4_ids_engine" / "dashboard" / "static" / "app.js"


class TestDashboardEscaping(unittest.TestCase):
    def setUp(self):
        self.source = DASHBOARD_JS.read_text(encoding="utf-8")

    def test_innerhtml_templates_escape_alert_data(self):
        """Kiểm tra mọi dữ liệu alert/blacklist chèn vào innerHTML (client_ip, ip, reason, attack_type, URL...) đều đi qua escapeHtml"""
        bodies = re.findall(r"\.innerHTML\s*=\s*[\w.]*?\.map\(\w+\s*=>\s*\{(.*?)\}\)\.join", self.source, re.S)
        # chỉ xét chuỗi HTML được return, biến trung gian được escape khi chèn vào đây
        templates = [m for body in bodies for m in re.findall(r"return\s*`(.*?)`;", body, re.S)]
        self.assertGreaterEqual(len(templates), 2, "Không tìm thấy bảng alert và blacklist trong app.js")

        for body in templates:
            for expr in re.findall(r"\$\{(.*?)\}", body):
                if not re.search(r"\b(?:a|b|ev)\.\w+", expr):
                    continue  # biến cục bộ đã escape hoặc giá trị cố định
                if re.fullmatch(r"\s*[\w.]+\s*\?\s*'[^']*'\s*:\s*'[^']*'\s*", expr):
                    continue  # dữ liệu chỉ dùng làm điều kiện, kết quả là chuỗi cố định
                with self.subTest(expr=expr):
                    self.assertTrue(expr.strip().startswith("escapeHtml("), f"Chưa escape: ${{{expr}}}")

    @unittest.skipUnless(shutil.which("node"), "Cần Node.js để chạy hàm escapeHtml của dashboard")
    def test_escape_html_function(self):
        """Kiểm tra hàm escapeHtml của dashboard thay & < > \" ' bằng thực thể HTML khi chạy bằng Node.js"""
        function = re.search(r"function escapeHtml\(str\) \{.*?\n\}", self.source, re.S).group(0)
        payload = "<img src=x onerror=\"alert('x')\">&"
        script = f"{function}\nprocess.stdout.write(escapeHtml({json.dumps(payload)}));"

        output = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True).stdout

        self.assertEqual(output, "&lt;img src=x onerror=&quot;alert(&#039;x&#039;)&quot;&gt;&amp;")

if __name__ == "__main__":
    unittest.TextTestRunner.resultclass = PrettyTestResult
    unittest.main()
