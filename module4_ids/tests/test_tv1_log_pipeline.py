"""Regression tests for Tran Thuan's Traefik access-log pipeline."""

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from datetime import datetime, timedelta
from importlib.util import find_spec, module_from_spec
from pathlib import Path
from unittest.mock import Mock, patch


class TestLogPipeline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Load an isolated copy of the runner with a mocked HTTP client.
        spec = find_spec("module4_ids.logstash.pipeline_runner")
        if spec is None or spec.loader is None:
            raise ImportError("Cannot find the Traefik log pipeline runner")
        cls.pipeline_runner = module_from_spec(spec)
        with patch.dict(sys.modules, {"requests": Mock(post=Mock(), RequestException=ConnectionError)}):
            spec.loader.exec_module(cls.pipeline_runner)
        cls.parser = cls.pipeline_runner.TraefikLogParser

    def test_01_url_decoding_preserves_query_values(self):
        cases = (
            (
                "/search?q=O%27Reilly+%3D+a%26b",
                "/search?q=O'Reilly = a&b",
                {"q": "O'Reilly = a&b"},
            ),
            (
                "/search?q=%252e",
                "/search?q=%2e",
                {"q": "%2e"},
            ),
            ("/a+b%3Fc?q=a%2Bb", "/a+b?c?q=a+b", {"q": "a+b"}),
        )
        for raw_path, decoded_path, query_params in cases:
            with self.subTest(raw_path=raw_path):
                event = self.parser.parse_and_normalize({"RequestPath": raw_path})
                self.assertEqual(event["raw_request_path"], raw_path)
                self.assertEqual(event["decoded_request_path"], decoded_path)
                self.assertEqual(event["uri_stem"], decoded_path.rsplit("?", 1)[0])
                self.assertEqual(event["query_params"], query_params)

    def test_02_repeated_query_parameter_retains_all_values(self):
        event = self.parser.parse_and_normalize({
            "RequestPath": "/products?id=1&id=2&sort=asc",
        })

        self.assertEqual(event["uri_stem"], "/products")
        self.assertEqual(event["query_string"], "id=1&id=2&sort=asc")
        self.assertEqual(event["query_params"], {"id": ["1", "2"], "sort": "asc"})

    def test_03_incomplete_or_invalid_log_keeps_normalized_schema(self):
        required_fields = {
            "client_ip", "method", "raw_request_path", "decoded_request_path",
            "uri_stem", "query_string", "query_params", "user_agent", "referer",
            "status_code", "timestamp",
        }
        for raw_log, expected_status in (
            ({}, 0),
            ({"DownstreamStatus": "not-a-status"}, 0),
            ({"DownstreamStatus": "401", "StartUTC": "2026-11-13T08:30:00Z"}, 401),
        ):
            with self.subTest(raw_log=raw_log):
                event = self.parser.parse_and_normalize(raw_log)
                self.assertLessEqual(required_fields, event.keys())
                self.assertIsInstance(event["status_code"], int)
                self.assertEqual(event["status_code"], expected_status)
                self.assertEqual(event["query_params"], {})
                self.assertEqual(event["user_agent"], "")
                self.assertEqual(event["referer"], "")
                timestamp = datetime.fromisoformat(event["timestamp"])
                self.assertEqual(timestamp.utcoffset(), timedelta(0))
                if "StartUTC" in raw_log:
                    self.assertEqual(timestamp, datetime.fromisoformat(raw_log["StartUTC"]))

    def test_04_client_ip_uses_connection_address(self):
        cases = (
            ({"ClientHost": "192.0.2.10:54321"}, "192.0.2.10"),
            ({"ClientHost": "2001:db8::10"}, "2001:db8::10"),
            ({"ClientHost": "[2001:db8::10]:54321"}, "2001:db8::10"),
            ({"ClientAddr": "[2001:db8::10]:54321"}, "2001:db8::10"),
            ({"ClientAddr": "192.0.2.10:54321", "ClientHost": "198.51.100.9"}, "192.0.2.10"),
            ({"request_X-Forwarded-For": "198.51.100.9"}, ""),
            (
                {
                    "ClientHost": "192.0.2.10",
                    "request_X-Forwarded-For": "198.51.100.9, 192.0.2.10",
                },
                "192.0.2.10",
            ),
        )
        for raw_log, expected_ip in cases:
            with self.subTest(raw_log=raw_log):
                event = self.parser.parse_and_normalize(raw_log)
                self.assertEqual(event["client_ip"], expected_ip)

    def test_05_tail_continues_after_invalid_json_and_engine_outage(self):
        class EndOfTest(Exception):
            pass

        ingest_url = "http://ids.test/api/v1/logs/ingest"
        attempted_paths = []
        delivered_paths = []

        def post_log(url, *, json, timeout):
            path = json["raw_request_path"]
            attempted_paths.append(path)
            if len(attempted_paths) == 1:
                raise ConnectionError("Simulated engine outage")
            delivered_paths.append(path)
            return Mock(status_code=200)

        with tempfile.TemporaryDirectory() as directory:
            log_file = Path(directory) / "access.log"
            log_file.touch()
            poll_count = 0

            def on_poll(_seconds):
                nonlocal poll_count
                poll_count += 1
                if poll_count == 1:
                    with log_file.open("a", encoding="utf-8") as stream:
                        stream.write("{invalid JSON}\n")
                        for path in ("/during-outage", "/after-outage"):
                            stream.write(json.dumps({"RequestPath": path}) + "\n")
                if "/after-outage" in delivered_paths or poll_count >= 10:
                    raise EndOfTest

            with (
                patch.object(self.pipeline_runner, "DETECTION_ENGINE_URL", ingest_url),
                patch.object(self.pipeline_runner.requests, "post", side_effect=post_log) as post,
                patch.object(self.pipeline_runner.time, "sleep", side_effect=on_poll),
                redirect_stderr(io.StringIO()),
                self.assertRaises(EndOfTest),
            ):
                self.pipeline_runner.tail_log_file(str(log_file))

        self.assertEqual(attempted_paths, ["/during-outage", "/during-outage", "/after-outage"])
        self.assertEqual(delivered_paths, ["/during-outage", "/after-outage"])
        self.assertTrue(all(call.args == (ingest_url,) for call in post.call_args_list))
