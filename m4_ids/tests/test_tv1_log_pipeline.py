"""Regression tests for Tran Thuan's Traefik access-log pipeline."""

import io
import json
import os
import re
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from datetime import datetime, timedelta
from importlib.util import find_spec, module_from_spec
from pathlib import Path
from unittest.mock import Mock, patch

try:
    import yaml
except ImportError:  # PyYAML chỉ cần cho test cấu hình, engine không phụ thuộc
    yaml = None

MODULE4_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = MODULE4_DIR.parent
TRAEFIK_LOG_PATH = "/var/log/traefik/access.log"
INGEST_PATH = "/api/v1/logs/ingest"


def load_yaml(path):
    # dynamic_conf.yml dùng Go template của Traefik, thay bằng chuỗi để YAML đọc được
    text = re.sub(r"\{\{.*?\}\}", '"templated"', path.read_text(encoding="utf-8"))
    return yaml.safe_load(text)


class TestLogPipeline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Load an isolated copy of the runner with a mocked HTTP client.
        spec = find_spec("m4_ids.m4_logstash.pipeline_runner")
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


@unittest.skipIf(yaml is None, "Cần PyYAML để đọc cấu hình Traefik và Docker Compose")
class TestPipelineConfiguration(unittest.TestCase):
    """TV1-06: cấu hình Traefik, ForwardAuth, Logstash và Compose trỏ đúng vào nhau."""

    def test_06_traefik_writes_unbuffered_json_access_log(self):
        config = load_yaml(MODULE4_DIR / "dev" / "traefik_config" / "traefik.yml")
        access_log = config["accessLog"]

        self.assertEqual(access_log["format"], "json")
        self.assertEqual(access_log["bufferingSize"], 0)
        self.assertEqual(access_log["filePath"], TRAEFIK_LOG_PATH)

        headers = access_log["fields"]["headers"]
        self.assertEqual(headers["defaultMode"], "drop")
        for name in ("User-Agent", "Referer", "X-Forwarded-For"):
            with self.subTest(header=name):
                self.assertEqual(headers["names"][name], "keep")
        for name in ("Authorization", "Cookie"):
            with self.subTest(header=name):
                self.assertEqual(headers["names"][name], "drop")

        # Không tin X-Forwarded-For do client tự gửi
        self.assertIs(config["entryPoints"]["web"]["forwardedHeaders"]["insecure"], False)
        self.assertIn("ping", config)

    def test_07_forward_auth_checks_module1_blacklist(self):
        http = load_yaml(MODULE4_DIR / "dev" / "traefik_config" / "dynamic_conf.yml")["http"]
        middleware_name = "module1-blacklist-check"

        for name, router in http["routers"].items():
            with self.subTest(router=name):
                self.assertIn(middleware_name, router["middlewares"])

        forward_auth = http["middlewares"][middleware_name]["forwardAuth"]
        self.assertEqual(forward_auth["address"], "http://m1_proxy_core:8001/api/v1/check-ip")
        self.assertIs(forward_auth["trustForwardHeader"], False)
        self.assertIn("X-Blacklist-Status", forward_auth["authResponseHeaders"])

    def test_08_logstash_reads_traefik_file_and_posts_to_ingest(self):
        pipeline_dir = MODULE4_DIR / "m4_logstash" / "config" / "pipeline"
        conf = (pipeline_dir / "traefik_access_log.conf").read_text(encoding="utf-8")
        input_block, _, rest = conf.partition("filter {")
        filter_block, _, output_block = rest.partition("output {")

        file_input = re.search(r"file\s*\{(.*?)\}", input_block, re.S).group(1)
        self.assertRegex(file_input, rf'path\s*=>\s*"{re.escape(TRAEFIK_LOG_PATH)}"')
        self.assertRegex(file_input, r'sincedb_path\s*=>\s*"/usr/share/logstash/data/\.sincedb_traefik"')
        self.assertRegex(file_input, r'codec\s*=>\s*"json"')

        self.assertRegex(filter_block, r'"_jsonparsefailure"\s+in\s+\[tags\]\s*\{\s*drop\s*\{\s*\}')
        ruby_path = re.search(r'ruby\s*\{\s*path\s*=>\s*"([^"]+)"', filter_block).group(1)
        self.assertTrue(ruby_path.startswith("/usr/share/logstash/pipeline/"))
        self.assertTrue((pipeline_dir / Path(ruby_path).name).is_file())

        self.assertRegex(output_block, rf'url\s*=>\s*"http://m4_ids_engine:8400{re.escape(INGEST_PATH)}"')
        self.assertRegex(output_block, r'http_method\s*=>\s*"post"')

        pipelines = load_yaml(MODULE4_DIR / "m4_logstash" / "config" / "pipelines.yml")
        self.assertEqual(pipelines[0]["path.config"], "/usr/share/logstash/pipeline/traefik_access_log.conf")

    def test_09_compose_shares_log_volume_and_service_names(self):
        self.assertEqual(MODULE4_DIR.name, "m4_ids")
        m4_compose = load_yaml(MODULE4_DIR / "docker-compose.yml")
        self.assertNotIn("volumes", m4_compose)
        m4_services = m4_compose["services"]
        self.assertEqual(set(m4_services.keys()), {"m4_ids_engine", "m4_logstash"})
        self.assertTrue(any(re.search(r"(?:^|:|-)8400\}?:8400$", str(p)) for p in m4_services["m4_ids_engine"]["ports"]))
        self.assertIn("./m4_ids_engine/config:/app/config:ro", m4_services["m4_ids_engine"]["volumes"])
        self.assertIn("./m4_ids_engine/data:/app/data", m4_services["m4_ids_engine"]["volumes"])
        self.assertIn("./m4_logstash/logs/traefik:/var/log/traefik:ro", m4_services["m4_logstash"]["volumes"])
        self.assertIn("./m4_logstash/data:/usr/share/logstash/data", m4_services["m4_logstash"]["volumes"])
        self.assertIn("proxy_system", m4_compose["networks"])

        dev_compose = MODULE4_DIR / "docker-compose.dev.yml"
        with self.subTest(compose=dev_compose.relative_to(REPO_ROOT).as_posix()):
            data = load_yaml(dev_compose)
            self.assertNotIn("volumes", data)
            services = data["services"]
            traefik_volumes = services["m1_traefik"]["volumes"]
            self.assertIn("./m4_logstash/logs/traefik:/var/log/traefik", traefik_volumes)
            self.assertIn("m1_proxy_core", services)
            self.assertIn("m4_ids_engine", services)
            if "m4_logstash" in services:
                logstash_volumes = services["m4_logstash"]["volumes"]
                self.assertIn("./m4_logstash/logs/traefik:/var/log/traefik:ro", logstash_volumes)
                self.assertTrue(any(v.endswith(":/usr/share/logstash/pipeline:ro") for v in logstash_volumes))

    def test_10_python_runner_defaults_match_pipeline(self):
        spec = find_spec("m4_ids.m4_logstash.pipeline_runner")
        runner = module_from_spec(spec)
        overrides = ("TRAEFIK_LOG_PATH", "DETECTION_ENGINE_URL")
        clean_env = {k: v for k, v in os.environ.items() if k not in overrides}
        with patch.dict("os.environ", clean_env, clear=True), \
             patch.dict(sys.modules, {"requests": Mock(post=Mock(), RequestException=ConnectionError)}):
            spec.loader.exec_module(runner)

        self.assertEqual(runner.TRAEFIK_LOG_PATH, TRAEFIK_LOG_PATH)
        self.assertEqual(runner.DETECTION_ENGINE_URL, f"http://m4_ids_engine:8400{INGEST_PATH}")
        self.assertNotIn("localhost", runner.DETECTION_ENGINE_URL)
