"""Unit tests for /health endpoint (TC-OPS-01) and secrets/network hardening (TC-OPS-04, TC-NET-02)."""

import importlib
import os
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from m4_ids.m4_ids_engine.detection_engine import main as ids_main
from m4_ids.m4_ids_engine.detection_engine.auto_block import blocker as blocker_mod


class TestHealthEndpoint(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(ids_main.app)

    def tearDown(self):
        self.client.close()

    def test_health_returns_200_with_required_fields(self):
        resp = self.client.get("/health")
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertEqual(body["status"], "healthy")
        self.assertEqual(body["service"], "m4_ids_engine")
        self.assertEqual(body["storage"], "ok")

    def test_health_returns_503_when_storage_unhealthy(self):
        with patch.object(ids_main.state_store, "ping", return_value=False):
            resp = self.client.get("/health")
        self.assertEqual(resp.status_code, 503)

    def test_health_requires_no_auth_for_docker_probe(self):
        with patch.dict(os.environ, {"MODULE4_ADMIN_API_KEY": "super-secret"}):
            resp = self.client.get("/health")
        self.assertEqual(resp.status_code, 200)


class TestBlockerSecurityHardening(unittest.TestCase):
    def test_no_hardcoded_api_key_default_in_blocker(self):
        source = Path(blocker_mod.__file__).read_text(encoding="utf-8")
        self.assertNotIn("m4-secret-token-key", source)
        with patch.dict(os.environ, {}, clear=True):
            reloaded = importlib.reload(blocker_mod)
            self.assertEqual(reloaded.MODULE1_API_KEY, "")
        importlib.reload(blocker_mod)

    def test_no_localhost_default_in_module1_url(self):
        source = Path(blocker_mod.__file__).read_text(encoding="utf-8")
        self.assertNotIn("localhost", source)
        with patch.dict(os.environ, {}, clear=True):
            reloaded = importlib.reload(blocker_mod)
            self.assertEqual(reloaded.MODULE1_API_URL, "http://m1_proxy_core:8001/api/v1/blacklist")
        importlib.reload(blocker_mod)

    @patch("m4_ids.m4_ids_engine.detection_engine.auto_block.blocker.requests.post")
    def test_missing_api_key_logs_warning_when_not_required(self, mocked_post):
        mocked_post.return_value = SimpleNamespace(status_code=200, text="ok")
        with patch.dict(os.environ, {"REQUIRE_MODULE1_API_KEY": "false"}, clear=True):
            b = blocker_mod.AutoBlocker("http://m1_proxy_core:8001/api/v1/blacklist")
            with self.assertLogs(blocker_mod.logger, level="WARNING"):
                ok = b.block_ip("198.51.100.80", "XSS", "HIGH", "CRS-941100", "xss", {})
        self.assertTrue(ok)
        self.assertNotIn("X-API-Key", mocked_post.call_args.kwargs["headers"])

    @patch("m4_ids.m4_ids_engine.detection_engine.auto_block.blocker.requests.post")
    def test_missing_api_key_fails_closed_when_require_flag_true(self, mocked_post):
        with patch.dict(os.environ, {"REQUIRE_MODULE1_API_KEY": "true"}, clear=True):
            b = blocker_mod.AutoBlocker("http://m1_proxy_core:8001/api/v1/blacklist")
            ok = b.block_ip("198.51.100.81", "XSS", "HIGH", "CRS-941100", "xss", {})
        self.assertFalse(ok)
        mocked_post.assert_not_called()

    @patch("m4_ids.m4_ids_engine.detection_engine.auto_block.blocker.requests.post")
    def test_present_api_key_succeeds_when_require_flag_true(self, mocked_post):
        mocked_post.return_value = SimpleNamespace(status_code=201, text="created")
        with patch.dict(
            os.environ,
            {"REQUIRE_MODULE1_API_KEY": "true", "MODULE1_API_KEY": "runtime-secret-key"},
            clear=True,
        ):
            b = blocker_mod.AutoBlocker("http://m1_proxy_core:8001/api/v1/blacklist")
            ok = b.block_ip("198.51.100.82", "XSS", "HIGH", "CRS-941100", "xss", {})
        self.assertTrue(ok)
        self.assertEqual(mocked_post.call_args.kwargs["headers"]["X-API-Key"], "runtime-secret-key")


if __name__ == "__main__":
    unittest.main()
