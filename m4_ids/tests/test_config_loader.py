"""Unit tests for read-only JSON configuration loader (TC-VOL-03, TC-OPS-04)."""

import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from m4_ids.m4_ids_engine.detection_engine.config_loader import DEFAULT_CONFIG, load_config


class TestConfigLoader(unittest.TestCase):
    def test_loads_defaults_when_config_file_missing(self):
        with patch.dict(os.environ, {}, clear=True):
            cfg = load_config("/nonexistent/path/ids_config.json")
        self.assertEqual(cfg["brute_force"]["window_seconds"], 30)
        self.assertEqual(cfg["brute_force"]["max_failures"], 5)
        self.assertEqual(cfg["rate_anomaly"]["max_error_requests"], 10)
        self.assertEqual(cfg["engine"]["max_alerts_stored"], 500)

    def test_loads_thresholds_from_ro_json_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "ids_config.json"
            cfg_path.write_text(
                json.dumps({
                    "brute_force": {"window_seconds": 45, "max_failures": 8},
                    "engine": {"max_alerts_stored": 250},
                }),
                encoding="utf-8",
            )
            os.chmod(cfg_path, stat.S_IREAD)
            try:
                with patch.dict(os.environ, {}, clear=True):
                    cfg = load_config(str(cfg_path))
            finally:
                os.chmod(cfg_path, stat.S_IWRITE | stat.S_IREAD)

        self.assertEqual(cfg["brute_force"]["window_seconds"], 45)
        self.assertEqual(cfg["brute_force"]["max_failures"], 8)
        self.assertEqual(cfg["engine"]["max_alerts_stored"], 250)
        self.assertEqual(cfg["rate_anomaly"]["window_seconds"], DEFAULT_CONFIG["rate_anomaly"]["window_seconds"])

    def test_env_vars_override_config_file_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "ids_config.json"
            cfg_path.write_text(json.dumps({"auto_block": {"default_block_duration": 900}}), encoding="utf-8")
            with patch.dict(
                os.environ,
                {
                    "DEFAULT_BLOCK_DURATION": "120",
                    "ALLOW_PRIVATE_BLOCKS": "true",
                    "MAX_ALERTS_STORED": "150",
                },
                clear=True,
            ):
                cfg = load_config(str(cfg_path))

        self.assertEqual(cfg["auto_block"]["default_block_duration"], 120)
        self.assertTrue(cfg["auto_block"]["allow_private_blocks"])
        self.assertEqual(cfg["engine"]["max_alerts_stored"], 150)

    def test_invalid_json_falls_back_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "broken.json"
            cfg_path.write_text("{not valid json", encoding="utf-8")
            with patch.dict(os.environ, {}, clear=True):
                cfg = load_config(str(cfg_path))
        self.assertEqual(cfg["brute_force"]["max_failures"], 5)

    def test_config_file_is_never_written_to_ro_compatible(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "ro.json"
            raw = json.dumps({"engine": {"log_level": "WARNING"}})
            cfg_path.write_text(raw, encoding="utf-8")
            os.chmod(cfg_path, stat.S_IREAD)
            try:
                cfg = load_config(str(cfg_path))
                self.assertEqual(cfg["engine"]["log_level"], "WARNING")
                self.assertEqual(cfg_path.read_text(encoding="utf-8"), raw)
            finally:
                os.chmod(cfg_path, stat.S_IWRITE | stat.S_IREAD)

    def test_no_secrets_present_in_repo_config_files(self):
        engine_cfg = (REPO_ROOT / "m4_ids" / "m4_ids_engine" / "config" / "ids_config.json").read_text(encoding="utf-8")
        self.assertNotIn("m4-secret-token-key", engine_cfg)
        parsed = json.loads(engine_cfg)
        flat_keys = " ".join(
            k.lower() for section in parsed.values() if isinstance(section, dict) for k in section.keys()
        )
        for forbidden in ("api_key", "secret", "password", "token"):
            self.assertNotIn(forbidden, flat_keys)


if __name__ == "__main__":
    unittest.main()
