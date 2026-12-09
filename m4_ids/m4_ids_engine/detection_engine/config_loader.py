"""
Read-only JSON Configuration Loader for Module 4 Detection Engine.
Precedence: Environment Variables > JSON config file (/app/config/ids_config.json) > Built-in defaults.
"""

import copy
import json
import logging
import os
from typing import Any, Dict, Optional

logger = logging.getLogger(__name__)

DEFAULT_CONFIG: Dict[str, Any] = {
    "engine": {
        "max_alerts_stored": 500,
        "cleanup_interval_seconds": 1,
        "data_dir": "/app/data",
        "log_dir": "/app/logs",
        "log_level": "INFO",
    },
    "brute_force": {
        "window_seconds": 30,
        "max_failures": 5,
        "sensitive_endpoints": [
            "/login",
            "/auth",
            "/api/v1/auth",
            "/api/v1/login",
            "/wp-login.php",
            "/admin",
            "/administrator",
            "/signin",
            "/user/login",
            "/api/auth/login",
            "/token",
            "/session",
        ],
    },
    "rate_anomaly": {
        "window_seconds": 20,
        "max_error_requests": 10,
    },
    "auto_block": {
        "default_block_duration": 3600,
        "allow_private_blocks": False,
        "request_timeout_seconds": 3.0,
    },
}


def _deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    """Recursively merge override dictionary into a copy of base."""
    merged = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def load_config(config_path: Optional[str] = None) -> Dict[str, Any]:
    """
    Load non-secret engine configuration strictly in read-only mode.
    Falls back cleanly to DEFAULT_CONFIG when the config file is absent or malformed.
    """
    config = copy.deepcopy(DEFAULT_CONFIG)
    resolved_path = config_path if config_path is not None else os.getenv("IDS_CONFIG_PATH", "/app/config/ids_config.json")

    if resolved_path and os.path.isfile(resolved_path):
        try:
            with open(resolved_path, "r", encoding="utf-8") as handle:
                parsed = json.load(handle)
            if isinstance(parsed, dict):
                config = _deep_merge(config, parsed)
            else:
                logger.warning("Config file %s does not contain a JSON object; using defaults.", resolved_path)
        except (OSError, ValueError) as error:
            logger.warning("Failed to load config from %s (%s); using defaults.", resolved_path, error)

    # Environment overrides take precedence over config file values
    if os.getenv("IDS_DATA_DIR"):
        config["engine"]["data_dir"] = os.getenv("IDS_DATA_DIR", config["engine"]["data_dir"])
    if os.getenv("IDS_LOG_DIR"):
        config["engine"]["log_dir"] = os.getenv("IDS_LOG_DIR", config["engine"]["log_dir"])
    if os.getenv("MAX_ALERTS_STORED"):
        try:
            config["engine"]["max_alerts_stored"] = max(1, int(os.environ["MAX_ALERTS_STORED"]))
        except ValueError:
            logger.warning("Invalid MAX_ALERTS_STORED value; keeping %s.", config["engine"]["max_alerts_stored"])
    if os.getenv("DEFAULT_BLOCK_DURATION"):
        try:
            config["auto_block"]["default_block_duration"] = max(0, int(os.environ["DEFAULT_BLOCK_DURATION"]))
        except ValueError:
            logger.warning("Invalid DEFAULT_BLOCK_DURATION value; keeping %s.", config["auto_block"]["default_block_duration"])
    if os.getenv("ALLOW_PRIVATE_BLOCKS") is not None:
        config["auto_block"]["allow_private_blocks"] = os.getenv("ALLOW_PRIVATE_BLOCKS", "").lower() == "true"

    return config
