"""
High-Performance Real-Time Log Pipeline & Parser (Logstash-Compatible Engine).
Tails Traefik access.log in JSON format, normalizes, extracts fields (URL, query params, headers),
and ships them to the Detection Engine.
"""

import os
import sys
import time
import json
import urllib.parse
from ipaddress import ip_address
from typing import Dict, Any
import requests

DETECTION_ENGINE_URL = os.getenv("DETECTION_ENGINE_URL", "http://m4_ids_engine:8400/api/v1/logs/ingest")
TRAEFIK_LOG_PATH = os.getenv("TRAEFIK_LOG_PATH", "/var/log/traefik/access.log")


def connection_ip(raw_log: Dict[str, Any]) -> str:
    for field in ("ClientAddr", "ClientHost"):
        address = str(raw_log.get(field) or "").strip()
        if address.startswith("["):
            address = address[1:].partition("]")[0]
        elif address.count(":") == 1:
            address = address.partition(":")[0]
        try:
            return str(ip_address(address))
        except ValueError:
            continue
    return ""


def integer_field(raw_log: Dict[str, Any], field: str) -> int:
    try:
        return int(str(raw_log.get(field)))
    except ValueError:
        return 0

class TraefikLogParser:
    @staticmethod
    def parse_and_normalize(raw_log: Dict[str, Any]) -> Dict[str, Any]:
        """
        Thực hiện chuẩn hóa Access Log JSON tương đương Logstash Ruby filter:
        - URL decode
        - Tách uri_stem và query_string
        - Bóc tách Query Parameters thành Dictionary
        - Chuẩn hóa Client IP, User-Agent, Status Code, Timestamp
        """
        raw_path = str(raw_log.get("RequestPath") or "")
        path, separator, raw_query = raw_path.partition("?")
        uri_stem = urllib.parse.unquote(path)
        query_string = urllib.parse.unquote_plus(raw_query)
        parsed_query = urllib.parse.parse_qs(raw_query, keep_blank_values=True)
        query_params = {key: values[0] if len(values) == 1 else values
                        for key, values in parsed_query.items()}
        timestamp = raw_log.get("StartUTC") or raw_log.get("StartLocal")
        if not timestamp:
            timestamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

        return {
            "client_ip": connection_ip(raw_log),
            "method": str(raw_log.get("RequestMethod") or "GET"),
            "host": str(raw_log.get("RequestHost") or ""),
            "raw_request_path": raw_path,
            "decoded_request_path": uri_stem + separator + query_string,
            "uri_stem": uri_stem,
            "query_string": query_string,
            "query_params": query_params,
            "user_agent": str(raw_log.get("request_User-Agent") or ""),
            "referer": str(raw_log.get("request_Referer") or ""),
            "status_code": integer_field(raw_log, "DownstreamStatus"),
            "proxy_blocked": (raw_log.get("downstream_X-Blacklist-Status") == "BLOCKED"
                              and integer_field(raw_log, "OriginStatus") == 0),
            "duration": integer_field(raw_log, "Duration"),
            "timestamp": timestamp,
            "raw_log": raw_log
        }


def tail_log_file(file_path: str, poll_interval: float = 0.5):
    """
    Theo dõi liên tục file log Traefik (tương tự 'tail -F')
    """
    # Đợi file xuất hiện nếu chưa có
    while not os.path.exists(file_path):
        time.sleep(poll_interval)

    with open(file_path, "r", encoding="utf-8", errors="replace") as f:
        # Seek to end
        f.seek(0, os.SEEK_END)
        while True:
            line = f.readline()
            if not line:
                time.sleep(poll_interval)
                continue
            line = line.strip()
            if not line:
                continue
            try:
                raw_json = json.loads(line)
                if not isinstance(raw_json, dict):
                    raise ValueError("Expected a JSON object")
                normalized = TraefikLogParser.parse_and_normalize(raw_json)
            except ValueError as e:
                print(f"[Pipeline Error] Failed to parse log line: {e}", file=sys.stderr)
                continue

            for attempt in range(3):
                try:
                    response = requests.post(DETECTION_ENGINE_URL, json=normalized, timeout=2.0)
                    if 200 <= response.status_code < 300:
                        break
                    print(f"[Pipeline Error] IDS engine returned HTTP {response.status_code}", file=sys.stderr)
                    if response.status_code < 500 and response.status_code != 429:
                        break
                except requests.RequestException as ex:
                    print(f"[Pipeline Error] Failed to send log to IDS engine: {ex}", file=sys.stderr)
                if attempt < 2:
                    time.sleep(poll_interval)


if __name__ == "__main__":
    print(f"[*] Starting Logstash-Compatible Log Pipeline Worker...")
    print(f"[*] Watching Traefik Access Log: {TRAEFIK_LOG_PATH}")
    print(f"[*] Shipping normalized logs to: {DETECTION_ENGINE_URL}")
    tail_log_file(TRAEFIK_LOG_PATH)
