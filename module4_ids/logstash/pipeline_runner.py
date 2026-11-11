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
from typing import Dict, Any, Optional
import requests

DETECTION_ENGINE_URL = os.getenv("DETECTION_ENGINE_URL", "http://localhost:8000/api/v1/logs/ingest")
TRAEFIK_LOG_PATH = os.getenv("TRAEFIK_LOG_PATH", "var/log/traefik/access.log")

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
        raw_path = raw_log.get("RequestPath", "")
        decoded_path = raw_path
        uri_stem = raw_path
        query_string = ""
        query_params = {}

        if raw_path:
            try:
                decoded_path = urllib.parse.unquote_plus(raw_path)
            except Exception:
                decoded_path = raw_path

            if "?" in decoded_path:
                parts = decoded_path.split("?", 1)
                uri_stem = parts[0]
                query_string = parts[1]
                # Parse query parameters
                try:
                    parsed_qs = urllib.parse.parse_qs(query_string, keep_blank_values=True)
                    # Convert list values to single string or list
                    query_params = {k: v[0] if len(v) == 1 else v for k, v in parsed_qs.items()}
                except Exception:
                    query_params = {}
            else:
                uri_stem = decoded_path
                query_string = ""
                query_params = {}

        # Client IP (ưu tiên X-Forwarded-For nếu qua proxy)
        xff = raw_log.get("request_X-Forwarded-For", "")
        client_host = raw_log.get("ClientHost", "")
        if xff:
            client_ip = str(xff).split(",")[0].strip()
        elif client_host:
            # Traefik might output "192.168.1.10:54321" or "192.168.1.10"
            client_ip = str(client_host).split(":")[0].strip()
        else:
            client_ip = "127.0.0.1"

        user_agent = str(raw_log.get("request_User-Agent", ""))
        referer = str(raw_log.get("request_Referer", ""))
        method = str(raw_log.get("RequestMethod", "GET"))
        host = str(raw_log.get("RequestHost", ""))
        status_code = int(raw_log.get("DownstreamStatus", 0))
        duration = int(raw_log.get("Duration", 0))
        timestamp = raw_log.get("StartUTC", raw_log.get("StartLocal", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())))

        return {
            "client_ip": client_ip,
            "method": method,
            "host": host,
            "raw_request_path": raw_path,
            "decoded_request_path": decoded_path,
            "uri_stem": uri_stem,
            "query_string": query_string,
            "query_params": query_params,
            "user_agent": user_agent,
            "referer": referer,
            "status_code": status_code,
            "duration": duration,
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
                normalized = TraefikLogParser.parse_and_normalize(raw_json)
                # Ship to detection engine
                try:
                    requests.post(DETECTION_ENGINE_URL, json=normalized, timeout=2.0)
                except Exception as ex:
                    print(f"[Pipeline Error] Failed to send log to IDS engine: {ex}", file=sys.stderr)
            except Exception as e:
                print(f"[Pipeline Error] Failed to parse log line: {e}", file=sys.stderr)


if __name__ == "__main__":
    print(f"[*] Starting Logstash-Compatible Log Pipeline Worker...")
    print(f"[*] Watching Traefik Access Log: {TRAEFIK_LOG_PATH}")
    print(f"[*] Shipping normalized logs to: {DETECTION_ENGINE_URL}")
    tail_log_file(TRAEFIK_LOG_PATH)
