"""
Module 1: Config Poller & In-Memory RAM Cache.
Tự động gọi API sang Module 3 mỗi 5 giây để đồng bộ danh sách Site và Rules mới nhất
vào bộ nhớ RAM, hỗ trợ cập nhật cấu hình mà không cần reload hệ thống.
"""

import os
import time
import threading
import requests
from typing import Dict, Any, List, Optional

MODULE3_CONFIG_URL = os.getenv("MODULE3_CONFIG_URL", "http://localhost:8003/api/v1/config/sites")
POLL_INTERVAL = int(os.getenv("CONFIG_POLL_INTERVAL", "5")) # 5 seconds

class ConfigStore:
    def __init__(self):
        # Bộ nhớ RAM lưu trữ cấu hình Site
        self.sites_by_id: Dict[str, Dict[str, Any]] = {}
        self.sites_by_prefix: Dict[str, Dict[str, Any]] = {}
        self.sites_by_host: Dict[str, Dict[str, Any]] = {}
        self.last_sync_time: float = 0
        self._lock = threading.Lock()

        # Cấu hình mặc định khởi tạo
        self._load_fallback_defaults()

    def _load_fallback_defaults(self):
        default_sites = [
            {
                "site_id": "site_google",
                "path_prefix": "/google",
                "host_header": "google.proxy.local",
                "target_url": "https://www.google.com",
                "script_name": "modify_google.py",
                "require_auth": False,
                "credential_injection": {
                    "enabled": False
                }
            },
            {
                "site_id": "site_github",
                "path_prefix": "/github",
                "host_header": "github.proxy.local",
                "target_url": "https://api.github.com",
                "script_name": "modify_github.py",
                "require_auth": True,
                "credential_injection": {
                    "enabled": True,
                    "target_header": "Authorization",
                    "target_value": "Bearer internal_github_mock_token_xyz"
                }
            }
        ]
        self.update_sites(default_sites)

    def update_sites(self, site_list: List[Dict[str, Any]]):
        with self._lock:
            self.sites_by_id.clear()
            self.sites_by_prefix.clear()
            self.sites_by_host.clear()

            for site in site_list:
                sid = site.get("site_id")
                prefix = site.get("path_prefix")
                host = site.get("host_header")

                if sid:
                    self.sites_by_id[sid] = site
                if prefix:
                    self.sites_by_prefix[prefix.rstrip("/")] = site
                if host:
                    self.sites_by_host[host.lower()] = site

            self.last_sync_time = time.time()

    def match_site(self, path: str, host: str = "") -> Optional[Dict[str, Any]]:
        """
        Nhận biết Request thuộc site_id nào dựa trên Host Header hoặc Path Prefix
        """
        with self._lock:
            # 1. Khớp theo Host Header
            if host:
                clean_host = host.split(":")[0].lower()
                if clean_host in self.sites_by_host:
                    return self.sites_by_host[clean_host]

            # 2. Khớp theo Path Prefix (/google, /github...)
            clean_path = path.rstrip("/")
            for prefix, site in self.sites_by_prefix.items():
                if path.startswith(prefix):
                    return site

            return None

    def get_all_sites(self) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self.sites_by_id.values())


class ConfigPollerWorker:
    def __init__(self, store: ConfigStore, config_url: str = MODULE3_CONFIG_URL, interval: int = POLL_INTERVAL):
        self.store = store
        self.config_url = config_url
        self.interval = interval
        self.running = False
        self._thread: Optional[threading.Thread] = None

    def start(self):
        self.running = True
        self._thread = threading.Thread(target=self._poll_loop, daemon=True)
        self._thread.start()
        print(f"[ConfigPoller] Started background polling to {self.config_url} every {self.interval}s")

    def stop(self):
        self.running = False

    def _poll_loop(self):
        while self.running:
            try:
                resp = requests.get(self.config_url, timeout=3.0)
                if resp.status_code == 200:
                    data = resp.json()
                    sites = data.get("sites", [])
                    if sites:
                        self.store.update_sites(sites)
            except Exception:
                # Nếu Module 3 chưa sẵn sàng, giữ nguyên cache RAM hiện tại
                pass
            time.sleep(self.interval)
