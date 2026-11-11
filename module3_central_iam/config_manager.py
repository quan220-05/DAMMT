"""
Module 3: Central Config & Contract B Manager.
Quản lý lưu trữ cấu hình Multi-Site (YAML/JSON) và các File Script kèm lịch sử phiên bản (Versioning)
để hỗ trợ Rollback khi gặp lỗi.
"""

import os
import json
import time
from typing import Dict, Any, List, Optional

CONFIG_FILE_PATH = os.getenv("CONFIG_FILE_PATH", "d:/DAMMT/shared_scripts/sites_config.json")

class CentralConfigManager:
    def __init__(self, config_path: str = CONFIG_FILE_PATH):
        self.config_path = config_path
        # Lưu trữ cấu hình Sites
        self.sites: Dict[str, Dict[str, Any]] = {}
        # Lưu trữ Script & Versions: {script_name: [{"version": 1, "code": "...", "created_at": "..."}, ...]}
        self.script_versions: Dict[str, List[Dict[str, Any]]] = {}
        self._init_defaults()

    def _init_defaults(self):
        # 1. Khởi tạo danh sách Sites mẫu
        self.sites = {
            "site_google": {
                "site_id": "site_google",
                "path_prefix": "/google",
                "host_header": "google.proxy.local",
                "target_url": "https://www.google.com",
                "script_name": "modify_google.py",
                "require_auth": False,
                "allowed_roles": ["admin", "operator", "user"],
                "credential_injection": {
                    "enabled": False
                }
            },
            "site_github": {
                "site_id": "site_github",
                "path_prefix": "/github",
                "host_header": "github.proxy.local",
                "target_url": "https://api.github.com",
                "script_name": "modify_github.py",
                "require_auth": True,
                "allowed_roles": ["admin", "operator"],
                "credential_injection": {
                    "enabled": True,
                    "target_header": "Authorization",
                    "target_value": "Bearer internal_github_mock_token_xyz"
                }
            }
        }

        # 2. Khởi tạo phiên bản đầu tiên cho modify_google.py, modify_demo.js và modify_demo.php
        self.save_script_version(
            script_name="modify_google.py",
            script_content="""# Version 1.0
body_str = response.get("body", "")
body_rewritten = rewrite_cdn_links(body_str, proxy_base_url="")
banner = '<div style="background:#06b6d4;color:#000;padding:8px;text-align:center;font-weight:bold;">DAMMT PROXY PROTECTED</div>'
modified_body = inject_js_css(body_rewritten, banner, position="body")
modified_headers = dict(response.get("headers", {}))
modified_headers["X-Proxied-By"] = "DAMMT-MultiSite-Proxy"
modified_status_code = 200
""",
            author="admin"
        )
        self.save_script_version(
            script_name="modify_demo.js",
            script_content="""// JavaScript Contract B Script (Node.js / JS Sandbox)
const bodyStr = response.body || "";
const rewritten = rewrite_cdn_links(bodyStr, "");
modified_body = inject_js_css(rewritten, '<script>window.__DAMMT_JS_SANDBOX__ = true;</script>', 'head');
modified_headers["X-JS-Sandbox"] = "executed";
modified_status_code = 200;
""",
            author="admin"
        )
        self.save_script_version(
            script_name="modify_demo.php",
            script_content=r"""<?php
// PHP Contract B Script (PHP / Sandbox)
$body_str = $response["body"] ?? "";
$modified_body = $body_str . "\n<!-- Processed by DAMMT PHP Sandbox -->";
$modified_headers["X-PHP-Sandbox"] = "executed";
$modified_status_code = 200;
?>""",
            author="admin"
        )

    def get_all_sites(self) -> List[Dict[str, Any]]:
        return list(self.sites.values())

    def get_site(self, site_id: str) -> Optional[Dict[str, Any]]:
        return self.sites.get(site_id)

    def upsert_site(self, site_data: Dict[str, Any]):
        sid = site_data.get("site_id")
        if sid:
            self.sites[sid] = site_data

    def delete_site(self, site_id: str) -> bool:
        if site_id in self.sites:
            del self.sites[site_id]
            return True
        return False

    # --------------------------------------------------------------------------
    # QUẢN LÝ PHIÊN BẢN SCRIPT (CONTRACT B & VERSIONING)
    # --------------------------------------------------------------------------
    def save_script_version(self, script_name: str, script_content: str, author: str = "admin") -> Dict[str, Any]:
        if script_name not in self.script_versions:
            self.script_versions[script_name] = []

        history = self.script_versions[script_name]
        new_version_num = len(history) + 1
        entry = {
            "version": new_version_num,
            "script_name": script_name,
            "script_content": script_content,
            "author": author,
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        }
        history.append(entry)
        return entry

    def get_script(self, script_name: str, version: Optional[str] = None) -> Optional[Dict[str, Any]]:
        history = self.script_versions.get(script_name, [])
        if not history:
            return None

        if not version or version == "latest":
            return history[-1]

        try:
            ver_num = int(version)
            for item in history:
                if item["version"] == ver_num:
                    return item
        except Exception:
            pass

        return history[-1]

    def rollback_script(self, script_name: str, target_version: int) -> Optional[Dict[str, Any]]:
        history = self.script_versions.get(script_name, [])
        for item in history:
            if item["version"] == target_version:
                # Tạo một version mới với nội dung của target_version (Rollback pattern)
                return self.save_script_version(
                    script_name=script_name,
                    script_content=item["script_content"],
                    author=f"rollback_to_v{target_version}"
                )
        return None

    def get_script_history(self, script_name: str) -> List[Dict[str, Any]]:
        return self.script_versions.get(script_name, [])
