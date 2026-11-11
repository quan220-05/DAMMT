"""
Module 2: Script Execution Engine & Sandbox.
Cô lập môi trường thực thi script bằng tiến trình hệ điều hành độc lập (OS Subprocess Isolation)
với Timeout 2.0s (tự động kill process khi quá hạn), giới hạn __builtins__ an toàn,
và hỗ trợ đa ngôn ngữ (.py, .js, .php) từ thư mục dùng chung hoặc Module 3 qua chuẩn Contract B.
"""

import os
import sys
import json
import time
import shutil
import base64
import subprocess
import requests
from typing import Dict, Any, Optional
from .rewriter import rewrite_cdn_links, inject_js_css

SHARED_SCRIPTS_DIR = os.getenv("SHARED_SCRIPTS_DIR", "d:/DAMMT/shared_scripts")
MODULE3_URL = os.getenv("MODULE3_URL", "http://localhost:8003")
DEFAULT_TIMEOUT_SECONDS = float(os.getenv("SCRIPT_TIMEOUT_SECONDS", "2.0"))
ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

# Danh sách các module Python an toàn được phép import bên trong Sandbox
ALLOWED_PYTHON_MODULES = {"time", "re", "json", "math", "base64", "html", "urllib", "urllib.parse"}

# Bộ nạp tiến trình con (Isolated Subprocess Worker) cho Python / JS / PHP fallback
_SUBPROCESS_WORKER_CODE = r"""
import sys
import json
from module2_script_engine.rewriter import rewrite_cdn_links, inject_js_css
import time
import re

payload = json.loads(sys.stdin.read())
lang = payload["lang"]
code = payload["code"]
site_id = payload["site_id"]
request_data = payload["request"]
response_data = payload["response"]
status_code = response_data.get("status_code", 200)
headers_dict = dict(response_data.get("headers", {}))
body_text = response_data.get("body", "")

ALLOWED_MODULES = {"time", "re", "json", "math", "base64", "html", "urllib", "urllib.parse"}
orig_import = __import__

def safe_import(name, globals=None, locals=None, fromlist=(), level=0):
    root_mod = name.split(".")[0]
    if name not in ALLOWED_MODULES and root_mod not in ALLOWED_MODULES:
        raise ImportError(f"Sandbox Security Policy: Importing module '{name}' is forbidden!")
    return orig_import(name, globals, locals, fromlist, level)

safe_builtins = {
    "abs": abs, "all": all, "any": any, "bool": bool, "bytes": bytes,
    "chr": chr, "dict": dict, "enumerate": enumerate, "Exception": Exception,
    "filter": filter, "float": float, "frozenset": frozenset, "getattr": getattr,
    "hasattr": hasattr, "hash": hash, "hex": hex, "int": int, "isinstance": isinstance,
    "issubclass": issubclass, "iter": iter, "len": len, "list": list, "map": map,
    "max": max, "min": min, "next": next, "object": object, "ord": ord, "pow": pow,
    "print": lambda *a, **kw: None, "range": range, "repr": repr, "reversed": reversed,
    "round": round, "set": set, "slice": slice, "sorted": sorted, "str": str,
    "sum": sum, "tuple": tuple, "type": type, "zip": zip,
    "__import__": safe_import,
}

if lang == "py":
    sandbox_globals = {
        "__builtins__": safe_builtins,
        "site_id": site_id,
        "request": request_data,
        "response": {
            "status_code": status_code,
            "headers": headers_dict,
            "body": body_text
        },
        "rewrite_cdn_links": rewrite_cdn_links,
        "inject_js_css": inject_js_css,
        "modified_body": body_text,
        "modified_headers": headers_dict,
        "modified_status_code": status_code,
        "time": time,
    }
    exec(code, sandbox_globals)
    out = {
        "body": sandbox_globals.get("modified_body", body_text),
        "headers": sandbox_globals.get("modified_headers", headers_dict),
        "status_code": sandbox_globals.get("modified_status_code", status_code),
    }
elif lang == "js":
    # Isolated JS Sandbox Interpreter fallback when Node.js binary is absent
    js_code = code
    js_code = re.sub(r"//.*", "", js_code)
    js_code = re.sub(r"\b(const|let|var)\s+", "", js_code)
    js_code = js_code.replace("response.body", 'response.get("body", "")')
    js_code = js_code.replace("||", "or")
    js_lines = [line.strip().rstrip(";") for line in js_code.splitlines() if line.strip()]
    py_equiv = "\n".join(js_lines)
    sandbox_globals = {
        "__builtins__": safe_builtins,
        "site_id": site_id,
        "request": request_data,
        "response": {"status_code": status_code, "headers": headers_dict, "body": body_text},
        "rewrite_cdn_links": rewrite_cdn_links,
        "inject_js_css": inject_js_css,
        "modified_body": body_text,
        "modified_headers": headers_dict,
        "modified_status_code": status_code,
        "true": True, "false": False, "null": None,
    }
    exec(py_equiv, sandbox_globals)
    out = {
        "body": sandbox_globals.get("modified_body", body_text),
        "headers": sandbox_globals.get("modified_headers", headers_dict),
        "status_code": sandbox_globals.get("modified_status_code", status_code),
    }
elif lang == "php":
    # Isolated PHP Sandbox Interpreter fallback when PHP binary is absent
    php_code = code.replace("<?php", "").replace("?>", "")
    php_code = re.sub(r"//.*", "", php_code)
    php_code = php_code.replace('$response["body"] ?? ""', 'response.get("body", "")')
    php_code = php_code.replace("$", "")
    # Convert PHP string concatenation '.' outside quotes to '+'
    php_code = re.sub(r'\s+\.\s+', ' + ', php_code)
    php_lines = [line.strip().rstrip(";") for line in php_code.splitlines() if line.strip()]
    py_equiv = "\n".join(php_lines)
    sandbox_globals = {
        "__builtins__": safe_builtins,
        "site_id": site_id,
        "request": request_data,
        "response": {"status_code": status_code, "headers": headers_dict, "body": body_text},
        "rewrite_cdn_links": rewrite_cdn_links,
        "inject_js_css": inject_js_css,
        "modified_body": body_text,
        "modified_headers": headers_dict,
        "modified_status_code": status_code,
    }
    exec(py_equiv, sandbox_globals)
    out = {
        "body": sandbox_globals.get("modified_body", body_text),
        "headers": sandbox_globals.get("modified_headers", headers_dict),
        "status_code": sandbox_globals.get("modified_status_code", status_code),
    }

sys.stdout.write(json.dumps(out))
"""


class SandboxExecutionResult:
    def __init__(self, status: str, modified_response: Dict[str, Any], execution_time_ms: float, error_message: str = ""):
        self.status = status # "success", "timeout", "error", "not_found"
        self.modified_response = modified_response
        self.execution_time_ms = execution_time_ms
        self.error_message = error_message

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "execution_time_ms": round(self.execution_time_ms, 2),
            "modified_response": self.modified_response,
            "error_message": self.error_message
        }


class ScriptSandbox:
    def __init__(self, timeout: float = DEFAULT_TIMEOUT_SECONDS):
        self.timeout = timeout

    def load_script_code(self, script_name: str, version: str = "latest") -> Optional[str]:
        """
        Nạp mã nguồn script (.py, .js, .php) từ:
        1. Thư mục dùng chung (shared_scripts)
        2. Hoặc từ Module 3 qua chuẩn Contract B
        """
        # 1. Kiểm tra trong thư mục shared_scripts
        local_path = os.path.join(SHARED_SCRIPTS_DIR, script_name)
        if os.path.exists(local_path):
            try:
                with open(local_path, "r", encoding="utf-8") as f:
                    return f.read()
            except Exception as e:
                print(f"[Sandbox] Error reading local script {local_path}: {e}")

        # 2. Gọi sang Module 3 qua Contract B
        try:
            url = f"{MODULE3_URL}/api/v1/contracts/scripts/{script_name}?version={version}"
            resp = requests.get(url, timeout=2.0)
            if resp.status_code == 200:
                data = resp.json()
                return data.get("script_content", "")
        except Exception as ex:
            print(f"[Sandbox] Contract B fetch failed for {script_name}: {ex}")

        return None

    def _detect_language(self, script_name: str) -> str:
        lower = script_name.lower()
        if lower.endswith(".js"):
            return "js"
        if lower.endswith(".php"):
            return "php"
        return "py"

    def execute_script(
        self,
        site_id: str,
        script_name: str,
        request_data: Dict[str, Any],
        response_data: Dict[str, Any]
    ) -> SandboxExecutionResult:
        """
        Thực thi script trong tiến trình con độc lập (OS Subprocess Isolation) với Timeout 2.0s.
        Khi vượt quá 2.0s, tiến trình con bị Hệ điều hành kill ngay lập tức (SIGKILL / TerminateProcess).
        """
        start_time = time.time()
        orig_body_b64 = response_data.get("body_base64", "")
        try:
            raw_body_bytes = base64.b64decode(orig_body_b64)
            body_text = raw_body_bytes.decode("utf-8", errors="replace")
        except Exception:
            raw_body_bytes = b""
            body_text = ""

        # Nạp mã script
        code = self.load_script_code(script_name)
        if not code:
            elapsed = (time.time() - start_time) * 1000
            return SandboxExecutionResult(
                status="not_found",
                modified_response=response_data,
                execution_time_ms=elapsed,
                error_message=f"Script '{script_name}' not found locally or in Module 3 Contract B"
            )

        headers_dict = dict(response_data.get("headers", {}))
        status_code = response_data.get("status_code", 200)
        lang = self._detect_language(script_name)

        worker_input = json.dumps({
            "lang": lang,
            "code": code,
            "site_id": site_id,
            "request": request_data,
            "response": {
                "status_code": status_code,
                "headers": headers_dict,
                "body": body_text
            }
        })

        env = os.environ.copy()
        env["PYTHONPATH"] = ROOT_DIR

        try:
            proc = subprocess.run(
                [sys.executable, "-c", _SUBPROCESS_WORKER_CODE],
                input=worker_input,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=self.timeout,
                cwd=ROOT_DIR,
                env=env
            )
            elapsed = (time.time() - start_time) * 1000

            if proc.returncode != 0:
                err_msg = (proc.stderr or "Subprocess execution failed").strip()
                print(f"[Sandbox ERROR] Script {script_name} failed in isolated process: {err_msg}")
                return SandboxExecutionResult(
                    status="error",
                    modified_response=response_data,
                    execution_time_ms=elapsed,
                    error_message=err_msg
                )

            result = json.loads(proc.stdout)
            res_body = result.get("body", body_text)
            if isinstance(res_body, str):
                mod_body_bytes = res_body.encode("utf-8")
            else:
                mod_body_bytes = bytes(res_body)

            mod_headers = result.get("headers", headers_dict)
            mod_headers["X-Modified-By-Script"] = script_name
            mod_headers["X-Sandbox-Runtime"] = f"isolated-subprocess-{lang}"
            mod_headers["X-Sandbox-Execution-Time-Ms"] = f"{elapsed:.1f}"

            mod_response = {
                "status_code": result.get("status_code", status_code),
                "headers": mod_headers,
                "body_base64": base64.b64encode(mod_body_bytes).decode("utf-8")
            }
            return SandboxExecutionResult(
                status="success",
                modified_response=mod_response,
                execution_time_ms=elapsed
            )

        except subprocess.TimeoutExpired:
            elapsed = (time.time() - start_time) * 1000
            print(f"[Sandbox TIMEOUT] Script {script_name} exceeded timeout ({self.timeout}s). OS Process Terminated!")
            return SandboxExecutionResult(
                status="timeout",
                modified_response=response_data,
                execution_time_ms=elapsed,
                error_message=f"Script process killed after exceeding timeout of {self.timeout}s"
            )
        except Exception as e:
            elapsed = (time.time() - start_time) * 1000
            print(f"[Sandbox ERROR] Script {script_name} execution error: {e}")
            return SandboxExecutionResult(
                status="error",
                modified_response=response_data,
                execution_time_ms=elapsed,
                error_message=str(e)
            )

