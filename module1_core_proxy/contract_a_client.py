"""
Module 1: Contract A Client.
Giao tiếp giữa Module 1 và Module 2 qua chuẩn Contract A (HTTP / gRPC).
Đóng gói Request/Response data, mã hóa Base64 và nhận lại modified response.
"""

import os
import base64
import requests
from typing import Dict, Any, Optional

MODULE2_URL = os.getenv("MODULE2_URL", "http://localhost:8002/api/v1/contract-a")

class ContractAClient:
    def __init__(self, endpoint_url: str = MODULE2_URL):
        self.endpoint_url = endpoint_url

    def invoke_script_engine(
        self,
        site_id: str,
        script_name: str,
        request_data: Dict[str, Any],
        response_data: Dict[str, Any],
        timeout: float = 3.0
    ) -> Dict[str, Any]:
        """
        Gọi sang Module 2 theo đúng đặc tả Contract A:
        - Request Payload: { site_id, script_name, request, response }
        - Response Payload: { status, modified_response: { status_code, headers, body_base64 } }
        """
        payload = {
            "site_id": site_id,
            "script_name": script_name,
            "request": {
                "url": request_data.get("url", ""),
                "method": request_data.get("method", "GET"),
                "headers": request_data.get("headers", {})
            },
            "response": {
                "status_code": response_data.get("status_code", 200),
                "headers": response_data.get("headers", {}),
                "body_base64": response_data.get("body_base64", "")
            }
        }

        try:
            resp = requests.post(self.endpoint_url, json=payload, timeout=timeout)
            if resp.status_code == 200:
                return resp.json()
            else:
                # Nếu Module 2 lỗi, trả về response gốc an toàn (Fail-safe)
                return {
                    "status": "error",
                    "error_message": f"Module 2 returned HTTP {resp.status_code}",
                    "modified_response": response_data
                }
        except requests.Timeout:
            # Xử lý Timeout an toàn (tránh treo Proxy)
            return {
                "status": "timeout",
                "error_message": "Script execution timed out (>2s) in Module 2",
                "modified_response": response_data
            }
        except Exception as e:
            return {
                "status": "connection_error",
                "error_message": str(e),
                "modified_response": response_data
            }
