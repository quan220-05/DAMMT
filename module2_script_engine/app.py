"""
Module 2: Script Execution Engine & Engine Sandbox Server.
Cung cấp Contract A REST API Server tiếp nhận yêu cầu từ Module 1,
thực thi script động trong môi trường Sandbox bảo mật có giới hạn Timeout 2s.
"""

from fastapi import FastAPI, Request
from pydantic import BaseModel
from typing import Dict, Any, Optional
from .sandbox import ScriptSandbox

app = FastAPI(title="Module 2: Script Execution Engine & Sandbox", version="1.0.0")

sandbox = ScriptSandbox(timeout=2.0)

class ContractARequest(BaseModel):
    site_id: str
    script_name: str
    request: Dict[str, Any]
    response: Dict[str, Any]

@app.post("/api/v1/contract-a")
def handle_contract_a(req: ContractARequest):
    """
    Tiếp nhận Contract A từ Module 1 và thực thi script
    """
    res = sandbox.execute_script(
        site_id=req.site_id,
        script_name=req.script_name,
        request_data=req.request,
        response_data=req.response
    )
    return res.to_dict()

@app.get("/health")
def health():
    return {"status": "healthy", "service": "module2_script_engine"}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8002)
