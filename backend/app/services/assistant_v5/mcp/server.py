"""
LabOps V5.1 Private JSON-RPC 2.0 MCP Server (`protocolVersion="2025-11-25"`).
- Exposes strictly read/draft tools from `MCPCapabilityRegistry`.
- Rejects unauthenticated, cross-session, late/cancelled, dynamic tool/resource/sampling calls (`SEED-029..034`).
- Supports in-process dispatch, stdio subprocess bridge, and optional loopback-only ASGI listener.
"""
from __future__ import annotations

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Optional, Tuple

from app.services.assistant_v5.mcp.auth import MCPAuthError, MCPAuthVerifier
from app.services.assistant_v5.mcp.capabilities import MCPCapabilityRegistry

MCP_PROTOCOL_VERSION = "2025-11-25"


class LabOpsMCPServer:
    def __init__(self, *, registry: MCPCapabilityRegistry, auth_verifier: MCPAuthVerifier):
        self.registry = registry
        self.auth = auth_verifier

    def handle_jsonrpc(
        self,
        payload: Dict[str, Any],
        *,
        run_id: Optional[str] = None,
        token: Optional[str] = None,
        session_id: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        if not isinstance(payload, dict) or payload.get("jsonrpc") != "2.0":
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid JSON-RPC 2.0 Request"}}

        req_id = payload.get("id")
        method = str(payload.get("method") or "")
        params = payload.get("params") or {}
        if not isinstance(params, dict):
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "Params must be a JSON object"}}

        if method == "notifications/initialized":
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {
                        "name": "labops-mcp-read-draft",
                        "version": "5.1.0",
                        "manifestSha256": self.registry.manifest_sha256,
                    },
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "tools": self.registry.list_mcp_tools(),
                    "manifestSha256": self.registry.manifest_sha256,
                },
            }

        if method == "tools/call":
            tool_name = str(params.get("name") or "")
            raw_args = params.get("arguments") or {}
            if not isinstance(raw_args, dict):
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "Tool arguments must be an object"}}

            meta = params.get("_meta") or {}
            eff_run = str(run_id or meta.get("run_id") or "")
            eff_tok = str(token or meta.get("mcp_token") or "")
            eff_sess = session_id or (str(meta.get("session_id")) if meta.get("session_id") else None)

            try:
                binding = self.auth.verify(run_id=eff_run, token=eff_tok, session_id=eff_sess, arguments=raw_args)
            except MCPAuthError as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32001, "message": exc.detail, "data": {"error_code": exc.code}},
                }

            ev = self.registry.call_tool(tool_name, raw_args, binding)
            is_err = ev.get("status") in {"DENIED", "ERROR"}
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(ev, ensure_ascii=False)}],
                    "structuredContent": ev,
                    "isError": is_err,
                },
            }

        # Explicitly reject resources, prompts, sampling, or dynamic tool registration
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method '{method}' is disabled in LabOps restricted MCP server"},
        }


def create_private_mcp_asgi_app(server: LabOpsMCPServer) -> Any:
    """Private loopback-only ASGI listener for Streamable HTTP MCP (NEVER mount on public FastAPI)."""
    from fastapi import FastAPI, Header, HTTPException, Request

    mcp_app = FastAPI(title="LabOps Private MCP Server", docs_url=None, redoc_url=None, openapi_url=None)

    @mcp_app.post("/mcp")
    async def mcp_endpoint(
        request: Request,
        authorization: Optional[str] = Header(default=None),
        x_labops_run_id: Optional[str] = Header(default=None),
        x_labops_session_id: Optional[str] = Header(default=None),
    ) -> Any:
        client_host = request.client.host if request.client else ""
        if client_host not in {"127.0.0.1", "::1", "testclient"}:
            raise HTTPException(status_code=403, detail="Loopback-only MCP endpoint")
        token = None
        if authorization and authorization.lower().startswith("bearer "):
            token = authorization[7:].strip()
        try:
            body = await request.json()
        except Exception:
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
        resp = server.handle_jsonrpc(body, run_id=x_labops_run_id, token=token, session_id=x_labops_session_id)
        return resp or {"ok": True}

    return mcp_app


class PrivateMCPServerRunner:
    """Thread-backed loopback-only (`127.0.0.1`) HTTP JSON-RPC listener for `LabOpsMCPServer`."""

    MAX_BODY_BYTES = 1024 * 1024

    def __init__(self, server: LabOpsMCPServer, *, host: str = "127.0.0.1", port: int = 0):
        if host not in {"127.0.0.1", "::1"}:
            raise ValueError(f"PrivateMCPServerRunner refuses non-loopback host '{host}'")
        self.server = server
        self.host = host
        self.bind_port = int(port)
        self._lock = threading.RLock()
        self._httpd: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self.actual_port: int = 0

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._httpd is not None and self._thread is not None and self._thread.is_alive()

    @property
    def url(self) -> str:
        port = self.actual_port or self.bind_port
        return f"http://{self.host}:{port}/mcp"

    def start(self) -> str:
        with self._lock:
            if self.is_running:
                return self.url

            mcp_server = self.server
            max_body = self.MAX_BODY_BYTES

            class _LoopbackHTTPServer(ThreadingHTTPServer):
                allow_reuse_address = True
                daemon_threads = True

            class _Handler(BaseHTTPRequestHandler):
                protocol_version = "HTTP/1.1"

                def log_message(self, format: str, *args: Any) -> None:
                    # Never log HTTP headers, tokens, or request paths to stderr.
                    return

                def _send_json(self, code: int, obj: Any) -> None:
                    body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
                    self.send_response(code)
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(body)

                def do_POST(self) -> None:
                    client_ip = str(self.client_address[0] if self.client_address else "")
                    if client_ip not in {"127.0.0.1", "::1"}:
                        self._send_json(403, {"error": "Loopback-only MCP endpoint"})
                        return
                    if self.path.split("?", 1)[0] != "/mcp":
                        self._send_json(404, {"error": "Not found"})
                        return
                    try:
                        clen = int(self.headers.get("Content-Length") or "0")
                    except ValueError:
                        self._send_json(400, {"error": "Invalid Content-Length"})
                        return
                    if clen <= 0 or clen > max_body:
                        code = 413 if clen > max_body else 400
                        self._send_json(code, {"error": "Payload size out of bounds"})
                        return
                    raw = self.rfile.read(clen)
                    try:
                        payload = json.loads(raw.decode("utf-8"))
                    except Exception:
                        self._send_json(
                            200,
                            {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}},
                        )
                        return

                    auth_hdr = self.headers.get("Authorization") or ""
                    token = auth_hdr[7:].strip() if auth_hdr.lower().startswith("bearer ") else None
                    run_id = self.headers.get("X-LabOps-Run-Id")
                    sess_id = self.headers.get("X-LabOps-Session-Id")

                    resp = mcp_server.handle_jsonrpc(
                        payload,
                        run_id=run_id.strip() if run_id else None,
                        token=token,
                        session_id=sess_id.strip() if sess_id else None,
                    )
                    if resp is None:
                        self.send_response(204)
                        self.send_header("Content-Length", "0")
                        self.send_header("Connection", "close")
                        self.end_headers()
                        return
                    self._send_json(200, resp)

                def do_GET(self) -> None:
                    self._send_json(405, {"error": "Method not allowed"})

            httpd = _LoopbackHTTPServer((self.host, self.bind_port), _Handler)
            self._httpd = httpd
            self.actual_port = int(httpd.server_address[1])
            thread = threading.Thread(
                target=httpd.serve_forever,
                kwargs={"poll_interval": 0.2},
                name=f"labops-mcp-http-{self.actual_port}",
                daemon=True,
            )
            self._thread = thread
            thread.start()
            return self.url

    def stop(self) -> None:
        with self._lock:
            httpd = self._httpd
            thread = self._thread
            self._httpd = None
            self._thread = None
            self.actual_port = 0
        if httpd is not None:
            try:
                httpd.shutdown()
            except Exception:
                pass
            try:
                httpd.server_close()
            except Exception:
                pass
        if thread is not None and thread.is_alive():
            thread.join(timeout=2.0)

