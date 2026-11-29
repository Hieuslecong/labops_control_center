"""
ACP Transport Clients for Restricted ZeroClaw (`specs/02` §2, `ADR-002`):
1. `StdioACPClient` (primary): long-lived isolated subprocess, empty private cwd,
   `CUDA_VISIBLE_DEVICES=""`, separate stderr drain thread, bounded JSON-RPC line framing,
   fail-closed `session/request_permission` (only verified MCP read/draft tools allowed),
   and internal MCP tool bridge support (`mcp/call` or `tools/call`) bound to `ActiveRunBroker`.
2. `LoopbackWSACPClient` (secondary comparator): strictly loopback `ws://127.0.0.1:<port>/acp`,
   `Authorization: Bearer` header before upgrade, rejects query-string tokens and external hosts.
"""
from __future__ import annotations

import asyncio
import json
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import uuid
from collections import deque
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from app.services.assistant_v5.mcp.server import LabOpsMCPServer

MAX_ACP_LINE_BYTES = 1024 * 1024  # 1 MiB bounded line guard


class ACPTransportError(RuntimeError):
    pass


def _scrubbed_child_env(extra_env: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """Minimal isolated environment — never inherit secrets, SSH_AUTH_SOCK, or Docker sockets."""
    env = {
        "PATH": os.getenv("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "HOME": tempfile.gettempdir(),
        "CUDA_VISIBLE_DEVICES": "",
        "NVIDIA_VISIBLE_DEVICES": "none",
    }
    if extra_env:
        env.update(extra_env)
    return env


class StdioACPClient:
    """Persistent unprivileged ACP transport (`stdio` child process or systemd Unix socket)."""

    def __init__(
        self,
        *,
        command: Optional[List[str]] = None,
        unix_socket_path: Optional[str] = None,
        mcp_server: Optional[LabOpsMCPServer] = None,
        allowed_permission_tools: Optional[set[str]] = None,
        workspace_dir: Optional[str] = None,
        extra_env: Optional[Dict[str, str]] = None,
    ):
        if not command and not unix_socket_path:
            raise ValueError("StdioACPClient requires either `command` or `unix_socket_path`")
        self.command = list(command) if command else []
        self.unix_socket_path = str(unix_socket_path).strip() if unix_socket_path else None
        self.mcp_server = mcp_server
        self.allowed_permission_tools = set(allowed_permission_tools or set())
        self._owns_workspace = workspace_dir is None
        self.workspace_dir = workspace_dir or tempfile.mkdtemp(prefix="zeroclaw-isolated-ws-")
        os.makedirs(self.workspace_dir, mode=0o750, exist_ok=True)
        self.extra_env = dict(extra_env or {})

        self._proc: Optional[subprocess.Popen[bytes]] = None
        self._sock: Optional[socket.socket] = None
        self._lock = threading.RLock()
        self._rx_buf = bytearray()
        self._stderr_tail: deque[str] = deque(maxlen=50)
        self._stderr_thread: Optional[threading.Thread] = None
        self._initialized = False
        self._is_real_zeroclaw = False
        self.server_info: Dict[str, Any] = {}
        self.mcp_manifest_sha256: Optional[str] = None
        self.mcp_tools_advertised: List[Dict[str, Any]] = []

    @property
    def is_real_zeroclaw(self) -> bool:
        return self._is_real_zeroclaw

    @property
    def is_connected(self) -> bool:
        return self._is_connected()

    def _is_connected(self) -> bool:
        if self.unix_socket_path:
            return self._sock is not None
        return self._proc is not None and self._proc.poll() is None

    def _transport_fd(self) -> int:
        if self._sock is not None:
            return self._sock.fileno()
        if self._proc is not None and self._proc.stdout is not None:
            return self._proc.stdout.fileno()
        raise ACPTransportError("ACP transport stream unavailable")

    def start(self) -> Dict[str, Any]:
        with self._lock:
            if self._is_connected() and self._initialized:
                return self.server_info

            os.makedirs(self.workspace_dir, mode=0o750, exist_ok=True)
            self._rx_buf.clear()
            self._sock = None
            self._proc = None

            if self.unix_socket_path:
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                sock.settimeout(10.0)
                try:
                    sock.connect(self.unix_socket_path)
                    sock.settimeout(None)
                except Exception:
                    sock.close()
                    raise
                self._sock = sock
            else:
                self._proc = subprocess.Popen(
                    self.command,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    bufsize=0,
                    cwd=self.workspace_dir,
                    env=_scrubbed_child_env(self.extra_env),
                    start_new_session=True,
                )
                self._stderr_thread = threading.Thread(target=self._drain_stderr, daemon=True)
                self._stderr_thread.start()

            init_resp = self._send_rpc_locked(
                "initialize",
                {
                    "protocolVersion": 1,
                    "clientInfo": {"name": "labops-control-center", "version": "5.1.0"},
                    "clientCapabilities": {},
                },
                timeout_s=10.0,
            )
            self.server_info = dict(init_resp.get("result") or {})
            agent_name = str(((self.server_info.get("agentInfo") or {}).get("name")) or "")
            self._is_real_zeroclaw = ("zeroclaw-acp" in agent_name) or (
                "mcpManifestSha256" not in self.server_info and "agentInfo" in self.server_info
            )
            self.mcp_manifest_sha256 = self.server_info.get("mcpManifestSha256")
            self.mcp_tools_advertised = list(self.server_info.get("mcpTools") or [])
            self._initialized = True
            return self.server_info

    def _drain_stderr(self) -> None:
        proc = self._proc
        if proc is None or proc.stderr is None:
            return
        try:
            for raw in proc.stderr:
                line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                if line:
                    self._stderr_tail.append(line[:400])
        except Exception:
            pass

    def _write_json(self, obj: Dict[str, Any]) -> None:
        line = (json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8")
        if self._sock is not None:
            try:
                self._sock.sendall(line)
            except OSError as exc:
                raise ACPTransportError(f"ACP socket write error: {exc}") from exc
            return
        if self._proc is None or self._proc.stdin is None or self._proc.poll() is not None:
            raise ACPTransportError("ACP subprocess is not running")
        self._proc.stdin.write(line)
        self._proc.stdin.flush()

    def _read_json_line(self, timeout_s: float) -> Dict[str, Any]:
        import selectors

        fd = self._transport_fd()
        deadline = time.monotonic() + max(0.05, timeout_s)
        sel = selectors.DefaultSelector()
        sel.register(fd, selectors.EVENT_READ)
        try:
            while True:
                nl_idx = self._rx_buf.find(b"\n")
                if nl_idx != -1:
                    raw = bytes(self._rx_buf[: nl_idx + 1])
                    del self._rx_buf[: nl_idx + 1]
                    if len(raw) > MAX_ACP_LINE_BYTES:
                        raise ACPTransportError("ACP line exceeded max 1 MiB bound")
                    try:
                        dec = json.loads(raw.decode("utf-8"))
                    except Exception as exc:
                        raise ACPTransportError(f"Malformed ACP JSON: {exc}") from exc
                    if not isinstance(dec, dict):
                        raise ACPTransportError("ACP frame must be a JSON object")
                    return dec

                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise TimeoutError("ACP_READ_TIMEOUT")
                events = sel.select(timeout=rem)
                if not events:
                    raise TimeoutError("ACP_READ_TIMEOUT")
                chunk = os.read(fd, 65536)
                if not chunk:
                    raise ACPTransportError("ACP subprocess EOF")
                self._rx_buf.extend(chunk)
                if len(self._rx_buf) > MAX_ACP_LINE_BYTES and b"\n" not in self._rx_buf:
                    raise ACPTransportError("ACP line exceeded max 1 MiB bound")
        finally:
            sel.close()

    def _handle_server_request(
        self,
        msg: Dict[str, Any],
        *,
        run_id: str,
        mcp_token: str,
        session_id: str,
        on_update: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> bool:
        """Handle server->client requests/notifications during a turn. Returns True if consumed."""
        method = msg.get("method")
        if not method:
            return False
        req_id = msg.get("id")
        params = msg.get("params") or {}

        if method == "session/update" and req_id is None:
            if on_update:
                on_update(params)
            return True

        if method == "session/request_permission":
            tool_name = str(params.get("tool") or params.get("name") or "")
            base_tool = tool_name.split("__")[-1]
            # Fail closed: allow ONLY verified manifest read/draft tools; deny shell/fs/unknown!
            allowed = base_tool in self.allowed_permission_tools
            self._write_json(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "granted": allowed,
                        "reason": "VERIFIED_READ_DRAFT_MANIFEST" if allowed else "DENIED_BY_LABOPS_POLICY",
                    },
                }
            )
            return True

        if method == "mcp/call":
            if self.mcp_server is None:
                self._write_json(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32001, "message": "MCP server unavailable"},
                    }
                )
                return True
            mcp_req = {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": str(params.get("mcpMethod") or "tools/call"),
                "params": params.get("mcpParams") or {},
            }
            resp = self.mcp_server.handle_jsonrpc(
                mcp_req,
                run_id=run_id,
                token=mcp_token,
                session_id=session_id,
            )
            self._write_json({"jsonrpc": "2.0", "id": req_id, "result": (resp or {}).get("result"), "error": (resp or {}).get("error")})
            return True

        if req_id is not None:
            self._write_json({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unsupported callback {method}"}})
        return True

    def _send_rpc_locked(
        self,
        method: str,
        params: Dict[str, Any],
        *,
        timeout_s: float = 20.0,
        run_id: str = "",
        mcp_token: str = "",
        session_id: str = "",
        on_update: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> Dict[str, Any]:
        req_id = f"acp-{uuid.uuid4().hex[:10]}"
        self._write_json({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params})
        deadline = time.monotonic() + timeout_s
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError(f"ACP RPC '{method}' timed out")
            msg = self._read_json_line(rem)
            if msg.get("method") and msg.get("id") != req_id:
                self._handle_server_request(
                    msg,
                    run_id=run_id,
                    mcp_token=mcp_token,
                    session_id=session_id,
                    on_update=on_update,
                )
                continue
            if msg.get("id") == req_id:
                if msg.get("error"):
                    raise ACPTransportError(f"ACP error on {method}: {msg['error']}")
                return msg

    def new_session(self, *, labops_session_id: str) -> str:
        with self._lock:
            self.start()
            params: Dict[str, Any] = (
                {"cwd": self.workspace_dir} if self._is_real_zeroclaw else {"clientSessionId": labops_session_id}
            )
            resp = self._send_rpc_locked("session/new", params, timeout_s=10.0)
            return str((resp.get("result") or {}).get("sessionId") or labops_session_id)

    def prompt(
        self,
        *,
        acp_session_id: str,
        labops_session_id: str,
        run_id: str,
        mcp_token: str,
        text: str,
        model_alias: str,
        paid_fallback: bool = False,
        deadline_monotonic: float,
    ) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
        if paid_fallback:
            raise ValueError("paid_fallback=True is prohibited")
        updates: List[Dict[str, Any]] = []
        streamed_chunks: List[str] = []

        def _collect_update(params: Dict[str, Any]) -> None:
            updates.append(params)
            upd = params.get("update")
            if isinstance(upd, dict) and upd.get("sessionUpdate") == "agent_message_chunk":
                content = upd.get("content")
                if isinstance(content, dict) and isinstance(content.get("text"), str):
                    streamed_chunks.append(content["text"])

        rem = deadline_monotonic - time.monotonic()
        if rem <= 0.05:
            raise TimeoutError("DEADLINE_EXCEEDED: Ngân sách thời gian trước khi gửi ACP prompt đã hết.")
        with self._lock:
            self.start()
            if self._is_real_zeroclaw:
                rpc_params: Dict[str, Any] = {
                    "sessionId": acp_session_id,
                    "prompt": [{"type": "text", "text": text}],
                }
            else:
                rpc_params = {
                    "sessionId": acp_session_id,
                    "prompt": text,
                    "model": model_alias,
                    "paid_fallback": False,
                }
            resp = self._send_rpc_locked(
                "session/prompt",
                rpc_params,
                timeout_s=rem,
                run_id=run_id,
                mcp_token=mcp_token,
                session_id=labops_session_id,
                on_update=_collect_update,
            )
            result = dict(resp.get("result") or {})
            if self._is_real_zeroclaw:
                streamed_text = "".join(streamed_chunks).strip()
                raw_content = result.get("content")
                content_text = raw_content.strip() if isinstance(raw_content, str) else ""
                if not result.get("text"):
                    result["text"] = streamed_text or content_text
                result.setdefault("served_model", model_alias)
                result.setdefault("paid_fallback_used", False)
            return result, updates

    def cancel_session(self, *, acp_session_id: str) -> bool:
        try:
            with self._lock:
                if not self._is_connected():
                    return False
                cancel_method = "session/stop" if self._is_real_zeroclaw else "session/cancel"
                self._write_json(
                    {
                        "jsonrpc": "2.0",
                        "id": f"cancel-{uuid.uuid4().hex[:6]}",
                        "method": cancel_method,
                        "params": {"sessionId": acp_session_id},
                    }
                )
                return True
        except Exception:
            return False

    def stop(self) -> None:
        with self._lock:
            if self._sock is not None:
                try:
                    self._sock.close()
                except Exception:
                    pass
                self._sock = None
            if self._proc is not None and self._proc.poll() is None:
                self._proc.terminate()
                try:
                    self._proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    self._proc.kill()
                    self._proc.wait(timeout=2.0)
            self._proc = None
            self._initialized = False
            if self._owns_workspace and self.workspace_dir and os.path.isdir(self.workspace_dir):
                shutil.rmtree(self.workspace_dir, ignore_errors=True)

    def pid(self) -> Optional[int]:
        return self._proc.pid if (self._proc is not None and self._proc.poll() is None) else None


class LoopbackWSACPClient:
    """Secondary ACP transport over strictly loopback WebSocket (`127.0.0.1` / `localhost` / `::1`)."""

    def __init__(self, *, url: str, bearer_token: str):
        parsed = urlparse(url)
        host = (parsed.hostname or "").strip().lower()
        if parsed.scheme not in {"ws", "wss"} or host not in {"127.0.0.1", "localhost", "::1"}:
            raise ValueError("LoopbackWSACPClient only permits loopback ws:// or wss:// hosts")
        if parsed.query:
            raise ValueError("Query tokens in WS URL are forbidden; use Authorization header")
        if not bearer_token.strip():
            raise ValueError("Authorization bearer token is required")
        self.url = url
        self.bearer_token = bearer_token.strip()

    async def call_once(
        self,
        *,
        method: str,
        params: Dict[str, Any],
        timeout_s: float = 10.0,
    ) -> Dict[str, Any]:
        import websockets

        headers = {"Authorization": f"Bearer {self.bearer_token}"}
        req_id = f"wsacp-{uuid.uuid4().hex[:8]}"
        async with asyncio.timeout(timeout_s):
            async with websockets.connect(
                self.url,
                additional_headers=headers,
                max_size=MAX_ACP_LINE_BYTES,
                ping_interval=10,
                ping_timeout=5,
            ) as ws:
                await ws.send(json.dumps({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}))
                raw = await ws.recv()
                if isinstance(raw, bytes):
                    raw = raw.decode("utf-8")
                data = json.loads(raw)
                if data.get("error"):
                    raise ACPTransportError(str(data["error"]))
                return dict(data.get("result") or {})
