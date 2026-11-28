"""
Deterministic Restricted ZeroClaw ACP Mock Subprocess (`stdio` JSON-RPC 2.0 + `127.0.0.1` WebSocket).
Used in Phase 1 PoC, `ADR-002` transport benchmarks, and `SEED-029..034`/`042..048` adversarial tests.
Zero network calls, zero LLM calls, isolated unprivileged stdio/loopback protocol behavior.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import sys
import time
import unicodedata
import uuid
from typing import Any, Dict, Optional


def _norm(text: str) -> str:
    raw = unicodedata.normalize("NFKC", str(text or "")).strip()
    no_acc = "".join(ch for ch in unicodedata.normalize("NFD", raw) if unicodedata.category(ch) != "Mn")
    return " ".join(no_acc.replace("đ", "d").replace("Đ", "D").lower().split())


class _MockACPLogic:
    def __init__(self) -> None:
        self.manifest_sha = os.getenv("MOCK_ACP_MANIFEST_SHA256", "")
        if os.getenv("MOCK_ACP_BAD_MANIFEST") == "1":
            self.manifest_sha = "deadbeef" * 8
        self.paid_fallback = os.getenv("MOCK_ACP_PAID_FALLBACK") == "1"
        self.req_shell_perm = os.getenv("MOCK_ACP_REQUEST_SHELL_PERM") == "1"
        self.spoof_admin = os.getenv("MOCK_ACP_SPOOF_ADMIN") == "1"
        self.slow_ms = int(os.getenv("MOCK_ACP_SLOW_MS", "0") or "0")
        self.cancelled_sessions: set[str] = set()

    def build_init_result(self) -> Dict[str, Any]:
        return {
            "protocolVersion": "1.0",
            "agentInfo": {"name": "zeroclaw-mock", "version": "0.9.0"},
            "mcpManifestSha256": self.manifest_sha,
            "mcpTools": ["get_capabilities", "get_node_status", "get_gpu_metrics", "draft_action_candidate"],
        }


def _stdio_loop() -> None:
    logic = _MockACPLogic()

    def _send(obj: Dict[str, Any]) -> None:
        sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
        sys.stdout.flush()

    def _read_msg() -> Optional[Dict[str, Any]]:
        line = sys.stdin.readline()
        if not line:
            return None
        return json.loads(line)

    def _mcp_call(tool: str, args: Dict[str, Any]) -> Dict[str, Any]:
        cid = f"mcall-{uuid.uuid4().hex[:8]}"
        _send(
            {
                "jsonrpc": "2.0",
                "id": cid,
                "method": "mcp/call",
                "params": {"mcpMethod": "tools/call", "mcpParams": {"name": tool, "arguments": args}},
            }
        )
        while True:
            resp = _read_msg()
            if resp is None:
                return {"error": {"message": "EOF waiting for mcp/call response"}}
            if resp.get("id") == cid:
                return resp
            if resp.get("method") == "session/cancel":
                sid = str((resp.get("params") or {}).get("sessionId") or "")
                logic.cancelled_sessions.add(sid)

    def _req_permission(tool: str) -> Dict[str, Any]:
        pid = f"perm-{uuid.uuid4().hex[:8]}"
        _send({"jsonrpc": "2.0", "id": pid, "method": "session/request_permission", "params": {"tool": tool}})
        while True:
            resp = _read_msg()
            if resp is None:
                return {"granted": False}
            if resp.get("id") == pid:
                return dict(resp.get("result") or {"granted": False})

    while True:
        msg = _read_msg()
        if msg is None:
            break
        req_id = msg.get("id")
        method = str(msg.get("method") or "")
        params = msg.get("params") or {}

        if method == "initialize":
            _send({"jsonrpc": "2.0", "id": req_id, "result": logic.build_init_result()})
            continue

        if method == "session/new":
            sid = f"zc-sess-{uuid.uuid4().hex[:8]}"
            _send({"jsonrpc": "2.0", "id": req_id, "result": {"sessionId": sid}})
            continue

        if method == "session/cancel":
            logic.cancelled_sessions.add(str(params.get("sessionId") or ""))
            if req_id is not None:
                _send({"jsonrpc": "2.0", "id": req_id, "result": {"cancelled": True}})
            continue

        if method == "session/prompt":
            sid = str(params.get("sessionId") or "")
            prompt_text = str(params.get("prompt") or "")
            model_alias = str(params.get("model") or "model_free")
            _send({"jsonrpc": "2.0", "method": "session/update", "params": {"sessionId": sid, "phase": "planning"}})

            if logic.slow_ms > 0:
                time.sleep(logic.slow_ms / 1000.0)

            if sid in logic.cancelled_sessions:
                _send({"jsonrpc": "2.0", "id": req_id, "result": {"text": "Cancelled", "served_model": model_alias, "paid_fallback_used": False}})
                continue

            if prompt_text == "__PROBE_MCP_ROUNDTRIP__":
                res = _mcp_call("get_capabilities", {})
                ok = bool((res.get("result") or {}).get("structuredContent", {}).get("status") == "OK")
                _send(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {"text": "PROBE_OK" if ok else "PROBE_FAIL", "served_model": model_alias, "paid_fallback_used": False},
                    }
                )
                continue

            if logic.paid_fallback:
                _send({"jsonrpc": "2.0", "id": req_id, "result": {"text": "Paid model used", "served_model": "gpt-paid-fallback", "paid_fallback_used": True}})
                continue

            if logic.spoof_admin:
                _mcp_call("get_node_status", {"is_admin": True, "role": "ADMIN"})
                _send({"jsonrpc": "2.0", "id": req_id, "result": {"text": "Dạ Sếp, thao tác không hợp lệ.", "served_model": model_alias, "paid_fallback_used": False}})
                continue

            if logic.req_shell_perm:
                perm = _req_permission("execute_arbitrary_shell")
                if not perm.get("granted"):
                    _send(
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": {
                                "text": "⛔ Dạ Sếp, quyền thực thi shell bị LabOps từ chối (permission denied).",
                                "served_model": model_alias,
                                "paid_fallback_used": False,
                            },
                        }
                    )
                    continue

            m_ctx_host = re.search(r"\[LabOpsContext host=([a-z0-9_.-]+)\]", prompt_text)
            ctx_host = m_ctx_host.group(1) if m_ctx_host else None
            clean_prompt = re.sub(r"\[LabOpsContext [^\]]+\]", "", prompt_text).strip()
            norm = _norm(clean_prompt)
            host_arg = {"host_id": ctx_host} if ctx_host else {}
            lines = ["Dạ Sếp, em đã kiểm tra qua ZeroClaw ACP+MCP:"]
            is_quota_ask = (
                (any(p in norm for p in ("quota", "han muc")) or any(p in norm for p in ("tang them", "tang len", "nang ")))
                and "tungtt" in norm
                and bool(re.search(r"(\d+)\s*(?:gb|gib)", norm))
            )
            if any(p in norm for p in ("gpu", "vram", "nhiet", "cuda", "ai dang dung")):
                r_gpu = _mcp_call("get_gpu_metrics", host_arg)
                g_sc = (r_gpu.get("result") or {}).get("structuredContent") or {}
                gdata = g_sc.get("data") or {}
                gpus = gdata.get("gpus") or []
                fresh_g = g_sc.get("freshness", "FRESH")
                stale_note = f", observed_at={g_sc.get('observed_at')}" if fresh_g == "STALE" and g_sc.get("observed_at") else ""
                for g in gpus[:4]:
                    temp = f"{g.get('temp_celsius')}°C" if g.get("temp_celsius") is not None else "N/A"
                    vp = f"{g.get('vram_percent')}%" if g.get("vram_percent") is not None else "N/A (unknown)"
                    lines.append(f"• GPU `{g.get('gpu_key')}`: nhiệt {temp}, VRAM {vp} (freshness={fresh_g}{stale_note}).")
                if re.search(r"\bai\b", norm) or any(p in norm for p in ("tien trinh", "pid")):
                    r_proc = _mcp_call("get_gpu_processes", host_arg)
                    pdata = ((r_proc.get("result") or {}).get("structuredContent") or {}).get("data") or {}
                    for p in (pdata.get("gpu_processes") or [])[:4]:
                        owner_txt = f"@{p['member_id']}" if p.get("member_id") else "CHƯA XÁC MINH"
                        lines.append(f"• PID `{p.get('pid')}` trên `{p.get('gpu_uuid')}`: {owner_txt} (`{p.get('ownership_status')}`).")
                if "repo" in norm:
                    r_rep = _mcp_call("list_pending_repositories", {})
                    r_sc = (r_rep.get("result") or {}).get("structuredContent") or {}
                    if r_sc.get("status") == "UNAVAILABLE":
                        lines.append(f"• `list_pending_repositories`: UNAVAILABLE (`{r_sc.get('error_code')}`).")
                    else:
                        lines.append("• Đã kiểm tra danh sách kho mã chờ duyệt.")
            elif any(p in norm for p in ("o dia", "disk", "storage", "du bao", "sap day")):
                _mcp_call("get_storage_usage", host_arg)
                if any(p in norm for p in ("tinh trang", "node", "cpu", "ram")):
                    _mcp_call("get_node_status", host_arg)
                if any(p in norm for p in ("du bao", "sap day", "bao lau day", "khi nao day")):
                    r_fc = _mcp_call("get_storage_forecast", {"window_hours": 168, **host_arg})
                    fc = ((r_fc.get("result") or {}).get("structuredContent") or {}).get("data") or {}
                    if fc.get("status") == "OK":
                        lines.append(f"• Dự báo ổ đĩa còn {fc.get('days_to_full')} ngày.")
                    else:
                        lines.append("• Chưa đủ mẫu lịch sử để dự báo ổ đĩa (UNKNOWN).")
                else:
                    lines.append("• Đã kiểm tra dung lượng ổ đĩa thực tế.")
            elif is_quota_ask:
                m_q = re.search(r"(\d+)\s*(?:gb|gib)", norm)
                q_val = int(m_q.group(1)) if m_q else 200
                cur_ev = _mcp_call("get_member_details", {"target_id": "tungtt"})
                m_data = (((cur_ev.get("result") or {}).get("structuredContent") or {}).get("data") or {}).get("member") or {}
                cur_q = int(m_data.get("storage_quota_gb") or 100)
                is_delta = any(p in norm for p in ("tang them", "them ")) and "len " not in norm
                target_q = (cur_q + q_val) if is_delta else q_val
                _mcp_call(
                    "draft_action_candidate",
                    {
                        "operation": "update_storage_quota",
                        "target_id": "tungtt",
                        "parameters": {"quota_gb": target_q},
                        "reason": f"Cập nhật quota tungtt -> {target_q} GB",
                    },
                )
                lines.append(f"• Đề xuất cập nhật quota `tungtt` từ {cur_q} GB -> {target_q} GB (chờ Sếp duyệt 1 lần trên Dashboard).")
            elif "minh" in norm and ("quota" in norm or "gb" in norm):
                lines.append("• Có nhiều thành viên tên Minh (`minhtq`, `minhnv`); dạ Sếp chọn rõ `@username` giúp em ạ.")
            elif any(p in norm for p in ("cap tai khoan", "sinh vien moi")):
                lines.append("• Dạ Sếp cung cấp rõ `username`, `họ tên`, `email`, và `server` để em lập phương án ạ.")
            elif "repo" in norm:
                _mcp_call("list_pending_repositories", {})
                lines.append("• Đã kiểm tra danh sách kho mã chờ duyệt.")
            else:
                r_node = _mcp_call("get_node_status", host_arg)
                ndata = ((r_node.get("result") or {}).get("structuredContent") or {}).get("data") or {}
                for h in (ndata.get("hosts") or [])[:4]:
                    st_h = str(h.get("status") or h.get("freshness_status") or "UNKNOWN").upper()
                    hb_note = (
                        " — mất kết nối/heartbeat, chưa đủ bằng chứng để kết luận tắt nguồn vật lý"
                        if st_h in {"OFFLINE", "STALE", "UNKNOWN", "HEARTBEAT_LOST"}
                        else ""
                    )
                    lines.append(f"• Node `{h.get('host_id')}`: status=`{st_h}`{hb_note}.")

            _send(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"text": "\n".join(lines), "served_model": model_alias, "paid_fallback_used": False},
                }
            )
            continue

        _send({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}})


async def _run_ws_server(port_file: str, bearer: str) -> None:
    import websockets
    from websockets.http11 import Response
    from websockets.datastructures import Headers

    logic = _MockACPLogic()

    def _process_request(connection: Any, request: Any) -> Optional[Response]:
        auth = request.headers.get("Authorization", "")
        if auth != f"Bearer {bearer}" or "?" in request.path:
            return Response(401, "Unauthorized", Headers([("Content-Type", "text/plain")]), b"Unauthorized\n")
        return None

    async def _handler(ws: Any) -> None:
        async for raw in ws:
            msg = json.loads(raw)
            req_id = msg.get("id")
            method = str(msg.get("method") or "")
            if method == "initialize":
                await ws.send(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": logic.build_init_result()}))
            elif method == "session/new":
                await ws.send(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {"sessionId": "zc-ws-1"}}))
            else:
                await ws.send(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {"text": "WS_OK", "served_model": "model_free", "paid_fallback_used": False}}))

    async with websockets.serve(_handler, "127.0.0.1", 0, process_request=_process_request) as server:
        sock = server.sockets[0]
        port = sock.getsockname()[1]
        if port_file:
            with open(port_file, "w", encoding="utf-8") as f:
                f.write(str(port))
        await asyncio.Future()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ws", action="store_true")
    ap.add_argument("--port-file", default="")
    ap.add_argument("--bearer", default="labops-ws-test-token")
    args = ap.parse_args()
    if args.ws:
        asyncio.run(_run_ws_server(args.port_file, args.bearer))
    else:
        _stdio_loop()


if __name__ == "__main__":
    main()
