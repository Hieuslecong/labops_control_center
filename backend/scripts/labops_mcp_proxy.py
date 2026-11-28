#!/usr/bin/env python3
"""
Zero-Privilege Stdio-to-Loopback MCP Proxy for Isolated ZeroClaw Child Processes.
- Uses ONLY Python standard library (`os`, `sys`, `json`, `stat`, `urllib.request`).
- Reads zero DB/ssh/production files; inspects ONLY `LABOPS_MCP_ACTIVE_RUN_FILE` (default
  `/run/labops-zeroclaw/active_run.json`) with `O_NOFOLLOW` + strict permission validation
  (rejecting symlinks and world-readable `0o007` files).
- Attaches run-scoped `Authorization: Bearer <mcp_token>`, `X-LabOps-Run-Id`, and
  `X-LabOps-Session-Id` headers and forwards JSON-RPC 2.0 requests to LabOps Backend's
  private loopback MCP listener (`LABOPS_MCP_SERVER_URL`).
"""
from __future__ import annotations

import json
import os
import stat
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Tuple


DEFAULT_LEASE_FILE = "/run/labops-zeroclaw/active_run.json"
DEFAULT_MCP_URL = "http://127.0.0.1:42618/mcp"
MAX_LINE_BYTES = 1024 * 1024


def _read_active_lease(lease_path: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    if not lease_path:
        return None, "MCP_LEASE_PATH_UNSET"
    try:
        st_l = os.lstat(lease_path)
    except FileNotFoundError:
        return None, "MCP_NO_ACTIVE_LEASE"
    except OSError as exc:
        return None, f"MCP_LEASE_STAT_FAILED:{exc}"

    if stat.S_ISLNK(st_l.st_mode) or not stat.S_ISREG(st_l.st_mode):
        return None, "MCP_LEASE_UNSAFE_FILE_TYPE"
    if st_l.st_mode & 0o007:
        return None, "MCP_LEASE_INSECURE_WORLD_PERMS"

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(lease_path, flags)
    except OSError as exc:
        return None, f"MCP_LEASE_OPEN_DENIED:{exc}"

    try:
        st_f = os.fstat(fd)
        if st_f.st_ino != st_l.st_ino or st_f.st_dev != st_l.st_dev or not stat.S_ISREG(st_f.st_mode):
            return None, "MCP_LEASE_RACE_DETECTED"
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            raw = fh.read(65536)
    except Exception as exc:
        return None, f"MCP_LEASE_READ_FAILED:{exc}"

    try:
        data = json.loads(raw)
    except Exception:
        return None, "MCP_LEASE_CORRUPT_JSON"
    if not isinstance(data, dict):
        return None, "MCP_LEASE_INVALID_SHAPE"
    if data.get("revoked"):
        return None, "MCP_RUN_REVOKED"
    exp_raw = str(data.get("expires_at") or "").strip()
    if exp_raw:
        try:
            exp_dt = datetime.fromisoformat(exp_raw.replace("Z", "+00:00"))
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=timezone.utc)
            if datetime.now(timezone.utc) > exp_dt:
                return None, "MCP_RUN_EXPIRED"
        except Exception:
            return None, "MCP_LEASE_INVALID_EXPIRY"
    return data, None


def _forward_rpc(payload: Dict[str, Any], *, server_url: str, lease_path: str) -> Optional[Dict[str, Any]]:
    method = str(payload.get("method") or "")
    req_id = payload.get("id")
    # Notifications with no id expect no JSON-RPC reply over stdio.
    if method == "notifications/initialized" and req_id is None:
        return None

    headers: Dict[str, str] = {"Content-Type": "application/json"}
    # `tools/call` strictly requires a valid active run lease; `initialize`/`tools/list` attach if present.
    lease, lease_err = _read_active_lease(lease_path)
    if method == "tools/call":
        if lease is None or not lease.get("run_id") or not lease.get("mcp_token"):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32001,
                    "message": lease_err or "MCP_UNAUTHENTICATED",
                    "data": {"error_code": lease_err or "MCP_UNAUTHENTICATED"},
                },
            }
    if lease:
        headers["Authorization"] = f"Bearer {lease['mcp_token']}"
        headers["X-LabOps-Run-Id"] = str(lease["run_id"])
        if lease.get("session_id"):
            headers["X-LabOps-Session-Id"] = str(lease["session_id"])

    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(server_url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=20.0) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            if not raw.strip():
                return None
            return json.loads(raw)
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:300]
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32002, "message": f"MCP upstream HTTP {exc.code}: {detail}"},
        }
    except Exception as exc:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32003, "message": f"MCP bridge transport error: {str(exc)[:200]}"},
        }


def main() -> None:
    server_url = (os.getenv("LABOPS_MCP_SERVER_URL") or DEFAULT_MCP_URL).strip()
    lease_path = (os.getenv("LABOPS_MCP_ACTIVE_RUN_FILE") or DEFAULT_LEASE_FILE).strip()

    for raw_line in sys.stdin:
        if len(raw_line.encode("utf-8", errors="replace")) > MAX_LINE_BYTES:
            sys.stdout.write(
                json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Request exceeded 1 MiB"}})
                + "\n"
            )
            sys.stdout.flush()
            continue
        line = raw_line.strip()
        if not line:
            continue
        try:
            payload = json.loads(line)
        except Exception:
            sys.stdout.write(
                json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}) + "\n"
            )
            sys.stdout.flush()
            continue
        resp = _forward_rpc(payload, server_url=server_url, lease_path=lease_path)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
