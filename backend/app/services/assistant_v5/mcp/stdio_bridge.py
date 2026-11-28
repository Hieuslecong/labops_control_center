"""
Stdio JSON-RPC 2.0 MCP bridge for isolated ZeroClaw child processes.
Reads run credentials from narrow inherited environment (`LABOPS_MCP_RUN_ID`, `LABOPS_MCP_TOKEN`)
and forwards requests to `LabOpsMCPServer` without direct DB credential exposure.
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from app.db.session import DatabaseManager
from app.services.assistant_v4.secure_tools import SecureToolExecutor
from app.services.assistant_v5.mcp.auth import MCPAuthVerifier, RunBinding
from app.services.assistant_v5.mcp.capabilities import MCPCapabilityRegistry
from app.services.assistant_v5.mcp.server import LabOpsMCPServer
from app.services.zalo_assistant.identity_rbac import ZaloPrincipal
from app.services.zalo_assistant.incident_engine import UnifiedIncidentEngine
from app.services.zalo_assistant.report_generator import ReportGenerator
from app.services.zalo_assistant.telemetry_collector import UnifiedTelemetryCollector


def _parse_ttl_seconds(raw: str, *, default: int = 120) -> int:
    try:
        val = int((raw or "").strip() or default)
    except ValueError:
        val = default
    return max(5, min(val, 300))


def build_stdio_mcp_server(
    *,
    data_dir: str,
    run_id: str = "",
    token: str = "",
    mode: str = "read_only",
    ttl_seconds: int = 120,
    revoked_runs_file: Optional[str] = None,
) -> LabOpsMCPServer:
    """Build a standalone stdio LabOpsMCPServer wired with telemetry, incident, report, and revocation guards."""
    eff_dir = os.path.abspath(data_dir)
    db = DatabaseManager(eff_dir)
    telemetry = UnifiedTelemetryCollector(eff_dir, db_manager=db)
    incidents = UnifiedIncidentEngine(eff_dir, db_manager=db)
    reports = ReportGenerator(eff_dir, db_manager=db)
    service_ctx = {"report_generator": reports}
    tools = SecureToolExecutor(
        eff_dir,
        db_manager=db,
        telemetry_collector=telemetry,
        incident_engine=incidents,
        service_context=service_ctx,
        strict_read_gate=False,
    )
    reg = MCPCapabilityRegistry(
        secure_tools=tools,
        db_manager=db,
        telemetry_collector=telemetry,
        incident_engine=incidents,
        service_context=service_ctx,
    )
    clamped_ttl = max(5, min(int(ttl_seconds), 300))
    binding = (
        RunBinding(
            run_id=run_id,
            session_id="stdio-bridge",
            principal=ZaloPrincipal("", "admin", "mem-admin", "ADMIN", "Admin", True, True),
            mcp_token=token,
            mode=mode or "read_only",
            channel="acp",
            chat_id="stdio",
            expires_at=datetime.now(timezone.utc) + timedelta(seconds=clamped_ttl),
        )
        if (run_id and token)
        else None
    )
    rev_path = Path(revoked_runs_file) if revoked_runs_file else None

    def _lookup_active_run(rid: str) -> Optional[RunBinding]:
        if binding is None or rid != binding.run_id:
            return None
        if rev_path is not None and rev_path.exists():
            try:
                revoked_ids = {ln.strip() for ln in rev_path.read_text(encoding="utf-8").splitlines() if ln.strip()}
                if rid in revoked_ids:
                    binding.revoked = True
            except OSError:
                binding.revoked = True
        return binding

    verifier = MCPAuthVerifier(_lookup_active_run)
    return LabOpsMCPServer(registry=reg, auth_verifier=verifier)


def run_stdio_bridge(server: LabOpsMCPServer, *, run_id: str = "", token: str = "") -> None:
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except Exception:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}) + "\n")
            sys.stdout.flush()
            continue
        resp = server.handle_jsonrpc(req, run_id=run_id, token=token)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()


def main() -> None:
    tmp_dir = os.getenv("LABOPS_DATA_DIR") or tempfile.mkdtemp(prefix="labops-mcp-stdio-")
    run_id = os.getenv("LABOPS_MCP_RUN_ID", "")
    token = os.getenv("LABOPS_MCP_TOKEN", "")
    ttl_seconds = _parse_ttl_seconds(os.getenv("LABOPS_MCP_RUN_TTL_SECONDS", ""), default=120)
    revoked_file = (os.getenv("LABOPS_MCP_REVOKED_RUNS_FILE") or "").strip() or None
    server = build_stdio_mcp_server(
        data_dir=tmp_dir,
        run_id=run_id,
        token=token,
        mode=os.getenv("LABOPS_ZEROCLAW_MODE", "read_only"),
        ttl_seconds=ttl_seconds,
        revoked_runs_file=revoked_file,
    )
    run_stdio_bridge(server, run_id=run_id, token=token)


if __name__ == "__main__":
    main()

