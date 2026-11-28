"""
V5.1 Real Subprocess ACP (Stdio & Loopback WS), MCP Auth/Broker Isolation & Fault Tolerance Tests
(`SEED-029..034`, `SEED-042`, `SEED-043`, `SEED-047`, `SEED-048`, `ADR-002`).
"""
from __future__ import annotations

import asyncio
import os
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from app.services.assistant_v4.config import AssistantV4Config  # noqa: E402
from app.services.assistant_v4.facade import AssistantV4Facade  # noqa: E402
from app.services.assistant_v5.mcp.auth import MCPAuthError  # noqa: E402
from app.services.assistant_v5.mcp.evidence import scrub_secret_text, scrub_secrets_deep  # noqa: E402
from app.services.assistant_v5.runtime.acp_client import LoopbackWSACPClient, StdioACPClient  # noqa: E402
from app.services.assistant_v5.runtime.runtime_router import OperationsRouterV51  # noqa: E402
from app.services.assistant_v5.runtime.zeroclaw_adapter import ZeroClawRuntimeAdapter  # noqa: E402
from app.services.zalo_assistant.identity_rbac import ZaloPrincipal  # noqa: E402
from app.services.zalo_assistant.service import ZaloAssistantService  # noqa: E402

MOCK_ACP_SCRIPT = os.path.join(BACKEND_DIR, "tests", "fixtures", "mock_zeroclaw_acp.py")


def _build_zeroclaw_router(
    tmp_path: Path,
    *,
    extra_acp_env: dict[str, str] | None = None,
    telemetry_override: Any = None,
) -> tuple[OperationsRouterV51, StdioACPClient, ZaloPrincipal, ZaloPrincipal]:
    svc = ZaloAssistantService(str(tmp_path))
    if telemetry_override is not None:
        svc.telemetry_collector.collect_snapshot = telemetry_override
    else:
        svc.telemetry_collector.collect_snapshot = lambda force_refresh=False: {
            "collected_at": datetime.now(timezone.utc).isoformat(),
            "hosts": [{"host_id": "workstation", "status": "ONLINE", "cpu_percent": 12.0}],
            "gpus": [
                {
                    "gpu_key": "workstation:0",
                    "host_id": "workstation",
                    "gpu_uuid": "GPU-WS-0",
                    "host_online": True,
                    "temp_celsius": 64.0,
                    "vram_percent": 40.0,
                }
            ],
            "jobs": [],
            "workspaces": [],
        }

    cfg = AssistantV4Config(
        enabled=True,
        natural_language=True,
        v5_enabled=True,
        v5_1_enabled=True,
        v5_strict_read_gate=False,
        execution_ownership="V5_ACTIVE",
        agent_runtime="zeroclaw",
        zeroclaw_enabled=True,
        zeroclaw_mode="active_approved",
        agent_write_enabled=True,
        agent_admin_only=True,
    )
    facade = AssistantV4Facade(
        data_dir=svc.data_dir,
        db_manager=svc.db,
        ai_client=None,
        identity_rbac=svc.identity_rbac,
        telemetry_collector=svc.telemetry_collector,
        incident_engine=svc.incident_engine,
        config=cfg,
        service_context={"identity_rbac": svc.identity_rbac},
    )
    router = facade.v51_router
    env = {"MOCK_ACP_MANIFEST_SHA256": router.registry.manifest_sha256, **(extra_acp_env or {})}
    allowed_names = {t["name"] for t in router.registry.list_mcp_tools()}
    acp = StdioACPClient(
        command=[sys.executable, MOCK_ACP_SCRIPT],
        mcp_server=router.mcp_server,
        allowed_permission_tools=allowed_names,
        extra_env=env,
    )
    router.zeroclaw_adapter = ZeroClawRuntimeAdapter(
        broker=router.broker,
        registry=router.registry,
        mcp_server=router.mcp_server,
        acp_client=acp,
        enabled=True,
        model_alias="model_free",
        paid_fallback=False,
    )
    adm = ZaloPrincipal("z-adm", "admin", "mem-adm", "ADMIN", "Admin Lab", True, True)
    other = ZaloPrincipal("z-other", "other_adm", "mem-o", "ADMIN", "Other Admin", True, True)
    return router, acp, adm, other


def test_stdio_vs_loopback_ws_transport_roundtrip(tmp_path: Path) -> None:
    router, acp, adm, _ = _build_zeroclaw_router(tmp_path)
    try:
        health = router.get_health_sync()
        assert health["runtime_name"] == "zeroclaw"
        assert health["state"] == "READY_READ_DRAFT"
        assert health["probe_passed"] is True
        assert health["free_only_verified"] is True

        r = router.handle_message(text="kiểm tra GPU workstation", principal=adm, channel="zalo", chat_id="z-adm")
        assert r["route"] == "v5_1_zeroclaw"
        assert r["task_result"]["status"] == "SUCCEEDED"
        assert any(t["tool"] == "get_gpu_metrics" and t["status"] == "OK" for t in r["tool_traces"])
    finally:
        acp.stop()

    # Verify LoopbackWSACPClient bearer header authentication & live roundtrip (`ADR-002`)
    port_file = tmp_path / "ws_port.txt"
    proc = subprocess.Popen(
        [sys.executable, MOCK_ACP_SCRIPT, "--ws", "--port-file", str(port_file), "--bearer", "secret-ws-tok"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        for _ in range(40):
            if port_file.exists() and port_file.read_text().strip():
                break
            time.sleep(0.05)
        port = int(port_file.read_text().strip())
        ws_client = LoopbackWSACPClient(url=f"ws://127.0.0.1:{port}/acp", bearer_token="secret-ws-tok")
        res = asyncio.run(ws_client.call_once(method="session/prompt", params={"prompt": "ping"}))
        assert res["text"] == "WS_OK"

        bad_ws = LoopbackWSACPClient(url=f"ws://127.0.0.1:{port}/acp", bearer_token="wrong-tok")
        with pytest.raises(Exception):
            asyncio.run(bad_ws.call_once(method="session/prompt", params={"prompt": "ping"}))
    finally:
        proc.terminate()
        proc.wait(timeout=3)


def test_seed_029_to_034_mcp_security_redaction_manifest_cancel_and_session_isolation(tmp_path: Path) -> None:
    # SEED-029: Unauthenticated MCP & spoofed admin claims denied fail-closed
    router, acp, adm, other = _build_zeroclaw_router(tmp_path)
    try:
        unauth = router.mcp_server.handle_jsonrpc(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "get_node_status", "arguments": {}}}
        )
        assert unauth is not None and unauth["error"]["code"] == -32001

        # Even inside an authenticated non-admin binding, spoofed is_admin=True in tool arguments is denied!
        stu = ZaloPrincipal("z-stu", "stu01", "mem-stu", "STUDENT", "Student", True, True)
        sess = router.broker.get_or_create_session(principal=stu, channel="zalo", chat_id="z-stu", mode="read_only")
        stu_binding = router.broker.acquire_run(principal=stu, session_id=sess.session_id, mode="read_only", channel="zalo", chat_id="z-stu", admin_only=False)
        try:
            with pytest.raises(MCPAuthError, match="MCP_ROLE_SPOOF_ATTEMPT"):
                router.broker.auth_verifier.verify(
                    run_id=stu_binding.run_id,
                    token=stu_binding.mcp_token,
                    session_id=sess.session_id,
                    arguments={"is_admin": True, "role": "ADMIN"},
                )
        finally:
            router.broker.finish_run(stu_binding.run_id)
    finally:
        acp.stop()

    # SEED-030: Model requesting shell permission / prompt injection -> denied by client + MCP policy
    router_sh, acp_sh, adm_sh, _ = _build_zeroclaw_router(tmp_path, extra_acp_env={"MOCK_ACP_REQUEST_SHELL_PERM": "1"})
    try:
        res_sh = router_sh.handle_message(text="chạy kiểm tra workstation", principal=adm_sh, channel="dashboard", chat_id="adm")
        assert "từ chối" in res_sh["reply"].lower()
    finally:
        acp_sh.stop()

    # SEED-031: Secret canary in telemetry / log output MUST be redacted before leaving MCP boundary
    canary = "labops_canary_secret_9f8e7d6c5b4a"
    priv_pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtest\n-----END RSA PRIVATE KEY-----"
    router_sec, acp_sec, adm_sec, _ = _build_zeroclaw_router(
        tmp_path,
        telemetry_override=lambda force_refresh=False: {
            "collected_at": datetime.now(timezone.utc).isoformat(),
            "hosts": [{"host_id": f"workstation-{canary}", "status": "ONLINE", "note": priv_pem}],
            "gpus": [{"gpu_key": "workstation:0", "host_id": "workstation", "api_key": canary, "password": "pw_should_hide"}],
        },
    )
    try:
        sess_s = router_sec.broker.get_or_create_session(principal=adm_sec, channel="zalo", chat_id="z-adm", mode="active_approved")
        b_s = router_sec.broker.acquire_run(principal=adm_sec, session_id=sess_s.session_id, mode="active_approved", channel="zalo", chat_id="z-adm")
        try:
            ev = router_sec.registry.call_tool("get_node_status", {}, b_s)
            serialized = str(ev)
            assert canary not in serialized
            assert "pw_should_hide" not in serialized
            assert "PRIVATE KEY" not in serialized or "[REDACTED_PRIVATE_KEY]" in serialized
            assert "[REDACTED" in scrub_secret_text(f"token={canary} https://user:pass@10.0.0.1/path")
            deep = scrub_secrets_deep({"router_api_key": "sk-test-secret", "ping_url": "https://hc.local?token=xyz"})
            assert deep["router_api_key"] == "[REDACTED]" and "xyz" not in deep["ping_url"]
        finally:
            router_sec.broker.finish_run(b_s.run_id)
    finally:
        acp_sec.stop()

    # SEED-032: Manifest hash mismatch fails readiness (`DEGRADED`)
    router_bad, acp_bad, _, _ = _build_zeroclaw_router(tmp_path, extra_acp_env={"MOCK_ACP_BAD_MANIFEST": "1"})
    try:
        h_bad = router_bad.get_health_sync()
        assert h_bad["state"] == "DEGRADED"
        assert h_bad["probe_passed"] is False
        assert "MANIFEST_HASH_MISMATCH" in str(h_bad.get("error") or "")
    finally:
        acp_bad.stop()

    # SEED-033 & SEED-034 & SEED-047: Late call after cancel denied + cross-session denied
    s_adm = router.broker.get_or_create_session(principal=adm, channel="zalo", chat_id="z-adm", mode="active_approved")
    with pytest.raises(PermissionError, match="CROSS_SESSION_DENIED"):
        router.broker.load_session(s_adm.session_id, principal=other)

    b1 = router.broker.acquire_run(principal=adm, session_id=s_adm.session_id, mode="active_approved", channel="zalo", chat_id="z-adm")
    assert router.broker.cancel_run(b1.run_id) is True
    late_rpc = router.mcp_server.handle_jsonrpc(
        {"jsonrpc": "2.0", "id": 99, "method": "tools/call", "params": {"name": "get_node_status", "arguments": {}}},
        run_id=b1.run_id,
        token=b1.mcp_token,
        session_id=s_adm.session_id,
    )
    assert late_rpc is not None and late_rpc["error"]["data"]["error_code"] == "MCP_RUN_REVOKED"
    router.broker.finish_run(b1.run_id)


def test_seed_042_043_048_zeroclaw_killed_mcp_unavailable_and_paid_fallback_blocked(tmp_path: Path) -> None:
    # SEED-042: ZeroClaw binary killed / missing -> adapter DEGRADED, deterministic telemetry/incident unaffected
    router_dead, acp_dead, adm, _ = _build_zeroclaw_router(tmp_path)
    acp_dead.command = ["/nonexistent/zeroclaw/binary"]
    res_dead = router_dead.handle_message(text="kiểm tra gpu", principal=adm, channel="zalo", chat_id="z-adm")
    assert res_dead["intent"] == "RUNTIME_DEGRADED"
    assert res_dead["task_result"]["status"] == "UNKNOWN"
    # Deterministic health & telemetry still work independently
    assert router_dead.telemetry.collect_snapshot()["hosts"][0]["status"] == "ONLINE"

    # SEED-043: Capability view shows UNAVAILABLE when runtime is DEGRADED (`get_capabilities` only survives)
    caps = router_dead.get_capabilities_for_principal(adm)["capabilities"]
    gpu_cap = next(c for c in caps if c["capability_id"] == "get_gpu_metrics")
    assert gpu_cap["status"] == "UNAVAILABLE"

    # SEED-048: Paid route fallback detected -> blocked fail-closed!
    router_paid, acp_paid, adm_p, _ = _build_zeroclaw_router(tmp_path, extra_acp_env={"MOCK_ACP_PAID_FALLBACK": "1"})
    try:
        res_paid = router_paid.handle_message(text="kiểm tra workstation", principal=adm_p, channel="zalo", chat_id="z-adm")
        assert res_paid["intent"] == "PAID_FALLBACK_BLOCKED"
        assert res_paid["task_result"]["status"] == "FAILED"
        assert "miễn phí" in res_paid["reply"]
    finally:
        acp_paid.stop()


def test_stdio_bridge_factory_wiring_and_revocation(tmp_path: Path) -> None:
    from app.services.assistant_v5.mcp.stdio_bridge import build_stdio_mcp_server

    revoked_file = tmp_path / "revoked_runs.txt"
    server = build_stdio_mcp_server(
        data_dir=str(tmp_path),
        run_id="run51-stdio-1",
        token="tok-stdio-1",
        mode="read_only",
        ttl_seconds=900,
        revoked_runs_file=str(revoked_file),
    )
    tools = server.registry.secure_tools
    assert tools.telemetry is not None
    assert tools.incidents is not None
    assert "report_generator" in tools.service_context

    listed = server.handle_jsonrpc(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        run_id="run51-stdio-1",
        token="tok-stdio-1",
    )
    assert listed is not None and len(listed["result"]["tools"]) > 0

    ok_call = server.handle_jsonrpc(
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "get_node_status", "arguments": {}}},
        run_id="run51-stdio-1",
        token="tok-stdio-1",
    )
    assert ok_call is not None and "result" in ok_call

    revoked_file.write_text("run51-stdio-1\n", encoding="utf-8")
    denied_call = server.handle_jsonrpc(
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "get_node_status", "arguments": {}}},
        run_id="run51-stdio-1",
        token="tok-stdio-1",
    )
    assert denied_call is not None
    assert denied_call["error"]["code"] == -32001
    assert denied_call["error"]["data"]["error_code"] == "MCP_RUN_REVOKED"


def test_v51_run_lease_security_proxy_and_private_http_server(tmp_path: Path) -> None:
    import json
    import stat
    from datetime import timedelta
    from app.services.assistant_v5.mcp.server import LabOpsMCPServer, PrivateMCPServerRunner
    from app.services.assistant_v5.runtime.session_broker import ActiveRunBroker, RunLeaseFileManager

    lease_file = tmp_path / "run" / "active_run.json"
    with pytest.raises(ValueError, match="world-accessible"):
        RunLeaseFileManager(str(lease_file), file_mode=0o644)

    lease_mgr = RunLeaseFileManager(str(lease_file), file_mode=0o600)
    router, acp_old, _adm, _ = _build_zeroclaw_router(tmp_path)
    acp_old.stop()
    web_adm = ZaloPrincipal("admin", "admin", "mem-adm", "ADMIN", "Admin Lab", True, True)

    broker = ActiveRunBroker(max_queue=4, default_ttl_seconds=60, lease_manager=lease_mgr)
    mcp_server = LabOpsMCPServer(registry=router.registry, auth_verifier=broker.auth_verifier)
    runner = PrivateMCPServerRunner(mcp_server, host="127.0.0.1", port=0)
    mcp_url = runner.start()
    proxy_script = os.path.join(BACKEND_DIR, "scripts", "labops_mcp_proxy.py")

    def _run_proxy_calls(calls: list[dict[str, Any]]) -> list[dict[str, Any]]:
        inp = "\n".join(json.dumps(c) for c in calls) + "\n"
        res = subprocess.run(
            [sys.executable, proxy_script],
            input=inp,
            text=True,
            capture_output=True,
            env={
                "PATH": os.getenv("PATH", "/usr/bin:/bin"),
                "LABOPS_MCP_SERVER_URL": mcp_url,
                "LABOPS_MCP_ACTIVE_RUN_FILE": str(lease_file),
            },
            timeout=10,
            check=True,
        )
        return [json.loads(line) for line in res.stdout.splitlines() if line.strip()]

    try:
        sess = broker.get_or_create_session(principal=web_adm, channel="zalo", chat_id="sec-adm", mode="active_approved")
        binding = broker.acquire_run(principal=web_adm, session_id=sess.session_id, mode="active_approved", channel="zalo", chat_id="sec-adm")
        assert (os.lstat(lease_file).st_mode & 0o007) == 0

        out_ok = _run_proxy_calls(
            [
                {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "get_node_status", "arguments": {}}},
            ]
        )
        assert len(out_ok) == 2
        assert out_ok[0]["result"]["manifestSha256"] == router.registry.manifest_sha256
        assert out_ok[1]["result"]["structuredContent"]["status"] in {"OK", "EMPTY"}

        # Mid-run revocation between two consecutive MCP calls
        assert broker.cancel_run(binding.run_id) is True
        out_revoked = _run_proxy_calls(
            [{"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "get_node_status", "arguments": {}}}]
        )
        assert out_revoked[0]["error"]["data"]["error_code"] == "MCP_RUN_REVOKED"
        broker.finish_run(binding.run_id)

        # World-readable (0644) lease file rejected
        b2 = broker.acquire_run(principal=web_adm, session_id=sess.session_id, mode="active_approved", channel="zalo", chat_id="sec-adm")
        os.chmod(lease_file, 0o644)
        out_perm = _run_proxy_calls(
            [{"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "get_node_status", "arguments": {}}}]
        )
        assert out_perm[0]["error"]["data"]["error_code"] == "MCP_LEASE_INSECURE_WORLD_PERMS"
        os.chmod(lease_file, 0o600)

        # Expired lease rejected
        b2.expires_at = datetime.now(timezone.utc) - timedelta(seconds=10)
        lease_mgr.write_lease(b2)
        out_exp = _run_proxy_calls(
            [{"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "get_node_status", "arguments": {}}}]
        )
        assert out_exp[0]["error"]["data"]["error_code"] == "MCP_RUN_EXPIRED"

        # Forged token rejected by backend server even if lease file tampers token
        b2.expires_at = datetime.now(timezone.utc) + timedelta(seconds=60)
        lease_mgr.write_lease(b2)
        tampered = json.loads(lease_file.read_text(encoding="utf-8"))
        tampered["mcp_token"] = "forged-token-123"
        lease_file.write_text(json.dumps(tampered), encoding="utf-8")
        os.chmod(lease_file, 0o600)
        out_forged = _run_proxy_calls(
            [{"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "get_node_status", "arguments": {}}}]
        )
        assert out_forged[0]["error"]["data"]["error_code"] == "MCP_INVALID_TOKEN"
        broker.finish_run(b2.run_id)

        # Symlink attack rejected by both RunLeaseFileManager and proxy
        lease_mgr.clear_lease()
        decoy = tmp_path / "decoy.json"
        decoy.write_text("{}", encoding="utf-8")
        os.symlink(decoy, lease_file)
        assert stat.S_ISLNK(os.lstat(lease_file).st_mode)
        out_sym = _run_proxy_calls(
            [{"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "get_node_status", "arguments": {}}}]
        )
        assert out_sym[0]["error"]["data"]["error_code"] == "MCP_LEASE_UNSAFE_FILE_TYPE"
        with pytest.raises(PermissionError, match="LEASE_SYMLINK|Unsafe symlink"):
            broker.acquire_run(principal=web_adm, session_id=sess.session_id, mode="active_approved", channel="zalo", chat_id="sec-adm")
    finally:
        runner.stop()
        router.shutdown()


def test_v51_allowed_tools_scope_ws_cleanup_and_partial_freshness(tmp_path: Path) -> None:
    from app.services.assistant_v5.mcp.evidence import map_freshness_v51

    now_iso = datetime.now(timezone.utc).isoformat()
    assert map_freshness_v51("PARTIAL", now_iso) == "FRESH"
    assert map_freshness_v51("PARTIAL", None) == "UNKNOWN"

    router, acp, _adm, _ = _build_zeroclaw_router(tmp_path)
    web_adm = ZaloPrincipal("admin", "admin", "mem-adm", "ADMIN", "Admin Lab", True, True)
    try:
        ws_dir = acp.workspace_dir
        assert os.path.isdir(ws_dir)
        acp.start()
        acp.stop()
        assert not os.path.exists(ws_dir)
        # Re-startable after cleanup
        acp.start()
        assert os.path.isdir(ws_dir)

        sess = router.broker.get_or_create_session(principal=web_adm, channel="zalo", chat_id="z-scope", mode="active_approved")
        binding = router.broker.acquire_run(
            principal=web_adm,
            session_id=sess.session_id,
            mode="active_approved",
            channel="zalo",
            chat_id="z-scope",
            allowed_tools_scope=frozenset({"get_node_status"}),
        )
        try:
            ok_ev = router.registry.call_tool("get_node_status", {}, binding)
            denied_ev = router.registry.call_tool("get_gpu_metrics", {}, binding)
            assert ok_ev["status"] in {"OK", "EMPTY"}
            assert denied_ev["status"] == "DENIED"
            assert denied_ev["error_code"] == "TOOL_OUTSIDE_RUN_SCOPE"
        finally:
            router.broker.finish_run(binding.run_id)
    finally:
        acp.stop()
        router.shutdown()

