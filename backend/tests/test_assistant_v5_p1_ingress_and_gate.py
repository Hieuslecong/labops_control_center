"""
Phase P1 / G1 Tests for LabOps Personal AI V5 (Revision 3.0):
Unified LLM-First Ingress, Strict Execution Ownership Gate, Runtime Budgets,
Strict Tool Args Parsing, Capability Probe, and General-Chat Isolation.

Covers Spec Test IDs: A01, A12, N01, N02, N06, P01, M01, M02 + Ownership Fail-Closed.
"""
from __future__ import annotations

import os
import sys
import tempfile
from typing import Any, Dict, List

import pytest

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

os.environ.setdefault("LABOPS_ENV", "development")

from app.db.session import DatabaseManager  # noqa: E402
from app.services.assistant_v4.config import AssistantV4Config  # noqa: E402
from app.services.assistant_v4.facade import AssistantV4Facade  # noqa: E402
from app.services.zalo_assistant.ai_gateway_client import AIGatewayClient  # noqa: E402
from app.services.zalo_assistant.bot_core import ZaloBotEngine  # noqa: E402
from app.services.zalo_assistant.identity_rbac import ZaloIdentityRBACService, ZaloPrincipal  # noqa: E402
from app.services.zalo_assistant.incident_engine import UnifiedIncidentEngine  # noqa: E402
from app.services.zalo_assistant.quota_ledger import QuotaLedger  # noqa: E402
from app.services.zalo_assistant.report_generator import ReportGenerator  # noqa: E402
from app.services.zalo_assistant.telemetry_collector import UnifiedTelemetryCollector  # noqa: E402


class _SpyAIClient:
    def __init__(self, *, mode: str = "plain_answer", paid: bool = False) -> None:
        self.model = "model_free"
        self.base_url = "http://127.0.0.1:20128/v1"
        self.timeout = 10
        self.paid_fallback = paid
        self.mode = mode
        self.chat_calls: List[Dict[str, Any]] = []
        self.tool_calls: List[Dict[str, Any]] = []

    def check_health(self) -> Dict[str, Any]:
        return {"status": "ONLINE", "model": self.model, "model_available": True}

    def generate_chat_response(
        self,
        messages: List[Dict[str, Any]],
        *,
        system_prompt: str = "",
        temperature: float = 0.2,
        max_tokens: int = 700,
        deadline_monotonic: float | None = None,
    ) -> str:
        self.chat_calls.append({"messages": messages, "system_prompt": system_prompt, "deadline": deadline_monotonic})
        if self.mode == "error":
            return "Không thể kết nối tới mô hình AI trên 9Router: simulated timeout"
        return "Đây là giải thích kỹ thuật an toàn từ AI V5."

    def generate_with_tools(
        self,
        messages: List[Dict[str, Any]],
        *,
        tools: List[Dict[str, Any]],
        temperature: float = 0.1,
        max_tokens: int = 700,
        deadline_monotonic: float | None = None,
    ) -> Dict[str, Any]:
        self.tool_calls.append({"messages": messages, "tools": tools, "deadline": deadline_monotonic})
        if self.mode == "error":
            return {"content": "", "tool_calls": [], "error": "timed out"}
        if self.mode == "malformed_args":
            if len(self.tool_calls) == 1:
                return {
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "tc-bad-1",
                            "type": "function",
                            "function": {"name": "get_node_status", "arguments": "{not valid json"},
                        }
                    ],
                }
            return {"content": "Không thể đọc công cụ do tham số lỗi.", "tool_calls": []}
        if self.mode == "plain_text_no_tool_probe":
            return {"content": "Host workstation looks OK (plain text)", "tool_calls": []}
        if self.mode == "valid_probe_tool_call":
            return {
                "content": "",
                "tool_calls": [
                    {
                        "id": "tc-probe-1",
                        "type": "function",
                        "function": {"name": "get_node_status", "arguments": '{"host_id": "workstation"}'},
                    }
                ],
            }
        return {"content": "Em đã tiếp nhận yêu cầu kiểm tra từ anh và không tự ý chạy tool ngoài gate.", "tool_calls": []}


def _make_v5_stack(tmp_path: str, ai_client: Any, *, ownership: str = "V5_ACTIVE", v5_enabled: bool = True) -> tuple[ZaloBotEngine, AssistantV4Facade, ZaloPrincipal]:
    db = DatabaseManager(tmp_path)
    rbac = ZaloIdentityRBACService(tmp_path, db_manager=db)
    tel = UnifiedTelemetryCollector(tmp_path, db_manager=db)
    inc = UnifiedIncidentEngine(tmp_path, db_manager=db)
    rep = ReportGenerator(tmp_path, db_manager=db)
    ledger = QuotaLedger(tmp_path)
    cfg = AssistantV4Config(
        enabled=True,
        natural_language=True,
        write_actions=True,
        v5_enabled=v5_enabled,
        v5_ever_activated=True,
        execution_ownership=ownership,  # type: ignore[arg-type]
    )
    cfg.enforce_v5_ownership_policy()
    facade = AssistantV4Facade(
        data_dir=tmp_path,
        db_manager=db,
        ai_client=ai_client,
        identity_rbac=rbac,
        telemetry_collector=tel,
        incident_engine=inc,
        authorized_users=["zalo-admin-1"],
        config=cfg,
    )
    bot = ZaloBotEngine(
        quota_ledger=ledger,
        ai_client=ai_client,
        report_generator=rep,
        authorized_users=["zalo-admin-1"],
        allowed_chat_ids=["zalo-admin-1"],
        identity_rbac=rbac,
        telemetry_collector=tel,
        incident_engine=inc,
    )
    bot.v4_facade = facade
    admin = ZaloPrincipal("zalo-admin-1", "admin", "mem-admin", "ADMIN", "Admin", True, True)
    return bot, facade, admin


def test_ownership_policy_prevents_silent_fallback_to_legacy():
    cfg = AssistantV4Config(
        enabled=True,
        v5_enabled=False,
        v5_ever_activated=True,
        execution_ownership="LEGACY_ACTIVE",
    )
    eff = cfg.enforce_v5_ownership_policy()
    assert eff == "ROLLBACK_RESTRICTED"
    assert cfg.allows_ai_operational_dispatch() is False

    with pytest.raises(ValueError):
        AIGatewayClient(paid_fallback=True)


def test_rollback_restricted_and_emergency_disabled_fail_closed(monkeypatch):
    with tempfile.TemporaryDirectory() as tmp:
        spy = _SpyAIClient()
        bot, _, _ = _make_v5_stack(tmp, spy, ownership="ROLLBACK_RESTRICTED", v5_enabled=False)

        called_collect = False

        def _boom():
            nonlocal called_collect
            called_collect = True
            return {}

        monkeypatch.setattr(bot.telemetry_collector, "collect_snapshot", _boom)

        # Operational NL & operational slash must fail closed
        r_status = bot.handle_command("/status", sender_id="zalo-admin-1", chat_id="zalo-admin-1")
        assert r_status["success"] is False
        assert r_status["error"] == "OWNERSHIP_FAIL_CLOSED"
        assert called_collect is False

        r_nl = bot.handle_command("kiểm tra GPU workstation giúp tôi", sender_id="zalo-admin-1", chat_id="zalo-admin-1")
        assert r_nl["success"] is False
        assert r_nl["error"] == "OWNERSHIP_FAIL_CLOSED"
        assert len(spy.tool_calls) == 0

        # Exact non-consent control (/help) still works safely
        r_help = bot.handle_command("/help", sender_id="zalo-admin-1", chat_id="zalo-admin-1")
        assert r_help["success"] is True


def test_a01_n01_n02_unified_v5_ingress_gates_operational_slash_and_skips_legacy_regex(monkeypatch):
    with tempfile.TemporaryDirectory() as tmp:
        spy = _SpyAIClient()
        bot, facade, _ = _make_v5_stack(tmp, spy)

        dispatched = []
        monkeypatch.setattr(bot.telemetry_collector, "collect_snapshot", lambda: dispatched.append("collect") or {"hosts": []})
        monkeypatch.setattr(bot.incident_engine, "acknowledge_incident", lambda *a, **kw: dispatched.append("ack"))

        # 1. Operational slash /status must create pending proposal, NEVER collect live telemetry directly (A01/N02)
        res_status = bot.handle_command("/status", sender_id="zalo-admin-1", chat_id="zalo-admin-1")
        assert res_status["success"] is True
        assert res_status["status"] == "PENDING_CONFIRMATION"
        assert res_status["v5_gated"] is True
        assert dispatched == []
        assert len(spy.tool_calls) == 0

        # 2. Legacy /confirm rejected in V5_ACTIVE (N02)
        res_conf = bot.handle_command("/confirm act4-fake 123456", sender_id="zalo-admin-1", chat_id="zalo-admin-1")
        assert res_conf["success"] is False
        assert res_conf["error"] == "LEGACY_CONFIRM_DISABLED_IN_V5"
        assert dispatched == []

        # 3. Legacy regex bypass phrases MUST go to LLM first in V5 (F01 / N01), NOT execute _try_handle_natural_operational_action!
        res_nl = bot.handle_command("xác nhận sự cố đang mở giúp tôi", sender_id="zalo-admin-1", chat_id="zalo-admin-1")
        assert res_nl["route"] == "v5"
        assert dispatched == []
        assert len(spy.tool_calls) == 1  # Real LLM called first!

        # 4. Exact control HỦY runs deterministically WITHOUT calling LLM (N02)
        calls_before_cancel = len(spy.tool_calls) + len(spy.chat_calls)
        res_cancel = bot.handle_command("HỦY", sender_id="zalo-admin-1", chat_id="zalo-admin-1")
        assert res_cancel["success"] is True
        assert res_cancel["control"] is True
        assert (len(spy.tool_calls) + len(spy.chat_calls)) == calls_before_cancel


def test_p01_malformed_tool_args_rejected_without_default_empty_execution():
    with tempfile.TemporaryDirectory() as tmp:
        spy = _SpyAIClient(mode="malformed_args")
        bot, facade, admin = _make_v5_stack(tmp, spy)

        executed_tools = []
        orig_exec = facade.tools.execute_tool

        def _spy_exec(tool_name, raw_args, principal, **kwargs):
            executed_tools.append((tool_name, raw_args))
            return orig_exec(tool_name, raw_args, principal, **kwargs)

        facade.tools.execute_tool = _spy_exec  # type: ignore[method-assign]

        out = bot.handle_command("/ask Kiểm tra node giúp em", sender_id="zalo-admin-1", chat_id="zalo-admin-1")
        assert executed_tools == []  # Malformed JSON was NEVER converted to {} and executed!
        assert any(t.get("error_code") == "INVALID_TOOL_ARGUMENTS" for t in out["tool_traces"])


def test_m02_capability_probe_rejects_plain_text_and_requires_tool_call_roundtrip():
    with tempfile.TemporaryDirectory() as tmp:
        _, facade_bad, admin = _make_v5_stack(tmp, _SpyAIClient(mode="plain_text_no_tool_probe"))
        probe_bad = facade_bad.probe.run_probe(admin)
        assert probe_bad["plain_chat"] is True
        assert probe_bad["tool_calling_supported"] is False
        assert probe_bad["probe_reason"] == "NO_TOOL_CALL_EMITTED"

        with tempfile.TemporaryDirectory() as tmp2:
            _, facade_ok, admin2 = _make_v5_stack(tmp2, _SpyAIClient(mode="valid_probe_tool_call"))
            probe_ok = facade_ok.probe.run_probe(admin2)
            assert probe_ok["tool_calling_supported"] is True
            assert probe_ok["probe_reason"] == "VERIFIED_TOOL_CALL_ROUNDTRIP"
            assert probe_ok["paid_fallback_enforced"] is True


def test_n06_general_chat_isolated_from_operational_tools_and_history():
    with tempfile.TemporaryDirectory() as tmp:
        spy = _SpyAIClient()
        bot, facade, admin = _make_v5_stack(tmp, spy)

        sess = facade.memory.get_or_create_session(principal_id="admin", channel="zalo", chat_id="zalo-admin-1")
        facade.memory.append_turn_messages(
            session_id=sess["session_id"],
            expected_version=None,
            entries=[
                {"role": "user", "content": "Kiểm tra GPU workstation"},
                {"role": "tool_call", "content": "", "payload": {"tool_calls": [{"id": "t1", "type": "function", "function": {"name": "get_gpu_metrics", "arguments": "{}"}}]}},
                {"role": "tool_result", "tool_call_id": "t1", "tool_name": "get_gpu_metrics", "content": '{"secret_sentinel":"gpu-temp-89C"}'},
                {"role": "assistant", "content": "GPU workstation đang ở 89°C."},
            ],
        )

        out = bot.handle_command("CUDA out of memory là gì", sender_id="zalo-admin-1", chat_id="zalo-admin-1")
        assert out["intent"] == "GENERAL_CHAT"
        assert len(spy.chat_calls) == 1
        assert len(spy.tool_calls) == 0  # Zero internal tools sent!
        sent_blob = str(spy.chat_calls[0]["messages"])
        assert "gpu-temp-89C" not in sent_blob  # Operational tool output stripped!
        assert "get_gpu_metrics" not in sent_blob


def test_a12_m01_llm_timeout_and_paid_route_fail_closed_with_zero_regex_fallback(monkeypatch):
    with tempfile.TemporaryDirectory() as tmp:
        spy = _SpyAIClient(mode="error")
        bot, _, _ = _make_v5_stack(tmp, spy)

        mutated = []
        monkeypatch.setattr(bot.incident_engine, "resolve_incident", lambda *a, **kw: mutated.append("resolve"))

        res = bot.handle_command("đóng sự cố inc-123 giúp tôi vì đã xong", sender_id="zalo-admin-1", chat_id="zalo-admin-1")
        assert res["ai_used"] is False
        assert mutated == []  # NO regex fallback mutation when LLM fails!

        paid_res = AIGatewayClient._validate_free_route({"paid_fallback": True}, "model_free")
        assert paid_res is not None and "PAID_ROUTE_BLOCKED" in paid_res


def test_v5_active_cmd_start_help_and_route_parity_metadata():
    with tempfile.TemporaryDirectory() as tmp:
        spy = _SpyAIClient(mode="plain_text_no_tool_probe")
        bot, _, _ = _make_v5_stack(tmp, spy, ownership="V5_ACTIVE", v5_enabled=True)

        start_res = bot.handle_command("/start", sender_id="zalo-admin-1", chat_id="zalo-admin-1")
        assert start_res["success"] is True
        assert "LabOps Personal AI Agent V5" in start_res["reply"]

        help_res = bot.handle_command("/help", sender_id="zalo-admin-1", chat_id="zalo-admin-1")
        assert help_res["success"] is True
        assert "LABOPS PERSONAL AI V5" in help_res["reply"]
        assert "• /confirm:" not in help_res["reply"]

        nl_res = bot.handle_command("Chào bot, hôm nay thế nào?", sender_id="zalo-admin-1", chat_id="zalo-admin-1")
        assert nl_res["success"] is True
        assert nl_res.get("route")
        assert nl_res.get("v4_route") == nl_res.get("route")
