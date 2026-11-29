"""
Regression & Integration Tests for LabOps V5.1 Bot Bridge, Presentation Sync,
R4 Typed Phrase Serialization, Persona, and Worker Non-Text Resilience.
All tests run in isolated tmp_path environments (never touching live DB or .env.local).
"""
from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List

import pytest

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

os.environ.setdefault("LABOPS_ENV", "development")

from app.db.models import V4ActionProposalRecord  # noqa: E402
from app.services.assistant_v5.contracts import CanonicalActionPlanV51  # noqa: E402
from app.services.assistant_v5.plan_and_execution import serialize_v51_plan  # noqa: E402
from app.services.zalo_assistant.identity_rbac import ZaloPrincipal  # noqa: E402
from app.services.zalo_assistant.service import ZaloAssistantService  # noqa: E402
from app.services.zalo_assistant.worker import ZaloPollingWorker  # noqa: E402


@pytest.fixture(autouse=True)
def _isolate_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LABOPS_DATA_DIR", str(tmp_path / "iso_data"))
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'iso_test.sqlite3'}")


class _MockBot:
    def __init__(self) -> None:
        self.sent: List[Dict[str, str]] = []
        self._seq = 0

    async def send_message(self, *, chat_id: str, text: str):
        self._seq += 1
        self.sent.append({"chat_id": chat_id, "text": text})
        return SimpleNamespace(message_id=f"zmsg-{self._seq}")


class _MockCoreService:
    def __init__(self) -> None:
        self.members = [
            {
                "id": "mem-tungtt",
                "username": "tungtt",
                "full_name": "Tùng TT",
                "role": "RESEARCHER",
                "storage_quota_gb": 100,
                "used_gb": 40,
                "version": 1,
                "status": "ACTIVE",
            }
        ]

    def list_members(self) -> List[Dict[str, Any]]:
        return [dict(m) for m in self.members]

    def _find_member(self, target_id: str) -> Dict[str, Any] | None:
        for m in self.members:
            if target_id in {m["id"], m["username"]}:
                return m
        return None

    def update_storage_quota(self, member_id: str, quota_gb: int) -> Dict[str, Any]:
        for m in self.members:
            if m["id"] == member_id or m["username"] == member_id:
                m["storage_quota_gb"] = int(quota_gb)
                m["version"] = int(m["version"]) + 1
                return dict(m)
        raise LookupError(member_id)


def _build_v51_bot_stack(tmp_path: Path, *, ownership: str = "V51_ACTIVE"):
    svc = ZaloAssistantService(str(tmp_path / "bot_data"))
    core = _MockCoreService()
    svc.labops_service = core
    svc.v4.service_context["labops_service"] = core
    svc.bot_engine.authorized_users = ["adm-zalo-1", "usr-zalo-2"]
    svc.identity_rbac.admin_bind_identity(
        zalo_user_id="adm-zalo-1",
        username="admin",
        member_id="mem-admin",
        role="ADMIN",
        display_name="Sếp Hiếu",
    )
    svc.identity_rbac.admin_bind_identity(
        zalo_user_id="usr-zalo-2",
        username="tungtt",
        member_id="mem-tungtt",
        role="RESEARCHER",
        display_name="Tùng TT",
    )
    svc.v4.config = svc.v4.config.model_copy(
        update={
            "enabled": True,
            "event_engine": True,
            "natural_language": True,
            "task_manager": True,
            "write_actions": True,
            "v5_enabled": True,
            "v5_1_enabled": True,
            "v5_strict_read_gate": False,
            "v5_natural_confirmation": True,
            "execution_ownership": ownership,  # type: ignore[arg-type]
            "agent_runtime": "native",
            "zeroclaw_mode": "shadow" if ownership == "V51_SHADOW" else "active_approved",
            "agent_write_enabled": ownership == "V51_ACTIVE",
            "agent_admin_only": True,
        }
    )
    worker = ZaloPollingWorker(service_instance=svc)
    return svc, worker, core


class _FakeStatusAI:
    paid_fallback = False
    last_call_telemetry: Dict[str, Any] = {}

    def __init__(self) -> None:
        self._n = 0

    def check_health(self) -> Dict[str, Any]:
        return {"status": "HEALTHY", "model": "model_free"}

    def generate_with_tools(
        self,
        messages: List[Dict[str, Any]],
        *,
        tools: List[Dict[str, Any]],
        temperature: float = 0.1,
        max_tokens: int = 900,
        deadline_monotonic: float | None = None,
    ) -> Dict[str, Any]:
        self._n += 1
        if self._n == 1:
            return {
                "content": "",
                "tool_calls": [{"id": "tc-status-1", "function": {"name": "get_system_overview", "arguments": {}}}],
                "model": "model_free",
            }
        return {
            "content": "Dạ Sếp, hệ thống LabOps đang hoạt động bình thường ạ.",
            "tool_calls": [],
            "model": "model_free",
        }


def test_v51_operational_slash_preserves_metadata_and_rate_limit(tmp_path: Path) -> None:
    svc, _, _ = _build_v51_bot_stack(tmp_path)
    fake_ai = _FakeStatusAI()
    svc.ai_client = fake_ai  # type: ignore[assignment]
    svc.v4.ai_client = fake_ai  # type: ignore[assignment]
    svc.v4.v51_router.native_adapter.ai_client = fake_ai
    bot_eng = svc.bot_engine

    res = bot_eng.handle_command("/status", sender_id="adm-zalo-1", chat_id="adm-zalo-1")
    assert res["success"] is True
    assert res["route"] == "v5_1_native"
    assert res["v4_route"] == "v5_1_native"
    assert res.get("intent")
    assert res.get("v4_intent") == res["intent"]
    assert res.get("session_id")
    assert res.get("v4_session_id") == res["session_id"]
    assert isinstance(res.get("tool_traces"), list) and len(res["tool_traces"]) >= 1
    assert res["tool_traces"][0]["tool"] in {"get_system_overview", "get_node_status"}
    assert isinstance(res.get("goal_ledger"), list)

    # Verify rate limit applies to V5.1 operational slashes too (fail-closed rather than bypassing)
    orig_rl = bot_eng._check_ask_rate_limit
    bot_eng._check_ask_rate_limit = lambda *args, **kwargs: False  # type: ignore[method-assign]
    try:
        rl_res = bot_eng.handle_command("/status", sender_id="adm-zalo-1", chat_id="adm-zalo-1")
        assert rl_res["success"] is False
        assert rl_res["error"] == "RATE_LIMITED"
    finally:
        bot_eng._check_ask_rate_limit = orig_rl  # type: ignore[method-assign]


def test_v51_plan_presentation_sync_and_bounded_natural_confirm(tmp_path: Path) -> None:
    svc, worker, core = _build_v51_bot_stack(tmp_path)
    bot = _MockBot()
    adm = ZaloPrincipal("adm-zalo-1", "admin", "mem-admin", "ADMIN", "Sếp Hiếu", True, True)

    router = svc.v4.v51_router
    plan_res = router.plan_validator.create_immutable_plan(
        principal=adm,
        request_id="req-v51-prop-1",
        raw_steps=[{"operation": "update_storage_quota", "target_id": "tungtt", "parameters": {"quota_gb": 150}}],
        impact_summary="Tăng quota tungtt lên 150 GiB",
        session_id="sess-test-1",
        chat_id="adm-zalo-1",
        reason="Test V5.1 presentation sync",
    )
    plan_id = plan_res["plan_id"]

    # Initially DB defaults presentation_revision=0, delivery_status="NOT_SENT"
    with svc.db.session_scope() as session:
        rec = session.get(V4ActionProposalRecord, plan_id)
        assert rec is not None
        assert int(rec.presentation_revision or 0) == 0
        assert rec.delivery_status == "NOT_SENT"

    # Simulate OperationsRouterV51 returning `"plan"` + `"proposal_id"` (without `"proposal"`)
    orig_handler = svc.v4.handle_natural_message_v5
    svc.v4.handle_natural_message_v5 = lambda **kwargs: {  # type: ignore[method-assign]
        "reply": f"Dạ Sếp, em đã lập phương án `{plan_id}` tăng quota cho tungtt lên 150 GiB.",
        "ai_used": True,
        "route": "v5_1_native",
        "intent": "OPERATIONS_TURN",
        "session_id": "sess-test-1",
        "proposal_id": plan_id,
        "plan": plan_res,
        "task_result": {"goals": [{"goal_id": "g1", "status": "PENDING_APPROVAL"}]},
        "tool_traces": [{"tool": "draft_action_candidate", "status": "OK"}],
    }
    try:
        r1 = asyncio.run(
            worker.process_incoming_message(
                bot,
                raw_text="tăng quota tungtt lên 150GB",
                chat_id="adm-zalo-1",
                sender_id="adm-zalo-1",
                sender_name="Sếp Hiếu",
                message_id="msg-draft-1",
            )
        )
    finally:
        svc.v4.handle_natural_message_v5 = orig_handler  # type: ignore[method-assign]

    assert r1.get("success") is True
    assert r1.get("proposal", {}).get("action_id") == plan_id
    assert len(bot.sent) == 1

    # Verify worker recorded presentation -> presentation_revision >= 1 and SENT
    with svc.db.session_scope() as session:
        rec2 = session.get(V4ActionProposalRecord, plan_id)
        assert rec2 is not None
        assert int(rec2.presentation_revision or 0) == 1
        assert rec2.delivery_status == "SENT"

    # Follow-up bounded natural confirmation on Zalo must now succeed (not PRESENTATON_UNVERIFIED)
    r2 = asyncio.run(
        worker.process_incoming_message(
            bot,
            raw_text=f"Duyệt phương án {plan_id}",
            chat_id="adm-zalo-1",
            sender_id="adm-zalo-1",
            sender_name="Sếp Hiếu",
            message_id="msg-confirm-1",
            inbound_event_id="evt-confirm-1",
        )
    )
    assert r2.get("success") is True
    assert core.members[0]["storage_quota_gb"] == 150
    with svc.db.session_scope() as session:
        rec3 = session.get(V4ActionProposalRecord, plan_id)
        assert rec3 is not None
        assert rec3.state == "EXECUTED"


def test_v51_bare_huy_and_chi_tiet_with_pending_plan(tmp_path: Path) -> None:
    svc, _, _ = _build_v51_bot_stack(tmp_path)
    adm = ZaloPrincipal("adm-zalo-1", "admin", "mem-admin", "ADMIN", "Sếp Hiếu", True, True)
    plan_res = svc.v4.v51_router.plan_validator.create_immutable_plan(
        principal=adm,
        request_id="req-v51-cancel-1",
        raw_steps=[{"operation": "update_storage_quota", "target_id": "tungtt", "parameters": {"quota_gb": 160}}],
        impact_summary="Tăng quota tungtt lên 160 GiB",
        session_id="sess-test-2",
        chat_id="adm-zalo-1",
    )
    plan_id = plan_res["plan_id"]

    # Bare "hủy" must NOT silently cancel PLAN_V51 in _handle_exact_control_v5; router enforces CANCEL_REQUIRES_EXPLICIT_PLAN
    res_huy = svc.bot_engine.handle_command("hủy", sender_id="adm-zalo-1", chat_id="adm-zalo-1")
    assert res_huy["success"] is True
    assert res_huy.get("intent") == "CANCEL_REQUIRES_EXPLICIT_PLAN"
    with svc.db.session_scope() as session:
        rec = session.get(V4ActionProposalRecord, plan_id)
        assert rec is not None and rec.state == "PENDING_CONFIRMATION"

    # "chi tiết" renders safe V5.1 detail summary without leaking secrets or failing on missing _meta
    res_detail = svc.bot_engine.handle_command("chi tiết", sender_id="adm-zalo-1", chat_id="adm-zalo-1")
    assert res_detail["success"] is True
    assert plan_id in res_detail["reply"]
    assert "PHƯƠNG ÁN V5.1" in res_detail["reply"]


def test_v51_start_and_help_persona_and_version(tmp_path: Path) -> None:
    for ownership in ("V51_ACTIVE", "V51_SHADOW"):
        svc, _, _ = _build_v51_bot_stack(tmp_path / ownership, ownership=ownership)
        s_adm = svc.bot_engine.handle_command("/start", sender_id="adm-zalo-1", chat_id="adm-zalo-1")
        h_adm = svc.bot_engine.handle_command("/help", sender_id="adm-zalo-1", chat_id="adm-zalo-1")
        for r in (s_adm, h_adm):
            assert r["success"] is True
            assert "V5.1" in r["reply"]
            assert "Sếp" in r["reply"]
            assert "em" in r["reply"].lower()
            assert "anh/chị" not in r["reply"]
            assert "Tôi hỗ trợ" not in r["reply"]

        # Non-admin must NOT receive Admin "Sếp" persona
        s_usr = svc.bot_engine.handle_command("/start", sender_id="usr-zalo-2", chat_id="usr-zalo-2")
        assert s_usr["success"] is True
        assert "Sếp" not in s_usr["reply"]


def test_v51_r4_typed_phrase_serialized_without_mutating_sha256(tmp_path: Path) -> None:
    svc, _, _ = _build_v51_bot_stack(tmp_path)
    adm = ZaloPrincipal("adm-zalo-1", "admin", "mem-admin", "ADMIN", "Sếp Hiếu", True, True)
    plan_res = svc.v4.v51_router.plan_validator.create_immutable_plan(
        principal=adm,
        request_id="req-v51-r4-1",
        raw_steps=[{"operation": "delete_member_permanent", "target_id": "tungtt", "parameters": {"target_id": "tungtt"}}],
        impact_summary="Xóa vĩnh viễn thành viên tungtt",
        session_id="sess-test-r4",
        chat_id="admin",
    )
    assert plan_res["status"] == "PENDING_CONFIRMATION"
    assert plan_res["risk_tier"] == "R4"
    assert plan_res["confirmation_mode"] == "DASHBOARD_STEP_UP"
    plan_id = plan_res["plan_id"]

    with svc.db.session_scope() as session:
        rec = session.get(V4ActionProposalRecord, plan_id)
        assert rec is not None
        assert "_meta" not in rec.canonical_args_json
        assert CanonicalActionPlanV51.model_validate(rec.canonical_args_json).sha256() == rec.canonical_digest
        ser_v51 = serialize_v51_plan(rec)
        assert ser_v51["typed_phrase_required"] == "CONFIRM DELETE tungtt"

    listed = svc.v4.approvals.list_proposals(is_admin=True, limit=10)
    matched = next(x for x in listed if x["action_id"] == plan_id)
    assert matched["typed_phrase_required"] == "CONFIRM DELETE tungtt"


def test_worker_non_text_message_guides_authorized_admin_and_drops_unauthorized(tmp_path: Path) -> None:
    svc, worker, _ = _build_v51_bot_stack(tmp_path)
    bot = _MockBot()

    r_ok = asyncio.run(
        worker.process_incoming_message(
            bot,
            raw_text="",
            chat_id="adm-zalo-1",
            sender_id="adm-zalo-1",
            sender_name="Sếp Hiếu",
            message_id="nontext-1",
        )
    )
    assert r_ok["success"] is True
    assert r_ok["non_text_guided"] is True
    assert len(bot.sent) == 1
    assert "Dạ Sếp" in bot.sent[0]["text"]

    # Deduplicate same non-text message_id
    r_dup = asyncio.run(
        worker.process_incoming_message(
            bot,
            raw_text="   ",
            chat_id="adm-zalo-1",
            sender_id="adm-zalo-1",
            sender_name="Sếp Hiếu",
            message_id="nontext-1",
        )
    )
    assert r_dup["deduplicated"] is True
    assert len(bot.sent) == 1

    # Disallowed group chat or unauthorized sender drops silently
    r_grp = asyncio.run(
        worker.process_incoming_message(
            bot,
            raw_text="",
            chat_id="grp-unlisted-1",
            sender_id="adm-zalo-1",
            sender_name="Sếp Hiếu",
            message_id="nontext-grp",
        )
    )
    assert r_grp == {"dropped": True, "reason": "EMPTY"}

    r_unauth = asyncio.run(
        worker.process_incoming_message(
            bot,
            raw_text="",
            chat_id="stranger-1",
            sender_id="stranger-1",
            sender_name="Stranger",
            message_id="nontext-stranger",
        )
    )
    assert r_unauth == {"dropped": True, "reason": "EMPTY"}
    assert len(bot.sent) == 1
