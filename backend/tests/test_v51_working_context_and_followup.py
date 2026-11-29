"""
Phase P3 Verification — Persistent WorkingContext, CAS Concurrency, TTL Separation,
Semantic Vietnamese Follow-Up Resolution (Multi-Host Clarify, Ordinals, Pronouns,
Superseded/Undelivered Guards, Constraints), and Scoped UNKNOWN Reconciliation (`§15`).
"""
from __future__ import annotations

import os
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List

import pytest

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

os.environ.setdefault("LABOPS_ENV", "development")

from app.db.models import V4ActionProposalRecord, V4ChatSessionRecord, V5ExecutionRecord  # noqa: E402
from app.services.assistant_v4.config import AssistantV4Config  # noqa: E402
from app.services.assistant_v4.facade import AssistantV4Facade  # noqa: E402
from app.services.assistant_v5.operations_intel import (  # noqa: E402
    extract_turn_constraints_and_scope,
    resolve_followup_reference,
)
from app.services.assistant_v5.working_context import (  # noqa: E402
    PresentedItemRef,
    WorkingContextStore,
)
from app.services.zalo_assistant.identity_rbac import ZaloPrincipal  # noqa: E402
from app.services.zalo_assistant.service import ZaloAssistantService  # noqa: E402


@pytest.fixture(autouse=True)
def _isolate_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LABOPS_DATA_DIR", str(tmp_path / "iso_data"))
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'iso_test.sqlite3'}")


class _CtxLabOpsCore:
    def __init__(self) -> None:
        self.members = [
            {"id": "mem-tungtt", "username": "tungtt", "full_name": "Tùng TT", "role": "RESEARCHER", "storage_quota_gb": 100},
            {"id": "mem-minhtq", "username": "minhtq", "full_name": "Minh TQ", "role": "RESEARCHER", "storage_quota_gb": 120},
        ]

    def list_members(self) -> List[Dict[str, Any]]:
        return [dict(m) for m in self.members]


def _build_ctx_env(tmp_path: Path):
    svc = ZaloAssistantService(str(tmp_path))
    core = _CtxLabOpsCore()
    svc.labops_service = core
    cfg = AssistantV4Config(
        enabled=True,
        event_engine=True,
        notification_v2=True,
        natural_language=True,
        task_manager=True,
        write_actions=True,
        v5_enabled=True,
        v5_1_enabled=True,
        execution_ownership="V51_STAGING",
        agent_runtime="native",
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
        service_context={"labops_service": core, "telemetry_collector": svc.telemetry_collector},
    )
    svc.v4 = facade
    adm = ZaloPrincipal("z-adm", "admin", "mem-adm", "ADMIN", "Admin", True, True)
    return svc, facade, core, adm


def test_p3_working_context_persists_across_restart_and_legacy_text_safe(tmp_path: Path) -> None:
    svc, facade, _, _ = _build_ctx_env(tmp_path / "restart")
    store = facade.v51_router.working_context_store

    # Seed legacy plain-text summary_text on an active session row
    now = datetime.now(timezone.utc)
    with svc.db.session_scope() as s:
        s.add(
            V4ChatSessionRecord(
                session_id="sess4-legacy1",
                scope_key="aiot-lab:admin:zalo:default:chat-1:sess4-legacy1",
                tenant_id="aiot-lab",
                principal_id="admin",
                channel="zalo",
                bot_id="default",
                chat_id="chat-1",
                status="ACTIVE",
                sequence_no=3,
                version=2,
                summary_text="legacy summary from V4",
                last_active_at=now,
                expires_at=now + timedelta(days=7),
                created_at=now,
            )
        )

    loaded = store.load_context(principal_id="admin", channel="zalo", bot_id="default", chat_id="chat-1")
    assert loaded.legacy_summary_text == "legacy summary from V4"

    store.update_context(
        principal_id="admin",
        channel="zalo",
        bot_id="default",
        chat_id="chat-1",
        mutator=lambda ctx: (
            ctx.add_entity_ref("hosts", "workstation"),
            ctx.set_presented_items(
                [
                    PresentedItemRef(ordinal=1, entity_type="SSH_REQUEST", entity_id="sreq-1", actor_or_member="tungtt"),
                    PresentedItemRef(ordinal=2, entity_type="SSH_REQUEST", entity_id="sreq-2", actor_or_member="minhtq"),
                ],
                message_ref="msg-1",
            ),
            ctx.pending_plan_refs.append({"plan_id": "plan51-keep", "status": "PENDING_CONFIRMATION"}),
            ctx.unresolved_commitments.append({"task": "recheck gpu"}),
        ),
    )

    # Simulate fresh process restart constructing a brand new Service + WorkingContextStore over same SQLite DB
    svc2 = ZaloAssistantService(str(tmp_path / "restart"))
    store2 = WorkingContextStore(svc2.db)
    reloaded = store2.load_context(principal_id="admin", channel="zalo", bot_id="default", chat_id="chat-1")
    assert reloaded.legacy_summary_text == "legacy summary from V4"
    assert reloaded.canonical_entity_refs["hosts"] == ["workstation"]
    assert len(reloaded.last_presented_items) == 2
    assert reloaded.last_presented_items[1].entity_id == "sreq-2"
    assert reloaded.pending_plan_refs == [{"plan_id": "plan51-keep", "status": "PENDING_CONFIRMATION"}]
    assert reloaded.unresolved_commitments == [{"task": "recheck gpu"}]


def test_p3_cas_concurrent_updates_and_ttl_separation(tmp_path: Path) -> None:
    svc = ZaloAssistantService(str(tmp_path / "cas"))
    store = WorkingContextStore(svc.db, conversational_ttl_minutes=15)

    def _add_host(idx: int) -> None:
        store.update_context(
            principal_id="admin",
            chat_id="c-cas",
            mutator=lambda ctx: ctx.add_entity_ref("members", f"user-{idx}"),
            max_cas_retries=16,
        )

    with ThreadPoolExecutor(max_workers=6) as pool:
        futs = [pool.submit(_add_host, i) for i in range(6)]
        for f in futs:
            f.result()

    after_cas = store.load_context(principal_id="admin", chat_id="c-cas")
    assert set(after_cas.canonical_entity_refs["members"]) == {f"user-{i}" for i in range(6)}

    # Add presented items + durable pending plan + commitment, then simulate +2 hours elapsed
    store.update_context(
        principal_id="admin",
        chat_id="c-cas",
        mutator=lambda ctx: (
            ctx.set_presented_items([PresentedItemRef(ordinal=1, entity_type="SSH_REQUEST", entity_id="sreq-ttl")]),
            ctx.pending_plan_refs.append({"plan_id": "plan51-durable"}),
            ctx.unresolved_commitments.append({"commitment_id": "c1", "summary": "Verify disk"}),
        ),
    )
    future = datetime.now(timezone.utc) + timedelta(hours=2)
    expired_ctx = store.load_context(principal_id="admin", chat_id="c-cas", now_override=future)
    # Ephemeral conversational refs expire & mark presented list superseded, while durable work persists
    assert expired_ctx.last_presented_items == []
    assert expired_ctx.presented_list_superseded is True
    assert expired_ctx.canonical_entity_refs["members"] == []
    assert expired_ctx.pending_plan_refs == [{"plan_id": "plan51-durable"}]
    assert expired_ctx.unresolved_commitments == [{"commitment_id": "c1", "summary": "Verify disk"}]


def test_p3_multihost_clarify_ordinal_pronoun_and_undelivered_guards(tmp_path: Path) -> None:
    svc = ZaloAssistantService(str(tmp_path / "followup"))
    store = WorkingContextStore(svc.db)

    # 1. Multi-host ambiguity MUST return CLARIFY with candidates (not silently pick first host!)
    amb = resolve_followup_reference(
        text="còn server kia thì sao",
        recent_entities=[{"kind": "HOST", "id": "workstation"}],
        known_hosts=["workstation", "track", "gpu-node-03"],
    )
    assert amb["status"] == "CLARIFY"
    assert set(amb["candidates"]) == {"track", "gpu-node-03"}

    # 2. Undelivered presented list MUST NOT resolve ordinals
    ctx_undeliv = store.update_context(
        principal_id="admin",
        chat_id="c-fup",
        mutator=lambda ctx: ctx.set_presented_items(
            [
                PresentedItemRef(ordinal=1, entity_type="SSH_REQUEST", entity_id="sreq-1", actor_or_member="tungtt"),
                PresentedItemRef(ordinal=2, entity_type="SSH_REQUEST", entity_id="sreq-2", actor_or_member="minhtq"),
            ],
            verified_delivered=False,
        ),
    )
    und = resolve_followup_reference(text="xem đơn thứ hai", recent_entities=[], working_context=ctx_undeliv)
    assert und["status"] == "CLARIFY"
    assert und["reason"] == "PRESENTED_LIST_UNDELIVERED"

    # 3. Delivered list resolves exact ordinal & member pronoun unambiguously
    ctx_ok = store.update_context(
        principal_id="admin",
        chat_id="c-fup",
        mutator=lambda ctx: (
            ctx.mark_presentation_delivered("msg-ok"),
            ctx.add_entity_ref("members", "minhtq"),
        ),
    )
    ord_ok = resolve_followup_reference(text="kiểm tra đơn thứ hai giúp em", recent_entities=[], working_context=ctx_ok)
    assert ord_ok["status"] == "RESOLVED"
    assert ord_ok["target_id"] == "sreq-2"
    assert ord_ok["actor_or_member"] == "minhtq"

    pron_ok = resolve_followup_reference(text="xem dung lượng của bạn ấy", recent_entities=[], working_context=ctx_ok)
    assert pron_ok["status"] == "RESOLVED"
    assert pron_ok["kind"] == "MEMBER"
    assert pron_ok["target_id"] == "minhtq"

    # 4. Constraints extraction (read-only turn & persistent no-training-interruption)
    c1 = extract_turn_constraints_and_scope("chỉ kiểm tra, đừng sửa, và không được dừng training hôm nay")
    assert c1["read_only_turn"] is True
    assert c1["no_training_interruption"] is True
    assert c1["time_scope"] == "today_vn"

    c2 = extract_turn_constraints_and_scope("kiểm tra tiếp workstation", previous_scope=c1["time_scope"], existing_flags=c1["constraint_flags"])
    assert c2["read_only_turn"] is False
    assert c2["no_training_interruption"] is True  # sticky constraint survives across turns


def test_p3_unknown_execution_lookup_scoped_by_actor_and_chat(tmp_path: Path) -> None:
    svc, facade, _, adm = _build_ctx_env(tmp_path / "scoped_unk")

    class _FakeReadAI:
        paid_fallback = False
        last_call_telemetry: Dict[str, Any] = {}

        def generate_with_tools(self, messages, *, tools, temperature=0.1, max_tokens=900, deadline_monotonic=None):
            return {"content": "Dạ Sếp, hệ thống ở chat-B đang bình thường ạ.", "tool_calls": []}

    facade.v51_router.native_adapter.ai_client = _FakeReadAI()

    # Seed an UNKNOWN execution strictly scoped to chat-A
    with svc.db.session_scope() as s:
        s.add(
            V4ActionProposalRecord(
                action_id="plan51-chat-a",
                actor_id="admin",
                actor_role="ADMIN",
                chat_id="chat-A",
                action_type="update_storage_quota",
                risk_tier="R2",
                target_type="member",
                target_id="tungtt",
                canonical_args_json={
                    "schema_version": "1.0",
                    "plan_id": "plan51-chat-a",
                    "request_id": "req-chat-a",
                    "actor_id": "admin",
                    "policy_version": "v5.1",
                    "expires_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
                    "target_versions": {"tungtt": "v1"},
                    "steps": [
                        {
                            "step_id": "s1",
                            "operation": "update_storage_quota",
                            "target_id": "tungtt",
                            "parameters": {"quota_gb": 100},
                            "postcondition_ids": ["p1"],
                        }
                    ],
                    "impact_summary": "quota 100",
                    "approval_required": True,
                },
                canonical_args_hash="hA",
                canonical_digest="hA",
                unit_kind="PLAN_V51",
                policy_revision="v5.1",
                state="UNKNOWN",
                operation_id="op51-chat-a",
                idempotency_key="v51:chatA",
                expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
            )
        )
        s.add(V5ExecutionRecord(operation_id="op51-chat-a", approval_unit_id="plan51-chat-a", status="UNKNOWN"))

    # Chat-B MUST NOT be hijacked by Chat-A's UNKNOWN execution even with "làm tiếp việc hôm qua"
    res_b = facade.handle_natural_message(text="làm tiếp việc hôm qua", principal=adm, channel="zalo", chat_id="chat-B")
    assert res_b["intent"] != "RECONCILE_REQUIRED"

    # Chat-A DOES trigger reconcile when asking to continue
    res_a = facade.handle_natural_message(text="làm tiếp việc hôm qua", principal=adm, channel="zalo", chat_id="chat-A")
    assert res_a["intent"] == "RECONCILE_REQUIRED"


def test_p3_end_to_end_briefing_to_ordinal_followup_and_constraint_flow(tmp_path: Path) -> None:
    svc, facade, core, adm = _build_ctx_env(tmp_path / "e2e_ctx")
    captured_contexts: List[Dict[str, Any]] = []

    class _CaptureAI:
        paid_fallback = False
        last_call_telemetry: Dict[str, Any] = {}

        def generate_with_tools(self, messages, *, tools, temperature=0.1, max_tokens=900, deadline_monotonic=None):
            captured_contexts.append({"messages": messages})
            return {"content": "Dạ Sếp, em đã kiểm tra bạn đầu tiên (`tungtt`) rồi ạ.", "tool_calls": []}

    facade.v51_router.native_adapter.ai_client = _CaptureAI()

    # Seed two pending SSH requests so ADMIN_BRIEFING populates presented_items
    with svc.db.session_scope() as s:
        from app.db.models import ServerAccessRequestRecord

        now = datetime.now(timezone.utc)
        exp = now + timedelta(days=7)
        s.add(ServerAccessRequestRecord(id="sreq-01", member_id="mem-tungtt", username="tungtt", status="PENDING_APPROVAL", submitted_at=now, review_expires_at=exp, created_at=now, updated_at=now))
        s.add(ServerAccessRequestRecord(id="sreq-02", member_id="mem-minhtq", username="minhtq", status="PENDING_APPROVAL", submitted_at=now, review_expires_at=exp, created_at=now, updated_at=now))

    r_brief = facade.handle_natural_message(text="hôm nay tôi có việc gì không", principal=adm, channel="zalo", chat_id="c-e2e")
    assert r_brief["intent"] == "ADMIN_BRIEFING"

    # Verify WorkingContext persisted presented_items in the exact displayed order
    wctx = facade.v51_router.working_context_store.load_context(principal_id="admin", channel="zalo", chat_id="c-e2e")
    assert len(wctx.last_presented_items) >= 2
    displayed_ids = [it["id"] for it in r_brief["briefing"]["items"]]
    assert [it.entity_id for it in wctx.last_presented_items] == displayed_ids
    assert {"sreq-01", "sreq-02"}.issubset(set(displayed_ids))

    # Follow-up with ordinal + read-only negation constraint
    r_fup = facade.handle_natural_message(text="chỉ kiểm tra đơn đầu tiên, đừng sửa nhé", principal=adm, channel="zalo", chat_id="c-e2e")
    assert r_fup["intent"] == "OPERATIONS_TURN"
    wctx2 = facade.v51_router.working_context_store.load_context(principal_id="admin", channel="zalo", chat_id="c-e2e")
    assert wctx2.constraint_flags.get("read_only_turn") is True
