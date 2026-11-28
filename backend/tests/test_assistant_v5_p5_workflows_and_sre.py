"""
LabOps Personal AI V5 — Phase P5 Tests:
Bounded DAG Workflows (max 8 steps, per-mutation approval, fail-stop, revision/cancel CAS)
and Proactive SRE Snapshot-Only Advice + P0/P1 Delivery Independence during AI outages.
Covers Test IDs: A05, A06, A10, A14, A18.
"""
from __future__ import annotations

import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import pytest

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

os.environ.setdefault("LABOPS_ENV", "development")

from app.db.models import IncidentRecord, V4ActionProposalRecord, V4AssistantTaskRecord  # noqa: E402
from app.db.session import DatabaseManager  # noqa: E402
from app.services.assistant_v4.config import AssistantV4Config  # noqa: E402
from app.services.assistant_v4.facade import AssistantV4Facade  # noqa: E402
from app.services.assistant_v4.task_scheduler import WatchSpec  # noqa: E402
from app.services.zalo_assistant.bot_core import ZaloBotEngine  # noqa: E402
from app.services.zalo_assistant.identity_rbac import ZaloIdentityRBACService, ZaloPrincipal  # noqa: E402
from app.services.zalo_assistant.incident_engine import UnifiedIncidentEngine  # noqa: E402
from app.services.zalo_assistant.quota_ledger import QuotaLedger  # noqa: E402
from app.services.zalo_assistant.report_generator import ReportGenerator  # noqa: E402
from app.services.zalo_assistant.telemetry_collector import UnifiedTelemetryCollector  # noqa: E402


class _TrackingTelemetry(UnifiedTelemetryCollector):
    def __init__(self, data_dir: str, *, db_manager: DatabaseManager) -> None:
        super().__init__(data_dir, db_manager=db_manager)
        self.collect_calls = 0

    def collect_snapshot(self, *, force_refresh: bool = False) -> Dict[str, Any]:
        self.collect_calls += 1
        return {
            "collected_at": datetime.now(timezone.utc).isoformat(),
            "nodes": [{"host_id": "workstation", "status": "ONLINE"}],
            "gpus": [{"host_id": "workstation", "gpu_index": 0, "temperature_c": 91}],
            "services": {"docker": "UP"},
            "jobs": [],
        }


class _OfflineAI:
    def generate_with_tools(self, *a, **kw) -> Dict[str, Any]:
        return {"error": "9Router 503 Unavailable", "tool_calls": []}

    def generate_chat_response(self, *a, **kw) -> str:
        raise TimeoutError("9Router down")

    def classify_natural_consent(self, **kw) -> Dict[str, Any]:
        return {"error": "9Router down"}


class _ApproveAI:
    def generate_with_tools(self, *a, **kw) -> Dict[str, Any]:
        return {"content": "OK", "tool_calls": []}

    def generate_chat_response(self, *a, **kw) -> str:
        return "OK"

    def classify_natural_consent(self, *, canonical_preview: str, user_reply: str, **kwargs: Any) -> Dict[str, Any]:
        return {
            "decision": "APPROVE_EXACT",
            "evidence_quote": user_reply.strip(),
            "references_current_unit": True,
            "has_conditions": False,
            "has_scope_change": False,
            "has_negation_or_conflict": False,
            "_model_route": "model_free",
        }


class _FakeLabOpsSvc:
    def __init__(self) -> None:
        self.members = [
            {"id": "mem-u1", "username": "u1", "full_name": "U1", "status": "ACTIVE", "version": 1, "storage_quota_gb": 100}
        ]
        self.quota_updates: List[int] = []

    def ensure_members_fresh(self) -> None:
        return None

    def _find_member(self, ident: str) -> Optional[Dict[str, Any]]:
        clean = str(ident or "").strip().lstrip("@").lower()
        return next((m for m in self.members if m["username"] == clean or m["id"] == clean), None)

    def update_storage_quota(self, ident: str, quota_gb: int) -> Dict[str, Any]:
        m = self._find_member(ident)
        assert m is not None
        m["storage_quota_gb"] = int(quota_gb)
        m["version"] = int(m["version"]) + 1
        self.quota_updates.append(int(quota_gb))
        return {"username": m["username"], "storage_quota_gb": int(quota_gb), "ok": True}


def _make_p5_env(tmp: str, *, ai: Any = None, tel: Any = None):
    db = DatabaseManager(tmp)
    rbac = ZaloIdentityRBACService(tmp, db_manager=db)
    rbac.admin_bind_identity(zalo_user_id="z-adm", username="admin", member_id="mem-admin", role="ADMIN", display_name="Admin")
    tel_obj = tel or _TrackingTelemetry(tmp, db_manager=db)
    inc = UnifiedIncidentEngine(tmp, db_manager=db)
    rep = ReportGenerator(tmp, db_manager=db)
    ledger = QuotaLedger(tmp)
    lab = _FakeLabOpsSvc()
    cfg = AssistantV4Config(
        enabled=True,
        natural_language=True,
        write_actions=True,
        execution_ownership="V5_ACTIVE",
        v5_enabled=True,
        v5_ever_activated=True,
        v5_strict_read_gate=True,
        v5_natural_confirmation=True,
        notification_v2=True,
    )
    ai_obj = ai or _ApproveAI()
    facade = AssistantV4Facade(
        data_dir=tmp,
        db_manager=db,
        config=cfg,
        ai_client=ai_obj,
        identity_rbac=rbac,
        telemetry_collector=tel_obj,
        incident_engine=inc,
        authorized_users=["z-adm"],
        service_context={"labops_service": lab},
    )
    bot = ZaloBotEngine(
        quota_ledger=ledger,
        ai_client=ai_obj,
        report_generator=rep,
        authorized_users=["z-adm"],
        allowed_chat_ids=["z-adm"],
        identity_rbac=rbac,
        telemetry_collector=tel_obj,
        incident_engine=inc,
    )
    bot.v4_facade = facade
    adm = ZaloPrincipal("z-adm", "admin", "mem-admin", "ADMIN", "Admin", True, True)
    return facade, bot, db, tel_obj, inc, lab, adm


def test_a05_dag_step_dependency_fail_stop_and_bounds():
    """A05: Bounded DAG (<=8 steps, cycle detection); approval for step A NEVER approves or dispatches step B; fail-stop halts B."""
    with tempfile.TemporaryDirectory() as tmp:
        facade, _, _, _, inc, _, _ = _make_p5_env(tmp)
        sess = facade.memory.get_or_create_session(principal_id="admin", channel="dashboard", chat_id="dash")["session_id"]

        # Bound > 8 steps rejected
        with pytest.raises(ValueError, match="1..8"):
            facade.workflows.create_workflow_dag(
                requester_id="admin",
                requester_role="ADMIN",
                session_id=sess,
                scope_key="ADMIN:admin",
                sanitized_goal="too many",
                steps=[{"step_id": f"s{i}", "kind": "MUTATION"} for i in range(9)],
            )

        # Cycle rejected
        with pytest.raises(ValueError, match="cycle"):
            facade.workflows.create_workflow_dag(
                requester_id="admin",
                requester_role="ADMIN",
                session_id=sess,
                scope_key="ADMIN:admin",
                sanitized_goal="cyclic",
                steps=[
                    {"step_id": "a", "depends_on": ["b"], "kind": "MUTATION"},
                    {"step_id": "b", "depends_on": ["a"], "kind": "MUTATION"},
                ],
            )

        # Create valid 2-step DAG: Step A (read) -> Step B (mutation update_storage_quota)
        wf = facade.workflows.create_workflow_dag(
            requester_id="admin",
            requester_role="ADMIN",
            session_id=sess,
            scope_key="ADMIN:admin",
            sanitized_goal="Kiểm tra rồi tăng quota u1",
            steps=[
                {
                    "step_id": "step_a",
                    "kind": "OPERATIONAL_READ",
                    "target_type": "MEMBER",
                    "target_id": "u1",
                    "candidate": {"read_steps": [{"step_id": "r1", "tool": "get_member_info", "args": {"username": "u1"}}]},
                },
                {
                    "step_id": "step_b",
                    "depends_on": ["step_a"],
                    "kind": "MUTATION",
                    "target_type": "MEMBER",
                    "target_id": "u1",
                    "candidate": {"action_id": "update_storage_quota", "args": {"target_id": "u1", "quota_gb": 150, "reason": "mở rộng"}},
                },
            ],
        )
        tid = wf["task_id"]
        # Propose ONLY step A; step B stays BLOCKED_DEPENDENCY with ZERO proposal!
        p_a = facade.workflows.propose_next_ready_step(tid, approver_chat_id="dash", origin_chat_id="dash")
        assert p_a is not None and p_a["unit_kind"] == "OPERATIONAL_READ"
        st_mid = facade.workflows.get_workflow_status(tid)
        assert st_mid is not None
        assert st_mid["steps"][0]["status"] == "AWAITING_APPROVAL"
        assert st_mid["steps"][1]["status"] == "BLOCKED_DEPENDENCY"
        assert st_mid["steps"][1]["approval_unit_id"] is None

        # Succeed step A -> step B unlocks into READY_FOR_PREVIEW (still not auto-dispatched!)
        facade.workflows.advance_workflow_after_unit(task_id=tid, step_id="step_a", outcome_kind="VERIFIED_SUCCEEDED")
        st_unblocked = facade.workflows.get_workflow_status(tid)
        assert st_unblocked["steps"][1]["status"] == "READY_FOR_PREVIEW"

        p_b = facade.workflows.propose_next_ready_step(tid, approver_chat_id="dash", origin_chat_id="dash")
        assert p_b is not None and p_b["action_type"] == "update_storage_quota"

        # Fail-stop test on fresh 2-step workflow: step A fails -> B becomes HALTED_DEPENDENCY_FAILED, zero rollback
        wf2 = facade.workflows.create_workflow_dag(
            requester_id="admin",
            requester_role="ADMIN",
            session_id=sess,
            scope_key="ADMIN:admin",
            sanitized_goal="Fail stop check",
            steps=[
                {"step_id": "a", "kind": "MUTATION", "target_type": "INCIDENT", "target_id": "inc-missing", "candidate": {"action_id": "ack_incident", "args": {"reason": "test"}}},
                {"step_id": "b", "depends_on": ["a"], "kind": "MUTATION", "target_type": "MEMBER", "target_id": "u1", "candidate": {"action_id": "update_storage_quota", "args": {"target_id": "u1", "quota_gb": 120}}},
            ],
        )
        # Direct failure transition cleanly halts downstream
        st_halt = facade.workflows.advance_workflow_after_unit(task_id=wf2["task_id"], step_id="a", outcome_kind="FAILED")
        assert st_halt["status"] == "FAILED_STOPPED"
        assert st_halt["steps"][1]["status"] == "HALTED_DEPENDENCY_FAILED"


def test_a10_plan_revision_and_cancel_cas():
    """A10: Workflow revision invalidates old pending grants; cancel during EXECUTING reports executing truthfully."""
    with tempfile.TemporaryDirectory() as tmp:
        facade, _, db, _, _, _, _ = _make_p5_env(tmp)
        sess = facade.memory.get_or_create_session(principal_id="admin", channel="dashboard", chat_id="dash")["session_id"]

        wf = facade.workflows.create_workflow_dag(
            requester_id="admin",
            requester_role="ADMIN",
            session_id=sess,
            scope_key="ADMIN:admin",
            sanitized_goal="Tăng quota u1",
            steps=[
                {"step_id": "q1", "kind": "MUTATION", "target_type": "MEMBER", "target_id": "u1", "candidate": {"action_id": "update_storage_quota", "args": {"target_id": "u1", "quota_gb": 130}}},
            ],
        )
        p1 = facade.workflows.propose_next_ready_step(wf["task_id"], approver_chat_id="dash", origin_chat_id="dash")
        assert p1 is not None

        # Revise DAG plan -> old proposal SUPERSEDED cleanly
        rev = facade.workflows.revise_workflow_dag(
            wf["task_id"],
            actor_id="admin",
            new_steps=[
                {"step_id": "q1_v2", "kind": "MUTATION", "target_type": "MEMBER", "target_id": "u1", "candidate": {"action_id": "update_storage_quota", "args": {"target_id": "u1", "quota_gb": 120}}},
            ],
        )
        assert rev["revision"] == 2
        assert facade.approvals.get_proposal(p1["action_id"])["state"] == "SUPERSEDED"

        p2 = facade.workflows.propose_next_ready_step(wf["task_id"], approver_chat_id="dash", origin_chat_id="dash")
        assert p2 is not None
        with db.session_scope() as s:
            row = s.get(V4ActionProposalRecord, p2["action_id"])
            assert row is not None
            row.state = "EXECUTING"
        c_res = facade.workflows.cancel_workflow_task(wf["task_id"], actor_id="admin", is_admin=True)
        assert c_res["cancelled"] is False
        assert c_res["executing_steps"] == ["q1_v2"]
        assert c_res["status"] == "EXECUTING"


def test_a06_a14_proactive_sre_snapshot_only_and_p0_offline_independence():
    """A06: Proactive P0 incident investigation NEVER dispatches unapproved live probes; A14: P0/P1 alert delivers even with 9Router down."""
    with tempfile.TemporaryDirectory() as tmp:
        facade, _, db, tel, inc, _, _ = _make_p5_env(tmp, ai=_OfflineAI())
        now = datetime.now(timezone.utc)
        with db.session_scope() as s:
            s.add(
                IncidentRecord(
                    incident_id="inc-p0-gpu",
                    event_type="GPU_THERMAL_HIGH",
                    severity="P0",
                    status="OPEN",
                    source="telemetry",
                    resource_id="gpu-0",
                    host_id="workstation",
                    owner_id="admin",
                    fingerprint="telemetry:gpu-0:thermal",
                    title="GPU Thermal 91C on workstation",
                    evidence_json={"temp_c": 91, "collected_at": now.isoformat()},
                    recommended_action="Kiểm tra job GPU",
                    detected_at=now,
                )
            )
        calls_before = tel.collect_calls
        ran = facade._run_proactive_investigations(max_per_cycle=2)
        assert ran == 1
        assert tel.collect_calls == calls_before  # ZERO unapproved live telemetry probe!
        inv = facade.investigations.list_investigations(incident_id="inc-p0-gpu")[0]
        assert inv["state"] == "SNAPSHOT_ADVISED"
        assert inv["model_route"] == "snapshot_only"
        assert inv["tool_calls_used"] == 0
        assert inv["recommendations"][0]["requires_admin_approval"] is True

        # A14: Deterministic NotificationPolicy P0 alert processing & critical quota reserve runs even when 9Router AI is down
        from app.services.assistant_v4.event_store import EventEnvelope

        facade.events.emit(
            EventEnvelope(
                source="telemetry/incident_engine",
                source_event_id="evt-p0-offline-1",
                event_type="gpu.error",
                scope_type="admin",
                scope_id="admin",
                resource_id="gpu-0",
                payload={"severity": "P0", "title": "GPU Xid error workstation"},
            )
        )
        p0_policy = facade.policy.process_events()
        assert p0_policy["processed"] >= 1
        with db.session_scope() as s:
            # Verify QuotaGovernor P0 critical reserve works independently even near high utilization!
            assert facade.policy.quota.decide_delivery(s, severity="P0", actionable=True, chunk_count=1, now_override=now) == "SEND_ZALO"


def test_a18_pending_cancel_vs_active_watch_cancel_requires_approval():
    """A18: Cancelling pending unit/workflow is control-safe; cancelling active watch rule in V5 requires Admin approval."""
    with tempfile.TemporaryDirectory() as tmp:
        facade, bot, _, _, _, _, adm = _make_p5_env(tmp)
        sess = facade.memory.get_or_create_session(principal_id="admin", channel="zalo", chat_id="z-adm")["session_id"]

        # Create active watch rule
        spec = WatchSpec(target_id="workstation", metric="gpu_temperature_c", comparator="gte", threshold=85.0, sustained_seconds=120)
        watch_task = facade.tasks.create_watch(owner_id="admin", owner_role="ADMIN", title="Watch GPU Temp", spec=spec)
        wt_id = watch_task["task_id"]

        # Create pending proposal
        u_pend = facade.approvals.commit_v5_approval_unit(
            requester_id="admin",
            requester_role="ADMIN",
            approver_chat_id="z-adm",
            origin_chat_id="z-adm",
            session_id=sess,
            unit_kind="MUTATION",
            action_type="update_storage_quota",
            target_type="MEMBER",
            target_id="u1",
            canonical_args={"target_id": "u1", "quota_gb": 130, "reason": "test"},
            mark_presented_immediately=True,
        )

        # 1. Cancel pending proposal via `/cancel <act5-...>` succeeds immediately without new approval
        r_pend = bot.handle_command(f"/cancel {u_pend['action_id']}", sender_id="z-adm", chat_id="z-adm")
        assert r_pend["success"] is True
        assert facade.approvals.get_proposal(u_pend["action_id"])["state"] == "CANCELLED"

        # 2. Cancel ACTIVE existing watch rule via `/cancel <tsk4-...>` MUST ask Admin confirmation first (NOT delete directly!)
        r_watch = bot.handle_command(f"/cancel {wt_id}", sender_id="z-adm", chat_id="z-adm")
        assert r_watch["success"] is True
        assert r_watch.get("v5_gated") is True
        assert r_watch.get("proposal") is not None
        facade.approvals.record_proposal_presentation(r_watch["proposal"]["action_id"], message_ref="zmsg-a18-1", delivery_status="SENT", presented_at=datetime.now(timezone.utc) - timedelta(seconds=1))
        active_tasks = facade.tasks.list_tasks(owner_id="admin", is_admin=True)
        still_active = next(t for t in active_tasks if t["task_id"] == wt_id)
        assert still_active["status"] not in {"CANCELLED", "CANCELED"}

        # Admin naturally confirms cancelling the active watch -> watch becomes CANCELLED!
        r_confirm = bot.handle_command("Đồng ý hủy watch đi em", sender_id="z-adm", chat_id="z-adm", reply_to_message_id="zmsg-a18-1")
        assert r_confirm["success"] is True
        after_tasks = facade.tasks.list_tasks(owner_id="admin", is_admin=True)
        now_cancelled = next(t for t in after_tasks if t["task_id"] == wt_id)
        assert now_cancelled["status"] in {"CANCELLED", "CANCELED"}
