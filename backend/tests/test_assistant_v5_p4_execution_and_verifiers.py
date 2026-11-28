"""
LabOps Personal AI V5 — Phase P4 Tests:
Execution Gateway, 42-Action Verification Contracts, Crash Reconciliation & Fencing.
Covers Test IDs: A09, A16, A17, E01–E08.
"""
from __future__ import annotations

import os
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import pytest

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

os.environ.setdefault("LABOPS_ENV", "development")

from app.db.models import V4ActionProposalRecord, V5ExecutionRecord  # noqa: E402
from app.db.session import DatabaseManager  # noqa: E402
from app.services.assistant_v4.admin_action_catalog import (  # noqa: E402
    ACTION_VERIFICATION_CONTRACTS,
    ADMIN_ACTION_CATALOG,
    verify_action_postconditions,
)
from app.services.assistant_v4.config import AssistantV4Config  # noqa: E402
from app.services.assistant_v4.facade import AssistantV4Facade  # noqa: E402
from app.services.assistant_v4.secure_tools import ExecutionPermitV5  # noqa: E402
from app.services.zalo_assistant.identity_rbac import ZaloIdentityRBACService, ZaloPrincipal  # noqa: E402
from app.services.zalo_assistant.incident_engine import UnifiedIncidentEngine  # noqa: E402
from app.services.zalo_assistant.telemetry_collector import UnifiedTelemetryCollector  # noqa: E402


class _MockTelemetry(UnifiedTelemetryCollector):
    def collect_snapshot(self, *, force_refresh: bool = False) -> Dict[str, Any]:
        return {"collected_at": datetime.now(timezone.utc).isoformat(), "nodes": [], "gpus": [], "services": {}, "jobs": []}


class _FakeCoreLabOps:
    def __init__(self) -> None:
        self.members = [
            {"id": "mem-khuongnd", "username": "khuongnd", "full_name": "Khuong", "status": "ACTIVE", "version": 1, "storage_quota_gb": 100}
        ]
        self.runtime_enforced = True
        self.runtime_quota_gb: Optional[int] = 100
        self.slow_release_evt = threading.Event()
        self.dispatch_calls = 0
        self.ssh_status_override = "PROVISIONING"
        self.silent_error_on_quota = False
        self.runtime_inspector_queries = 0

    def ensure_members_fresh(self) -> None:
        return None

    def _find_member(self, ident: str) -> Optional[Dict[str, Any]]:
        clean = str(ident or "").strip().lstrip("@").lower()
        return next((m for m in self.members if m["username"] == clean or m["id"] == clean), None)

    def update_storage_quota(self, ident: str, quota_gb: int) -> Dict[str, Any]:
        self.dispatch_calls += 1
        if self.silent_error_on_quota:
            return {"ok": False, "error": "ZFS_QUOTA_IO_ERR", "storage_quota_gb": 100}
        m = self._find_member(ident)
        assert m is not None
        m["storage_quota_gb"] = int(quota_gb)
        m["version"] = int(m["version"]) + 1
        if self.runtime_enforced:
            self.runtime_quota_gb = int(quota_gb)
        return {"username": m["username"], "storage_quota_gb": int(quota_gb), "ok": True}

    def inspect_runtime_quota(self, ident: str) -> Dict[str, Any]:
        self.runtime_inspector_queries += 1
        return {"enforced": self.runtime_enforced, "quota_gb": self.runtime_quota_gb}

    def provision_member_ssh_access(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        self.dispatch_calls += 1
        return {"username": payload["username"], "accepted": True, "ssh_access_state": self.ssh_status_override}

    def get_member_ssh_access_status(self, ident: str) -> Dict[str, Any]:
        return {"username": str(ident).lstrip("@"), "ssh_access_state": self.ssh_status_override, "one_time_package": "VAULT_PENDING"}

    def stop_job(self, job_id: str, **kwargs: Any) -> Dict[str, Any]:
        self.dispatch_calls += 1
        self.slow_release_evt.wait(timeout=1.5)
        return {"job_id": job_id, "status": "STOPPED", "ok": True}


class _ConsentApproveAI:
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


def _make_p4_env(tmp: str, *, lab_svc: Optional[_FakeCoreLabOps] = None):
    db_mgr = DatabaseManager(tmp)
    rbac = ZaloIdentityRBACService(tmp, db_manager=db_mgr)
    rbac.admin_bind_identity(zalo_user_id="z-adm", username="admin", member_id="mem-admin", role="ADMIN", display_name="Admin")
    tel = _MockTelemetry(tmp, db_manager=db_mgr)
    inc = UnifiedIncidentEngine(tmp, db_manager=db_mgr)
    core = lab_svc or _FakeCoreLabOps()
    cfg = AssistantV4Config(
        enabled=True,
        natural_language=True,
        write_actions=True,
        execution_ownership="V5_ACTIVE",
        v5_enabled=True,
        v5_ever_activated=True,
        v5_strict_read_gate=True,
        v5_natural_confirmation=True,
    )
    facade = AssistantV4Facade(
        data_dir=tmp,
        db_manager=db_mgr,
        config=cfg,
        ai_client=_ConsentApproveAI(),
        identity_rbac=rbac,
        telemetry_collector=tel,
        incident_engine=inc,
        authorized_users=["z-adm"],
        service_context={"labops_service": core},
    )
    adm = ZaloPrincipal("z-adm", "admin", "mem-admin", "ADMIN", "Admin", True, True)
    return facade, db_mgr, core, inc, adm


def test_e08_all_42_actions_have_verification_contracts():
    """E08: 100% of 42 catalog actions MUST have explicit ActionVerificationContract."""
    assert len(ACTION_VERIFICATION_CONTRACTS) == 42
    assert set(ACTION_VERIFICATION_CONTRACTS.keys()) == set(ADMIN_ACTION_CATALOG.keys())
    unknown_v = verify_action_postconditions(action_type="totally_unknown_action", target_id="x", dispatch_result={"ok": True})
    assert unknown_v["outcome_kind"] == "UNKNOWN"
    assert unknown_v["verified"] is False


def test_e01_e03_a16_a17_silent_error_partial_mismatch_and_postcondition_check():
    """E01 HTTP 200 error dict -> FAILED; E03 DB updated runtime mismatch -> PARTIAL; A17 single target check without new prompt."""
    with tempfile.TemporaryDirectory() as tmp:
        core = _FakeCoreLabOps()
        facade, db_mgr, _, _, adm = _make_p4_env(tmp, lab_svc=core)

        # E01: Silent ok=False / error dict returned by dispatcher -> FAILED, never VERIFIED_SUCCEEDED!
        core.silent_error_on_quota = True
        sess = facade.memory.get_or_create_session(principal_id="admin", channel="zalo", chat_id="z-adm")["session_id"]
        facade.approvals.commit_v5_approval_unit(
            requester_id="admin",
            requester_role="ADMIN",
            approver_chat_id="z-adm",
            origin_chat_id="z-adm",
            session_id=sess,
            unit_kind="MUTATION",
            action_type="update_storage_quota",
            target_type="MEMBER",
            target_id="khuongnd",
            canonical_args={"target_id": "khuongnd", "quota_gb": 130, "reason": "mở rộng"},
            mark_presented_immediately=True,
        )
        r_e01 = facade.handle_natural_message_v5(
            text="Đồng ý",
            principal=adm,
            channel="zalo",
            chat_id="z-adm",
            inbound_event_id="ev-e01",
            inbound_timestamp=datetime.now(timezone.utc) + timedelta(seconds=1),
        )
        assert r_e01["execution"]["outcome_kind"] == "FAILED"
        assert r_e01["execution"]["outcome_verified"] is False
        assert "chưa thành công" in r_e01["reply"].lower()

        # E03: DB quota updated (100 -> 140), runtime enforcement left at 100 -> PARTIAL (not false success!)
        core.silent_error_on_quota = False
        core.runtime_enforced = False
        core.runtime_quota_gb = 100
        u_e03 = facade.approvals.commit_v5_approval_unit(
            requester_id="admin",
            requester_role="ADMIN",
            approver_chat_id="z-adm",
            origin_chat_id="z-adm",
            session_id=sess,
            unit_kind="MUTATION",
            action_type="update_storage_quota",
            target_type="MEMBER",
            target_id="khuongnd",
            canonical_args={"target_id": "khuongnd", "quota_gb": 140, "reason": "mở rộng"},
            mark_presented_immediately=True,
        )
        r_e03 = facade.handle_natural_message_v5(
            text="Đồng ý nhé",
            principal=adm,
            channel="zalo",
            chat_id="z-adm",
            inbound_event_id="ev-e03",
            inbound_timestamp=datetime.now(timezone.utc) + timedelta(seconds=2),
        )
        assert r_e03["execution"]["outcome_kind"] == "PARTIAL"
        assert r_e03["execution"]["outcome_verified"] is False
        assert "một phần" in r_e03["reply"].lower()
        assert core.members[0]["storage_quota_gb"] == 140
        # A17: verifier queried postcondition cleanly once without creating another pending approval!
        assert core.runtime_inspector_queries == 1
        assert len(facade.approvals.list_proposals(is_admin=True)) == 2

        # Healthy VERIFIED_SUCCEEDED when BOTH DB and runtime quota agree
        core.runtime_enforced = True
        u_ok = facade.approvals.commit_v5_approval_unit(
            requester_id="admin",
            requester_role="ADMIN",
            approver_chat_id="z-adm",
            origin_chat_id="z-adm",
            session_id=sess,
            unit_kind="MUTATION",
            action_type="update_storage_quota",
            target_type="MEMBER",
            target_id="khuongnd",
            canonical_args={"target_id": "khuongnd", "quota_gb": 160, "reason": "đồng bộ"},
            mark_presented_immediately=True,
        )
        r_ok = facade.handle_natural_message_v5(
            text="Đồng ý thực hiện",
            principal=adm,
            channel="zalo",
            chat_id="z-adm",
            inbound_event_id="ev-ok",
            inbound_timestamp=datetime.now(timezone.utc) + timedelta(seconds=3),
        )
        assert r_ok["execution"]["outcome_kind"] == "VERIFIED_SUCCEEDED"
        assert r_ok["execution"]["outcome_verified"] is True
        assert core.runtime_quota_gb == 160

        # A09: Duplicate permit execution on same unit does NOT dispatch again
        saved_ok = facade.approvals.get_proposal(u_ok["action_id"])
        dup_exec = facade.approvals._execute_v5_mutation_with_permit(
            action_id=u_ok["action_id"],
            permit=ExecutionPermitV5(
                permit_id="prm-dup",
                unit_id=u_ok["action_id"],
                unit_kind="MUTATION",
                canonical_digest=saved_ok["canonical_digest"],
                requester_id="admin",
                approver_id="admin",
                expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
            ),
        )
        assert dup_exec["idempotent_replay"] is True


def test_e02_async_provisioning_accepted_not_premature_success():
    """E02: Async SSH provisioning accepted returns ACCEPTED until get_member_ssh_access_status shows VERIFIED_READY."""
    with tempfile.TemporaryDirectory() as tmp:
        core = _FakeCoreLabOps()
        facade, _, _, _, adm = _make_p4_env(tmp, lab_svc=core)
        sess = facade.memory.get_or_create_session(principal_id="admin", channel="dashboard", chat_id="dash-1")["session_id"]

        u_prov = facade.approvals.commit_v5_approval_unit(
            requester_id="admin",
            requester_role="ADMIN",
            approver_chat_id="dash-1",
            origin_chat_id="dash-1",
            session_id=sess,
            unit_kind="MUTATION",
            action_type="provision_member_ssh",
            target_type="MEMBER",
            target_id="khuongnd",
            canonical_args={"target_id": "khuongnd", "reason": "cấp SSH"},
            mark_presented_immediately=True,
        )
        # Approve via Dashboard Step-Up simulation -> APPROVED -> _execute_v5_mutation_with_permit
        with facade.db.session_scope() as s:
            row = s.get(V4ActionProposalRecord, u_prov["action_id"])
            assert row is not None
            row.state = "APPROVED"
            row.approver_id = "admin"
            row.version += 1

        permit = ExecutionPermitV5(
            permit_id="prm-async-1",
            unit_id=u_prov["action_id"],
            unit_kind="MUTATION",
            canonical_digest=u_prov["canonical_digest"],
            requester_id="admin",
            approver_id="admin",
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
        )
        exec_async = facade.approvals._execute_v5_mutation_with_permit(action_id=u_prov["action_id"], permit=permit)
        assert exec_async["outcome_kind"] == "ACCEPTED"
        assert exec_async["outcome_verified"] is False
        assert facade.approvals.get_proposal(u_prov["action_id"])["state"] == "ACCEPTED"
        assert "đã được tiếp nhận" in exec_async["summary_reply"].lower()


def test_e04_e05_e06_e07_crash_reconcile_timeout_fence_and_cancel_race():
    """E04 crash reconcile across actions, E05 composer/read deterministic fallback, E06 timeout fencing, E07 cancel-vs-dispatch CAS."""
    with tempfile.TemporaryDirectory() as tmp:
        core = _FakeCoreLabOps()
        facade, db_mgr, _, inc, adm = _make_p4_env(tmp, lab_svc=core)
        sess = facade.memory.get_or_create_session(principal_id="admin", channel="zalo", chat_id="z-adm")["session_id"]

        # E04: Crash during EXECUTING (with DB already updated to 180 GiB) -> reconcile_stuck_executing verifies without blind retry!
        u_crash = facade.approvals.commit_v5_approval_unit(
            requester_id="admin",
            requester_role="ADMIN",
            approver_chat_id="z-adm",
            origin_chat_id="z-adm",
            session_id=sess,
            unit_kind="MUTATION",
            action_type="update_storage_quota",
            target_type="MEMBER",
            target_id="khuongnd",
            canonical_args={"target_id": "khuongnd", "quota_gb": 180, "reason": "crash recovery"},
            mark_presented_immediately=True,
        )
        core.update_storage_quota("khuongnd", 180)
        core.runtime_quota_gb = 180
        before_dispatches = core.dispatch_calls
        old_time = datetime.now(timezone.utc) - timedelta(minutes=10)
        with db_mgr.session_scope() as s:
            r = s.get(V4ActionProposalRecord, u_crash["action_id"])
            assert r is not None
            r.state = "EXECUTING"
            r.operation_id = "op-crash-1"
            r.updated_at = old_time
            s.add(V5ExecutionRecord(operation_id="op-crash-1", approval_unit_id=u_crash["action_id"], owner_fence="v5_primary", status="CLAIMED", claimed_at=old_time))
        rec_res = facade.approvals.reconcile_stuck_executing(stale_after_seconds=60)
        assert rec_res["reconciled_succeeded"] == 1
        assert core.dispatch_calls == before_dispatches  # Zero blind retry!
        assert facade.approvals.get_proposal(u_crash["action_id"])["outcome_verified"] is True

        # E06: Timeout while worker thread is still running -> fenced UNKNOWN, slow thread completion cannot overwrite state!
        u_to = facade.approvals.commit_v5_approval_unit(
            requester_id="admin",
            requester_role="ADMIN",
            approver_chat_id="z-adm",
            origin_chat_id="z-adm",
            session_id=sess,
            unit_kind="MUTATION",
            action_type="stop_job",
            target_type="JOB",
            target_id="job-slow-1",
            canonical_args={"target_id": "job-slow-1", "reason": "stop test"},
            target_snapshot={"status": "QUEUED", "is_training": False, "gpu_count": 0},
            mark_presented_immediately=True,
        )
        with db_mgr.session_scope() as s:
            r_to = s.get(V4ActionProposalRecord, u_to["action_id"])
            assert r_to is not None
            r_to.state = "APPROVED"
            r_to.approver_id = "admin"
            r_to.version += 1
        p_to = ExecutionPermitV5(
            permit_id="prm-to-1",
            unit_id=u_to["action_id"],
            unit_kind="MUTATION",
            canonical_digest=u_to["canonical_digest"],
            requester_id="admin",
            approver_id="admin",
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
        )
        ex_to = facade.approvals._execute_v5_mutation_with_permit(action_id=u_to["action_id"], permit=p_to, execution_timeout_s=0.05)
        assert ex_to["outcome_kind"] == "UNKNOWN"
        core.slow_release_evt.set()
        time.sleep(0.05)
        # After background thread wakes, DB record remains fenced UNKNOWN (no speculative overwrite!)
        with db_mgr.session_scope() as s:
            ex_row = s.get(V5ExecutionRecord, ex_to["operation_id"])
            assert ex_row is not None and ex_row.status == "UNKNOWN"
        assert facade.approvals.get_proposal(u_to["action_id"])["state"] == "UNKNOWN_OUTCOME"

        # E07: Cancel-vs-dispatch race -> once EXECUTING claimed, cancel_proposal returns already_executing=True & cancelled=False
        u_race = facade.approvals.commit_v5_approval_unit(
            requester_id="admin",
            requester_role="ADMIN",
            approver_chat_id="z-adm",
            origin_chat_id="z-adm",
            session_id=sess,
            unit_kind="MUTATION",
            action_type="update_storage_quota",
            target_type="MEMBER",
            target_id="khuongnd",
            canonical_args={"target_id": "khuongnd", "quota_gb": 190, "reason": "race test"},
            mark_presented_immediately=True,
        )
        with db_mgr.session_scope() as s:
            r_rc = s.get(V4ActionProposalRecord, u_race["action_id"])
            assert r_rc is not None
            r_rc.state = "EXECUTING"
        c_race = facade.approvals.cancel_proposal(u_race["action_id"], actor_id="admin", is_admin=True)
        assert c_race["cancelled"] is False
        assert c_race["already_executing"] is True

        # E05: Deterministic composer fallback when generate_chat_response throws after read bundle succeeds
        class _BrokenComposerAI(_ConsentApproveAI):
            def generate_chat_response(self, *args: Any, **kwargs: Any) -> str:
                raise RuntimeError("Composer 503 down")

        facade.ai_client = _BrokenComposerAI()
        synth = facade._synthesize_read_bundle_reply(
            question="Trạng thái máy",
            evidence_results=[{"status": "OK", "source_id": "telemetry", "observed_at": "2026-11-27T10:00:00Z", "data": {"cpu": 10}}],
        )
        assert "telemetry" in synth and "10" in synth
