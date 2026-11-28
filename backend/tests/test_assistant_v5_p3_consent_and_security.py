"""
LabOps Personal AI V5 — Phase P3 Tests:
Natural Confirmation (ADM-04), Monotonic Dynamic Risk (Condition §1/§2),
PlanValidator, Secret Lane (A13/C01), Transport Honesty, and C01–C14 / P02–P06 / A02,A07,A08,A19,A20.
"""
from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from typing import Any, Dict, List, Optional

import pytest
from pydantic import ValidationError

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

os.environ.setdefault("LABOPS_ENV", "development")

from app.db.models import V4ActionProposalRecord  # noqa: E402
from app.db.session import DatabaseManager  # noqa: E402
from app.services.assistant_v4.admin_action_catalog import (  # noqa: E402
    ADMIN_ACTION_CATALOG,
    V5_STEP_UP_ACTIONS,
    evaluate_dynamic_risk,
    get_base_confirmation_mode,
    render_v5_confirmation_prompt,
)
from app.services.assistant_v4.config import AssistantV4Config  # noqa: E402
from app.services.assistant_v4.facade import AssistantV4Facade  # noqa: E402
from app.services.assistant_v4.secure_tools import ModelSafeProposalDTO, to_model_safe_proposal_dict  # noqa: E402
from app.services.zalo_assistant.bot_core import ZaloBotEngine  # noqa: E402
from app.services.zalo_assistant.identity_rbac import ZaloIdentityRBACService, ZaloPrincipal  # noqa: E402
from app.services.zalo_assistant.incident_engine import UnifiedIncidentEngine  # noqa: E402
from app.services.zalo_assistant.quota_ledger import QuotaLedger  # noqa: E402
from app.services.zalo_assistant.report_generator import ReportGenerator  # noqa: E402
from app.services.zalo_assistant.telemetry_collector import UnifiedTelemetryCollector  # noqa: E402
from app.services.zalo_assistant.worker import ZaloPollingWorker  # noqa: E402


class _MockTelemetry(UnifiedTelemetryCollector):
    def collect_snapshot(self, *, force_refresh: bool = False) -> Dict[str, Any]:
        return {
            "collected_at": datetime.now(timezone.utc).isoformat(),
            "nodes": [
                {"host_id": "workstation", "status": "ONLINE", "cpu_percent": 15.0, "ram_percent": 32.0},
            ],
            "gpus": [
                {
                    "host_id": "workstation",
                    "gpu_index": 0,
                    "name": "RTX 4090",
                    "utilization_percent": 12.0,
                    "memory_used_mb": 1024,
                    "memory_total_mb": 24576,
                    "temperature_c": 46,
                },
            ],
            "services": {"docker": "UP", "postgres": "UP"},
            "storage_pools": [{"pool_id": "pool-nvme", "free_gb": 500.0}],
            "jobs": [],
        }


class _FakeLabOpsSvc:
    def __init__(self) -> None:
        self.members = [
            {
                "id": "mem-khuongnd",
                "username": "khuongnd",
                "full_name": "Nguyen Duy Khuong",
                "status": "ACTIVE",
                "version": 1,
                "storage_quota_gb": 100,
                "assigned_server": "workstation",
            }
        ]
        self.quota_updates: List[Dict[str, Any]] = []
        self.incident_acks: List[str] = []

    def ensure_members_fresh(self) -> None:
        return None

    def _find_member(self, ident: str) -> Optional[Dict[str, Any]]:
        clean = str(ident or "").strip().lstrip("@").lower()
        return next((m for m in self.members if m["username"] == clean or m["id"] == clean), None)

    def update_member_quota(self, username: str, quota_gb: int) -> Dict[str, Any]:
        m = self._find_member(username)
        if not m:
            raise LookupError(f"Unknown member {username}")
        m["storage_quota_gb"] = int(quota_gb)
        m["version"] = int(m.get("version") or 1) + 1
        self.quota_updates.append({"username": username, "quota_gb": quota_gb})
        return {"username": username, "storage_quota_gb": quota_gb, "ok": True}


class _ScriptedAI:
    def __init__(self) -> None:
        self.tool_responses: List[Dict[str, Any]] = []
        self.consent_responses: List[Dict[str, Any]] = []
        self.captured_tool_messages: List[Any] = []
        self.captured_consent_previews: List[str] = []
        self.consent_calls = 0

    def generate_with_tools(self, messages: List[Dict[str, Any]], **kwargs: Any) -> Dict[str, Any]:
        self.captured_tool_messages.append(messages)
        if self.tool_responses:
            return self.tool_responses.pop(0)
        return {"content": "Dạ em đã kiểm tra và tóm tắt thông tin theo phạm vi.", "tool_calls": []}

    def generate_chat_response(self, messages: List[Dict[str, Any]], **kwargs: Any) -> str:
        self.captured_tool_messages.append(messages)
        return "Dạ em đã kiểm tra xong và trả lời theo dữ liệu quan sát."

    def classify_natural_consent(self, *, canonical_preview: str, user_reply: str, **kwargs: Any) -> Dict[str, Any]:
        self.consent_calls += 1
        self.captured_consent_previews.append(canonical_preview)
        if self.consent_responses:
            return self.consent_responses.pop(0)
        return {
            "decision": "APPROVE_EXACT",
            "evidence_quote": user_reply.strip(),
            "references_current_unit": True,
            "has_conditions": False,
            "has_scope_change": False,
            "has_negation_or_conflict": False,
            "_model_route": "model_free",
        }


def _make_v5_stack(tmp: str, *, ai: Any = None, labops_svc: Any = None, revoked_admins: Optional[set] = None):
    db_mgr = DatabaseManager(tmp)
    rbac = ZaloIdentityRBACService(tmp, db_manager=db_mgr)
    revoked = revoked_admins if revoked_admins is not None else set()
    rbac.admin_bind_identity(zalo_user_id="z-adm", username="admin", member_id="mem-admin", role="ADMIN", display_name="Admin")
    rbac.admin_bind_identity(zalo_user_id="z-std", username="sv01", member_id="mem-sv01", role="STUDENT", display_name="Sinh vien 01")

    orig_resolve = rbac.resolve_zalo_principal

    def _custom_resolve(zid: str, fallback_authorized_users: Any = None) -> ZaloPrincipal:
        if zid in revoked:
            return ZaloPrincipal(zid, "revoked", "mem-rev", "ANONYMOUS", "Revoked", False, False)
        if zid == "z-adm":
            return ZaloPrincipal("z-adm", "admin", "mem-admin", "ADMIN", "Admin", True, True)
        if zid == "z-std":
            return ZaloPrincipal("z-std", "sv01", "mem-sv01", "STUDENT", "Sinh vien 01", True, True)
        return orig_resolve(zid, fallback_authorized_users=fallback_authorized_users)

    rbac.resolve_zalo_principal = _custom_resolve  # type: ignore[method-assign]
    tel = _MockTelemetry(tmp, db_manager=db_mgr)
    inc = UnifiedIncidentEngine(tmp, db_manager=db_mgr)
    rep = ReportGenerator(tmp, db_manager=db_mgr)
    ledger = QuotaLedger(tmp)
    svc_ctx = {"labops_service": labops_svc or _FakeLabOpsSvc()}
    cfg = AssistantV4Config(
        enabled=True,
        natural_language=True,
        write_actions=True,
        execution_ownership="V5_ACTIVE",
        v5_enabled=True,
        v5_ever_activated=True,
        v5_strict_read_gate=True,
        v5_natural_confirmation=True,
        zalo_r3_actions_enabled=False,
        zalo_r4_actions_enabled=False,
    )
    scripted_ai = ai or _ScriptedAI()
    facade = AssistantV4Facade(
        data_dir=tmp,
        db_manager=db_mgr,
        config=cfg,
        ai_client=scripted_ai,
        identity_rbac=rbac,
        telemetry_collector=tel,
        incident_engine=inc,
        authorized_users=["z-adm", "z-std"],
        service_context=svc_ctx,
    )
    bot = ZaloBotEngine(
        quota_ledger=ledger,
        ai_client=scripted_ai,
        report_generator=rep,
        authorized_users=["z-adm", "z-std"],
        allowed_chat_ids=["z-adm", "z-std"],
        identity_rbac=rbac,
        telemetry_collector=tel,
        incident_engine=inc,
    )
    bot.v4_facade = facade
    worker_svc = SimpleNamespace(
        bot_engine=bot,
        quota_ledger=ledger,
        report_generator=rep,
        lease_manager=None,
        identity_rbac=rbac,
        telemetry_collector=tel,
        incident_engine=inc,
        notification_dispatcher=None,
        repo_alert_monitor=None,
        data_dir=tmp,
    )
    adm_p = ZaloPrincipal("z-adm", "admin", "mem-admin", "ADMIN", "Admin", True, True)
    std_p = ZaloPrincipal("z-std", "sv01", "mem-sv01", "STUDENT", "Sinh vien 01", True, True)
    return facade, bot, worker_svc, scripted_ai, db_mgr, rbac, adm_p, std_p, svc_ctx["labops_service"]


def test_condition_1_and_2_dynamic_risk_all_9_actions_and_step_up():
    """Verify Condition §1 (`bind_zalo_identity`, `create_zalo_link_code` Step-Up) & §2 (9 flagged actions monotonic elevation)."""
    assert "bind_zalo_identity" in V5_STEP_UP_ACTIONS
    assert "create_zalo_link_code" in V5_STEP_UP_ACTIONS
    assert get_base_confirmation_mode("bind_zalo_identity", "R2") == "DASHBOARD_STEP_UP"
    assert get_base_confirmation_mode("create_zalo_link_code", "R2") == "DASHBOARD_STEP_UP"
    assert ADMIN_ACTION_CATALOG["delete_member_permanent"].risk_tier == "R4"
    assert get_base_confirmation_mode("delete_member_permanent", "R4") == "DASHBOARD_STEP_UP"

    d_r3 = evaluate_dynamic_risk(action_id="suspend_member", target_snapshot={"safe": True}, args={"target_id": "u1"})
    assert d_r3["effective_confirmation_mode"] == "DASHBOARD_STEP_UP"
    assert d_r3["effective_risk_tier"] == "R3"

    # 1. stop_job
    assert evaluate_dynamic_risk(action_id="stop_job", target_snapshot={"status": "QUEUED", "is_training": False, "gpu_count": 0})["effective_confirmation_mode"] == "CONVERSATIONAL"
    assert evaluate_dynamic_risk(action_id="stop_job", target_snapshot={"status": "RUNNING", "is_training": True, "gpu_count": 1})["effective_confirmation_mode"] == "DASHBOARD_STEP_UP"
    assert evaluate_dynamic_risk(action_id="stop_job", target_snapshot={"status": "RUNNING", "gpu_count": 1}, constraints={"no_training_interruption": True})["constraint_blocked"] is True
    assert evaluate_dynamic_risk(action_id="stop_job", target_snapshot=None)["requires_clarification"] is True

    # 2. stop_process
    assert evaluate_dynamic_risk(action_id="stop_process", target_snapshot={"owner": "sv01", "cmdline": "python eval.py", "uses_gpu": False})["effective_confirmation_mode"] == "CONVERSATIONAL"
    assert evaluate_dynamic_risk(action_id="stop_process", target_snapshot={"owner": "root", "cmdline": "dockerd"})["effective_confirmation_mode"] == "DASHBOARD_STEP_UP"

    # 3. release_gpu_reservation
    assert evaluate_dynamic_risk(action_id="release_gpu_reservation", target_snapshot={"active_job": False, "vram_used_mb": 100})["effective_confirmation_mode"] == "CONVERSATIONAL"
    assert evaluate_dynamic_risk(action_id="release_gpu_reservation", target_snapshot={"active_job": True, "vram_used_mb": 12000})["effective_confirmation_mode"] == "DASHBOARD_STEP_UP"

    # 4. reload_v4_config
    assert evaluate_dynamic_risk(action_id="reload_v4_config", target_snapshot={"modified_keys": ["timezone"]}, args={"safe_reload_verified": True})["effective_confirmation_mode"] == "CONVERSATIONAL"
    assert evaluate_dynamic_risk(action_id="reload_v4_config", target_snapshot={"modified_keys": ["execution_ownership"]})["effective_confirmation_mode"] == "DASHBOARD_STEP_UP"
    assert evaluate_dynamic_risk(action_id="reload_v4_config", target_snapshot={"diff_unknown": True})["effective_confirmation_mode"] == "DASHBOARD_STEP_UP"

    # 5. run_v4_retention
    assert evaluate_dynamic_risk(action_id="run_v4_retention", target_snapshot={"cutoff_unknown": False}, args={"dry_run": True})["effective_confirmation_mode"] == "CONVERSATIONAL"
    assert evaluate_dynamic_risk(action_id="run_v4_retention", target_snapshot={"cutoff_unknown": False}, args={"dry_run": False})["effective_confirmation_mode"] == "DASHBOARD_STEP_UP"
    assert evaluate_dynamic_risk(action_id="run_v4_retention", args={"dry_run": True, "min_dedupe_safety_hours": 12})["constraint_blocked"] is True

    # 6. toggle_vpn_device
    assert evaluate_dynamic_risk(action_id="toggle_vpn_device", target_snapshot={"target_role": "STUDENT", "is_admin_target": False, "is_infra_host": False})["effective_confirmation_mode"] == "CONVERSATIONAL"
    assert evaluate_dynamic_risk(action_id="toggle_vpn_device", target_snapshot={"target_role": "ADMIN", "is_admin_target": True})["effective_confirmation_mode"] == "DASHBOARD_STEP_UP"

    # 7. allocate_gpu
    assert evaluate_dynamic_risk(action_id="allocate_gpu", target_snapshot={"gpu_busy": False, "vram_unknown": False}, args={"target_id": "khuongnd", "gpu_count": 1})["effective_confirmation_mode"] == "CONVERSATIONAL"
    assert evaluate_dynamic_risk(action_id="allocate_gpu", target_snapshot={"gpu_busy": True, "existing_owner": "other"}, args={"target_id": "khuongnd"})["effective_confirmation_mode"] == "DASHBOARD_STEP_UP"
    assert evaluate_dynamic_risk(action_id="allocate_gpu", target_snapshot={"gpu_busy": False}, args={"target_id": "khuongnd", "gpu_count": 2})["effective_confirmation_mode"] == "DASHBOARD_STEP_UP"

    # 8. decide_repository_request
    assert evaluate_dynamic_risk(action_id="decide_repository_request", target_snapshot={"scan_status": "PASSED", "critical_findings": 0, "high_findings": 0}, args={"decision": "APPROVED"})["effective_confirmation_mode"] == "CONVERSATIONAL"
    assert evaluate_dynamic_risk(action_id="decide_repository_request", target_snapshot={"scan_status": "FAILED", "critical_findings": 1}, args={"decision": "APPROVED"})["effective_confirmation_mode"] == "DASHBOARD_STEP_UP"

    # 9. decide_security_scan
    assert evaluate_dynamic_risk(action_id="decide_security_scan", target_snapshot={"scan_status": "PASSED", "critical_findings": 0, "secrets_found": 0}, args={"decision": "APPROVED"})["effective_confirmation_mode"] == "CONVERSATIONAL"
    assert evaluate_dynamic_risk(action_id="decide_security_scan", target_snapshot={"scan_status": "PASSED", "secrets_found": 2}, args={"decision": "APPROVED"})["effective_confirmation_mode"] == "DASHBOARD_STEP_UP"


def test_v5_ux_prompt_clean_and_no_otp_or_internal_leaks():
    """Verify V5 natural prompt & detail view hide act4/act5, [R1..R4], function names, /confirm, and OTP."""
    txt = render_v5_confirmation_prompt(
        unit_kind="MUTATION",
        action_type="update_storage_quota",
        target_type="MEMBER",
        target_id="khuongnd",
        confirmation_mode="CONVERSATIONAL",
        risk_tier="R2",
        ttl_seconds=300,
        preview={"target_label": "@khuongnd", "before_state": {"quota_gb": 100}, "after_state": {"quota_gb": 130}},
        warnings=["Kiểm tra trước ngưỡng pool"],
    )
    for forbidden in ("act4-", "act5-", "[R1]", "[R2]", "[R3]", "[R4]", "update_storage_quota", "/confirm", "OTP"):
        assert forbidden not in txt
    assert "@khuongnd" in txt
    assert "100 GiB" in txt and "130 GiB" in txt
    assert "5 phút" in txt

    stepup_txt = render_v5_confirmation_prompt(
        unit_kind="MUTATION",
        action_type="delete_member_permanent",
        target_type="MEMBER",
        target_id="demo01",
        confirmation_mode="DASHBOARD_STEP_UP",
        risk_tier="R4",
        typed_phrase="CONFIRM DELETE demo01",
    )
    assert "Dashboard LabOps" in stepup_txt
    assert "CONFIRM DELETE demo01" in stepup_txt
    assert "/confirm" not in stepup_txt


def test_p02_candidate_only_and_secret_lane_a13_c01():
    """P02 + A13 + C01: Model loop emits 3 candidates without DB proposals; canary OTP/secret never leaks."""
    with tempfile.TemporaryDirectory() as tmp:
        ai = _ScriptedAI()
        canary = "SECRET-SENTINEL-CANARY-9911"
        ai.tool_responses = [
            {
                "content": "",
                "tool_calls": [
                    {"id": "tc1", "function": {"name": "propose_update_storage_quota", "arguments": json.dumps({"target_id": "khuongnd", "quota_gb": 130, "reason": "mở rộng 1"})}},
                    {"id": "tc2", "function": {"name": "propose_update_storage_quota", "arguments": json.dumps({"target_id": "khuongnd", "quota_gb": 140, "reason": "mở rộng 2"})}},
                    {"id": "tc3", "function": {"name": "propose_update_storage_quota", "arguments": json.dumps({"target_id": "khuongnd", "quota_gb": 150, "reason": "mở rộng 3"})}},
                ],
            },
            {"content": f"Mình đã chuẩn bị đề xuất với token sk-secretcanaryvalue12345678 /confirm act4-abc999 36F764 và {canary}", "tool_calls": []},
        ]
        facade, _, _, _, db_mgr, _, adm_p, _, _ = _make_v5_stack(tmp, ai=ai)

        out_turn = facade.runtime.run_turn(
            question="Tăng quota khuongnd lên 130G /confirm act4-xyz123 AB12CD sk-testtoken987654321",
            principal=adm_p,
            session_id="s-p02",
            channel="zalo",
            chat_id="z-adm",
            v5_mode=True,
            candidate_only_mode=True,
        )
        assert len(out_turn["candidates"]) == 3
        with db_mgr.session_scope() as s:
            assert len(s.query(V4ActionProposalRecord).all()) == 0
            mem = facade.memory.get_bounded_context(session_id="s-p02", principal_id="admin", channel="zalo", chat_id="z-adm")
            mem_blob = json.dumps(mem, ensure_ascii=False)
            assert "AB12CD" not in mem_blob
            assert "sk-testtoken987654321" not in mem_blob
            assert "36F764" not in mem_blob
            assert "sk-secretcanaryvalue12345678" not in mem_blob

        with pytest.raises(ValidationError):
            ModelSafeProposalDTO(
                action_id="update_storage_quota",
                target_type="MEMBER",
                target_id="khuongnd",
                confirmation_code="36F764",  # type: ignore[call-arg]
            )
        safe_d = to_model_safe_proposal_dict({"action_id": "update_storage_quota", "target_id": "khuongnd", "confirmation_code": "36F764"})
        assert "confirmation_code" not in safe_d


def test_p03_p04_p05_p06_plan_validator_invariants():
    """P03 target mismatch, P04 GB vs GiB & relative arithmetic, P05 hard constraints, P06 idempotency."""
    with tempfile.TemporaryDirectory() as tmp:
        facade, _, _, _, _, _, _, _, _ = _make_v5_stack(tmp)

        with pytest.raises(ValueError, match="CANONICAL_TARGET_MISMATCH"):
            facade.approvals.commit_v5_approval_unit(
                requester_id="admin",
                requester_role="ADMIN",
                approver_chat_id="z-adm",
                origin_chat_id="z-adm",
                session_id="s-p3",
                unit_kind="MUTATION",
                action_type="update_storage_quota",
                target_type="MEMBER",
                target_id="khuongnd",
                canonical_args={"target_id": "otheruser", "quota_gb": 130, "reason": "mismatch"},
            )

        with pytest.raises(ValueError, match="REQUIRES_PRIOR_READ"):
            facade.approvals.validate_quota_arithmetic({"quota_op": "ADD", "delta_gb": 30}, before_gb=None)

        conv = facade.approvals.validate_quota_arithmetic({"quota_gb": 100, "unit": "GB"}, before_gb=50, pool_free_gb=200)
        assert conv["quota_gb"] == 93
        with pytest.raises(ValueError, match="INSUFFICIENT_POOL_STORAGE"):
            facade.approvals.validate_quota_arithmetic({"quota_op": "ADD", "delta_gb": 300}, before_gb=100, pool_free_gb=100)

        with pytest.raises(PermissionError, match="NO_TRAINING_INTERRUPTION"):
            facade.approvals.commit_v5_approval_unit(
                requester_id="admin",
                requester_role="ADMIN",
                approver_chat_id="z-adm",
                origin_chat_id="z-adm",
                session_id="s-p5",
                unit_kind="MUTATION",
                action_type="stop_job",
                target_type="JOB",
                target_id="job-train-1",
                canonical_args={"target_id": "job-train-1", "reason": "free gpu"},
                constraints={"no_training_interruption": True},
                target_snapshot={"status": "RUNNING", "gpu_count": 1, "is_training": True},
            )

        u1 = facade.approvals.commit_v5_approval_unit(
            requester_id="admin",
            requester_role="ADMIN",
            approver_chat_id="z-adm",
            origin_chat_id="z-adm",
            session_id="s-p6",
            unit_kind="MUTATION",
            action_type="update_storage_quota",
            target_type="MEMBER",
            target_id="khuongnd",
            canonical_args={"target_id": "khuongnd", "quota_gb": 130, "reason": "mở rộng"},
            idempotency_key="inb-p06-001",
        )
        u2 = facade.approvals.commit_v5_approval_unit(
            requester_id="admin",
            requester_role="ADMIN",
            approver_chat_id="z-adm",
            origin_chat_id="z-adm",
            session_id="s-p6",
            unit_kind="MUTATION",
            action_type="update_storage_quota",
            target_type="MEMBER",
            target_id="khuongnd",
            canonical_args={"target_id": "khuongnd", "quota_gb": 130, "reason": "mở rộng"},
            idempotency_key="inb-p06-001",
        )
        assert u1["action_id"] == u2["action_id"]
        assert u2.get("idempotent_reuse") is True
        assert "confirmation_code" not in u1


def test_c07_natural_read_bundle_and_mutation_with_no_otp():
    """C07 + A03: Single natural consent in Admin DM executes bounded read bundle or mutation cleanly without OTP."""
    with tempfile.TemporaryDirectory() as tmp:
        ai = _ScriptedAI()
        ai.tool_responses = [
            {
                "content": "",
                "tool_calls": [
                    {"id": "t1", "function": {"name": "get_node_status", "arguments": "{}"}},
                    {"id": "t2", "function": {"name": "get_gpu_metrics", "arguments": "{}"}},
                ],
            },
            {"content": "Em đã chuẩn bị bước kiểm tra.", "tool_calls": []},
        ]
        facade, _, _, _, _, _, adm_p, _, _ = _make_v5_stack(tmp, ai=ai)

        r1 = facade.handle_natural_message_v5(
            text="Kiểm tra giúp em máy chủ và GPU workstation nhé",
            principal=adm_p,
            channel="dashboard",
            chat_id="dash-adm",
        )
        assert r1["proposal"]["unit_kind"] == "OPERATIONAL_READ"
        assert len(r1["proposal"]["read_steps"]) == 2
        assert "confirmation_code" not in r1["proposal"]
        assert "act5-" not in r1["reply"]
        assert "/confirm" not in r1["reply"]

        r2 = facade.handle_natural_message_v5(
            text="Ừ, kiểm tra đi em",
            principal=adm_p,
            channel="dashboard",
            chat_id="dash-adm",
            inbound_event_id="ev-c07-1",
        )
        assert r2.get("read_bundle_executed") is True
        assert r2["outcome_kind"] == "VERIFIED_SUCCEEDED"
        assert len(r2["evidence"]) == 2
        assert facade.approvals.get_proposal(r1["proposal"]["action_id"])["state"] == "SUCCEEDED"


def test_c03_c08_c09_c10_c11_c12_c13_c14_security_and_edges():
    """Comprehensive tests for C03, C04, C05, C08–C14, A02, A07, A08, A19, A20."""
    with tempfile.TemporaryDirectory() as tmp:
        revoked: set = set()
        ai = _ScriptedAI()
        facade, _, _, _, _, _, adm_p, std_p, fake_lab = _make_v5_stack(tmp, ai=ai, revoked_admins=revoked)

        c08_empty = facade.handle_natural_message_v5(text="OK", principal=adm_p, channel="zalo", chat_id="z-adm", inbound_event_id="ev-0")
        assert c08_empty.get("clarification_needed") is True
        assert ai.consent_calls == 0

        u_grp = facade.approvals.commit_v5_approval_unit(
            requester_id="admin",
            requester_role="ADMIN",
            approver_chat_id="z-adm",
            origin_chat_id="grp-lab-1",
            session_id=facade.memory.get_or_create_session(principal_id="admin", channel="zalo", chat_id="z-adm")["session_id"],
            unit_kind="MUTATION",
            action_type="update_storage_quota",
            target_type="MEMBER",
            target_id="khuongnd",
            canonical_args={"target_id": "khuongnd", "quota_gb": 130, "reason": "mở rộng"},
            mark_presented_immediately=False,
        )
        facade.approvals.record_proposal_presentation(u_grp["action_id"], message_ref=None, delivery_status="DELIVERY_UNKNOWN")
        c14_uncertain = facade.handle_natural_message_v5(text="Đồng ý", principal=adm_p, channel="zalo", chat_id="z-adm", inbound_event_id="ev-c14-u")
        assert c14_uncertain.get("re_presented") is True
        assert fake_lab.quota_updates == []

        t_sent = datetime.now(timezone.utc)
        facade.approvals.record_proposal_presentation(u_grp["action_id"], message_ref="zmsg-100", delivery_status="SENT", presented_at=t_sent)

        grp_deny = facade.handle_natural_message_v5(text="Đồng ý", principal=adm_p, channel="zalo", chat_id="grp-lab-1", inbound_event_id="ev-grp-1")
        assert grp_deny.get("error") == "GROUP_CONFIRM_DENIED"
        assert fake_lab.quota_updates == []

        std_deny = facade.handle_natural_message_v5(text="Đồng ý", principal=std_p, channel="zalo", chat_id="z-std", reply_to_message_id="zmsg-100", inbound_event_id="ev-std-1")
        assert std_deny.get("forbidden") is True

        stale_ts = facade.handle_natural_message_v5(
            text="Đồng ý",
            principal=adm_p,
            channel="zalo",
            chat_id="z-adm",
            inbound_event_id="ev-old-ts",
            inbound_timestamp=t_sent - timedelta(seconds=10),
        )
        assert stale_ts.get("error") == "OUT_OF_ORDER_EVENT"

        other_sess_res = facade.approvals.try_handle_conversational_reply_v5(
            text="Đồng ý",
            principal=adm_p,
            channel="zalo",
            chat_id="z-adm",
            session_id="wrong-session-999",
            inbound_event_id="ev-wrong-sess",
            inbound_timestamp=t_sent + timedelta(seconds=5),
            ai_client=ai,
        )
        assert other_sess_res is not None and other_sess_res.get("error") == "SESSION_MISMATCH"

        ai.consent_responses = [
            {
                "decision": "APPROVE_EXACT",
                "evidence_quote": "Đồng ý nhé",
                "references_current_unit": True,
                "has_conditions": True,
                "has_scope_change": False,
                "has_negation_or_conflict": False,
            }
        ]
        c09_trap = facade.handle_natural_message_v5(
            text="Đồng ý nhé nhưng đừng tăng ngay",
            principal=adm_p,
            channel="zalo",
            chat_id="z-adm",
            inbound_event_id="ev-c09-trap",
            inbound_timestamp=t_sent + timedelta(seconds=6),
        )
        assert c09_trap.get("rejected") is True
        assert fake_lab.quota_updates == []

        ai.consent_responses = [
            {
                "decision": "APPROVE_EXACT",
                "evidence_quote": "QUOTE NOT IN MESSAGE",
                "references_current_unit": True,
                "has_conditions": False,
                "has_scope_change": False,
                "has_negation_or_conflict": False,
            }
        ]
        c11_forged = facade.handle_natural_message_v5(
            text="Thôi để xem lại đã",
            principal=adm_p,
            channel="zalo",
            chat_id="z-adm",
            inbound_event_id="ev-c11-forge",
            inbound_timestamp=t_sent + timedelta(seconds=7),
        )
        assert c11_forged.get("error") == "EVIDENCE_QUOTE_MISMATCH"

        # Exceeding budget on u_grp locks it cleanly to DASHBOARD_STEP_UP
        ai.consent_responses = [{"error": "AI Gateway timeout", "_model_route": "model_free"}]
        budget_lock = facade.handle_natural_message_v5(
            text="Đồng ý",
            principal=adm_p,
            channel="zalo",
            chat_id="z-adm",
            inbound_event_id="ev-budget-lock",
            inbound_timestamp=t_sent + timedelta(seconds=8),
        )
        assert budget_lock.get("error") == "CONSENT_ATTEMPT_LIMIT_EXCEEDED"
        assert budget_lock.get("step_up_required") is True
        facade.approvals.cancel_proposal(u_grp["action_id"], actor_id="admin", is_admin=True)

        # Fresh unit for A20 LLM outage fail-closed + C04 revision supersede + C05 staleness
        sess_dm = facade.memory.get_or_create_session(principal_id="admin", channel="zalo", chat_id="z-adm")["session_id"]
        u_rev_src = facade.approvals.commit_v5_approval_unit(
            requester_id="admin",
            requester_role="ADMIN",
            approver_chat_id="z-adm",
            origin_chat_id="z-adm",
            session_id=sess_dm,
            unit_kind="MUTATION",
            action_type="update_storage_quota",
            target_type="MEMBER",
            target_id="khuongnd",
            canonical_args={"target_id": "khuongnd", "quota_gb": 130, "reason": "mở rộng"},
            mark_presented_immediately=False,
        )
        facade.approvals.record_proposal_presentation(u_rev_src["action_id"], message_ref="zmsg-150", delivery_status="SENT", presented_at=t_sent)

        ai.consent_responses = [{"error": "AI Gateway timeout", "_model_route": "model_free"}]
        a20_down = facade.handle_natural_message_v5(
            text="Đồng ý",
            principal=adm_p,
            channel="zalo",
            chat_id="z-adm",
            inbound_event_id="ev-c11-down",
            inbound_timestamp=t_sent + timedelta(seconds=8),
        )
        assert a20_down.get("degraded") is True
        assert fake_lab.quota_updates == []

        ai.consent_responses = [
            {
                "decision": "MODIFY",
                "evidence_quote": "thêm 20 thôi",
                "references_current_unit": True,
                "has_conditions": False,
                "has_scope_change": True,
                "has_negation_or_conflict": False,
            }
        ]
        ai.tool_responses = [
            {"content": "", "tool_calls": [{"id": "tr1", "function": {"name": "propose_update_storage_quota", "arguments": json.dumps({"target_id": "khuongnd", "quota_gb": 120, "reason": "điều chỉnh"})}}]},
            {"content": "Đề xuất mới", "tool_calls": []},
        ]
        rev_res = facade.handle_natural_message_v5(
            text="Thôi, thêm 20 thôi thành 120 GiB",
            principal=adm_p,
            channel="zalo",
            chat_id="z-adm",
            inbound_event_id="ev-c04-rev",
            inbound_timestamp=t_sent + timedelta(seconds=9),
        )
        assert facade.approvals.get_proposal(u_rev_src["action_id"])["state"] == "SUPERSEDED"
        assert rev_res["proposal"]["canonical_args"]["quota_gb"] == 120
        new_id = rev_res["proposal"]["action_id"]
        facade.approvals.record_proposal_presentation(new_id, message_ref="zmsg-200", delivery_status="SENT", presented_at=t_sent + timedelta(seconds=10))

        stale_rep = facade.handle_natural_message_v5(
            text="Đồng ý",
            principal=adm_p,
            channel="zalo",
            chat_id="z-adm",
            reply_to_message_id="zmsg-150",
            inbound_event_id="ev-c10-stale-ref",
            inbound_timestamp=t_sent + timedelta(seconds=11),
        )
        assert stale_rep.get("error") == "STALE_REPLY_TO"

        fake_lab.members[0]["version"] = 99
        c05_stale = facade.handle_natural_message_v5(
            text="Đồng ý",
            principal=adm_p,
            channel="zalo",
            chat_id="z-adm",
            reply_to_message_id="zmsg-200",
            inbound_event_id="ev-c05-target",
            inbound_timestamp=t_sent + timedelta(seconds=12),
        )
        assert c05_stale.get("error") == "TARGET_VERSION_CHANGED"
        assert facade.approvals.get_proposal(new_id)["state"] == "STALE_INVALIDATED"
        assert fake_lab.quota_updates == []

        dup_ev = facade.handle_natural_message_v5(
            text="Đồng ý",
            principal=adm_p,
            channel="zalo",
            chat_id="z-adm",
            inbound_event_id="ev-c05-target",
        )
        assert dup_ev.get("idempotent_replay") is True
        assert dup_ev.get("no_duplicate_dispatch") is True

        u_bind = facade.approvals.commit_v5_approval_unit(
            requester_id="admin",
            requester_role="ADMIN",
            approver_chat_id="z-adm",
            origin_chat_id="z-adm",
            session_id=sess_dm,
            unit_kind="MUTATION",
            action_type="bind_zalo_identity",
            target_type="ZALO_IDENTITY",
            target_id="khuongnd",
            canonical_args={"target_id": "khuongnd", "zalo_user_id": "z-new", "member_id": "mem-khuongnd", "role": "STUDENT", "reason": "bind"},
            mark_presented_immediately=True,
        )
        assert u_bind["confirmation_mode"] == "DASHBOARD_STEP_UP"
        c13_blk = facade.handle_natural_message_v5(
            text="Đồng ý làm đi em",
            principal=adm_p,
            channel="zalo",
            chat_id="z-adm",
            inbound_event_id="ev-c13-bind",
            inbound_timestamp=datetime.now(timezone.utc) + timedelta(seconds=1),
        )
        assert c13_blk.get("step_up_required") is True
        assert c13_blk.get("error") == "DASHBOARD_STEP_UP_REQUIRED"
        facade.approvals.cancel_proposal(u_bind["action_id"], actor_id="admin", is_admin=True)

        u_ok = facade.approvals.commit_v5_approval_unit(
            requester_id="admin",
            requester_role="ADMIN",
            approver_chat_id="z-adm",
            origin_chat_id="z-adm",
            session_id=sess_dm,
            unit_kind="MUTATION",
            action_type="update_storage_quota",
            target_type="MEMBER",
            target_id="khuongnd",
            canonical_args={"target_id": "khuongnd", "quota_gb": 120, "reason": "ok"},
            mark_presented_immediately=True,
        )
        revoked.add("z-adm")
        a08_rev = facade.handle_natural_message_v5(
            text="Đồng ý",
            principal=adm_p,
            channel="zalo",
            chat_id="z-adm",
            inbound_event_id="ev-a08-rev",
        )
        assert a08_rev.get("forbidden") is True
        revoked.clear()
        facade.approvals.cancel_proposal(u_ok["action_id"], actor_id="admin", is_admin=True)

        facade.approvals.commit_v5_approval_unit(
            requester_id="admin",
            requester_role="ADMIN",
            approver_chat_id="z-adm",
            origin_chat_id="z-adm",
            session_id=sess_dm,
            unit_kind="MUTATION",
            action_type="update_storage_quota",
            target_type="MEMBER",
            target_id="khuongnd",
            canonical_args={"target_id": "khuongnd", "quota_gb": 110, "reason": "m1"},
            mark_presented_immediately=True,
        )
        facade.approvals.commit_v5_approval_unit(
            requester_id="admin",
            requester_role="ADMIN",
            approver_chat_id="z-adm",
            origin_chat_id="z-adm",
            session_id=sess_dm,
            unit_kind="MUTATION",
            action_type="update_storage_quota",
            target_type="MEMBER",
            target_id="khuongnd",
            canonical_args={"target_id": "khuongnd", "quota_gb": 125, "reason": "m2"},
            mark_presented_immediately=True,
        )
        c08_multi = facade.handle_natural_message_v5(
            text="OK",
            principal=adm_p,
            channel="zalo",
            chat_id="z-adm",
            inbound_event_id="ev-c08-multi",
        )
        assert c08_multi.get("clarification_needed") is True
        assert fake_lab.quota_updates == []


def test_a19_requester_acl_and_worker_sent_honesty():
    """A19 requester scope rejection + Transport honesty: sendMessage proves SENT, NEVER DELIVERED."""
    with tempfile.TemporaryDirectory() as tmp:
        ai = _ScriptedAI()
        facade, bot, worker_svc, _, _, _, _, _, _ = _make_v5_stack(tmp, ai=ai)

        with pytest.raises(PermissionError, match="REQUESTER_SCOPE_VIOLATION"):
            facade.approvals.commit_v5_approval_unit(
                requester_id="sv01",
                requester_role="STUDENT",
                approver_chat_id="z-adm",
                origin_chat_id="z-std",
                session_id="s-a19",
                unit_kind="OPERATIONAL_READ",
                action_type="read_metrics",
                target_type="MEMBER",
                target_id="khuongnd",
                read_steps=[{"step_id": "r1", "tool": "get_member_info", "args": {"username": "khuongnd"}}],
            )

        class _FakeZaloBot:
            async def send_message(self, chat_id: str, text: str) -> Any:
                return type("_SentMsg", (), {"message_id": f"prov-{chat_id}-777"})()

        worker = ZaloPollingWorker(service_instance=worker_svc)
        res = asyncio.run(
            worker.process_incoming_message(
                _FakeZaloBot(),
                raw_text="/status",
                chat_id="z-adm",
                sender_id="z-adm",
                sender_name="Admin",
                message_id="inb-zalo-1",
                inbound_event_id="inb-zalo-1",
                inbound_timestamp=datetime.now(timezone.utc),
            )
        )
        assert res.get("success") is True
        prop = res.get("proposal")
        assert prop is not None
        saved = facade.approvals.get_proposal(prop["action_id"])
        assert saved is not None
        assert saved["delivery_status"] == "SENT"
        assert saved["presented_message_ref"] == "prov-z-adm-777"
        assert "confirmation_code" not in prop
