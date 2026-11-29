"""
Phase P2 Security Foundation Verification — Activation Ownership Safety, Mandatory Canonical Digest,
Cryptographic Step-Up Enforcement, Fresh Dynamic Risk Re-evaluation, Strict Postcondition Gating,
and Independent Mutation Approval Separation (`§5`, `§9`, `§11`).
"""
from __future__ import annotations

import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

os.environ.setdefault("LABOPS_ENV", "development")

from app.api.v1.endpoints import ai_assistant as ai_ep  # noqa: E402
from app.core.security import issue_step_up_token, issue_token  # noqa: E402
from app.main import app  # noqa: E402
from app.services.assistant_v4.config import AssistantV4Config  # noqa: E402
from app.services.assistant_v4.facade import AssistantV4Facade  # noqa: E402
from app.services.assistant_v5.plan_and_execution import approve_and_execute_v51_plan  # noqa: E402
from app.services.zalo_assistant.identity_rbac import ZaloPrincipal  # noqa: E402
from app.services.zalo_assistant.service import ZaloAssistantService  # noqa: E402


@pytest.fixture(autouse=True)
def _isolate_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LABOPS_DATA_DIR", str(tmp_path / "iso_data"))
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'iso_test.sqlite3'}")


class _SecLabOpsCore:
    def __init__(self) -> None:
        self.members = [
            {
                "id": "mem-tungtt",
                "username": "tungtt",
                "full_name": "Tùng TT",
                "role": "RESEARCHER",
                "storage_quota_gb": 100,
                "used_gb": 50,
                "version": 1,
            },
        ]
        self.quota_updates: List[tuple[str, int]] = []
        self.rotated_keys: List[str] = []
        self.deleted_members: List[str] = []
        self.stopped_jobs: List[str] = []

    def list_members(self) -> List[Dict[str, Any]]:
        return [dict(m) for m in self.members]

    def update_storage_quota(self, member_id: str, quota_gb: int) -> Dict[str, Any]:
        for m in self.members:
            if m["id"] == member_id or m["username"] == member_id:
                m["storage_quota_gb"] = int(quota_gb)
                m["version"] = int(m["version"]) + 1
                self.quota_updates.append((m["username"], int(quota_gb)))
                return dict(m)
        raise LookupError(member_id)

    def rotate_member_ssh_keypair(self, target_id: str, **kwargs: Any) -> Dict[str, Any]:
        self.rotated_keys.append(target_id)
        return {"username": target_id, "rotated": True, "fingerprint": "SHA256:newfp", "one_time_secrets": {"secret_id": "sec-new"}}

    def stop_job(self, job_id: str, **kwargs: Any) -> Dict[str, Any]:
        self.stopped_jobs.append(job_id)
        return {"job_id": job_id, "stopped": True}

    def delete_member_permanently(self, target_id: str, **kwargs: Any) -> Dict[str, Any]:
        self.deleted_members.append(target_id)
        return {"deleted": True, "username": target_id}


def _build_sec_env(tmp_path: Path, *, ownership: str = "V51_STAGING", target_snapshots: Dict[str, Any] | None = None):
    svc = ZaloAssistantService(str(tmp_path))
    core = _SecLabOpsCore()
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
        execution_ownership=ownership,  # type: ignore[arg-type]
        agent_runtime="native",
        zeroclaw_mode="active_approved",
        agent_write_enabled=True,
        agent_admin_only=True,
    )
    ctx: Dict[str, Any] = {
        "labops_service": core,
        "telemetry_collector": svc.telemetry_collector,
        "target_snapshots": target_snapshots if target_snapshots is not None else {},
    }
    facade = AssistantV4Facade(
        data_dir=svc.data_dir,
        db_manager=svc.db,
        ai_client=None,
        identity_rbac=svc.identity_rbac,
        telemetry_collector=svc.telemetry_collector,
        incident_engine=svc.incident_engine,
        config=cfg,
        service_context=ctx,
    )
    svc.v4 = facade
    adm = ZaloPrincipal("z-adm", "admin", "mem-adm", "ADMIN", "Admin", True, True)
    return svc, facade, core, adm


def test_p2_activation_safety_and_ownership_fail_closed(tmp_path: Path) -> None:
    # Default v5_1_enabled MUST remain False so restarts never auto-switch runtime (`§5`)
    default_cfg = AssistantV4Config()
    assert default_cfg.v5_1_enabled is False
    assert default_cfg.execution_ownership == "LEGACY_ACTIVE"

    # Disabling v5_enabled after V5/V5.1 ownership transitions fail-closed to ROLLBACK_RESTRICTED
    c_roll = AssistantV4Config(v5_enabled=False, execution_ownership="V51_ACTIVE")
    assert c_roll.enforce_v5_ownership_policy() == "ROLLBACK_RESTRICTED"
    assert c_roll.allows_ai_operational_dispatch() is False

    # V51_SHADOW blocks mutations fail-closed
    _, f_sh, _, adm = _build_sec_env(tmp_path / "sh", ownership="V51_SHADOW")
    assert f_sh.get_execution_ownership() == "V51_SHADOW"
    assert f_sh.v51_router.effective_mode() == "shadow"
    assert f_sh.config.allows_ai_operational_dispatch() is False


def test_p2_mandatory_digest_and_stepup_enforcement_on_v51_approve(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    secret = "labops-p2-sec-secret-9876543210"
    monkeypatch.setenv("LABOPS_DATA_DIR", str(tmp_path / "http"))
    monkeypatch.setenv("LABOPS_SESSION_SECRET", secret)

    svc, f, core, adm = _build_sec_env(tmp_path / "http")
    monkeypatch.setattr(ai_ep, "zalo_assistant_service", svc)
    adm_hdr = {"Authorization": f"Bearer {issue_token('admin', 'ADMIN', member_id='mem-adm', secret=secret)}"}
    client = TestClient(app)

    # 1. R2 plan requires MANDATORY expected_plan_sha256 (empty body rejected with 409)
    p_r2 = f.v51_router.plan_validator.create_immutable_plan(
        principal=adm,
        request_id="req-r2",
        raw_steps=[{"operation": "update_storage_quota", "target_id": "tungtt", "parameters": {"quota_gb": 180}}],
        impact_summary="quota 180",
    )
    assert p_r2["confirmation_mode"] == "DASHBOARD_ONE_CLICK"
    missing_sha = client.post(f"/api/v1/ai-assistant/v5.1/plans/{p_r2['plan_id']}/approve", headers=adm_hdr, json={})
    assert missing_sha.status_code == 409
    assert "PLAN_HASH_REQUIRED" in missing_sha.text
    assert core.quota_updates == []

    # 2. R3 plan (`rotate_ssh_key`) enforces cryptographic Step-Up token & anti-replay
    p_r3 = f.v51_router.plan_validator.create_immutable_plan(
        principal=adm,
        request_id="req-r3",
        raw_steps=[{"operation": "rotate_ssh_key", "target_id": "tungtt", "parameters": {"require_passphrase": True}}],
        impact_summary="rotate ssh key",
    )
    assert p_r3["risk_tier"] == "R3"
    assert p_r3["confirmation_mode"] == "DASHBOARD_STEP_UP"

    # Missing step-up token -> 403 STEP_UP_REQUIRED
    no_su = client.post(
        f"/api/v1/ai-assistant/v5.1/plans/{p_r3['plan_id']}/approve",
        headers=adm_hdr,
        json={"expected_plan_sha256": p_r3["plan_sha256"]},
    )
    assert no_su.status_code == 403
    assert "STEP_UP_REQUIRED" in no_su.text
    assert core.rotated_keys == []

    # Valid cryptographic Step-Up token bound to admin, action & digest+version -> 200
    bound_tgt = f"{p_r3['plan_id']}:{p_r3['plan_sha256'][:16]}:v1"
    su_tok = issue_step_up_token("admin", "v51_approve_plan", bound_tgt, ttl=120, secret=secret)
    ok_su = client.post(
        f"/api/v1/ai-assistant/v5.1/plans/{p_r3['plan_id']}/approve",
        headers={**adm_hdr, "X-LabOps-Step-Up-Token": su_tok},
        json={"expected_plan_sha256": p_r3["plan_sha256"]},
    )
    assert ok_su.status_code == 200
    assert ok_su.json()["status"] in {"EXECUTED", "PARTIAL"}

    # Replay of consumed Step-Up token on a second R3 plan -> 403 STEP_UP_REPLAYED
    p_r3_b = f.v51_router.plan_validator.create_immutable_plan(
        principal=adm,
        request_id="req-r3-b",
        raw_steps=[{"operation": "rotate_ssh_key", "target_id": "tungtt", "parameters": {"require_passphrase": True}}],
        impact_summary="rotate ssh key b",
    )
    rep_su = client.post(
        f"/api/v1/ai-assistant/v5.1/plans/{p_r3_b['plan_id']}/approve",
        headers={**adm_hdr, "X-LabOps-Step-Up-Token": su_tok},
        json={"expected_plan_sha256": p_r3_b["plan_sha256"]},
    )
    assert rep_su.status_code == 403


def test_p2_fresh_dynamic_risk_reevaluation_and_accepted_not_verified(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    secret = "labops-p2-dyn-secret-1234567890"
    monkeypatch.setenv("LABOPS_SESSION_SECRET", secret)
    snaps: Dict[str, Any] = {
        "tungtt": {"used_gb": 50, "pool_capacity_unknown": False},
        "job-gpu-1": {"status": "IDLE", "is_training": False, "gpu_count": 0},
    }
    svc, f, core, adm = _build_sec_env(tmp_path / "dyn", target_snapshots=snaps)

    # Dynamic elevation: quota update below used storage (50 GiB -> propose 30 GiB) MUST elevate to DASHBOARD_STEP_UP
    p_low_q = f.v51_router.plan_validator.create_immutable_plan(
        principal=adm,
        request_id="req-low-q",
        raw_steps=[{"operation": "update_storage_quota", "target_id": "tungtt", "parameters": {"quota_gb": 30}}],
        impact_summary="quota below used",
    )
    assert p_low_q["confirmation_mode"] == "DASHBOARD_STEP_UP"
    assert p_low_q["risk_tier"] in {"R3", "R4"}

    # Fresh pre-execution dynamic risk: job becomes RUNNING GPU training AFTER plan creation + user constraint blocks execution
    p_job = f.v51_router.plan_validator.create_immutable_plan(
        principal=adm,
        request_id="req-job",
        raw_steps=[{"operation": "stop_job", "target_id": "job-gpu-1", "parameters": {"reason": "cleanup"}}],
        impact_summary="stop idle job",
    )
    # Job starts training dynamically right before execution!
    snaps["job-gpu-1"] = {"status": "RUNNING", "is_training": True, "gpu_ids": [0], "gpu_count": 1}
    su_job = issue_step_up_token("admin", "v51_approve_plan", p_job["plan_id"], ttl=120, secret=secret)
    with pytest.raises(PermissionError, match="DYNAMIC_RISK_CONSTRAINT_BLOCKED"):
        approve_and_execute_v51_plan(
            f.db,
            plan_id=p_job["plan_id"],
            approver_principal=adm,
            expected_plan_sha256=p_job["plan_sha256"],
            step_up_token=su_job,
            service_context=f.service_context,
            user_constraints={"no_training_interruption": True},
        )
    assert core.stopped_jobs == []

    # Dependency verification: Step 1 returns ACCEPTED (unverified async) -> Step 2 MUST NOT execute!
    import app.services.assistant_v5.plan_and_execution as pe_mod

    orig_dispatch = pe_mod.dispatch_confirmed_action
    orig_verify = pe_mod.verify_action_postconditions
    watch_calls: List[str] = []
    f.tasks.create_watch = lambda **kw: watch_calls.append(kw.get("title", "w")) or {"task_id": "w1"}  # type: ignore[method-assign]

    p_acc = f.v51_router.plan_validator.create_immutable_plan(
        principal=adm,
        request_id="req-acc",
        raw_steps=[
            {"step_id": "s1", "operation": "update_storage_quota", "target_id": "tungtt", "parameters": {"quota_gb": 160}},
            {"step_id": "s2", "operation": "create_watch", "target_id": "workstation", "parameters": {"metric": "gpu_temperature_c", "comparator": "gt", "threshold": 85}, "depends_on": ["s1"]},
        ],
        impact_summary="async accepted test",
    )

    monkeypatch.setattr(pe_mod, "dispatch_confirmed_action", lambda **kw: {"raw_result": {"accepted": True}, "summary_reply": "accepted"})
    monkeypatch.setattr(pe_mod, "verify_action_postconditions", lambda **kw: {"outcome_kind": "ACCEPTED", "verified": False, "reason": "Provisioning async"})
    res_acc = approve_and_execute_v51_plan(
        f.db,
        plan_id=p_acc["plan_id"],
        approver_principal=adm,
        expected_plan_sha256=p_acc["plan_sha256"],
        service_context=f.service_context,
    )
    assert watch_calls == [], "Dependent step s2 MUST NOT execute when s1 only returned ACCEPTED!"
    assert res_acc["status"] == "PARTIAL"
    assert res_acc["step_results"][1]["outcome_kind"] == "BLOCKED_PENDING_POSTCONDITION"
    monkeypatch.setattr(pe_mod, "dispatch_confirmed_action", orig_dispatch)
    monkeypatch.setattr(pe_mod, "verify_action_postconditions", orig_verify)


def test_p2_independent_mutations_never_auto_merged_even_same_target(tmp_path: Path) -> None:
    svc, f, _, adm = _build_sec_env(tmp_path / "nomerge")

    class _DualDraftAI:
        paid_fallback = False
        last_call_telemetry: Dict[str, Any] = {}

        def __init__(self, router) -> None:
            self._r = router
            self._step = 0

        def generate_with_tools(self, messages, *, tools, temperature=0.1, max_tokens=900, deadline_monotonic=None):
            self._step += 1
            if self._step == 1:
                return {
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "tc-1",
                            "function": {
                                "name": "draft_action_candidate",
                                "arguments": {
                                    "steps": [
                                        {"step_id": "a", "operation": "update_storage_quota", "target_id": "tungtt", "parameters": {"quota_gb": 190}},
                                        {"step_id": "b", "operation": "rotate_ssh_key", "target_id": "tungtt", "parameters": {"require_passphrase": True}},
                                    ],
                                    "reason": "Two unrelated mutations on same member",
                                },
                            },
                        }
                    ],
                }
            return {"content": "Dạ Sếp, em đã lập 2 phương án tách biệt cho từng quyết định ạ.", "tool_calls": []}

    f.v51_router.native_adapter.ai_client = _DualDraftAI(f.v51_router)
    res = f.v51_router.handle_message(
        text="tăng quota @tungtt lên 190GB và xoay khóa ssh cho @tungtt",
        principal=adm,
        channel="zalo",
        chat_id="c-split",
    )
    assert isinstance(res.get("plans"), list) and len(res["plans"]) == 2
    assert res["plans"][0]["plan_id"] != res["plans"][1]["plan_id"]
