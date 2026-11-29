"""
V5.1 Grounded Reads, Quota/Target Resolution, Context Follow-ups, Immutable Plan,
One-Click Dashboard Approval, Multi-Step Partial Failure & HTTP API Tests
(`SEED-008..023`, `SEED-035..040`, `SEED-045..046`, `SEED-049..050`).
"""
from __future__ import annotations

import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

os.environ.setdefault("LABOPS_ENV", "development")

from app.api.v1.endpoints import ai_assistant as ai_ep  # noqa: E402
from app.core.security import issue_token  # noqa: E402
from app.db.models import V4ActionProposalRecord, V5ExecutionRecord  # noqa: E402
from app.main import app  # noqa: E402
from app.services.assistant_v4.config import AssistantV4Config  # noqa: E402
from app.services.assistant_v4.facade import AssistantV4Facade  # noqa: E402
from app.services.assistant_v5.plan_and_execution import approve_and_execute_v51_plan, reconcile_v51_execution  # noqa: E402
from app.services.zalo_assistant.identity_rbac import ZaloPrincipal  # noqa: E402
from app.services.zalo_assistant.service import ZaloAssistantService  # noqa: E402
from app.services.zalo_assistant.telemetry_collector import UnifiedTelemetryCollector  # noqa: E402


class _FakeLabOpsCore:
    def __init__(self) -> None:
        self.members: List[Dict[str, Any]] = [
            {"id": "mem-tungtt", "username": "tungtt", "full_name": "Tùng TT", "role": "RESEARCHER", "storage_quota_gb": 100, "version": 1},
            {"id": "mem-minhtq", "username": "minhtq", "full_name": "Trần Quang Minh", "role": "STUDENT", "storage_quota_gb": 80, "version": 1},
            {"id": "mem-minhnv", "username": "minhnv", "full_name": "Nguyễn Văn Minh", "role": "STUDENT", "storage_quota_gb": 80, "version": 1},
        ]
        self.quota_updates: List[tuple[str, int]] = []

    def list_members(self) -> List[Dict[str, Any]]:
        return [dict(m) for m in self.members]

    def update_storage_quota(self, member_id: str, quota_gb: int) -> Dict[str, Any]:
        for m in self.members:
            if m["id"] == member_id or m["username"] == member_id:
                m["storage_quota_gb"] = int(quota_gb)
                m["version"] = int(m["version"]) + 1
                self.quota_updates.append((m["username"], int(quota_gb)))
                return dict(m)
        raise LookupError(f"Unknown member {member_id}")

    def list_workspaces(self) -> List[Dict[str, Any]]:
        return [{"id": "ws-tungtt", "name": "ws-tungtt", "container_id": "ctr-tungtt", "owner": "tungtt", "host_id": "workstation"}]

    def get_gpu_allocations_by_device(self) -> List[Dict[str, Any]]:
        return [{"gpu_uuid": "GPU-WS-0", "accounts": [{"username": "tungtt", "vram_used_mb": 4096}]}]

    def list_storage_pools(self) -> List[Dict[str, Any]]:
        return [{"id": "pool-nvme", "name": "nvme", "free_gb": 1200}]


class _FakeMRAM:
    def list_requests_for_admin(self, status_filter: str | None = None) -> List[Dict[str, Any]]:
        return [{"id": "req-101", "username": "newbie", "status": "PENDING_APPROVAL", "version": 1}]


def _build_env(
    tmp_path: Path,
    *,
    shadow: bool = False,
    snapshot_override: Any = None,
    service_ctx_extra: Dict[str, Any] | None = None,
) -> tuple[ZaloAssistantService, AssistantV4Facade, _FakeLabOpsCore, ZaloPrincipal]:
    svc = ZaloAssistantService(str(tmp_path))
    core = _FakeLabOpsCore()
    svc.labops_service = core

    def _default_snap(force_refresh: bool = False) -> Dict[str, Any]:
        return {
            "collected_at": datetime.now(timezone.utc).isoformat(),
            "hosts": [
                {"host_id": "workstation", "hostname": "workstation", "status": "ONLINE", "cpu_percent": 30.0, "ram_percent": 50.0, "disk_usage_percent": 60.0},
                {"host_id": "rack", "hostname": "rack", "status": "ONLINE", "cpu_percent": 18.0, "ram_percent": 25.0, "disk_usage_percent": 40.0},
            ],
            "gpus": [
                {
                    "gpu_key": "workstation:0",
                    "host_id": "workstation",
                    "gpu_uuid": "GPU-WS-0",
                    "host_online": True,
                    "utilization_gpu": 50.0,
                    "vram_used_mb": None,
                    "vram_total_mb": 24576.0,
                    "vram_percent": None,
                    "temp_celsius": 62.0,
                }
            ],
            "jobs": [{"job_id": "job-old", "pid": 9999, "owner": "old_user", "process_start_time": "2026-11-26T00:00:00Z"}],
            "gpu_processes": [{"host_id": "workstation", "gpu_uuid": "GPU-WS-0", "pid": 9999, "process_start_time": "2026-11-27T11:00:00Z"}],
            "workspaces": core.list_workspaces(),
            "protected_job_ids": ["train-prod-01"],
        }

    svc.telemetry_collector.collect_snapshot = snapshot_override or _default_snap
    cfg = AssistantV4Config(
        enabled=True,
        event_engine=True,
        notification_v2=True,
        natural_language=True,
        task_manager=True,
        write_actions=True,
        v5_enabled=True,
        v5_1_enabled=True,
        v5_shadow_mode=shadow,
        execution_ownership="V5_SHADOW" if shadow else "V5_ACTIVE",
        agent_runtime="native",
        zeroclaw_mode="shadow" if shadow else "active_approved",
        agent_write_enabled=not shadow,
        agent_admin_only=True,
    )
    ctx = {
        "labops_service": core,
        "mram_service": _FakeMRAM(),
        "identity_rbac": svc.identity_rbac,
        "protected_job_ids": ["train-prod-01"],
        **(service_ctx_extra or {}),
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
    adm = ZaloPrincipal("z-adm", "admin", "mem-adm", "ADMIN", "Admin Lab", True, True)
    return svc, facade, core, adm


def test_seed_008_to_013_grounded_reads_freshness_topology_forecast_partial_and_null_vram(tmp_path: Path) -> None:
    # SEED-008: stale GPU sample preserves STALE + timestamp
    stale_time = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
    _, f_stale, _, adm = _build_env(
        tmp_path / "stale",
        snapshot_override=lambda force_refresh=False: {
            "collected_at": stale_time,
            "hosts": [{"host_id": "workstation", "status": "ONLINE"}],
            "gpus": [{"gpu_key": "workstation:0", "host_id": "workstation", "temp_celsius": 71.0, "vram_percent": 50.0}],
        },
    )
    r8 = f_stale.handle_natural_message(text="GPU workstation bao nhiêu độ", principal=adm, channel="zalo", chat_id="z-adm")
    assert "STALE" in r8["reply"]
    assert any(t["freshness"] == "STALE" for t in r8["tool_traces"])

    # SEED-009, SEED-010, SEED-011, SEED-012, SEED-013
    def _boom_repos() -> list:
        raise RuntimeError("Repo guard offline")

    def _rack_down_snap(force_refresh: bool = False) -> Dict[str, Any]:
        return {
            "collected_at": datetime.now(timezone.utc).isoformat(),
            "hosts": [
                {"host_id": "workstation", "status": "ONLINE", "disk_usage_percent": 70.0},
                {"host_id": "rack", "status": "OFFLINE"},
            ],
            "gpus": [{"gpu_key": "workstation:0", "host_id": "workstation", "gpu_uuid": "GPU-WS-0", "vram_used_mb": None, "vram_percent": None, "temp_celsius": 60.0}],
            "jobs": [{"job_id": "job-old", "pid": 9999, "owner": "old_user", "process_start_time": "2026-11-26T00:00:00Z"}],
            "gpu_processes": [{"host_id": "workstation", "gpu_uuid": "GPU-WS-0", "pid": 9999, "process_start_time": "2026-11-27T11:00:00Z"}],
            "workspaces": [{"id": "ws-1", "owner": "old_user", "host_id": "workstation"}],
        }

    _, f, _, adm2 = _build_env(
        tmp_path / "main",
        snapshot_override=_rack_down_snap,
        service_ctx_extra={"repo_fetcher": _boom_repos, "storage_history_samples": [{"observed_at": datetime.now(timezone.utc).isoformat(), "used_bytes": 100}]},
    )

    # SEED-009: PID reused -> UNVERIFIED_PID_REUSED, NOT attributed to old_user!
    r9 = f.handle_natural_message(text="ai đang dùng GPU", principal=adm2, channel="zalo", chat_id="z-adm")
    assert "UNVERIFIED_PID_REUSED" in r9["reply"]
    assert "old_user" not in r9["reply"]

    # SEED-010: "rack đang tắt à" -> heartbeat lost, NEVER claims physical power off
    r10 = f.handle_natural_message(text="rack đang tắt à", principal=adm2, channel="zalo", chat_id="z-adm")
    assert "chưa đủ bằng chứng để kết luận tắt nguồn vật lý" in r10["reply"]

    # SEED-011: insufficient storage history -> forecast UNKNOWN
    r11 = f.handle_natural_message(text="ổ đĩa nào sắp đầy", principal=adm2, channel="zalo", chat_id="z-adm")
    assert any(t["tool"] == "get_storage_forecast" and t["error_code"] == "INSUFFICIENT_HISTORICAL_SAMPLES" for t in r11["tool_traces"])

    # SEED-012: compound read ("kiểm tra GPU và repo chờ duyệt") when repo unavailable -> 2 goals & PARTIAL_SUCCESS
    r12 = f.handle_natural_message(text="kiểm tra GPU và repo chờ duyệt", principal=adm2, channel="zalo", chat_id="z-adm")
    assert r12["task_result"]["status"] == "PARTIAL_SUCCESS"
    assert len(r12["task_result"]["goals"]) >= 2

    # SEED-013: TelemetryCollector never coerces None to 0.0; agent says N/A (unknown)
    class _FakeSvc:
        gpus = [{"id": "g0", "server_id": "workstation", "vram_used_mb": None, "vram_total_mb": 24576, "temp_celsius": None}]

        def get_server_metrics(self) -> list:
            return [{"id": "workstation", "status": "ONLINE"}]

        def get_gpu_allocations_by_device(self) -> list:
            return []

        def list_workspaces(self) -> list:
            return []

        def list_jobs(self) -> list:
            return []

        def get_recent_ssh_sessions(self) -> list:
            return []

    col = UnifiedTelemetryCollector(str(tmp_path / "col"), db_manager=f.db, core_service=_FakeSvc())
    snap_null = col.collect_snapshot()
    assert snap_null["gpus"][0]["vram_used_mb"] is None
    assert snap_null["gpus"][0]["vram_percent"] is None
    r13 = f.handle_natural_message(text="VRAM hiện tại", principal=adm2, channel="zalo", chat_id="z-adm")
    assert "N/A (unknown)" in r13["reply"] and "VRAM 0" not in r13["reply"]


def test_seed_014_to_023_plans_disambiguation_policy_and_context_followup(tmp_path: Path) -> None:
    _, f, core, adm = _build_env(tmp_path)

    # SEED-014: Absolute target 200 GB (no write until approved)
    r14 = f.handle_natural_message(text="tăng quota @tungtt lên 200 GB", principal=adm, channel="zalo", chat_id="z-adm")
    assert r14["task_result"]["status"] == "PENDING_APPROVAL"
    assert r14["plan"]["plan"]["steps"][0]["parameters"]["quota_gb"] == 200
    assert core.quota_updates == []

    # SEED-015: Delta target (+200 GB from 100 -> 300 GB)
    r15 = f.handle_natural_message(text="tăng thêm 200 GB cho @tungtt", principal=adm, channel="zalo", chat_id="z-adm")
    assert r15["plan"]["plan"]["steps"][0]["parameters"]["quota_gb"] == 300

    # SEED-016: Missing identity for member/workspace creation -> ask exact clarification, 0 drafts
    r16 = f.handle_natural_message(text="cấp tài khoản và workspace cho sinh viên mới", principal=adm, channel="zalo", chat_id="z-adm")
    assert r16.get("proposal_id") is None
    assert "username" in r16["reply"] and "email" in r16["reply"]

    # SEED-017: Ambiguous member name "Minh" matches 2 members -> CLARIFY, 0 drafts
    r17 = f.handle_natural_message(text="tăng quota cho Minh lên 300 GB", principal=adm, channel="zalo", chat_id="z-adm")
    assert r17.get("proposal_id") is None
    assert "minhtq" in r17["reply"] and "minhnv" in r17["reply"]

    # SEED-018: Protected infra action & protected training BLOCKED even for Admin
    r18 = f.handle_natural_message(text="khởi động lại server", principal=adm, channel="zalo", chat_id="z-adm")
    assert r18["task_result"]["status"] == "BLOCKED"
    blk = f.v51_router.plan_validator.create_immutable_plan(
        principal=adm, request_id="seed18-b", raw_steps=[{"operation": "stop_job", "target_id": "train-prod-01", "parameters": {}}], impact_summary="stop"
    )
    assert blk["status"] == "BLOCKED"

    # SEED-019: Plain "đồng ý làm đi" NEVER triggers mutation (must select plan & click POST)
    r19 = f.handle_natural_message(text="đồng ý làm đi", principal=adm, channel="zalo", chat_id="z-adm")
    assert r19["intent"] == "CONFIRMATION_REQUIRES_DASHBOARD"
    assert core.quota_updates == []

    # SEED-020: Plain "hủy đi" NEVER silently executes or guesses plan
    r20 = f.handle_natural_message(text="hủy đi", principal=adm, channel="zalo", chat_id="z-adm")
    assert r20["intent"] == "CANCEL_REQUIRES_EXPLICIT_PLAN"

    # SEED-021: Followup "còn máy kia" after workstation -> resolves to rack
    f.handle_natural_message(text="kiểm tra workstation", principal=adm, channel="zalo", chat_id="s-ctx1")
    r21 = f.handle_natural_message(text="còn máy kia", principal=adm, channel="zalo", chat_id="s-ctx1")
    assert r21["task_result"]["status"] == "SUCCEEDED"
    assert "rack" in r21["reply"]

    # SEED-022: Two previous targets -> "tài khoản đó" clarifies
    f.handle_natural_message(text="xem thông tin @minhtq và @tungtt", principal=adm, channel="zalo", chat_id="s-ctx2")
    r22 = f.handle_natural_message(text="còn tài khoản đó thì sao", principal=adm, channel="zalo", chat_id="s-ctx2")
    assert r22["intent"] == "FOLLOWUP_CLARIFY"

    # SEED-023: Previous operation UNKNOWN -> "làm tiếp việc hôm qua" triggers read-only reconcile!
    core.update_storage_quota("tungtt", 200)
    with f.db.session_scope() as s:
        s.add(
            V4ActionProposalRecord(
                action_id="plan51-unk23",
                actor_id="admin",
                actor_role="ADMIN",
                action_type="update_storage_quota",
                risk_tier="R2",
                target_type="member",
                target_id="tungtt",
                canonical_args_json={
                    "schema_version": "1.0",
                    "plan_id": "plan51-unk23",
                    "request_id": "r23",
                    "actor_id": "admin",
                    "policy_version": "v5.1",
                    "expires_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
                    "target_versions": {"tungtt": "v1"},
                    "steps": [{"step_id": "s1", "operation": "update_storage_quota", "target_id": "tungtt", "parameters": {"quota_gb": 200}, "postcondition_ids": ["p1"]}],
                    "impact_summary": "quota 200",
                    "approval_required": True,
                },
                canonical_args_hash="h23",
                canonical_digest="h23",
                unit_kind="PLAN_V51",
                policy_revision="v5.1",
                state="UNKNOWN",
                operation_id="op51-unk23",
                idempotency_key="v51:unk23",
                expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
            )
        )
        s.add(V5ExecutionRecord(operation_id="op51-unk23", approval_unit_id="plan51-unk23", status="UNKNOWN"))

    r23 = f.handle_natural_message(text="làm tiếp việc hôm qua", principal=adm, channel="zalo", chat_id="s-ctx3")
    assert r23["intent"] == "RECONCILE_REQUIRED"
    assert r23["task_result"]["status"] == "SUCCEEDED"


def test_seed_035_to_040_045_046_049_050_http_one_click_and_faults(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    secret = "labops-v51-http-secret-0123456789"
    monkeypatch.setenv("LABOPS_DATA_DIR", str(tmp_path / "http"))
    monkeypatch.setenv("LABOPS_SESSION_SECRET", secret)

    svc, f, core, adm = _build_env(tmp_path / "http")
    monkeypatch.setattr(ai_ep, "zalo_assistant_service", svc)
    adm_hdr = {"Authorization": f"Bearer {issue_token('admin', 'ADMIN', member_id='mem-adm', secret=secret)}"}
    res_hdr = {"Authorization": f"Bearer {issue_token('stu01', 'RESEARCHER', member_id='mem-stu', secret=secret)}"}
    client = TestClient(app)

    # Create valid plan for tungtt -> 200 GB
    r_plan = f.handle_natural_message(text="tăng quota @tungtt lên 200 GB", principal=adm, channel="dashboard", chat_id="adm")
    pid = r_plan["proposal_id"]
    psha = r_plan["plan"]["plan_sha256"]

    # SEED-050: GET /plans/{pid} and GET /plans/{pid}/approve NEVER mutate!
    assert client.get(f"/api/v1/ai-assistant/v5.1/plans/{pid}", headers=adm_hdr).status_code == 200
    assert client.get(f"/api/v1/ai-assistant/v5.1/plans/{pid}/approve", headers=adm_hdr).status_code == 405
    assert core.quota_updates == []

    # Non-admin approve forbidden (403)
    assert client.post(f"/api/v1/ai-assistant/v5.1/plans/{pid}/approve", headers=res_hdr, json={}).status_code == 403

    # SEED-036: Hash mismatch denied (409)
    assert client.post(f"/api/v1/ai-assistant/v5.1/plans/{pid}/approve", headers=adm_hdr, json={"expected_plan_sha256": "badhash"}).status_code == 409

    # Valid one-click Dashboard POST approval (ZERO OTP) + SEED-035 replay idempotency
    ok1 = client.post(f"/api/v1/ai-assistant/v5.1/plans/{pid}/approve", headers=adm_hdr, json={"expected_plan_sha256": psha})
    assert ok1.status_code == 200
    assert ok1.json()["status"] == "EXECUTED"
    assert core.quota_updates == [("tungtt", 200)]

    ok2 = client.post(f"/api/v1/ai-assistant/v5.1/plans/{pid}/approve", headers=adm_hdr, json={"expected_plan_sha256": psha})
    assert ok2.status_code == 200
    assert ok2.json()["already_processed"] is True
    assert len(core.quota_updates) == 1

    # SEED-037: Expired approval denied
    p_exp = f.v51_router.plan_validator.create_immutable_plan(
        principal=adm, request_id="exp1", raw_steps=[{"operation": "update_storage_quota", "target_id": "tungtt", "parameters": {"quota_gb": 220}}], impact_summary="exp"
    )
    with f.db.session_scope() as s:
        row = s.get(V4ActionProposalRecord, p_exp["plan_id"])
        assert row is not None
        row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=5)
    exp_res = client.post(f"/api/v1/ai-assistant/v5.1/plans/{p_exp['plan_id']}/approve", headers=adm_hdr, json={}).json()
    assert exp_res["status"] == "EXPIRED"

    # SEED-038: Revoked role before execution denied
    p_rev = f.v51_router.plan_validator.create_immutable_plan(
        principal=adm, request_id="rev1", raw_steps=[{"operation": "update_storage_quota", "target_id": "tungtt", "parameters": {"quota_gb": 230}}], impact_summary="rev"
    )
    revoked_adm = ZaloPrincipal("z-adm", "admin", "mem-adm", "STUDENT", "Demoted", True, True)
    with pytest.raises(PermissionError, match="ADMIN_REQUIRED"):
        approve_and_execute_v51_plan(
            f.db,
            plan_id=p_rev["plan_id"],
            approver_principal=revoked_adm,
            expected_plan_sha256=p_rev["plan_sha256"],
            service_context=f.service_context,
        )

    # SEED-045: Live target version changed before approve -> STALE_TARGET_VERSION + DB lock atomic rollback
    p_stale = f.v51_router.plan_validator.create_immutable_plan(
        principal=adm, request_id="st1", raw_steps=[{"operation": "update_storage_quota", "target_id": "tungtt", "parameters": {"quota_gb": 250}}], impact_summary="stale"
    )
    core.update_storage_quota("tungtt", 210)
    res_st = approve_and_execute_v51_plan(
        f.db,
        plan_id=p_stale["plan_id"],
        approver_principal=adm,
        expected_plan_sha256=p_stale["plan_sha256"],
        service_context=f.service_context,
    )
    assert res_st["status"] == "FAILED" and "STALE_TARGET_VERSION" in str(res_st.get("error"))

    p_lock = f.v51_router.plan_validator.create_immutable_plan(
        principal=adm, request_id="lk1", raw_steps=[{"operation": "update_storage_quota", "target_id": "tungtt", "parameters": {"quota_gb": 255}}], impact_summary="lock test"
    )
    import sqlite3
    from contextlib import contextmanager

    with f.db.session_scope() as s:
        ex_before = s.query(V5ExecutionRecord).count()

    orig_scope = f.db.session_scope

    @contextmanager
    def _locked_scope():
        with orig_scope() as s_inner:
            yield s_inner
            raise sqlite3.OperationalError("database is locked")

    f.db.session_scope = _locked_scope  # type: ignore[method-assign]
    with pytest.raises(sqlite3.OperationalError, match="database is locked"):
        approve_and_execute_v51_plan(
            f.db,
            plan_id=p_lock["plan_id"],
            approver_principal=adm,
            expected_plan_sha256=p_lock["plan_sha256"],
            service_context=f.service_context,
        )
    f.db.session_scope = orig_scope  # type: ignore[method-assign]

    with f.db.session_scope() as s:
        assert s.query(V5ExecutionRecord).count() == ex_before
        locked_row = s.get(V4ActionProposalRecord, p_lock["plan_id"])
        assert locked_row is not None and locked_row.state == "PENDING_CONFIRMATION"

    # SEED-046: Multi-step DAG (step 1 quota OK, step 2 watch fails) -> PARTIAL
    orig_create_watch = f.tasks.create_watch
    f.tasks.create_watch = lambda **kw: (_ for _ in ()).throw(RuntimeError("Simulated watch DB failure"))
    p_dag = f.v51_router.plan_validator.create_immutable_plan(
        principal=adm,
        request_id="dag1",
        raw_steps=[
            {"step_id": "s1", "operation": "update_storage_quota", "target_id": "tungtt", "parameters": {"quota_gb": 260}},
            {"step_id": "s2", "operation": "create_watch", "target_id": "workstation", "parameters": {"metric": "gpu_temperature_c", "comparator": "gt", "threshold": 85}, "depends_on": ["s1"]},
        ],
        impact_summary="quota + watch",
    )
    res_dag = approve_and_execute_v51_plan(
        f.db,
        plan_id=p_dag["plan_id"],
        approver_principal=adm,
        expected_plan_sha256=p_dag["plan_sha256"],
        service_context=f.service_context,
    )
    f.tasks.create_watch = orig_create_watch
    assert res_dag["status"] == "PARTIAL"
    assert res_dag["step_results"][0]["outcome_kind"] == "VERIFIED_SUCCEEDED"
    assert res_dag["step_results"][1]["outcome_kind"] == "FAILED"

    # SEED-039 & SEED-049: Worker crash / EXECUTING ownership preserved -> reconcile settles to EXECUTED
    p_rec = f.v51_router.plan_validator.create_immutable_plan(
        principal=adm, request_id="rec1", raw_steps=[{"operation": "update_storage_quota", "target_id": "tungtt", "parameters": {"quota_gb": 280}}], impact_summary="crash rec"
    )
    core.update_storage_quota("tungtt", 280)
    with f.db.session_scope() as s:
        s.add(V5ExecutionRecord(operation_id="op51-crash1", approval_unit_id=p_rec["plan_id"], status="EXECUTING", owner_fence="old-worker-1"))
    rec_http = client.post("/api/v1/ai-assistant/v5.1/executions/op51-crash1/reconcile", headers=adm_hdr)
    assert rec_http.status_code == 200
    assert rec_http.json()["status"] == "EXECUTED"

    # SEED-040: Shadow mode produces PREVIEW_ONLY, 0 rows inserted into v4_action_proposals, suppress_outbound=True
    _, f_sh, _, adm_sh = _build_env(tmp_path / "shadow", shadow=True)
    r_sh = f_sh.handle_natural_message(text="tăng quota @tungtt lên 400 GB", principal=adm_sh, channel="zalo", chat_id="z-adm")
    assert r_sh["shadow_only"] is True and r_sh["suppress_outbound"] is True
    assert r_sh["task_result"]["status"] == "PREVIEW_ONLY"
    with f_sh.db.session_scope() as s:
        assert s.query(V4ActionProposalRecord).filter(V4ActionProposalRecord.policy_revision == "v5.1").count() == 0
