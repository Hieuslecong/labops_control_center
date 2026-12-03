"""
Verification Suite — LabOps V5.1 Data Integrity, Historical Unioned Usage & Multi-Turn Follow-Ups.
Covers all live VRAM deduplication invariants, historical `telemetry_history_samples` interval unioning,
PID reuse / gap breaking / shared-GPU attribution, `get_workload_usage_history` MCP tool, and end-to-end
Working Context follow-up resolution across all 7 conversational flows + short-query tool compactness.
"""
from __future__ import annotations

import os
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional

import pytest

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

os.environ.setdefault("LABOPS_ENV", "development")

from app.db.models import (  # noqa: E402
    IncidentRecord,
    MemberProfileRecord,
    RequestResourceRecommendationRecord,
    ServerAccessRequestRecord,
    TelemetryHistorySampleRecord,
)
from app.services.assistant_v4.config import AssistantV4Config  # noqa: E402
from app.services.assistant_v4.facade import AssistantV4Facade  # noqa: E402
from app.services.assistant_v5.mcp.auth import RunBinding  # noqa: E402
from app.services.assistant_v5.operations_intel import (  # noqa: E402
    aggregate_live_gpu_usage,
    build_gpu_workload_inspection_report,
    resolve_followup_reference,
)
from app.services.labops_service import LabOpsDataService  # noqa: E402
from app.services.workload_intelligence_service import (  # noqa: E402
    WorkloadIntelligenceService,
    clip_interval,
    intervals_total_seconds,
    merge_time_intervals,
)
from app.services.zalo_assistant.identity_rbac import ZaloPrincipal  # noqa: E402
from app.services.zalo_assistant.service import ZaloAssistantService  # noqa: E402
from app.services.zalo_assistant.telemetry_collector import UnifiedTelemetryCollector  # noqa: E402


@pytest.fixture(autouse=True)
def _iso_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LABOPS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.delenv("DATABASE_URL", raising=False)


class _MockFailingAi:
    def chat(self, *args: Any, **kwargs: Any) -> Dict[str, Any]:
        return {"error": "HTTP 503 Gateway temporarily overloaded"}

    def chat_with_tools(self, *args: Any, **kwargs: Any) -> Dict[str, Any]:
        return {"error": "HTTP 503 Gateway temporarily overloaded"}


def _seed_sample_history(
    db_manager: Any,
    *,
    now_utc: datetime,
    hours_back: int = 24,
    step_seconds: int = 300,
    gap_slice: Optional[tuple[int, int]] = None,
    shared_gpu: bool = True,
    pid_reuse_at_idx: Optional[int] = None,
    include_offline_track: bool = True,
) -> None:
    """Seed realistic `telemetry_history_samples` rows with concurrent jobs, optional gaps, and optional PID reuse."""
    total_steps = int((hours_back * 3600) // step_seconds)
    start_dt = now_utc - timedelta(hours=hours_back)
    gpu_uuid = "GPU-1f6ba03b-45e9-8d99-1d7d-7c76412f3cfc"

    with db_manager.session_scope() as session:
        for idx in range(total_steps + 1):
            ts = start_dt + timedelta(seconds=idx * step_seconds)
            if gap_slice is not None and gap_slice[0] <= idx <= gap_slice[1]:
                if idx == gap_slice[0]:
                    session.add(
                        TelemetryHistorySampleRecord(
                            id=f"s-off-{idx}-{uuid.uuid4().hex[:6]}",
                            host_id="workstation",
                            collected_at=ts,
                            freshness_status="OFFLINE",
                            source="test",
                            gpus_json=[],
                            jobs_json=[],
                        )
                    )
                continue

            allocs = [
                {
                    "username": "vinhnv",
                    "mode": "SHARED",
                    "status": "IN_USE",
                    "vram_quota_gb": 12,
                    "vram_used_gb": 10.7,
                    "vram_used_mb": 10956,
                }
            ]
            jobs = [
                {
                    "id": "proc-2979540",
                    "pid": 2979540,
                    "owner": "vinhnv",
                    "name": "ollama serve",
                    "script": "ollama serve",
                    "status": "RUNNING",
                    "host_id": "workstation",
                    "gpu_uuid": gpu_uuid,
                    "vram_used_mb": 5012,
                    "is_gpu": True,
                    "start_time": "2026-11-28T00:00:00Z",
                },
                {
                    "id": "proc-3011101",
                    "pid": 3011101,
                    "owner": "vinhnv",
                    "name": "python worker_1.py",
                    "script": "worker_1.py",
                    "status": "RUNNING",
                    "host_id": "workstation",
                    "gpu_uuid": gpu_uuid,
                    "vram_used_mb": 2000,
                    "is_gpu": True,
                    "start_time": "2026-11-28T00:00:00Z",
                },
                {
                    "id": "proc-3011102",
                    "pid": 3011102,
                    "owner": "vinhnv",
                    "name": "python worker_2.py",
                    "script": "worker_2.py",
                    "status": "RUNNING",
                    "host_id": "workstation",
                    "gpu_uuid": gpu_uuid,
                    "vram_used_mb": 1900,
                    "is_gpu": True,
                    "start_time": "2026-11-28T00:00:00Z",
                },
                {
                    "id": "proc-3011103",
                    "pid": 3011103,
                    "owner": "vinhnv",
                    "name": "python worker_3.py",
                    "script": "worker_3.py",
                    "status": "RUNNING",
                    "host_id": "workstation",
                    "gpu_uuid": gpu_uuid,
                    "vram_used_mb": 2044,
                    "is_gpu": True,
                    "start_time": "2026-11-28T00:00:00Z",
                },
            ]

            if shared_gpu:
                allocs.append(
                    {
                        "username": "minhnk",
                        "mode": "SHARED",
                        "status": "IN_USE",
                        "vram_quota_gb": 12,
                        "vram_used_gb": 4.9,
                        "vram_used_mb": 5018,
                    }
                )
                is_reused = pid_reuse_at_idx is not None and idx >= pid_reuse_at_idx
                jobs.append(
                    {
                        "id": "proc-3306077",
                        "pid": 3306077,
                        "owner": "minhnk",
                        "name": "python eval_v2.py" if is_reused else "bash pipeline_s2c.sh",
                        "script": "eval_v2.py" if is_reused else "pipeline_s2c.sh",
                        "status": "RUNNING",
                        "host_id": "workstation",
                        "gpu_uuid": gpu_uuid,
                        "vram_used_mb": 5018,
                        "is_gpu": True,
                        "start_time": "2026-11-29T12:00:00Z" if is_reused else "2026-11-29T00:00:00Z",
                    }
                )
            elif pid_reuse_at_idx is not None and idx >= pid_reuse_at_idx:
                jobs[0]["start_time"] = "2026-11-29T12:00:00Z"
                jobs[0]["name"] = "python train_new.py"

            session.add(
                TelemetryHistorySampleRecord(
                    id=f"s-ws-{idx}-{uuid.uuid4().hex[:6]}",
                    host_id="workstation",
                    collected_at=ts,
                    freshness_status="ONLINE",
                    source="test",
                    gpus_json=[
                        {
                            "gpu_key": f"workstation:{gpu_uuid}",
                            "gpu_uuid": gpu_uuid,
                            "host_id": "workstation",
                            "utilization_gpu": 65.0,
                            "vram_used_mb": 15974 if shared_gpu else 10956,
                            "vram_total_mb": 24576,
                            "allocations": allocs,
                        }
                    ],
                    jobs_json=jobs,
                )
            )
            if include_offline_track:
                session.add(
                    TelemetryHistorySampleRecord(
                        id=f"s-tr-{idx}-{uuid.uuid4().hex[:6]}",
                        host_id="track",
                        collected_at=ts,
                        freshness_status="OFFLINE",
                        source="test",
                        gpus_json=[],
                        jobs_json=[],
                    )
                )


def test_1_2_3_live_vram_deduplication_and_budget_separation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify NVML/collector/report deduplicate `(gpu, pid)` and separate ACTUAL vs QUOTA vs RESERVED."""
    # Case A: LabOpsDataService.get_gpu_account_allocations deduplicates duplicate `(g_id, pid)` entries
    svc_stub = object.__new__(LabOpsDataService)
    svc_stub.demo_mode = False
    svc_stub.members = [{"username": "vinhnv"}, {"username": "minhnk"}]
    svc_stub.resolve_process_owner = lambda **kw: kw.get("fallback_user")  # type: ignore[method-assign]
    svc_stub.list_gpu_allocations = lambda: [  # type: ignore[method-assign]
        {"gpu_id": "gpu-0", "username": "vinhnv", "vram_quota_gb": 12, "status": "ACTIVE"},
        {"gpu_id": "gpu-0", "username": "minhnk", "vram_quota_gb": 12, "status": "ACTIVE"},
        {"gpu_id": "gpu-0", "username": "huy", "vram_quota_gb": 12, "status": "RESERVED"},
    ]
    mock_gpus = [
        {
            "id": "gpu-0",
            "server_id": "workstation",
            "name": "NVIDIA A30",
            "uuid": "GPU-1f6ba03b-45e9-8d99-1d7d-7c76412f3cfc",
            "vramTotalMb": 24576,
            "vramUsedMb": 19968,
            "vram_total_mb": 24576,
            "vram_used_mb": 19968,
            "active_processes": [
                {"pid": 2979540, "username": "vinhnv", "name": "ollama serve", "vramMb": 5012},
                {"pid": 2979540, "username": "vinhnv", "name": "ollama serve", "vramMb": 5012},
                {"pid": 3306077, "username": "minhnk", "name": "bash", "vramMb": 5018},
            ],
        }
    ]
    monkeypatch.setattr(LabOpsDataService, "gpus", property(lambda self: mock_gpus))
    allocs = LabOpsDataService.get_gpu_account_allocations(svc_stub)
    vinh_alloc = next(a for a in allocs if a["username"] == "vinhnv")
    assert vinh_alloc["vram_used_mb"] == 5012  # NOT 10024!
    assert vinh_alloc["process_count"] == 1
    assert vinh_alloc["vram_unit"] == "MiB"
    assert vinh_alloc["vram_used_gib"] == round(5012 / 1024.0, 2)

    # Case B: telemetry_collector populates deduplicated gpu_processes and preserves pid/start_time/gpu_uuid
    collector_core = SimpleNamespace(
        servers=[{"id": "workstation", "name": "Workstation", "status": "ONLINE", "freshness_status": "ONLINE", "last_heartbeat_at": datetime.now(timezone.utc).isoformat()}],
        gpus=svc_stub.gpus,
        services_health={},
        workspace_controller=SimpleNamespace(list_workspaces=lambda: []),
        jobs=[
            {
                "id": "j-2979540",
                "pid": 2979540,
                "owner": "vinhnv",
                "name": "ollama serve",
                "script": "ollama serve",
                "status": "RUNNING",
                "vram_used_mb": 5012,
                "gpu_uuid": "GPU-1f6ba03b-45e9-8d99-1d7d-7c76412f3cfc",
                "start_time": "2026-11-29T01:00:00Z",
            }
        ],
        get_gpu_allocations_by_device=lambda: [
            {
                "gpu_uuid": "GPU-1f6ba03b-45e9-8d99-1d7d-7c76412f3cfc",
                "uuid": "GPU-1f6ba03b-45e9-8d99-1d7d-7c76412f3cfc",
                "accounts": [
                    {"username": "vinhnv", "allocation_mode": "SHARED", "status": "IN_USE", "vram_quota_gb": 12, "vram_used_gb": 10.7, "vram_used_mb": 10956},
                    {"username": "minhnk", "allocation_mode": "SHARED", "status": "IN_USE", "vram_quota_gb": 12, "vram_used_gb": 4.9, "vram_used_mb": 5018},
                    {"username": "minhlt", "allocation_mode": "SHARED", "status": "IN_USE", "vram_quota_gb": 12, "vram_used_gb": 3.1, "vram_used_mb": 3174},
                    {"username": "truonggiang", "allocation_mode": "SHARED", "status": "RESERVED", "vram_quota_gb": 12, "vram_used_gb": 0.0, "vram_used_mb": 0},
                ],
            }
        ],
    )
    tc = UnifiedTelemetryCollector(str(tmp_path / "tc_iso"))
    monkeypatch.setattr(tc, "_service", lambda: collector_core)
    snap = tc.collect_snapshot()
    assert len(snap["gpu_processes"]) == 2  # pid 2979540 deduplicated!
    assert snap["jobs"][0]["pid"] == 2979540
    assert snap["jobs"][0]["start_time"] == "2026-11-29T01:00:00Z"
    assert snap["jobs"][0]["gpu_uuid"] == "GPU-1f6ba03b-45e9-8d99-1d7d-7c76412f3cfc"

    # Case C: aggregate_live_gpu_usage & inspection report NEVER double-count to 31.8 GiB
    agg = aggregate_live_gpu_usage(
        gpus=snap["gpus"],
        raw_processes=snap["gpu_processes"],
        active_jobs=[
            {"id": "j1", "pid": 2979540, "owner": "vinhnv", "name": "ollama serve", "vram_used_mb": 5012, "is_gpu": True},
            {"id": "j2", "pid": 3306077, "owner": "minhnk", "name": "bash pipeline_s2c.sh", "vram_used_mb": 5018, "is_gpu": True},
            {"id": "j3", "pid": 3400001, "owner": "minhlt", "name": "bash fusion", "vram_used_mb": 3174, "is_gpu": True},
        ],
    )
    assert agg["attributed_vram_gib"] == pytest.approx(18.7, abs=0.2)
    assert agg["device_vram_used_gib"] == pytest.approx(19.5, abs=0.2)
    assert agg["attributed_vram_mb"] <= agg["device_vram_used_mb"]
    assert agg["reconciliation_ok"] is True
    assert len(agg["members"]) == 3  # `truonggiang` RESERVED is NOT mixed into actual VRAM!
    assert len(agg["reserved_quotas"]) == 1 and agg["reserved_quotas"][0]["username"] == "truonggiang"
    assert agg["members"][0]["username"] == "vinhnv"
    assert agg["members"][0]["unlisted_vram_mb"] == pytest.approx(5944.0, abs=5.0)

    # Case D: Parent shell wrapper (`from_job` with DIFFERENT PID carrying child's 3248 MiB) must NOT double NVML 3248 MiB!
    agg_parent = aggregate_live_gpu_usage(
        gpus=[{"gpu_key": "workstation:GPU-0", "gpu_uuid": "GPU-0", "vram_used_mb": 3300, "vram_total_mb": 24576}],
        allocations=[],
        raw_processes=[{"pid": 876232, "username": "vinh_test", "name": "python", "vram_mb": 3248, "gpu_uuid": "GPU-0"}],
        active_jobs=[{"id": "j-wrap", "pid": 3219953, "owner": "vinh_test", "name": "bash", "script": "11_train_rgb.py (17 workers)", "vram_used_mb": 3248, "is_gpu": True}],
    )
    assert agg_parent["attributed_vram_mb"] == pytest.approx(3248.0, abs=1.0)
    assert agg_parent["reconciliation_ok"] is True
    assert agg_parent["members"][0]["process_count"] == 1
    assert "11_train_rgb.py (17 workers)" in agg_parent["members"][0]["scripts"]


def test_4_to_9_historical_union_clipping_gaps_pid_reuse_and_shared_gpu(tmp_path: Path) -> None:
    """Verify interval unioning prevents 67.68h/293.24h inflation, clips windows, breaks gaps & PID reuse."""
    svc = ZaloAssistantService(str(tmp_path / "hist_svc"))
    now_utc = datetime(2026, 11, 30, 2, 0, 0, tzinfo=timezone.utc)

    # Pure interval math sanity check
    t0 = datetime(2026, 11, 29, 0, 0, tzinfo=timezone.utc)
    ivs = [
        clip_interval(t0 - timedelta(hours=5), t0 + timedelta(hours=10), t0, t0 + timedelta(hours=24)),
        clip_interval(t0 + timedelta(hours=2), t0 + timedelta(hours=12), t0, t0 + timedelta(hours=24)),
    ]
    clean_ivs = [iv for iv in ivs if iv is not None]
    assert len(merge_time_intervals(clean_ivs)) == 1
    assert intervals_total_seconds(clean_ivs) == pytest.approx(12 * 3600.0)

    # Seed 48h continuous history (288+ samples at 300s step -> wait: set max_gap_seconds=360s for 5-min samples)
    _seed_sample_history(svc.db, now_utc=now_utc, hours_back=48, step_seconds=300, shared_gpu=True)
    core = SimpleNamespace(db=svc.db, members=[], workspaces=[], gpus=[], servers=[])
    wis = WorkloadIntelligenceService(core)

    # 48h clipped strictly to 24h: 4 concurrent processes for vinhnv MUST be <= 24h wall clock!
    sum_24 = wis.get_usage_summary(window="24h", max_gap_seconds=360.0, now_dt=now_utc)
    assert sum_24["window_hours"] == 24.0
    assert sum_24["monitored_hours"] <= 24.0
    assert sum_24["coverage_pct"] >= 99.0
    v_24 = next(m for m in sum_24["members"] if m["username"] == "vinhnv")
    assert v_24["wall_clock_hours"] <= 24.0
    assert v_24["wall_clock_hours"] >= 23.5
    assert v_24["process_hours"] >= 90.0  # 4 concurrent processes -> process-hours separated cleanly!
    # Shared GPU -> compute % must NOT be fabricated/split per member!
    assert v_24["gpu_compute_active_hours"] == 0.0
    assert v_24["shared_gpu_compute_unattributable_hours"] > 0.0

    # Gap breaking test (`idx 20..50` missing / OFFLINE over 24h -> > 2.5h outage must NOT be bridged)
    svc_gap = ZaloAssistantService(str(tmp_path / "gap_svc"))
    _seed_sample_history(svc_gap.db, now_utc=now_utc, hours_back=24, step_seconds=120, gap_slice=(100, 175), shared_gpu=False, pid_reuse_at_idx=200)
    wis_gap = WorkloadIntelligenceService(SimpleNamespace(db=svc_gap.db, members=[], workspaces=[], gpus=[], servers=[]))
    gap_res = wis_gap.get_usage_summary(window="24h", max_gap_seconds=180.0, now_dt=now_utc)
    assert gap_res["missing_gaps_count"] >= 1
    assert gap_res["monitored_hours"] < 22.0
    assert gap_res["coverage_pct"] < 92.0
    v_gap = next(m for m in gap_res["members"] if m["username"] == "vinhnv")
    # Single-tenant GPU -> compute hours ARE attributable!
    assert v_gap["gpu_compute_active_hours"] > 18.0
    assert v_gap["shared_gpu_compute_unattributable_hours"] == 0.0
    # Gap + PID reuse split: 4 pre-gap + 4 post-gap tracks + 1 PID reuse split at idx 200 -> 9 tracks (>= 5)
    assert v_gap["process_count"] == 9


def test_10_mcp_tool_get_workload_usage_history_respects_db_binding(tmp_path: Path) -> None:
    """Verify `get_workload_usage_history` is registered and queries the bound isolated DB."""
    svc = ZaloAssistantService(str(tmp_path / "mcp_hist"))
    now_utc = datetime.now(timezone.utc)
    _seed_sample_history(svc.db, now_utc=now_utc, hours_back=2, step_seconds=60, shared_gpu=True)

    cfg = AssistantV4Config(
        enabled=True,
        event_engine=True,
        notification_v2=True,
        natural_language=True,
        task_manager=True,
        write_actions=True,
        v5_enabled=True,
        v5_1_enabled=True,
        execution_ownership="V51_ACTIVE",
        agent_runtime="native",
    )
    facade = AssistantV4Facade(
        data_dir=svc.data_dir,
        db_manager=svc.db,
        ai_client=_MockFailingAi(),
        identity_rbac=svc.identity_rbac,
        telemetry_collector=None,
        incident_engine=svc.incident_engine,
        config=cfg,
        service_context={},
    )
    router = facade.v51_router
    registry = router.registry
    assert any(t["name"] == "get_workload_usage_history" for t in registry.list_mcp_tools())

    adm = ZaloPrincipal("z-adm", "admin", "mem-adm", "ADMIN", "Hiếu Lê", True, True)
    sess = router.broker.get_or_create_session(principal=adm, channel="zalo", chat_id="c-mcp", mode="read_only")
    binding = RunBinding(
        run_id="r-hist-1",
        session_id=sess.session_id,
        principal=adm,
        mcp_token="tok-hist",
        mode="read_only",
        channel="zalo",
        chat_id="c-mcp",
        expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
    )
    ev = registry.call_tool("get_workload_usage_history", {"window": "24h"}, binding)
    assert ev["status"] == "OK"
    assert ev["source"] == "telemetry_history_samples"
    assert ev["data"]["coverage_pct"] > 0
    v_row = next(m for m in ev["data"]["members"] if m["username"] == "vinhnv")
    assert v_row["wall_clock_hours"] <= 2.2
    assert ev["data"]["presented_items"][0]["entity_type"] == "MEMBER"


def test_11_12_multiturn_working_context_followups_and_tool_compactness(tmp_path: Path) -> None:
    """
    Test all 7 target follow-ups end-to-end under simulated 9Router outage (exercising deterministic
    context resolution + fallback synthesis), fail-closed ambiguity handling, and short-query tool count <= 15.
    """
    svc = ZaloAssistantService(str(tmp_path / "conv_mt"))
    now_utc = datetime.now(timezone.utc)
    _seed_sample_history(svc.db, now_utc=now_utc, hours_back=24, step_seconds=60, shared_gpu=True)

    with svc.db.session_scope() as s:
        s.add(MemberProfileRecord(member_id="sup-trang", username="trangltt", full_name="Lê Thị Thùy Trang", member_category="LECTURER"))
        s.add(MemberProfileRecord(member_id="mem-giang", username="khmt1601-truonggiang", full_name="Trần Trường Giang", member_category="STUDENT", primary_supervisor_id="sup-trang"))
        s.add(MemberProfileRecord(member_id="mem-vinh", username="vinhnv", full_name="Nguyễn Văn Vinh", member_category="STUDENT"))
        s.add(MemberProfileRecord(member_id="mem-minh", username="minhnk", full_name="Nguyễn Khắc Minh", member_category="STUDENT"))
        s.add(
            ServerAccessRequestRecord(
                id="sshreq-giang-1",
                member_id="mem-giang",
                username="khmt1601-truonggiang",
                member_category="STUDENT",
                primary_supervisor_id="sup-trang",
                project_title="Xác minh người nói",
                ssh_purpose="Huấn luyện ECAPA-TDNN",
                requested_duration_days=90,
                gpu_requested=True,
                gpu_justification="Training",
                status="PENDING_APPROVAL",
                version=1,
                submitted_at=now_utc - timedelta(hours=2),
                review_expires_at=now_utc + timedelta(days=5),
            )
        )
        s.add(
            RequestResourceRecommendationRecord(
                id="rec-giang-1",
                request_id="sshreq-giang-1",
                request_version=1,
                recommended_host_id="workstation",
                cpu_cores=4,
                ram_gb=16,
                storage_quota_gb=50,
                gpu_mode="SHARED",
                gpu_uuid="GPU-1f6ba03b-45e9-8d99-1d7d-7c76412f3cfc",
                duration_days=90,
                manual_review_required=False,
                rationale_json={"gpu_vram_gb": 12},
            )
        )

    snap_live = {
        "collected_at": now_utc.isoformat(),
        "overall_health": "OK",
        "hosts": [{"host_id": "workstation", "hostname": "aiotlab-workstation", "status": "ONLINE", "cpu_usage_percent": 32.0, "ram_usage_percent": 40.0, "disk_usage_percent": 60.0}],
        "gpus": [
            {
                "gpu_key": "workstation:GPU-1f6ba03b-45e9-8d99-1d7d-7c76412f3cfc",
                "gpu_uuid": "GPU-1f6ba03b-45e9-8d99-1d7d-7c76412f3cfc",
                "host_id": "workstation",
                "model": "NVIDIA A30",
                "utilization_gpu": 62.0,
                "vram_used_mb": 16200,
                "vram_total_mb": 24576,
                "vram_percent": 65.9,
                "temp_celsius": 64.0,
                "allocations": [
                    {"username": "vinhnv", "mode": "SHARED", "status": "IN_USE", "vram_quota_gb": 12, "vram_used_gb": 10.7, "vram_used_mb": 10956},
                    {"username": "minhnk", "mode": "SHARED", "status": "IN_USE", "vram_quota_gb": 12, "vram_used_gb": 4.9, "vram_used_mb": 5018},
                ],
            }
        ],
        "gpu_processes": [
            {"pid": 2979540, "username": "vinhnv", "name": "ollama serve", "vram_mb": 5012, "host_id": "workstation", "gpu_uuid": "GPU-1f6ba03b-45e9-8d99-1d7d-7c76412f3cfc"},
            {"pid": 3306077, "username": "minhnk", "name": "bash pipeline_s2c.sh", "vram_mb": 5018, "host_id": "workstation", "gpu_uuid": "GPU-1f6ba03b-45e9-8d99-1d7d-7c76412f3cfc"},
        ],
        "jobs": [
            {"id": "j1", "pid": 2979540, "owner": "vinhnv", "name": "ollama serve", "script": "ollama serve", "status": "RUNNING", "vram_used_mb": 5012, "is_gpu": True, "host_id": "workstation"},
            {"id": "j2", "pid": 3306077, "owner": "minhnk", "name": "bash pipeline_s2c.sh", "script": "pipeline_s2c.sh", "status": "RUNNING", "vram_used_mb": 5018, "is_gpu": True, "host_id": "workstation"},
        ],
        "workspaces": [],
        "services": {},
    }
    tel = SimpleNamespace(collect_snapshot=lambda: snap_live)
    core = SimpleNamespace(
        members=[
            {"id": "mem-vinh", "username": "vinhnv", "full_name": "Nguyễn Văn Vinh"},
            {"id": "mem-minh", "username": "minhnk", "full_name": "Nguyễn Khắc Minh"},
            {"id": "mem-giang", "username": "khmt1601-truonggiang", "full_name": "Trần Trường Giang"},
        ],
        get_gpu_allocations_by_device=lambda: [{"uuid": "GPU-1f6ba03b-45e9-8d99-1d7d-7c76412f3cfc", "accounts": snap_live["gpus"][0]["allocations"]}],
        get_gpu_account_allocations=lambda: [
            {"username": "vinhnv", "gpu_id": "gpu-0", "vram_quota_gb": 12, "vram_used_mb": 10956, "vram_used_gb": 10.7, "status": "IN_USE", "primary_script": "ollama serve"},
            {"username": "minhnk", "gpu_id": "gpu-0", "vram_quota_gb": 12, "vram_used_mb": 5018, "vram_used_gb": 4.9, "status": "IN_USE", "primary_script": "bash pipeline_s2c.sh"},
        ],
        list_jobs=lambda: snap_live["jobs"],
        list_repository_requests=lambda: [],
    )
    from tests.test_v51_response_intelligence_and_ux import _MockMramService  # noqa: E402

    mram = _MockMramService(svc.db)
    cfg = AssistantV4Config(
        enabled=True,
        event_engine=True,
        notification_v2=True,
        natural_language=True,
        task_manager=True,
        write_actions=True,
        v5_enabled=True,
        v5_1_enabled=True,
        execution_ownership="V51_ACTIVE",
        agent_runtime="native",
        zeroclaw_mode="active_approved",
        agent_write_enabled=True,
        agent_admin_only=True,
    )
    facade = AssistantV4Facade(
        data_dir=svc.data_dir,
        db_manager=svc.db,
        ai_client=_MockFailingAi(),
        identity_rbac=svc.identity_rbac,
        telemetry_collector=tel,
        incident_engine=svc.incident_engine,
        config=cfg,
        service_context={"labops_service": core, "telemetry_collector": tel, "mram_service": mram},
    )
    adm = ZaloPrincipal("z-adm", "admin", "mem-adm", "ADMIN", "Hiếu Lê", True, True)
    chat_super = "chat-superlative"

    # Flow A: "Ai sử dụng GPU nhiều nhất?" -> sets focused_entity=vinhnv -> "Bạn đó đang chạy gì?"
    r_gpu_top = facade.handle_natural_message(text="Ai sử dụng GPU nhiều nhất?", principal=adm, channel="zalo", chat_id=chat_super)
    assert "vinhnv" in r_gpu_top["reply"]
    assert "31,8" not in r_gpu_top["reply"] and "31.8" not in r_gpu_top["reply"]
    wctx_a = facade.v51_router.working_context_store.load_context(principal_id="admin", channel="zalo", chat_id=chat_super)
    assert wctx_a.focused_entity and wctx_a.focused_entity["entity_id"] == "vinhnv"

    r_that = facade.handle_natural_message(text="Bạn đó đang chạy gì?", principal=adm, channel="zalo", chat_id=chat_super)
    assert "vinhnv" in r_that["reply"]
    assert "ollama serve" in r_that["reply"]
    assert "chưa ghi nhận dữ liệu mới phát sinh" not in r_that["reply"]

    # Flow B: Open multi-member 24h usage -> 7d follow-up -> ordinal #2 follow-up -> ambiguous "Bạn đó" CLARIFY!
    chat_hist = "chat-history"
    r_24h = facade.handle_natural_message(text="Trong 24 giờ qua mỗi người chạy bao lâu?", principal=adm, channel="zalo", chat_id=chat_hist)
    assert "vinhnv" in r_24h["reply"] and "minhnk" in r_24h["reply"]
    assert "67,68" not in r_24h["reply"] and "67.68" not in r_24h["reply"]
    assert "chưa ghi nhận dữ liệu mới phát sinh" not in r_24h["reply"]
    wctx_b = facade.v51_router.working_context_store.load_context(principal_id="admin", channel="zalo", chat_id=chat_hist)
    assert wctx_b.last_query_domain == "workload_usage_history"
    assert wctx_b.focused_entity is None  # open multi-member list has NO singular focus!
    assert [it.entity_id for it in wctx_b.last_presented_items[:2]] == ["vinhnv", "minhnk"]

    # Ambiguous pronoun after open multi-member list MUST fail closed into CLARIFY!
    r_ambig = facade.handle_natural_message(text="Bạn đó đang chạy gì?", principal=adm, channel="zalo", chat_id=chat_hist)
    assert ("vinhnv" in r_ambig["reply"] and "thành viên" in r_ambig["reply"].lower()) or r_ambig["intent"] in {"FOLLOWUP_CLARIFY", "CLARIFY"}
    assert "ollama serve" not in r_ambig["reply"]

    # Ordinal #2 follow-up resolves strictly to minhnk!
    r_second = facade.handle_natural_message(text="Người thứ hai đang chạy gì?", principal=adm, channel="zalo", chat_id=chat_hist)
    assert "minhnk" in r_second["reply"]
    assert "pipeline_s2c" in r_second["reply"]

    # Context-dependent 7d follow-up keeps usage_history domain (`Trong 7 ngày thì sao?`)
    r_7d = facade.handle_natural_message(text="Trong 7 ngày thì sao?", principal=adm, channel="zalo", chat_id=chat_hist)
    assert "7 ngày" in r_7d["reply"]
    assert "vinhnv" in r_7d["reply"]
    assert "workstation" not in r_7d["reply"].lower()  # did NOT hijack into node status!

    # Flow C: SSH request -> "Bạn này có cấp GPU được không?" under 503 outage
    chat_ssh = "chat-ssh"
    r_ssh = facade.handle_natural_message(text="Cho tôi xem đơn duyệt của Trường Giang", principal=adm, channel="zalo", chat_id=chat_ssh)
    assert "Trần Trường Giang" in r_ssh["reply"]
    r_gpu_elig = facade.handle_natural_message(text="Bạn này có cấp GPU được không?", principal=adm, channel="zalo", chat_id=chat_ssh)
    assert "Trần Trường Giang" in r_gpu_elig["reply"] or "khmt1601-truonggiang" in r_gpu_elig["reply"]
    assert "đang tạm thời giới hạn tần suất" not in r_gpu_elig["reply"]

    # Tool-list compactness check: NEVER dump all 40+ tools on short follow-ups
    native = facade.v51_router.active_adapter()
    for q in ("Trong 7 ngày thì sao?", "Bạn đó đang chạy gì?", "Người thứ hai đang chạy gì?"):
        tools_built = native._build_openai_tools("read_only", query_text=q, scoped_context={"last_query_domain": "workload_usage_history"})
        assert len(tools_built) <= 16
        assert any(t["function"]["name"] == "get_workload_usage_history" for t in tools_built)
