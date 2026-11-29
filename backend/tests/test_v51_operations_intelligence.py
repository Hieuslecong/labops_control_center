"""
Phase P4 Verification — Operations Intelligence:
- 8-bucket work summary (`get_admin_work_summary`, `get_admin_work_history`, `get_admin_pending_decisions`),
- `Asia/Ho_Chi_Minh` calendar day (`today_vn` vs `yesterday_vn` vs `rolling_24h`),
- Passive watch isolation (`passive_monitoring` never pollutes actionable tasks),
- Dateless critical incident retention (`timestamp_missing=True`),
- Strict `ACKED` vs `RESOLVED` and `APPROVED` vs `PROVISIONED` differentiation,
- Honest source status reporting (`OK | EMPTY | PARTIAL | STALE | UNAVAILABLE | NOT_CONFIGURED | DENIED`),
- Read-only `/v5.1/work-history` & `/v5.1/pending-decisions` HTTP endpoints.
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
from app.db.models import (  # noqa: E402
    IncidentRecord,
    ServerAccessRequestRecord,
    V4ActionProposalRecord,
    V4AssistantTaskRecord,
    V4WatchRuleRecord,
    V5ExecutionRecord,
)
from app.main import app  # noqa: E402
from app.services.assistant_v4.config import AssistantV4Config  # noqa: E402
from app.services.assistant_v4.facade import AssistantV4Facade  # noqa: E402
from app.services.assistant_v5.operations_intel import (  # noqa: E402
    get_admin_pending_decisions,
    get_admin_work_history,
    get_admin_work_summary,
)
from app.services.zalo_assistant.service import ZaloAssistantService  # noqa: E402


@pytest.fixture(autouse=True)
def _isolate_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LABOPS_DATA_DIR", str(tmp_path / "iso_data"))
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'iso_test.sqlite3'}")


class _OpsIntelTel:
    def __init__(self, *, collected_at: str, host_status: str = "ONLINE") -> None:
        self.collected_at = collected_at
        self.host_status = host_status

    def collect_snapshot(self) -> Dict[str, Any]:
        return {
            "collected_at": self.collected_at,
            "hosts": [
                {
                    "host_id": "workstation",
                    "status": self.host_status,
                    "gpu_processes": [{"pid": 4242, "username": "tungtt", "state": "RUNNING", "memory_used_mb": 12288}],
                }
            ],
        }


def test_p4_calendar_day_vs_rolling_24h_and_passive_watch_separation(tmp_path: Path) -> None:
    svc = ZaloAssistantService(str(tmp_path / "p4_cal"))
    # Fixed reference: 2026-11-28 10:00 +07:00 == 03:00 UTC
    now_utc = datetime(2026, 11, 28, 3, 0, tzinfo=timezone.utc)
    # Event from 2026-11-27 23:30 +07:00 == 2026-11-27 16:30 UTC (yesterday VN, within rolling 24h!)
    yday_vn_utc = datetime(2026, 11, 27, 16, 30, tzinfo=timezone.utc)
    # Event from today 2026-11-28 08:30 +07:00 == 01:30 UTC
    today_vn_utc = datetime(2026, 11, 28, 1, 30, tzinfo=timezone.utc)

    with svc.db.session_scope() as s:
        s.add(
            V4ActionProposalRecord(
                action_id="p-yday",
                actor_id="admin",
                actor_role="ADMIN",
                action_type="update_storage_quota",
                risk_tier="R2",
                target_type="member",
                target_id="minhtq",
                canonical_args_hash="h1",
                state="EXECUTED",
                idempotency_key="ik-yday",
                expires_at=yday_vn_utc + timedelta(hours=1),
                created_at=yday_vn_utc,
            )
        )
        s.add(
            V5ExecutionRecord(
                operation_id="op-yday",
                approval_unit_id="p-yday",
                status="VERIFIED_SUCCEEDED",
                claimed_at=yday_vn_utc,
                reconciled_at=yday_vn_utc,
            )
        )
        s.add(
            V4ActionProposalRecord(
                action_id="p-today",
                actor_id="admin",
                actor_role="ADMIN",
                action_type="ack_incident",
                risk_tier="R1",
                target_type="incident",
                target_id="inc-today",
                canonical_args_hash="h2",
                state="EXECUTED",
                idempotency_key="ik-today",
                expires_at=today_vn_utc + timedelta(hours=1),
                created_at=today_vn_utc,
            )
        )
        s.add(
            V5ExecutionRecord(
                operation_id="op-today",
                approval_unit_id="p-today",
                status="VERIFIED_SUCCEEDED",
                claimed_at=today_vn_utc,
                reconciled_at=today_vn_utc,
            )
        )
        # Passive watch rule ONLY — zero actionable tasks!
        s.add(
            V4AssistantTaskRecord(
                task_id="t-watch-1",
                owner_id="admin",
                owner_role="ADMIN",
                task_type="WATCH",
                title="Watch GPU temp",
                status="ACTIVE",
                idempotency_key="ik-watch-1",
            )
        )
        s.add(
            V4WatchRuleRecord(
                rule_id="wr-1",
                task_id="t-watch-1",
                owner_id="admin",
                target_id="workstation",
                metric="gpu_temperature_c",
                comparator="gt",
                threshold=82.0,
                expires_at=now_utc + timedelta(days=1),
                status="ACTIVE",
            )
        )

    hist_today = get_admin_work_history(
        db_manager=svc.db,
        telemetry_collector=_OpsIntelTel(collected_at=now_utc.isoformat()),
        time_scope="today_vn",
        now_override=now_utc,
    )
    today_ids = {x["id"] for x in hist_today["buckets"]["completed_admin_actions"]}
    assert "op-today" in today_ids
    assert "op-yday" not in today_ids

    hist_24h = get_admin_work_history(
        db_manager=svc.db,
        telemetry_collector=_OpsIntelTel(collected_at=now_utc.isoformat()),
        time_scope="rolling_24h",
        now_override=now_utc,
    )
    rolling_ids = {x["id"] for x in hist_24h["buckets"]["completed_admin_actions"]}
    assert {"op-today", "op-yday"}.issubset(rolling_ids)

    # Passive watch MUST be in passive_monitoring and NEVER pollute actionable_tasks_reminders
    assert len(hist_today["buckets"]["passive_monitoring"]) == 1
    assert hist_today["buckets"]["actionable_tasks_reminders"] == []
    pending = get_admin_pending_decisions(
        db_manager=svc.db,
        telemetry_collector=_OpsIntelTel(collected_at=now_utc.isoformat()),
        now_override=now_utc,
    )
    assert pending["counts"]["total_actionable"] == 0
    assert "chưa có đơn chờ duyệt" in pending["summary_vi"]


def test_p4_dateless_critical_item_acked_vs_resolved_approved_vs_provisioned_and_source_states(tmp_path: Path) -> None:
    svc = ZaloAssistantService(str(tmp_path / "p4_dist"))
    now_utc = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)
    exp = now_utc + timedelta(days=7)

    with svc.db.session_scope() as s:
        # 1. Incident ACKED today (NOT resolved!)
        s.add(
            IncidentRecord(
                incident_id="inc-ack",
                event_type="GPU_TEMP",
                severity="P1",
                source="telemetry",
                resource_id="workstation",
                fingerprint="fp-ack",
                title="GPU0 warm",
                status="ACKNOWLEDGED",
                acknowledged_by="admin",
                acknowledged_at=now_utc - timedelta(minutes=20),
                detected_at=now_utc - timedelta(hours=1),
            )
        )
        # 2. Incident RESOLVED today
        s.add(
            IncidentRecord(
                incident_id="inc-res",
                event_type="DISK_FULL",
                severity="P1",
                source="telemetry",
                resource_id="track",
                fingerprint="fp-res",
                title="Disk cleaned",
                status="RESOLVED",
                resolved_by="admin",
                resolved_at=now_utc - timedelta(minutes=10),
                detected_at=now_utc - timedelta(hours=2),
            )
        )
        # 3. SSH Request APPROVED only (waiting provisioning) vs PROVISIONED
        s.add(
            ServerAccessRequestRecord(
                id="sreq-app-only",
                member_id="m1",
                username="lannt",
                status="APPROVED",
                submitted_at=now_utc - timedelta(hours=3),
                review_expires_at=exp,
                decided_at=now_utc - timedelta(minutes=15),
                decided_by="admin",
                metadata_json={"ssh_access_state": "PENDING_PROVISIONING"},
            )
        )
        s.add(
            ServerAccessRequestRecord(
                id="sreq-prov",
                member_id="m2",
                username="hoangdv",
                status="APPROVED",
                submitted_at=now_utc - timedelta(hours=3),
                review_expires_at=exp,
                decided_at=now_utc - timedelta(minutes=30),
                decided_by="admin",
                metadata_json={"ssh_access_state": "PROVISIONED", "provisioned_at": (now_utc - timedelta(minutes=5)).isoformat()},
            )
        )

    # Engine with a dateless critical open incident alongside DB rows
    class _FakeIncEng:
        def list_incidents(self, limit: int = 200) -> List[Dict[str, Any]]:
            with svc.db.session_scope() as s:
                rows = s.execute(select(IncidentRecord)).scalars().all()
                out = [
                    {
                        "incident_id": r.incident_id,
                        "severity": r.severity,
                        "status": r.status,
                        "title": r.title,
                        "detected_at": r.detected_at,
                        "acknowledged_at": r.acknowledged_at,
                        "resolved_at": r.resolved_at,
                    }
                    for r in rows
                ]
            out.append(
                {
                    "incident_id": "inc-dateless-crit",
                    "severity": "P0",
                    "status": "OPEN",
                    "title": "Critical PDU power alert (no timestamp)",
                    "detected_at": None,
                }
            )
            return out

    from sqlalchemy import select

    # Stale telemetry (>5 min old) + PermissionError repo_fetcher -> STALE + DENIED
    stale_time = (now_utc - timedelta(minutes=25)).isoformat()

    def _denied_repo():
        raise PermissionError("REPO_SCOPE_DENIED")

    summary = get_admin_work_summary(
        db_manager=svc.db,
        telemetry_collector=_OpsIntelTel(collected_at=stale_time),
        incident_engine=_FakeIncEng(),
        service_context={"repo_fetcher": _denied_repo},
        time_scope="today_vn",
        now_override=now_utc,
    )
    # Dateless critical incident retained and flagged
    open_ids = {i["id"]: i for i in summary["buckets"]["open_incidents"]}
    assert "inc-dateless-crit" in open_ids
    assert open_ids["inc-dateless-crit"]["timestamp_missing"] is True
    assert "inc-ack" in open_ids and open_ids["inc-ack"]["ack_state"] == "ACKED"

    # Distinguish ACKED vs RESOLVED & APPROVED_PENDING_PROVISION vs PROVISIONED
    hist_by_id = {x["id"]: x for x in summary["buckets"]["completed_admin_actions"]}
    assert hist_by_id["inc-ack"]["action_stage"] == "ACKED"
    assert hist_by_id["inc-res"]["action_stage"] == "RESOLVED"
    assert hist_by_id["sreq-app-only"]["action_stage"] == "APPROVED_PENDING_PROVISION"
    assert hist_by_id["sreq-app-only"]["provisioned"] is False
    assert hist_by_id["sreq-prov"]["action_stage"] == "PROVISIONED"
    assert hist_by_id["sreq-prov"]["provisioned"] is True

    # Source status contract check
    assert summary["source_statuses"]["telemetry"]["status"] == "STALE"
    assert summary["source_statuses"]["repositories"]["status"] == "DENIED"


def test_p4_http_endpoints_rbac_and_read_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    secret = "labops-p4-http-secret-123456"
    monkeypatch.setenv("LABOPS_DATA_DIR", str(tmp_path / "http"))
    monkeypatch.setenv("LABOPS_SESSION_SECRET", secret)

    svc = ZaloAssistantService(str(tmp_path / "http"))
    svc.v4 = AssistantV4Facade(
        data_dir=svc.data_dir,
        db_manager=svc.db,
        ai_client=None,
        identity_rbac=svc.identity_rbac,
        telemetry_collector=svc.telemetry_collector,
        incident_engine=svc.incident_engine,
        config=AssistantV4Config(enabled=True, v5_enabled=True, v5_1_enabled=True, execution_ownership="V51_STAGING"),
        service_context={"telemetry_collector": svc.telemetry_collector},
    )
    monkeypatch.setattr(ai_ep, "zalo_assistant_service", svc)
    adm_hdr = {"Authorization": f"Bearer {issue_token('admin', 'ADMIN', member_id='mem-adm', secret=secret)}"}
    res_hdr = {"Authorization": f"Bearer {issue_token('tungtt', 'RESEARCHER', member_id='mem-t', secret=secret)}"}
    client = TestClient(app)

    assert client.get("/api/v1/ai-assistant/v5.1/work-history", headers=res_hdr).status_code == 403
    assert client.get("/api/v1/ai-assistant/v5.1/pending-decisions", headers=res_hdr).status_code == 403

    r_hist = client.get("/api/v1/ai-assistant/v5.1/work-history?time_scope=today_vn", headers=adm_hdr)
    assert r_hist.status_code == 200
    assert "buckets" in r_hist.json()
    assert r_hist.json()["time_scope"] == "today_vn"

    r_pend = client.get("/api/v1/ai-assistant/v5.1/pending-decisions", headers=adm_hdr)
    assert r_pend.status_code == 200
    assert "presented_items" in r_pend.json()
