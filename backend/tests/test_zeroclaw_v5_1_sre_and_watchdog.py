"""
V5.1 Proactive SRE Intelligence, Causal RCA, Alert Latency (`p95 <= 2.0s`), Hysteresis & Watchdog Tests
(`SEED-024..028`, `SEED-041`, `SEED-044`).
"""
from __future__ import annotations

import os
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from app.db.models import IncidentRecord, V4NotificationOutboxRecord  # noqa: E402
from app.services.assistant_v4.config import AssistantV4Config  # noqa: E402
from app.services.assistant_v4.facade import AssistantV4Facade  # noqa: E402
from app.services.assistant_v4.investigation_service import InvestigationService  # noqa: E402
from app.services.assistant_v4.secure_tools import SecureToolExecutor  # noqa: E402
from app.services.assistant_v5.sre_monitor import (  # noqa: E402
    compute_storage_forecast,
    compute_thermal_early_warning,
    evaluate_snapshot_with_correlation,
    process_recovery_hysteresis,
    reconcile_outbox_delivery_unknown,
)
from app.services.zalo_assistant.identity_rbac import ZaloPrincipal  # noqa: E402
from app.services.zalo_assistant.service import ZaloAssistantService  # noqa: E402


def test_seed_024_strict_causal_rca_vs_v4_compat(tmp_path: Path) -> None:
    svc = ZaloAssistantService(str(tmp_path))
    svc.telemetry_collector.collect_snapshot = lambda force_refresh=False: {
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "hosts": [{"host_id": "workstation", "status": "ONLINE"}],
        "gpus": [{"gpu_key": "workstation:0", "host_id": "workstation", "host_online": True, "temp_celsius": 90.0, "utilization_gpu": 96.0}],
        "jobs": [{"job_id": "j1", "owner": "tungtt"}],
    }
    with svc.db.session_scope() as s:
        s.add(
            IncidentRecord(
                incident_id="inc-heat-24",
                fingerprint="fp-h24",
                event_type="GPU_THERMAL_HIGH",
                severity="P0",
                status="OPEN",
                source="monitor",
                resource_id="workstation:0",
                host_id="workstation",
                title="GPU nóng 90C",
                recommended_action="Check cooling",
            )
        )
    tools = SecureToolExecutor(svc.data_dir, db_manager=svc.db, telemetry_collector=svc.telemetry_collector, incident_engine=svc.incident_engine, strict_read_gate=False)
    inv = InvestigationService(svc.db, tool_executor=tools)
    adm = ZaloPrincipal("z-adm", "admin", "mem-adm", "ADMIN", "Admin", True, True)

    # SEED-024: strict causal V5.1 mode does NOT mark heat+util+job as verified root cause without fan/throttle evidence!
    r51 = inv.investigate_incident("inc-heat-24", actor_principal=adm, force=True, snapshot_only=False, strict_causal_evidence=True)
    assert r51["verified_root_cause"] is None
    assert r51["hypotheses"][0]["status"] == "SUPPORTED"
    assert len(r51["missing_information"]) >= 1

    # Backward compatibility for V4 legacy default (strict_causal_evidence=False)
    r4 = inv.investigate_incident("inc-heat-24", actor_principal=adm, force=True, snapshot_only=False, strict_causal_evidence=False)
    assert r4["verified_root_cause"] is not None


def test_seed_025_026_027_028_correlation_forecast_and_hysteresis(tmp_path: Path) -> None:
    svc = ZaloAssistantService(str(tmp_path))

    # SEED-025: Rack lost heartbeat -> parent incident grouped & dependent GPU signals inhibited
    snap_rack_down = {
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "hosts": [{"host_id": "rack", "hostname": "rack", "status": "OFFLINE", "freshness_seconds": 300}],
        "gpus": [{"gpu_key": "rack:0", "host_id": "rack", "host_online": False}],
        "storage": [],
    }
    corr = evaluate_snapshot_with_correlation(svc.incident_engine, snap_rack_down)
    assert "rack" in corr["parent_incidents"]
    assert len(corr["inhibited_dependent_signals"]) == 1
    assert corr["inhibited_dependent_signals"][0]["inhibited"] is True
    assert corr["inhibited_dependent_signals"][0]["parent_incident_id"] == corr["parent_incidents"]["rack"]["incident_id"]

    # SEED-026: GPU util 100% with normal thermal (68C) -> ZERO false P0 incidents
    snap_normal_100 = {
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "hosts": [{"host_id": "workstation", "hostname": "workstation", "status": "ONLINE", "freshness_seconds": 5}],
        "gpus": [{"gpu_key": "workstation:0", "host_id": "workstation", "host_online": True, "utilization_gpu": 100.0, "temp_celsius": 68.0}],
    }
    res_100 = evaluate_snapshot_with_correlation(svc.incident_engine, snap_normal_100)
    assert not any((it.get("incident") or {}).get("severity") == "P0" for it in res_100["incidents"])
    ew_ok = compute_thermal_early_warning([{"temp_celsius": 66.0 + i * 0.2, "utilization_gpu": 100.0} for i in range(6)])
    assert ew_ok["warning_level"] == "NORMAL"

    # SEED-027: Storage steady growth forecast with explicit assumptions
    now = datetime.now(timezone.utc)
    samples = [
        {"observed_at": (now - timedelta(hours=60 - i * 6)).isoformat(), "used_bytes": float(500 * (1024**3) + i * 20 * (1024**3))}
        for i in range(10)
    ]
    fc = compute_storage_forecast(samples, total_bytes=float(1000 * (1024**3)))
    assert fc["status"] == "OK"
    assert fc["days_to_full"] is not None and fc["days_to_full"] > 0
    assert fc["sample_count"] == 10 and fc["assumptions"]

    # SEED-028: Recovery hysteresis requires consecutive fresh healthy samples (RECOVERING -> RESOLVED)
    with svc.db.session_scope() as s:
        s.add(
            IncidentRecord(
                incident_id="inc-hyst-1",
                fingerprint="fp-hy1",
                event_type="NODE_HEARTBEAT_LOST",
                severity="P0",
                status="OPEN",
                source="monitor",
                resource_id="rack",
                host_id="rack",
                title="Rack heartbeat lost",
                recommended_action="Check node",
            )
        )
    s1 = process_recovery_hysteresis(svc.db, incident_id="inc-hyst-1", sample_fresh=True, healthy=True, streak=1, required_samples=2)
    assert s1["status"] == "RECOVERING" and s1["resolved"] is False
    # Stale sample never advances recovery
    s_stale = process_recovery_hysteresis(svc.db, incident_id="inc-hyst-1", sample_fresh=False, healthy=True, streak=2, required_samples=2)
    assert s_stale["resolved"] is False
    s2 = process_recovery_hysteresis(svc.db, incident_id="inc-hyst-1", sample_fresh=True, healthy=True, streak=2, required_samples=2)
    assert s2["status"] == "RESOLVED" and s2["resolved"] is True


def test_seed_041_and_044_deterministic_alert_p95_under_429_and_outbox_reconcile(tmp_path: Path) -> None:
    svc = ZaloAssistantService(str(tmp_path))

    class _429AIClient:
        def generate_chat_response(self, *args: Any, **kwargs: Any) -> Dict[str, Any]:
            raise RuntimeError("HTTP 429 Rate Limit from 9Router")

    cfg = AssistantV4Config(enabled=True, event_engine=True, notification_v2=True, v5_enabled=True, v5_1_enabled=True)
    facade = AssistantV4Facade(
        data_dir=svc.data_dir,
        db_manager=svc.db,
        ai_client=_429AIClient(),
        identity_rbac=svc.identity_rbac,
        telemetry_collector=svc.telemetry_collector,
        incident_engine=svc.incident_engine,
        config=cfg,
    )

    # SEED-041: 20 proactive critical incident notifications while AI gateway raises 429 -> deterministic outbox p95 <= 2.0s!
    latencies = []
    for idx in range(20):
        t0 = time.monotonic()
        res = facade.outbox.enqueue(
            dedupe_key=f"p0:{idx}",
            recipient_id="z-adm",
            event_type="GPU_XID_FAULT",
            severity="P0",
            body_text=f"🚨 P0 CRITICAL GPU XID fault #{idx}",
        )
        latencies.append(time.monotonic() - t0)
        assert len(res) >= 1

    latencies.sort()
    p95 = latencies[int(0.95 * len(latencies)) - 1]
    assert p95 <= 2.0

    # SEED-044: Zalo ack lost -> UNKNOWN_DELIVERY bounded reconcile without duplicate resend
    with svc.db.session_scope() as s:
        s.add(
            V4NotificationOutboxRecord(
                notification_id="out-unk-1",
                dedupe_key="ik-unk-1",
                recipient_id="z-adm",
                channel="zalo",
                priority=0,
                severity="P0",
                event_type="CRITICAL",
                body_text="Critical alert",
                status="UNKNOWN_DELIVERY",
                provider_message_id="pm-1",
            )
        )
    r_unk = reconcile_outbox_delivery_unknown(svc.db, outbox_id="out-unk-1", provider_status_lookup=lambda pid: {"state": "DELIVERED"})
    assert r_unk["status"] == "SENT" and r_unk["reconciled"] is True
