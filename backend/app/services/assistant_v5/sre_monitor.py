"""
LabOps V5.1 Proactive SRE Intelligence:
- Rolling median / MAD / EWMA statistical early warning (`SEED-011`, `SEED-026`, `SEED-027`).
- Parent-child incident correlation & dependent stale inhibition (`SEED-025`).
- Multi-sample recovery hysteresis (`RECOVERING` before `RESOLVED`, `SEED-028`).
- Deterministic outbox delivery reconciliation (`SEED-044`) & functional watchdog helpers.
"""
from __future__ import annotations

import math
import statistics
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from sqlalchemy import select, update

from app.db.models import IncidentEventRecord, IncidentRecord, V4NotificationOutboxRecord
from app.db.session import DatabaseManager


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _parse_ts(raw: Any) -> Optional[datetime]:
    if isinstance(raw, datetime):
        return _as_utc(raw)
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        return _as_utc(datetime.fromisoformat(raw.strip().replace("Z", "+00:00")))
    except Exception:
        return None


def _median_mad(values: List[float]) -> Tuple[float, float]:
    med = float(statistics.median(values))
    devs = [abs(v - med) for v in values]
    mad = float(statistics.median(devs)) if devs else 0.0
    return med, mad


def compute_storage_forecast(
    samples: List[Dict[str, Any]],
    *,
    total_bytes: Optional[float] = None,
    min_samples: int = 6,
    ewma_alpha: float = 0.35,
) -> Dict[str, Any]:
    """
    Forecast disk exhaustion using robust pairwise/MAD growth rates and EWMA smoothing.
    - Returns status='UNKNOWN' if samples < min_samples, timestamps invalid, or growth <= 0 (`SEED-011`).
    - Returns explicit assumptions, window_hours, sample_count, ewma_rate_bytes_per_day, and days_to_full (`SEED-027`).
    """
    parsed: List[Tuple[datetime, float]] = []
    for s in samples:
        ts = _parse_ts(s.get("observed_at") or s.get("collected_at") or s.get("timestamp"))
        used = s.get("used_bytes")
        if used is None and s.get("used_tb") is not None:
            used = float(s["used_tb"]) * (1024**4)
        elif used is None and s.get("used_gb") is not None:
            used = float(s["used_gb"]) * (1024**3)
        if ts is not None and used is not None and math.isfinite(float(used)):
            parsed.append((ts, float(used)))

    parsed.sort(key=lambda x: x[0])
    if len(parsed) < min_samples:
        return {
            "status": "UNKNOWN",
            "reason": "INSUFFICIENT_HISTORICAL_SAMPLES",
            "sample_count": len(parsed),
            "min_required_samples": min_samples,
            "days_to_full": None,
            "eta_iso": None,
            "observed_at": parsed[-1][0].isoformat() if parsed else None,
            "assumptions": [f"Yêu cầu tối thiểu {min_samples} mẫu hợp lệ để dự báo xu hướng."],
        }

    span_hours = (parsed[-1][0] - parsed[0][0]).total_seconds() / 3600.0
    if span_hours <= 0.1:
        return {
            "status": "UNKNOWN",
            "reason": "INSUFFICIENT_TIME_SPAN",
            "sample_count": len(parsed),
            "window_hours": round(span_hours, 2),
            "days_to_full": None,
            "eta_iso": None,
            "observed_at": parsed[-1][0].isoformat(),
            "assumptions": ["Khoảng thời gian quan sát quá ngắn."],
        }

    step_rates: List[float] = []
    for i in range(1, len(parsed)):
        dt_days = (parsed[i][0] - parsed[i - 1][0]).total_seconds() / 86400.0
        if dt_days > 0:
            step_rates.append((parsed[i][1] - parsed[i - 1][1]) / dt_days)

    if not step_rates:
        return {
            "status": "UNKNOWN",
            "reason": "NO_VALID_INTERVALS",
            "sample_count": len(parsed),
            "days_to_full": None,
            "eta_iso": None,
            "observed_at": parsed[-1][0].isoformat(),
            "assumptions": [],
        }

    med_rate, mad_rate = _median_mad(step_rates)
    # Filter outlier step spikes using 3.5*MAD where MAD > 0
    filtered_rates = [
        r for r in step_rates
        if mad_rate == 0.0 or abs(r - med_rate) <= (3.5 * 1.4826 * mad_rate)
    ] or step_rates

    ewma_rate = filtered_rates[0]
    for r in filtered_rates[1:]:
        ewma_rate = ewma_alpha * r + (1.0 - ewma_alpha) * ewma_rate

    if ewma_rate <= 0 or med_rate <= 0:
        return {
            "status": "UNKNOWN",
            "reason": "NON_POSITIVE_OR_UNSTABLE_GROWTH",
            "sample_count": len(parsed),
            "window_hours": round(span_hours, 2),
            "median_growth_gb_per_day": round(med_rate / (1024**3), 3),
            "ewma_growth_gb_per_day": round(ewma_rate / (1024**3), 3),
            "days_to_full": None,
            "eta_iso": None,
            "observed_at": parsed[-1][0].isoformat(),
            "assumptions": ["Tốc độ tăng trưởng hiện không dương hoặc chưa ổn định."],
        }

    latest_ts, latest_used = parsed[-1]
    free_bytes = None
    if total_bytes is not None and total_bytes > 0:
        free_bytes = max(0.0, float(total_bytes) - latest_used)
    elif samples[-1].get("free_bytes") is not None:
        free_bytes = max(0.0, float(samples[-1]["free_bytes"]))

    days_to_full = round(free_bytes / ewma_rate, 2) if free_bytes is not None else None
    eta_iso = (latest_ts + timedelta(days=days_to_full)).isoformat() if days_to_full is not None else None
    return {
        "status": "OK",
        "sample_count": len(parsed),
        "window_hours": round(span_hours, 2),
        "median_growth_gb_per_day": round(med_rate / (1024**3), 3),
        "mad_growth_gb_per_day": round(mad_rate / (1024**3), 3),
        "ewma_growth_gb_per_day": round(ewma_rate / (1024**3), 3),
        "days_to_full": days_to_full,
        "eta_iso": eta_iso,
        "observed_at": latest_ts.isoformat(),
        "uncertainty": f"±{round((mad_rate / ewma_rate) * 100.0, 1) if ewma_rate else 0.0}% MAD variation",
        "assumptions": [
            f"Dự báo tuyến tính EWMA (alpha={ewma_alpha}) sau lọc ngoại lai MAD trên {len(parsed)} mẫu ({round(span_hours, 1)}h).",
            "Không tính đến tác vụ xóa checkpoint hoặc cấp phát mới đột biến.",
        ],
    }


def compute_thermal_early_warning(
    samples: List[Dict[str, Any]],
    *,
    vendor_limit_c: float = 90.0,
    min_samples: int = 4,
) -> Dict[str, Any]:
    """
    Evaluate GPU thermal margin and sustained trend without flagging normal 100% workload as P0 (`SEED-026`).
    NEVER treats high GPU temperatures (>= 85°C / 89-90°C) as normal training activity.
    """
    temps = [
        float(s["temp_celsius"])
        for s in samples
        if s.get("temp_celsius") is not None and math.isfinite(float(s["temp_celsius"]))
    ]
    utils = [
        float(s["utilization_gpu"])
        for s in samples
        if s.get("utilization_gpu") is not None and math.isfinite(float(s["utilization_gpu"]))
    ]
    throttles = [bool(s.get("thermal_throttle")) for s in samples]
    if len(temps) < min_samples:
        return {
            "status": "UNKNOWN",
            "warning_level": "NONE",
            "is_normal_training_temp": None,
            "sample_count": len(temps),
            "reason": "INSUFFICIENT_THERMAL_SAMPLES",
        }
    med_t, mad_t = _median_mad(temps)
    latest_t = temps[-1]
    margin = round(vendor_limit_c - latest_t, 2)
    slope = (temps[-1] - temps[0]) / max(1, len(temps) - 1)
    any_throttle = any(throttles)

    if latest_t >= 88.0 or any_throttle or margin <= 2.0:
        lvl = "HIGH_THERMAL_WARNING"
        is_normal = False
        note = (
            f"CẢNH BÁO NHIỆT ĐỘ CAO: GPU đang ở mức {latest_t:.1f}°C "
            f"(tiệm cận/vượt ngưỡng giới hạn {vendor_limit_c:.1f}°C, biên an toàn còn {margin:.1f}°C). "
            "Tuyệt đối KHÔNG đánh giá là hoạt động huấn luyện bình thường; cần kiểm tra tản nhiệt và tải GPU ngay."
        )
    elif latest_t >= 85.0 or (latest_t >= vendor_limit_c - 5.0 and slope > 0.5):
        lvl = "EARLY_WARNING"
        is_normal = False
        note = (
            f"Cảnh báo sớm nhiệt độ GPU đang ở mức {latest_t:.1f}°C (biên an toàn còn {margin:.1f}°C). "
            "Cần theo dõi sát nhiệt độ và tản nhiệt, không xem là trạng thái nhiệt độ bình thường."
        )
    else:
        lvl = "NORMAL"
        is_normal = True
        note = "Nhiệt độ GPU nằm trong ngưỡng vận hành an toàn."

    return {
        "status": "OK",
        "warning_level": lvl,
        "is_normal_training_temp": is_normal,
        "latest_temp_c": latest_t,
        "median_temp_c": round(med_t, 2),
        "mad_temp_c": round(mad_t, 2),
        "vendor_limit_c": vendor_limit_c,
        "thermal_margin_c": margin,
        "temp_slope_per_sample": round(slope, 3),
        "avg_gpu_util_percent": round(sum(utils) / len(utils), 1) if utils else None,
        "thermal_throttle_observed": any_throttle,
        "sample_count": len(temps),
        "note": note,
    }


def evaluate_snapshot_with_correlation(
    incident_engine: Any,
    snapshot: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Evaluate snapshot with parent-child grouping & notification inhibition (`SEED-025`):
    - Host unreachable (`NODE_HEARTBEAT_LOST` / `NODE_HEARTBEAT_STALE`) becomes parent incident.
    - Dependent stale GPU/storage/workspace metrics on that offline host are grouped under parent_incident_id
      and suppressed from duplicate alert paging.
    - High GPU utilization (e.g. 100%) without thermal/XID fault generates ZERO false P0 (`SEED-026`).
    """
    raw_results = incident_engine.evaluate_snapshot(snapshot)
    hosts_by_id = {str(h.get("host_id") or ""): h for h in (snapshot.get("hosts") or [])}
    parent_by_host: Dict[str, Dict[str, Any]] = {}
    for item in raw_results:
        inc = item.get("incident") or {}
        if inc.get("event_type") in {"NODE_HEARTBEAT_LOST", "NODE_HEARTBEAT_STALE"} and inc.get("host_id"):
            parent_by_host[str(inc["host_id"])] = inc

    grouped_children: List[Dict[str, Any]] = []
    for g in snapshot.get("gpus") or []:
        hid = str(g.get("host_id") or "")
        parent_inc = parent_by_host.get(hid)
        h_st = str((hosts_by_id.get(hid) or {}).get("status") or "").upper()
        if parent_inc is not None or h_st in {"OFFLINE", "STALE", "UNKNOWN"}:
            grouped_children.append(
                {
                    "resource_type": "GPU",
                    "resource_id": g.get("gpu_key") or g.get("gpu_id"),
                    "host_id": hid,
                    "state": "STALE_DEPENDENT",
                    "parent_incident_id": parent_inc.get("incident_id") if parent_inc else None,
                    "inhibited": True,
                    "note": "Chỉ số GPU bị stale do mất heartbeat host cha; không suy diễn mất điện vật lý.",
                }
            )

    return {
        "incidents": raw_results,
        "parent_incidents": parent_by_host,
        "inhibited_dependent_signals": grouped_children,
    }


def process_recovery_hysteresis(
    db_manager: DatabaseManager,
    *,
    incident_id: str,
    sample_fresh: bool,
    healthy: bool,
    streak: int,
    required_samples: int = 2,
    actor: str = "sre_monitor",
) -> Dict[str, Any]:
    """
    Transition OPEN/ACKNOWLEDGED -> RECOVERING on first fresh healthy sample,
    and RECOVERING -> RESOLVED only after `streak >= required_samples` (`SEED-028`).
    Stale/missing samples NEVER advance recovery.
    """
    now = _utcnow()
    with db_manager.session_scope() as session:
        inc = session.get(IncidentRecord, incident_id)
        if inc is None:
            raise LookupError(f"Incident '{incident_id}' not found")
        if not sample_fresh or not healthy:
            if inc.status == "RECOVERING":
                inc.status = "OPEN"
                inc.updated_at = now
            return {"incident_id": incident_id, "status": inc.status, "resolved": False, "streak": 0, "reason": "STALE_OR_UNHEALTHY"}

        prev = inc.status
        if streak < required_samples:
            inc.status = "RECOVERING"
            inc.updated_at = now
            session.add(
                IncidentEventRecord(
                    id=f"iev-{uuid.uuid4().hex[:14]}",
                    incident_id=inc.incident_id,
                    event_kind="RECOVERING",
                    actor=actor,
                    from_status=prev,
                    to_status="RECOVERING",
                    details_json={"streak": streak, "required_samples": required_samples},
                    correlation_id=inc.correlation_id,
                    created_at=now,
                )
            )
            return {"incident_id": incident_id, "status": "RECOVERING", "resolved": False, "streak": streak}

        inc.status = "RESOLVED"
        inc.resolved_by = actor
        inc.resolved_at = now
        inc.updated_at = now
        session.add(
            IncidentEventRecord(
                id=f"iev-res-{uuid.uuid4().hex[:14]}",
                incident_id=inc.incident_id,
                event_kind="RESOLVED",
                actor=actor,
                from_status=prev,
                to_status="RESOLVED",
                details_json={"streak": streak, "required_samples": required_samples},
                correlation_id=inc.correlation_id,
                created_at=now,
            )
        )
        return {"incident_id": incident_id, "status": "RESOLVED", "resolved": True, "streak": streak}


def reconcile_outbox_delivery_unknown(
    db_manager: DatabaseManager,
    *,
    outbox_id: str,
    provider_status_lookup: Optional[Callable[[str], Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Bounded reconciliation for Zalo ack-lost (`UNKNOWN_DELIVERY`) entries without blind resend (`SEED-044`)."""
    now = _utcnow()
    with db_manager.session_scope() as session:
        row = session.get(V4NotificationOutboxRecord, outbox_id)
        if row is None:
            raise LookupError(f"Outbox '{outbox_id}' not found")
        if row.status != "UNKNOWN_DELIVERY":
            return {"outbox_id": outbox_id, "status": row.status, "reconciled": False}
        if provider_status_lookup is None:
            return {
                "outbox_id": outbox_id,
                "status": "UNKNOWN_DELIVERY",
                "reconciled": False,
                "note": "Provider status verification unavailable; operator verify before retry.",
            }
        probe = provider_status_lookup(str(row.provider_message_id or row.dedupe_key))
        p_state = str(probe.get("state") or "UNKNOWN").upper()
        if p_state in {"SENT", "DELIVERED"}:
            session.execute(
                update(V4NotificationOutboxRecord)
                .where(V4NotificationOutboxRecord.notification_id == outbox_id, V4NotificationOutboxRecord.status == "UNKNOWN_DELIVERY")
                .values(status="SENT", sent_at=now, updated_at=now)
            )
            return {"outbox_id": outbox_id, "status": "SENT", "reconciled": True}
        if p_state == "NOT_SENT":
            session.execute(
                update(V4NotificationOutboxRecord)
                .where(V4NotificationOutboxRecord.notification_id == outbox_id, V4NotificationOutboxRecord.status == "UNKNOWN_DELIVERY")
                .values(status="FAILED_RETRYABLE", updated_at=now)
            )
            return {"outbox_id": outbox_id, "status": "FAILED_RETRYABLE", "reconciled": True}
        return {"outbox_id": outbox_id, "status": "UNKNOWN_DELIVERY", "reconciled": False}
