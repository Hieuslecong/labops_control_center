"""
LabOps V5.1 Response Intelligence & Three-Layer Presentation Engine.

Implements strict separation across three layers:
- Layer A (Authoritative Evidence): unchanged canonical IDs, evidence_ids, UTC timestamps, raw measurements.
- Layer B (Agent Reasoning View): compact contextual view for LLM reasoning preserving canonical entity refs,
  freshness, source authority, missing/unverified indicators, and cross-context decision support.
- Layer C (User Presentation View): intent-driven progressive disclosure (L1_CONCISE, L2_OPERATIONAL,
  L3_TECHNICAL_AUDIT), Asia/Ho_Chi_Minh localization, Vietnamese resource labeling, adaptive style rendering,
  and strict security/redaction preservation.
"""
from __future__ import annotations

import copy
import re
import unicodedata
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Literal, Optional, Sequence
from zoneinfo import ZoneInfo

from pydantic import BaseModel, ConfigDict, Field

from app.services.assistant_v5.mcp.evidence import scrub_secret_text

VN_TZ = ZoneInfo("Asia/Ho_Chi_Minh")
SSH_REQUEST_TOOL_NAMES = frozenset(
    {"list_access_requests", "list_pending_requests", "get_access_status", "get_request"}
)

DetailLevel = Literal["L1_CONCISE", "L2_OPERATIONAL", "L3_TECHNICAL_AUDIT"]
ResponseStyle = Literal[
    "SHORT_CONVERSATIONAL",
    "DIRECT_ANSWER",
    "OPERATIONAL_SUMMARY",
    "COMPARISON_AND_REVIEW",
    "DECISION_SUPPORT",
    "APPROVAL_PROPOSAL",
    "EXECUTION_OUTCOME",
    "TECHNICAL_EVIDENCE",
    "INVESTIGATION_REPORT",
]


def _normalize_vi(text: str) -> str:
    from app.services.assistant_v5.operations_intel import normalize_vi_text

    return normalize_vi_text(text)


def _parse_utc(raw: Any) -> Optional[datetime]:
    if raw is None:
        return None
    if isinstance(raw, datetime):
        return raw if raw.tzinfo else raw.replace(tzinfo=timezone.utc)
    if isinstance(raw, str) and raw.strip():
        try:
            dt = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except Exception:
            return None
    return None


# ------------------------------------------------------------------
# Typed Presentation & Decision-Support Contracts
# ------------------------------------------------------------------


class GpuCapacityAssessmentV51(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host_id: Optional[str] = None
    gpu_uuid: Optional[str] = None
    gpu_model: Optional[str] = None
    physical_vram_total_gib: Optional[float] = None
    physical_vram_verified: bool = False
    requested_vram_gib: Optional[float] = None
    recommended_vram_gib_per_request: Optional[float] = None
    combined_recommended_vram_gib: Optional[float] = None
    allocated_vram_gib: Optional[float] = None
    existing_allocations_count: Optional[int] = None
    current_vram_usage_gib: Optional[float] = None
    current_vram_usage_available: bool = False
    available_vram_gib: Optional[float] = None
    gpu_sharing_mode: str = "UNKNOWN"
    enforced_vram_limit: Optional[bool] = None
    allocation_policy_summary: str = ""
    current_workloads: List[Dict[str, Any]] = Field(default_factory=list)
    protected_workloads: List[Dict[str, Any]] = Field(default_factory=list)
    temperature_c: Optional[float] = None
    utilization_gpu_pct: Optional[float] = None
    host_online: Optional[bool] = None
    host_status: str = "UNKNOWN"
    telemetry_observed_at: Optional[str] = None
    telemetry_observed_at_vn: str = "chưa xác minh"
    telemetry_freshness: str = "UNKNOWN"
    active_thermal_or_gpu_incidents: List[Dict[str, Any]] = Field(default_factory=list)
    stale_warning_cleared: bool = False
    stale_warning_note: Optional[str] = None
    thermal_recovered_but_incident_open: bool = False
    thermal_incident_lifecycle_note: Optional[str] = None
    host_cpu_ram_storage: Dict[str, Any] = Field(default_factory=dict)
    unverified_fields: List[str] = Field(default_factory=list)


class RequestDecisionProfileV51(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_id: str
    username: str
    full_name: str
    member_code: Optional[str] = None
    department_class: Optional[str] = None
    member_category: str = "STUDENT"
    declared_supervisor_name: Optional[str] = None
    supervisor_confirmed_in_evidence: bool = False
    declared_purpose: str = ""
    requested_duration_days: Optional[int] = None
    gpu_requested: bool = False
    gpu_justification: Optional[str] = None
    submitted_at_utc: Optional[str] = None
    submitted_at_vn: str = "chưa rõ"
    review_expires_at_utc: Optional[str] = None
    review_expires_at_vn: str = "chưa rõ"
    remaining_sla_hours: Optional[float] = None
    sla_overdue: bool = False
    automated_precheck_passed: bool = False
    recommended_host_id: Optional[str] = None
    recommended_pool_id: Optional[str] = None
    recommended_mount_point: Optional[str] = None
    recommended_cpu_cores: Optional[int] = None
    recommended_ram_gb: Optional[int] = None
    recommended_storage_gb: Optional[int] = None
    recommended_gpu_mode: str = "NONE"
    recommended_gpu_uuid: Optional[str] = None
    recommended_gpu_vram_gb: Optional[float] = None
    recommended_duration_days: Optional[int] = None
    manual_review_required: bool = False
    manual_reason: Optional[str] = None


class AdministrativeDecisionSupportV51(BaseModel):
    model_config = ConfigDict(extra="forbid")

    known_info: List[str] = Field(default_factory=list)
    verified_checks: List[str] = Field(default_factory=list)
    related_risks: List[str] = Field(default_factory=list)
    missing_or_unverified: List[str] = Field(default_factory=list)
    grounded_recommendation: Optional[str] = None
    gpu_assessment: Optional[GpuCapacityAssessmentV51] = None
    request_profiles: List[RequestDecisionProfileV51] = Field(default_factory=list)


class ResponsePresentationV51(BaseModel):
    model_config = ConfigDict(extra="forbid")

    channel: Literal["ZALO", "WEB_DASHBOARD"] = "ZALO"
    detail_level: DetailLevel = "L1_CONCISE"
    response_style: ResponseStyle = "OPERATIONAL_SUMMARY"
    headline: str = ""
    body_sections: List[Dict[str, Any]] = Field(default_factory=list)
    decision_support: Optional[AdministrativeDecisionSupportV51] = None
    presented_items: List[Dict[str, Any]] = Field(default_factory=list)
    hidden_items: List[Dict[str, Any]] = Field(default_factory=list)
    active_warnings: List[Dict[str, Any]] = Field(default_factory=list)
    response_version: int = 1
    rendered_text: str = ""
    audit_metadata: Dict[str, Any] = Field(default_factory=dict)


# ------------------------------------------------------------------
# Localization & Resource Labeling
# ------------------------------------------------------------------


def format_vn_datetime_human(
    raw: Any,
    *,
    now_override: Optional[datetime] = None,
    include_date: bool = True,
) -> str:
    dt = _parse_utc(raw)
    if dt is None:
        return "chưa xác định"
    now_vn = (_parse_utc(now_override) or datetime.now(timezone.utc)).astimezone(VN_TZ)
    dt_vn = dt.astimezone(VN_TZ)
    hhmm = dt_vn.strftime("%H:%M")
    if dt_vn.date() == now_vn.date():
        return f"{hhmm} hôm nay ({dt_vn.strftime('%d/%m')})" if include_date else f"{hhmm} hôm nay"
    if dt_vn.date() == (now_vn.date() + timedelta(days=1)):
        return f"{hhmm} ngày mai ({dt_vn.strftime('%d/%m')})" if include_date else f"{hhmm} ngày mai"
    if dt_vn.date() == (now_vn.date() - timedelta(days=1)):
        return f"{hhmm} hôm qua ({dt_vn.strftime('%d/%m')})" if include_date else f"{hhmm} hôm qua"
    return f"{hhmm} {dt_vn.strftime('%d/%m/%Y')}"


def format_vn_remaining_hours(remaining_seconds: Any) -> str:
    if remaining_seconds is None:
        return "chưa rõ thời hạn"
    try:
        sec = float(remaining_seconds)
    except (TypeError, ValueError):
        return "chưa rõ thời hạn"
    hrs = round(sec / 3600.0, 1)
    if hrs <= 0:
        return f"đã quá hạn {abs(hrs):.1f} giờ"
    if hrs < 1.0:
        mins = max(1, int(round(sec / 60.0)))
        return f"còn khoảng {mins} phút"
    return f"còn khoảng {hrs:.1f} giờ"


def humanize_status_vi(status: Any) -> str:
    st = str(status or "").strip().upper()
    mapping = {
        "PENDING_APPROVAL": "đang chờ duyệt",
        "NEED_INFO": "cần bổ sung thông tin",
        "APPROVED": "đã duyệt",
        "REJECTED": "đã từ chối",
        "EXPIRED": "đã hết hạn",
        "PROVISIONED": "đã cấp phát",
        "OPEN": "đang mở (chưa tiếp nhận)",
        "ACKNOWLEDGED": "đã tiếp nhận (đang xử lý)",
        "INVESTIGATING": "đang điều tra",
        "RECOVERING": "đang hồi phục",
        "RESOLVED": "đã xử lý xong",
        "CLOSED": "đã đóng",
        "OFFLINE": "mất kết nối (OFFLINE)",
        "STALE": "dữ liệu cũ (mất nhịp gần đây)",
        "ONLINE": "đang hoạt động bình thường",
        "DEGRADED": "suy giảm hiệu năng",
        "UNKNOWN": "chưa xác minh",
        "SHARED": "dùng chung (Shared)",
        "EXCLUSIVE": "dành riêng (Exclusive)",
        "NONE": "không dùng GPU",
        "STUDENT": "Sinh viên",
        "LECTURER": "Giảng viên",
        "RESEARCHER": "Nghiên cứu viên",
    }
    return mapping.get(st, str(status or ""))


def humanize_gpu_label(
    gpu_uuid: Optional[str] = None,
    *,
    model: Optional[str] = None,
    host_id: Optional[str] = None,
    detail_level: DetailLevel = "L1_CONCISE",
) -> str:
    base = model.strip() if isinstance(model, str) and model.strip() else "GPU"
    if host_id:
        human = f"{base} trên máy {host_id}"
    else:
        human = base
    if detail_level == "L3_TECHNICAL_AUDIT" and gpu_uuid:
        return f"{human} ({gpu_uuid})"
    return human


def humanize_storage_pool_label(
    pool_id: Optional[str] = None,
    *,
    mount_point: Optional[str] = None,
    host_id: Optional[str] = None,
    detail_level: DetailLevel = "L1_CONCISE",
) -> str:
    base = f"vùng lưu trữ trên {host_id}" if host_id else "vùng lưu trữ đề xuất"
    if detail_level == "L3_TECHNICAL_AUDIT":
        parts = []
        if pool_id:
            parts.append(f"pool `{pool_id}`")
        if mount_point:
            parts.append(f"`{mount_point}`")
        if parts:
            return f"{base} ({', '.join(parts)})"
    return base


# ------------------------------------------------------------------
# Intent-Driven Progressive Disclosure & Adaptive Style
# ------------------------------------------------------------------

_EXPLICIT_L3_RE = re.compile(
    r"\b(?:"
    r"ma don|ma su co|ma phieu|ma yeu cau|ma chung cu|"
    r"evidence_id|evidence id|gpu uuid|pool_id|pool id|"
    r"duong dan|mount path|mount_point|filesystem_uuid|"
    r"chi tiet ky thuat|thong so ky thuat|raw json|audit trail|ban ghi goc|xem uuid"
    r")\b"
)

_COUNT_ONLY_RE = re.compile(
    r"\b(?:"
    r"bao nhieu (?:don|phieu|yeu cau)|co may (?:don|phieu|yeu cau)|may (?:don|phieu)|"
    r"bao nhieu su co|co may su co|may su co|"
    r"so luong (?:don|phieu|yeu cau)|dem giup"
    r")\b"
)


def is_count_only_query(text: str) -> bool:
    norm = _normalize_vi(text)
    if not _COUNT_ONLY_RE.search(norm):
        return False
    # If the user asks to "xem", "chi tiết", "phân tích", "cấp gpu", it is NOT count-only.
    if any(
        p in norm
        for p in (
            "cho xem",
            "cho toi xem",
            "xem chi tiet",
            "phan tich",
            "cap gpu",
            "duyet don",
            "duyet ca",
            "duyet hai",
            "duyet 2",
            "chi duyet",
            "phe duyet",
            "tai sao",
        )
    ):
        return False
    return True


def detect_requested_detail_level(
    user_message: str,
    *,
    intent_type: str = "",
    channel: str = "zalo",
) -> DetailLevel:
    norm = _normalize_vi(user_message)
    if _EXPLICIT_L3_RE.search(norm):
        return "L3_TECHNICAL_AUDIT"
    # Note: bare "log" or "id" inside other phrases must NOT blindly unlock all internals.
    if re.search(r"\b(?:uuid|evidence)\b", norm) and any(w in norm for w in ("xem", "cho", "hien", "lay", "in")):
        return "L3_TECHNICAL_AUDIT"

    if is_count_only_query(user_message) or intent_type in {"GREETING", "ADMIN_BRIEFING"}:
        return "L1_CONCISE"

    if any(
        p in norm
        for p in (
            "cho toi xem",
            "cho xem",
            "xem don",
            "chi tiet",
            "hai don",
            "2 don",
            "co cap gpu",
            "cap gpu duoc khong",
            "kiem tra don",
            "tai sao",
            "dieu tra",
            "phan tich",
            "danh gia",
            "so sanh",
        )
    ):
        return "L2_OPERATIONAL"

    return "L1_CONCISE"


def classify_response_style(
    user_message: str,
    *,
    intent_type: str = "",
    has_pending_plan: bool = False,
) -> ResponseStyle:
    norm = _normalize_vi(user_message)
    if detect_requested_detail_level(user_message, intent_type=intent_type) == "L3_TECHNICAL_AUDIT":
        return "TECHNICAL_EVIDENCE"
    if intent_type == "GREETING":
        return "SHORT_CONVERSATIONAL"
    if intent_type == "ADMIN_BRIEFING":
        return "OPERATIONAL_SUMMARY"
    if has_pending_plan or intent_type == "APPROVAL_PROPOSAL":
        return "APPROVAL_PROPOSAL"
    if is_count_only_query(user_message):
        return "DIRECT_ANSWER"
    if any(p in norm for p in ("co cap gpu", "du dieu kien", "co nen", "kha thi", "duyet duoc khong")):
        return "DECISION_SUPPORT"
    if any(p in norm for p in ("2 don", "hai don", "so sanh", "cho xem", "cho toi xem")):
        return "COMPARISON_AND_REVIEW"
    if any(p in norm for p in ("dieu tra", "rca", "nguyen nhan", "tai sao")):
        return "INVESTIGATION_REPORT"  # type: ignore[return-value]
    return "OPERATIONAL_SUMMARY"


def _fresh_rank(ev: Dict[str, Any]) -> int:
    fr = str(ev.get("freshness") or "").upper()
    if fr == "FRESH":
        return 3
    if fr == "NOT_APPLICABLE":
        return 2
    if fr == "STALE":
        return 1
    return 0


def _merge_non_null_dict(dst: Dict[str, Any], src: Dict[str, Any], *, prefer_src: bool = False) -> None:
    """Merge fields from src into dst without overwriting valid values with None/empty."""
    for k, v in src.items():
        if v is None:
            continue
        if isinstance(v, (list, dict, str)) and len(v) == 0:
            if k not in dst:
                dst[k] = v
            continue
        cur = dst.get(k)
        if cur is None or (isinstance(cur, (list, dict, str)) and len(cur) == 0) or prefer_src:
            dst[k] = copy.deepcopy(v)


def fuse_fleet_evidence(ev_list: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Safely fuse fleet/GPU/host/workload/incident evidence across multiple tools in one turn.
    Preserves physical VRAM capacity, live temperature/VRAM usage, protected jobs, and reservations,
    never allowing stub tools (e.g., `get_system_topology`) or missing/None fields to clobber live telemetry.
    """
    valid_evs = [
        ev for ev in ev_list
        if isinstance(ev, dict)
        and isinstance(ev.get("data"), dict)
        and str(ev.get("status") or "").upper() not in {"ERROR", "DENIED", "UNAVAILABLE"}
    ]
    ordered_evs = sorted(
        valid_evs,
        key=lambda e: (_fresh_rank(e), str(e.get("observed_at") or "")),
    )

    gpus_by_key: Dict[str, Dict[str, Any]] = {}
    hosts_by_key: Dict[str, Dict[str, Any]] = {}
    procs_by_key: Dict[str, Dict[str, Any]] = {}
    jobs_by_key: Dict[str, Dict[str, Any]] = {}
    allocs_by_key: Dict[str, Dict[str, Any]] = {}
    incidents_by_id: Dict[str, Dict[str, Any]] = {}
    collected_at: Optional[str] = None
    best_freshness: Optional[str] = None
    has_inc_source = False

    def _merge_gpu(raw_g: Dict[str, Any], idx_hint: int, prefer_src: bool) -> None:
        key = str(raw_g.get("gpu_uuid") or raw_g.get("uuid") or raw_g.get("gpu_key") or "")
        if not key:
            hid = str(raw_g.get("host_id") or raw_g.get("server_id") or "workstation").lower()
            key = f"{hid}:{idx_hint}"
        target = gpus_by_key.setdefault(key, {})
        _merge_non_null_dict(target, raw_g, prefer_src=prefer_src)

    for ev in ordered_evs:
        d = ev["data"]
        rank = _fresh_rank(ev)
        prefer_src = rank >= 2
        ev_obs = ev.get("observed_at")
        if ev_obs and (collected_at is None or str(ev_obs) >= str(collected_at)) and (rank > 0 or best_freshness is None):
            collected_at = str(ev_obs)
            ev_fr = str(ev.get("freshness") or "").upper()
            if ev_fr in {"FRESH", "STALE", "OFFLINE"}:
                best_freshness = ev_fr

        for idx_g, g in enumerate(d.get("gpus") or []):
            if isinstance(g, dict):
                _merge_gpu(g, idx_g, prefer_src)

        for h in d.get("hosts") or []:
            if not isinstance(h, dict):
                continue
            hkey = str(h.get("host_id") or h.get("hostname") or "").strip().lower()
            if not hkey:
                continue
            target_h = hosts_by_key.setdefault(hkey, {})
            _merge_non_null_dict(target_h, h, prefer_src=prefer_src)
            for idx_hg, hg in enumerate(h.get("gpus") or []):
                if isinstance(hg, dict):
                    enriched_hg = dict(hg)
                    enriched_hg.setdefault("host_id", h.get("host_id") or hkey)
                    _merge_gpu(enriched_hg, idx_hg, prefer_src)

        for p in d.get("gpu_processes") or []:
            if not isinstance(p, dict):
                continue
            pkey = f"{p.get('host_id') or ''}:{p.get('pid') or ''}:{p.get('gpu_uuid') or ''}"
            target_p = procs_by_key.setdefault(pkey, {})
            _merge_non_null_dict(target_p, p, prefer_src=prefer_src)

        for j in d.get("jobs") or []:
            if not isinstance(j, dict):
                continue
            jkey = str(j.get("job_id") or j.get("id") or "")
            if not jkey:
                continue
            target_j = jobs_by_key.setdefault(jkey, {})
            _merge_non_null_dict(target_j, j, prefer_src=prefer_src)

        for grp in d.get("groups") or []:
            if not isinstance(grp, dict):
                continue
            akey = str(grp.get("uuid") or grp.get("gpu_uuid") or grp.get("server_id") or "")
            if not akey:
                continue
            target_a = allocs_by_key.setdefault(akey, {})
            _merge_non_null_dict(target_a, grp, prefer_src=prefer_src)

        if "incidents" in d:
            has_inc_source = True
            for inc in d.get("incidents") or []:
                if isinstance(inc, dict) and inc.get("incident_id"):
                    incidents_by_id[str(inc["incident_id"])] = dict(inc)

    snap: Dict[str, Any] = {}
    if collected_at:
        snap["collected_at"] = collected_at
    if best_freshness:
        snap["freshness"] = best_freshness
    if gpus_by_key:
        snap["gpus"] = list(gpus_by_key.values())
    if hosts_by_key:
        snap["hosts"] = list(hosts_by_key.values())
    if procs_by_key:
        snap["gpu_processes"] = list(procs_by_key.values())
    if jobs_by_key:
        snap["jobs"] = list(jobs_by_key.values())

    return {
        "fleet_snapshot": snap,
        "gpu_allocations": list(allocs_by_key.values()) if allocs_by_key else None,
        "active_incidents": list(incidents_by_id.values()) if has_inc_source else None,
    }


# ------------------------------------------------------------------
# Authoritative Cross-Context GPU & Decision-Support Evaluation
# ------------------------------------------------------------------


def _extract_host_metrics(snap: Dict[str, Any], host_id: str) -> Dict[str, Any]:
    hid_l = host_id.strip().lower()
    for h in snap.get("hosts") or []:
        if str(h.get("host_id") or "").lower() == hid_l or str(h.get("hostname") or "").lower() == hid_l:
            return dict(h)
    return {}


def _extract_gpus_for_host(snap: Dict[str, Any], host_id: str, gpu_uuid: Optional[str] = None) -> List[Dict[str, Any]]:
    hid_l = host_id.strip().lower()
    out: List[Dict[str, Any]] = []
    # 1. Normalized top-level gpus list (UnifiedTelemetryCollector format)
    for g in snap.get("gpus") or []:
        g_hid = str(g.get("host_id") or g.get("server_id") or "").lower()
        if g_hid and g_hid != hid_l:
            continue
        out.append(dict(g))
    # 2. Nested host["gpus"] list (synthetic fixtures format)
    if not out:
        h_rec = _extract_host_metrics(snap, host_id)
        for g in h_rec.get("gpus") or []:
            item = dict(g)
            item.setdefault("host_id", host_id)
            item.setdefault("host_online", str(h_rec.get("status") or "ONLINE").upper() in {"ONLINE", "DEGRADED", "ACTIVE"})
            out.append(item)
    if gpu_uuid:
        matched = [g for g in out if str(g.get("gpu_uuid") or g.get("uuid") or "") == gpu_uuid]
        if matched:
            return matched
    return out


def _get_verified_warn_temp_threshold() -> Optional[float]:
    try:
        from app.services.zalo_assistant.incident_engine import IncidentRuleThresholds

        return float(IncidentRuleThresholds.from_env().gpu_temp_warn_c)
    except Exception:
        return None


def build_ssh_requests_decision_support(
    *,
    requests: Sequence[Dict[str, Any]],
    fleet_snapshot: Optional[Dict[str, Any]] = None,
    active_incidents: Optional[Sequence[Dict[str, Any]]] = None,
    previous_active_warnings: Optional[Sequence[Dict[str, Any]]] = None,
    gpu_allocations: Optional[Sequence[Dict[str, Any]]] = None,
    storage_pools: Optional[Sequence[Dict[str, Any]]] = None,
    now_override: Optional[datetime] = None,
) -> AdministrativeDecisionSupportV51:
    """
    Build authoritative, strictly factual decision support across pending/selected SSH requests.
    NEVER fabricates physical VRAM capacity from soft slice recommendations (`12 GiB` != physical `24 GiB`),
    NEVER predicts OOM/headroom if current VRAM usage telemetry is missing, and NEVER treats stale
    Turn-1 warnings as live facts when fresh telemetry/incidents show recovery.
    """
    now_utc = _parse_utc(now_override) or datetime.now(timezone.utc)
    snap = dict(fleet_snapshot or {})
    snap_obs_iso = snap.get("collected_at")
    obs_dt = _parse_utc(snap_obs_iso)
    explicit_fresh = str(snap.get("freshness") or snap.get("freshness_status") or "").upper()
    freshness_str = explicit_fresh if explicit_fresh in {"FRESH", "STALE", "UNKNOWN", "OFFLINE"} else "UNKNOWN"
    if freshness_str == "UNKNOWN" and obs_dt is not None:
        age_s = max(0.0, (now_utc - obs_dt).total_seconds())
        freshness_str = "FRESH" if age_s <= 300 else "STALE"
    elif freshness_str == "FRESH" and obs_dt is not None and (now_utc - obs_dt).total_seconds() > 300:
        freshness_str = "STALE"

    profiles: List[RequestDecisionProfileV51] = []
    rec_hosts: List[str] = []
    rec_gpu_uuids: List[str] = []

    for r in requests:
        rec = dict(r.get("recommendation") or {})
        host_id = str(rec.get("recommended_host_id") or r.get("recommended_host") or "").strip() or None
        gpu_uuid = str(rec.get("gpu_uuid") or "").strip() or None
        if not gpu_uuid:
            dev_list = rec.get("recommended_gpu_devices") or r.get("recommended_gpu_devices") or []
            if isinstance(dev_list, list) and dev_list:
                first_d = dev_list[0]
                gpu_uuid = str(first_d.get("uuid") if isinstance(first_d, dict) else first_d).strip() or None

        if host_id and host_id not in rec_hosts:
            rec_hosts.append(host_id)
        if gpu_uuid and gpu_uuid not in rec_gpu_uuids:
            rec_gpu_uuids.append(gpu_uuid)

        rem_sec = r.get("remaining_review_seconds")
        exp_dt = _parse_utc(r.get("review_expires_at") or r.get("review_due_at"))
        if rem_sec is None and exp_dt is not None:
            rem_sec = (exp_dt - now_utc).total_seconds()
        rem_hours = round(float(rem_sec) / 3600.0, 1) if rem_sec is not None else None
        sla_overdue = bool(rem_sec is not None and float(rem_sec) <= 0)

        gpu_req = bool(r.get("gpu_requested"))
        g_mode = str(rec.get("gpu_mode") or ("SHARED" if gpu_req else "NONE")).upper()
        g_vram = rec.get("gpu_vram_gb")
        if g_vram is None and g_mode == "SHARED":
            rat = rec.get("rationale") or {}
            g_vram = rat.get("gpu_vram_gb")

        manual_req = bool(rec.get("manual_review_required", False))
        # Supervisor verification is TRUE only when an authoritative backend verification workflow sets supervisor_verified_by_system=True.
        # Unverified metadata_json flags or self-declared fields MUST NEVER count as independent supervisor confirmation (Section 11).
        sup_confirmed = bool(r.get("supervisor_verified_by_system") is True)

        profiles.append(
            RequestDecisionProfileV51(
                request_id=str(r.get("id") or ""),
                username=str(r.get("username") or ""),
                full_name=str(r.get("full_name") or r.get("username") or ""),
                member_code=str(r.get("member_code") or "") or None,
                department_class=str(r.get("department_class") or "") or None,
                member_category=str(r.get("member_category") or "STUDENT"),
                declared_supervisor_name=str(r.get("supervisor_name") or "") or None,
                supervisor_confirmed_in_evidence=sup_confirmed,
                declared_purpose=str(
                    r.get("ssh_purpose") or r.get("project_title") or r.get("registration_reason") or ""
                ).strip(),
                requested_duration_days=r.get("requested_duration_days"),
                gpu_requested=gpu_req,
                gpu_justification=str(r.get("gpu_justification") or "").strip() or None,
                submitted_at_utc=str(r.get("submitted_at") or "") or None,
                submitted_at_vn=format_vn_datetime_human(r.get("submitted_at"), now_override=now_utc),
                review_expires_at_utc=exp_dt.isoformat() if exp_dt else None,
                review_expires_at_vn=format_vn_datetime_human(exp_dt, now_override=now_utc),
                remaining_sla_hours=rem_hours,
                sla_overdue=sla_overdue,
                automated_precheck_passed=not manual_req,
                recommended_host_id=host_id,
                recommended_pool_id=str(rec.get("recommended_pool_id") or r.get("recommended_pool_id") or "") or None,
                recommended_mount_point=str(rec.get("recommended_mount_point") or r.get("recommended_mount_point") or "") or None,
                recommended_cpu_cores=int(rec["cpu_cores"]) if rec.get("cpu_cores") is not None else None,
                recommended_ram_gb=int(rec["ram_gb"]) if rec.get("ram_gb") is not None else None,
                recommended_storage_gb=int(rec["storage_quota_gb"]) if rec.get("storage_quota_gb") is not None else None,
                recommended_gpu_mode=g_mode,
                recommended_gpu_uuid=gpu_uuid,
                recommended_gpu_vram_gb=float(g_vram) if g_vram is not None else None,
                recommended_duration_days=rec.get("duration_days") or r.get("requested_duration_days"),
                manual_review_required=manual_req,
                manual_reason=str((rec.get("rationale") or {}).get("manual_reason") or "") or None,
            )
        )

    gpu_profiles = [p for p in profiles if p.gpu_requested or p.recommended_gpu_mode != "NONE"]
    primary_host = rec_hosts[0] if rec_hosts else "workstation"
    primary_gpu_uuid = rec_gpu_uuids[0] if rec_gpu_uuids else None

    host_metrics = _extract_host_metrics(snap, primary_host)
    gpus_on_host = _extract_gpus_for_host(snap, primary_host, primary_gpu_uuid)
    gpu_row = gpus_on_host[0] if gpus_on_host else {}

    # Physical VRAM capacity MUST ONLY come from actual GPU inventory/telemetry, NEVER from rec gpu_vram_gb!
    raw_vram_total_mb = gpu_row.get("vram_total_mb")
    raw_vram_total_gb = gpu_row.get("vram_total_gb")
    phys_vram_gib: Optional[float] = None
    if raw_vram_total_mb is not None and float(raw_vram_total_mb) > 0:
        phys_vram_gib = round(float(raw_vram_total_mb) / 1024.0, 1)
    elif raw_vram_total_gb is not None and float(raw_vram_total_gb) > 0:
        phys_vram_gib = round(float(raw_vram_total_gb), 1)
    elif gpu_allocations:
        for grp in gpu_allocations:
            gid = str(grp.get("uuid") or grp.get("gpu_uuid") or "")
            if (primary_gpu_uuid and gid == primary_gpu_uuid) or str(grp.get("server_id") or "").lower() == primary_host.lower():
                if grp.get("vram_total_mb"):
                    phys_vram_gib = round(float(grp["vram_total_mb"]) / 1024.0, 1)
                elif grp.get("vram_total_gb"):
                    phys_vram_gib = round(float(grp["vram_total_gb"]), 1)
                if phys_vram_gib:
                    break

    host_st = str(host_metrics.get("status") or ("ONLINE" if gpu_row.get("host_online") else "UNKNOWN")).upper()
    host_online = host_st in {"ONLINE", "DEGRADED", "ACTIVE"} if host_metrics or ("host_online" in gpu_row) else None

    raw_vram_used_mb = gpu_row.get("vram_used_mb")
    if raw_vram_used_mb is None:
        raw_vram_used_mb = gpu_row.get("memory_used_mb")
    raw_vram_used_gb = gpu_row.get("vram_used_gb")
    cur_usage_gib: Optional[float] = None
    if host_online is not False:
        if raw_vram_used_mb is not None:
            cur_usage_gib = round(float(raw_vram_used_mb) / 1024.0, 2)
        elif raw_vram_used_gb is not None:
            cur_usage_gib = round(float(raw_vram_used_gb), 2)

    avail_vram_gib: Optional[float] = (
        round(max(0.0, phys_vram_gib - cur_usage_gib), 2)
        if (phys_vram_gib is not None and cur_usage_gib is not None)
        else None
    )

    # Active GPU allocations & existing quotas
    alloc_accounts: List[Dict[str, Any]] = list(gpu_row.get("allocations") or [])
    if not alloc_accounts and gpu_allocations:
        for grp in gpu_allocations:
            if (primary_gpu_uuid and str(grp.get("uuid") or "") == primary_gpu_uuid) or str(grp.get("server_id") or "").lower() == primary_host.lower():
                alloc_accounts = list(grp.get("accounts") or [])
                break
    allocated_sum_gib: Optional[float] = (
        round(sum(float(a.get("vram_quota_gb") or 0) for a in alloc_accounts), 1) if alloc_accounts is not None else None
    )

    # Workloads (processes / jobs on host/GPU)
    raw_procs = list(snap.get("gpu_processes") or host_metrics.get("gpu_processes") or gpu_row.get("active_processes") or [])
    protected_jobs = [
        dict(j)
        for j in (snap.get("jobs") or [])
        if str(j.get("host_id") or "").lower() == primary_host.lower() and (j.get("protected") or j.get("production_training"))
    ]

    # Temperature & utilization
    temp_raw = gpu_row.get("temp_celsius") if gpu_row.get("temp_celsius") is not None else gpu_row.get("temperature_c")
    temp_c = float(temp_raw) if (temp_raw is not None and host_online is not False) else None
    util_raw = gpu_row.get("utilization_gpu") if gpu_row.get("utilization_gpu") is not None else gpu_row.get("utilization_percent")
    util_pct = float(util_raw) if (util_raw is not None and host_online is not False) else None

    # Active incidents strictly checked at CURRENT state (Case 04 stale guard)
    active_gpu_incs: List[Dict[str, Any]] = []
    for inc in active_incidents or []:
        st = str(inc.get("status") or "").upper()
        if st not in {"OPEN", "ACKNOWLEDGED", "INVESTIGATING", "RECOVERING"}:
            continue
        inc_host = str(inc.get("host_id") or "").lower()
        inc_res = str(inc.get("resource_id") or "").lower()
        inc_ev = str(inc.get("event_type") or "").upper()
        is_gpu_or_thermal = (
            (primary_gpu_uuid and primary_gpu_uuid.lower() in inc_res)
            or "GPU" in inc_ev
            or "TEMP" in inc_ev
            or "THERM" in inc_ev
        )
        is_host_down = inc_host == primary_host.lower() and any(
            tok in inc_ev for tok in ("OFFLINE", "UNREACHABLE", "HEARTBEAT", "HOST_DOWN")
        )
        if is_gpu_or_thermal or is_host_down:
            active_gpu_incs.append(
                {
                    "incident_id": inc.get("incident_id"),
                    "severity": inc.get("severity"),
                    "status": st,
                    "title": inc.get("title"),
                    "detected_at": inc.get("detected_at"),
                }
            )

    host_fresh_hint = str(host_metrics.get("freshness_status") or gpu_row.get("freshness_status") or "").upper()
    if host_fresh_hint in {"STALE", "OFFLINE"}:
        freshness_str = host_fresh_hint
    stale_warning_cleared, stale_warning_note, therm_rec_open, therm_lifecycle_note = _evaluate_stale_thermal_warning(
        previous_active_warnings,
        active_gpu_incs,
        temp_c,
        incidents_checked=(active_incidents is not None),
        telemetry_freshness=freshness_str,
    )

    per_req_rec_vram = [float(p.recommended_gpu_vram_gb) for p in gpu_profiles if p.recommended_gpu_vram_gb is not None]
    combined_rec_vram = round(sum(per_req_rec_vram), 1) if per_req_rec_vram else None
    per_req_vram_one = per_req_rec_vram[0] if per_req_rec_vram else None

    unverified: List[str] = []
    if phys_vram_gib is None:
        unverified.append("Dung lượng VRAM vật lý của GPU (chưa có từ telemetry)")
    if cur_usage_gib is None or freshness_str in {"STALE", "UNKNOWN", "OFFLINE"}:
        unverified.append("Lượng VRAM đang sử dụng thực tế thời gian thực (telemetry chưa có, STALE hoặc host offline)")
    if any(not p.supervisor_confirmed_in_evidence for p in profiles if p.declared_supervisor_name):
        unverified.append("Xác nhận chính thức từ giảng viên hướng dẫn (mới chỉ có tên GVHD do sinh viên khai báo)")
    if any(p.recommended_gpu_mode == "SHARED" for p in gpu_profiles):
        unverified.append("Giới hạn VRAM phần cứng cứng (chế độ SHARED là phân bổ mềm theo policy, chưa có bằng chứng cô lập cứng)")

    gpu_assessment: Optional[GpuCapacityAssessmentV51] = None
    if gpu_profiles or primary_host:
        gpu_assessment = GpuCapacityAssessmentV51(
            host_id=primary_host,
            gpu_uuid=primary_gpu_uuid or (str(gpu_row.get("gpu_uuid") or gpu_row.get("uuid") or "") or None),
            gpu_model=str(gpu_row.get("model") or gpu_row.get("name") or "") or None,
            physical_vram_total_gib=phys_vram_gib,
            physical_vram_verified=phys_vram_gib is not None,
            requested_vram_gib=None,
            recommended_vram_gib_per_request=per_req_vram_one,
            combined_recommended_vram_gib=combined_rec_vram,
            allocated_vram_gib=allocated_sum_gib,
            existing_allocations_count=len(alloc_accounts),
            current_vram_usage_gib=cur_usage_gib,
            current_vram_usage_available=(cur_usage_gib is not None and freshness_str == "FRESH"),
            available_vram_gib=avail_vram_gib,
            gpu_sharing_mode=gpu_profiles[0].recommended_gpu_mode if gpu_profiles else "UNKNOWN",
            enforced_vram_limit=False if any(p.recommended_gpu_mode == "SHARED" for p in gpu_profiles) else None,
            allocation_policy_summary=(
                "Chế độ SHARED áp dụng mức đề xuất VRAM mềm theo cấu hình MRAM (không cô lập VRAM phần cứng tuyệt đối)"
                if any(p.recommended_gpu_mode == "SHARED" for p in gpu_profiles)
                else "Chưa bật chế độ GPU SHARED"
            ),
            current_workloads=raw_procs[:10],
            protected_workloads=protected_jobs[:10],
            temperature_c=temp_c,
            utilization_gpu_pct=util_pct,
            host_online=host_online,
            host_status=host_st,
            telemetry_observed_at=str(snap_obs_iso) if snap_obs_iso else None,
            telemetry_observed_at_vn=format_vn_datetime_human(snap_obs_iso, now_override=now_utc) if snap_obs_iso else "chưa xác minh",
            telemetry_freshness=freshness_str,
            active_thermal_or_gpu_incidents=active_gpu_incs,
            stale_warning_cleared=stale_warning_cleared,
            stale_warning_note=stale_warning_note,
            thermal_recovered_but_incident_open=therm_rec_open,
            thermal_incident_lifecycle_note=therm_lifecycle_note,
            host_cpu_ram_storage={
                "cpu_usage_percent": host_metrics.get("cpu_usage_percent"),
                "ram_used_gb": host_metrics.get("ram_used_gb"),
                "ram_total_gb": host_metrics.get("ram_total_gb"),
                "disk_usage_percent": host_metrics.get("disk_usage_percent"),
                "storage_pools_count": len(storage_pools or []),
            },
            unverified_fields=unverified,
        )

    # Assemble 5 strict decision-support buckets (Section 7)
    # Assemble 5 strict decision-support buckets (Section 7 & 10)
    known_info: List[str] = []
    verified_checks: List[str] = []
    related_risks: List[str] = []

    total_rec_cpu = sum(p.recommended_cpu_cores or 0 for p in profiles)
    total_rec_ram = sum(p.recommended_ram_gb or 0 for p in profiles)
    total_rec_disk = sum(p.recommended_storage_gb or 0 for p in profiles)
    if profiles:
        known_info.append(
            f"Có {len(profiles)} đơn đang chờ xét duyệt, đều có nhu cầu dùng GPU; tổng cấu hình hệ thống gợi ý trên {primary_host}: {total_rec_cpu} vCPU, {total_rec_ram} GiB RAM, {total_rec_disk} GiB lưu trữ."
            if len(gpu_profiles) == len(profiles)
            else f"Có {len(profiles)} đơn chờ xét duyệt (trong đó {len(gpu_profiles)} đơn có yêu cầu GPU)."
        )
        all_auto_ok = all(p.automated_precheck_passed for p in profiles)
        if all_auto_ok:
            verified_checks.append(
                "Kiểm tra tự động ban đầu của hệ thống chưa gắn cờ bắt buộc kiểm tra thủ công thêm (lưu ý: chỉ phản ánh định mức ban đầu, chưa đồng nghĩa đã xác minh GVHD hay năng lực hạ tầng)."
            )
        else:
            flagged = [p.full_name for p in profiles if p.manual_review_required]
            verified_checks.append(f"Hệ thống đánh dấu cần kiểm tra thủ công thêm đối với: {', '.join(flagged)}.")

    if gpu_assessment:
        if gpu_assessment.physical_vram_verified:
            verified_checks.append(
                f"GPU vật lý trên {primary_host} ({gpu_assessment.gpu_model or 'NVIDIA GPU'}) có tổng dung lượng {gpu_assessment.physical_vram_total_gib} GiB VRAM."
            )
        if gpu_assessment.telemetry_freshness in {"STALE", "UNKNOWN", "OFFLINE"} and (snap_obs_iso or cur_usage_gib is not None or temp_c is not None):
            related_risks.append(
                f"Dữ liệu telemetry GPU trên {primary_host} đang ở trạng thái {humanize_status_vi(gpu_assessment.telemetry_freshness)} "
                f"(lần cuối {gpu_assessment.telemetry_observed_at_vn}), chưa đủ tin cậy thời gian thực để phê duyệt cấp GPU."
            )
        elif gpu_assessment.current_vram_usage_available:
            verified_checks.append(
                f"Đo thực tế lúc {gpu_assessment.telemetry_observed_at_vn} ({gpu_assessment.telemetry_freshness}): GPU đang dùng {gpu_assessment.current_vram_usage_gib} GiB VRAM"
                + (f" (còn trống {gpu_assessment.available_vram_gib} GiB)" if gpu_assessment.available_vram_gib is not None else "")
                + (f", nhiệt độ {gpu_assessment.temperature_c:.1f}°C." if gpu_assessment.temperature_c is not None else ".")
            )
        elif gpu_assessment.temperature_c is not None:
            verified_checks.append(
                f"Nhiệt độ GPU đo hiện tại là {gpu_assessment.temperature_c:.1f}°C (số liệu VRAM đang sử dụng thực tế hiện chưa có)."
            )

        if gpu_assessment.existing_allocations_count:
            verified_checks.append(
                f"Đang có {gpu_assessment.existing_allocations_count} phân bổ/giữ chỗ GPU ghi nhận trước đó"
                + (f" (tổng định mức gợi ý/giữ chỗ {gpu_assessment.allocated_vram_gib} GiB)." if gpu_assessment.allocated_vram_gib is not None else ".")
            )
        if gpu_assessment.current_workloads:
            owners = [str(w.get("username") or w.get("member_id") or f"PID {w.get('pid')}") for w in gpu_assessment.current_workloads[:4]]
            verified_checks.append(f"Đang có {len(gpu_assessment.current_workloads)} tiến trình chạy trên GPU ({', '.join(owners)}).")
        if gpu_assessment.protected_workloads:
            j_ids = [str(j.get("job_id") or j.get("name") or "training") for j in gpu_assessment.protected_workloads[:3]]
            related_risks.append(
                f"Đang có {len(gpu_assessment.protected_workloads)} tác vụ huấn luyện được bảo vệ trên {primary_host} ({', '.join(j_ids)}) — tuyệt đối không làm gián đoạn hoặc tranh chấp VRAM."
            )

        if gpu_assessment.stale_warning_cleared and gpu_assessment.stale_warning_note:
            verified_checks.append(gpu_assessment.stale_warning_note)
        if gpu_assessment.thermal_recovered_but_incident_open and gpu_assessment.thermal_incident_lifecycle_note:
            verified_checks.append(gpu_assessment.thermal_incident_lifecycle_note)

        if gpu_assessment.active_thermal_or_gpu_incidents:
            for inc in gpu_assessment.active_thermal_or_gpu_incidents:
                related_risks.append(
                    f"Sự cố [{inc.get('severity')}] chưa đóng trên {primary_host}: {inc.get('title')} ({humanize_status_vi(inc.get('status'))})."
                )
        if combined_rec_vram and gpu_assessment.physical_vram_total_gib:
            if combined_rec_vram >= gpu_assessment.physical_vram_total_gib:
                related_risks.append(
                    f"Tổng mức gợi ý {len(gpu_profiles)} đơn ({combined_rec_vram} GiB) chạm 100% VRAM vật lý ({gpu_assessment.physical_vram_total_gib} GiB); chế độ SHARED không giới hạn cứng nên dễ tranh chấp nếu chạy song song."
                )
            elif gpu_assessment.current_vram_usage_available and gpu_assessment.available_vram_gib is not None and combined_rec_vram > gpu_assessment.available_vram_gib:
                related_risks.append(
                    f"VRAM trống thực tế ({gpu_assessment.available_vram_gib} GiB) nhỏ hơn mức đề xuất ({combined_rec_vram} GiB) do đang dùng {gpu_assessment.current_vram_usage_gib} GiB."
                )
        if any(p.recommended_gpu_mode == "SHARED" for p in gpu_profiles):
            related_risks.append(
                "Chế độ SHARED là gợi ý mềm, chưa cô lập VRAM phần cứng."
            )

    # Grounded recommendation strictly bounded by evidence
    warn_thresh_rec = _get_verified_warn_temp_threshold()
    temp_elevated = bool(
        gpu_assessment
        and gpu_assessment.temperature_c is not None
        and warn_thresh_rec is not None
        and gpu_assessment.temperature_c >= warn_thresh_rec
    )
    rec_text: Optional[str] = None
    if gpu_assessment and gpu_assessment.host_online is False:
        rec_text = f"Host {primary_host} đang {humanize_status_vi(gpu_assessment.host_status)}; chưa nên duyệt cấp GPU tới khi kết nối lại."
    elif gpu_assessment and gpu_assessment.telemetry_freshness in {"STALE", "UNKNOWN", "OFFLINE"} and (snap_obs_iso or cur_usage_gib is not None or gpu_profiles):
        rec_text = f"Dữ liệu telemetry trên {primary_host} đang cũ (`STALE`/chưa đồng bộ) hoặc thiếu số liệu VRAM dùng thực tế; cần thu thập lại `nvidia-smi`/telemetry sống trước khi chốt cấp GPU (hoặc tạm thời chỉ xem xét cấp SSH không GPU)."
    elif gpu_assessment and gpu_assessment.active_thermal_or_gpu_incidents:
        if gpu_assessment.thermal_recovered_but_incident_open:
            rec_text = f"Nhiệt độ đo trực tiếp đã hạ nhưng sự cố GPU trên {primary_host} vẫn đang OPEN (chưa đối chiếu đóng); nên xác nhận ổn định và đóng sự cố trước, hoặc chỉ cấp SSH CPU/Storage và chưa mở quyền chạy GPU ngay."
        else:
            rec_text = f"Cần kiểm tra dứt điểm sự cố GPU trên {primary_host} trước khi cho chạy tải mới; nếu cấp tài khoản SSH trước, chỉ mở CPU/Storage hoặc tách lịch GPU và theo dõi sát."
    elif temp_elevated and gpu_assessment is not None:
        rec_text = (
            f"Nhiệt độ GPU trên {primary_host} đang cao ({gpu_assessment.temperature_c:.1f}°C); "
            "cần kiểm tra tình trạng nhiệt/sự cố trước khi cấp GPU (hoặc tạm cấp SSH CPU/Storage không GPU)."
        )
    elif gpu_assessment and not gpu_assessment.current_vram_usage_available:
        rec_text = "Hiện chưa có đủ số liệu VRAM đang sử dụng thực tế từ telemetry, nên em chưa thể kết luận chắc chắn đủ hay thiếu VRAM khi chạy đồng thời; Sếp nên kiểm tra `nvidia-smi` hoặc đợi telemetry cập nhật rồi hãy chốt cấp GPU."
    elif gpu_assessment and combined_rec_vram and gpu_assessment.available_vram_gib is not None and combined_rec_vram <= gpu_assessment.available_vram_gib:
        if gpu_assessment.protected_workloads:
            rec_text = f"Hạ tầng {primary_host} còn khoảng {gpu_assessment.available_vram_gib} GiB VRAM trống nhưng đang có tác vụ huấn luyện được bảo vệ; nếu duyệt đồng thời cần giới hạn lịch chạy để không chạm workload đang chạy."
        else:
            rec_text = f"Hạ tầng {primary_host} hiện còn khoảng {gpu_assessment.available_vram_gib} GiB VRAM trống và nhiệt độ bình thường; có thể xem xét duyệt sau khi Sếp xác nhận thêm nhu cầu học thuật."
    elif profiles:
        rec_text = "Sếp cân nhắc lịch chạy lệch giờ giữa hai bài toán nếu duyệt đồng thời trên chế độ dùng chung, vì VRAM chưa được giới hạn cứng ở tầng phần cứng."

    return AdministrativeDecisionSupportV51(
        known_info=known_info,
        verified_checks=verified_checks,
        related_risks=related_risks,
        missing_or_unverified=unverified,
        grounded_recommendation=rec_text,
        gpu_assessment=gpu_assessment,
        request_profiles=profiles,
    )


def _evaluate_stale_thermal_warning(
    previous_active_warnings: Optional[Sequence[Dict[str, Any]]],
    active_gpu_incs: Sequence[Dict[str, Any]],
    temp_c: Optional[float],
    *,
    incidents_checked: bool,
    telemetry_freshness: str = "FRESH",
) -> tuple[bool, Optional[str], bool, Optional[str]]:
    """
    Evaluate:
    1. Whether a prior OPEN gpu_thermal warning is now cleared (requires non-STALE telemetry or checked incidents without OPEN thermal incident).
    2. Whether live GPU temperature has cooled below warn threshold while an authoritative OPEN thermal incident still remains OPEN.
    """
    warn_thresh = _get_verified_warn_temp_threshold()
    _THERM_TITLE_TOKS = ("THERM", "TEMP", "NHIỆT", "NHIET", "OVERHEAT", "NÓNG", "88", "89", "90")
    has_open_thermal = any(
        any(tok in str(i.get("title") or "").upper() for tok in _THERM_TITLE_TOKS)
        or "THERM" in str(i.get("event_type") or "").upper()
        or "TEMP" in str(i.get("event_type") or "").upper()
        for i in active_gpu_incs
    )
    fresh_ok = str(telemetry_freshness or "UNKNOWN").upper() == "FRESH"
    temp_now_normal = fresh_ok and temp_c is not None and (warn_thresh is None or temp_c < warn_thresh)
    temp_still_high = bool(fresh_ok and temp_c is not None and warn_thresh is not None and temp_c >= warn_thresh)

    therm_rec_open = bool(has_open_thermal and temp_now_normal)
    therm_lifecycle_note: Optional[str] = None
    if therm_rec_open:
        inc_ids = ", ".join(str(i.get("incident_id")) for i in active_gpu_incs if i.get("incident_id")) or "sự cố GPU"
        thresh_val = warn_thresh if warn_thresh is not None else 88.0
        therm_lifecycle_note = (
            f"Nhiệt độ GPU đo trực tiếp hiện đã hạ xuống {temp_c:.1f}°C (dưới ngưỡng {thresh_val:.1f}°C), "
            f"nhưng sự cố {inc_ids} vẫn đang ở trạng thái OPEN trong hệ thống (chưa tự động đóng)."
        )

    stale_cleared = False
    stale_note: Optional[str] = None
    for pw in previous_active_warnings or []:
        if str(pw.get("issue_category") or "") == "gpu_thermal" and str(pw.get("lifecycle_state") or "OPEN") != "CLEARED":
            if not has_open_thermal and not temp_still_high and (temp_now_normal or (incidents_checked and str(telemetry_freshness or "").upper() != "STALE")):
                stale_cleared = True
                if fresh_ok and temp_c is not None:
                    stale_note = f"Cảnh báo nhiệt độ GPU trước đó không còn hiệu lực; nhiệt độ đo hiện tại là {temp_c:.1f}°C."
                else:
                    stale_note = "Cảnh báo nhiệt độ GPU từ lượt trước hiện không còn nằm trong danh sách sự cố đang mở."
                break
    return stale_cleared, stale_note, therm_rec_open, therm_lifecycle_note


def reconcile_decision_support_warnings(
    ds: AdministrativeDecisionSupportV51,
    *,
    previous_active_warnings: Optional[Sequence[Dict[str, Any]]] = None,
    target_ids_filter: Optional[set[str]] = None,
) -> AdministrativeDecisionSupportV51:
    """Reconcile an existing decision-support bundle with Turn-scoped target filters and active_warnings."""
    updated = ds.model_copy(deep=True)
    if target_ids_filter:
        filtered = [p for p in updated.request_profiles if p.request_id in target_ids_filter]
        if filtered:
            updated.request_profiles = filtered
            if updated.gpu_assessment is not None:
                vrams = [
                    float(p.recommended_gpu_vram_gb)
                    for p in filtered
                    if p.gpu_requested and p.recommended_gpu_vram_gb is not None
                ]
                updated.gpu_assessment.combined_recommended_vram_gib = round(sum(vrams), 1) if vrams else None

    if updated.gpu_assessment is not None:
        ga = updated.gpu_assessment
        cleared, note, therm_rec_open, therm_note = _evaluate_stale_thermal_warning(
            previous_active_warnings,
            ga.active_thermal_or_gpu_incidents,
            ga.temperature_c,
            incidents_checked=True,
            telemetry_freshness=ga.telemetry_freshness,
        )
        if cleared and note:
            ga.stale_warning_cleared = True
            ga.stale_warning_note = note
            if note not in updated.verified_checks:
                updated.verified_checks.append(note)
        if therm_rec_open and therm_note:
            ga.thermal_recovered_but_incident_open = True
            ga.thermal_incident_lifecycle_note = therm_note
            if therm_note not in updated.verified_checks:
                updated.verified_checks.append(therm_note)
    return updated


# ------------------------------------------------------------------
# Layer B Projection (Agent Reasoning View) & Layer C Sanitizer
# ------------------------------------------------------------------


def project_tool_evidence_for_llm(
    ev: Dict[str, Any],
    *,
    detail_level: DetailLevel = "L2_OPERATIONAL",
    active_warnings: Optional[Sequence[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """
    Build Layer B (Agent Reasoning View) for the LLM from raw Layer A evidence:
    - Preserves canonical IDs (entity_id, request_id, incident_id, host_id) for subsequent tool calls,
      source authority, freshness, observed_at_vn, and measurements.
    - Adds localized VN timestamps, human labels, and missing-data/uncertainty markers.
    - Separates audit-only fields cleanly so L1/L2 outputs don't leak raw UUIDs, UTC microseconds, or evd-*.
    """
    tool_name = str(ev.get("tool") or "")
    status = str(ev.get("status") or "OK")
    freshness = str(ev.get("freshness") or "UNKNOWN")
    obs_iso = ev.get("observed_at")
    raw_data = copy.deepcopy(ev.get("data")) if isinstance(ev.get("data"), (dict, list)) else ev.get("data")

    projected: Dict[str, Any] = {
        "source": str(ev.get("source") or tool_name),
        "status": status,
        "freshness": freshness,
        "observed_at_vn": format_vn_datetime_human(obs_iso) if obs_iso else None,
        "disclosure_level": detail_level,
    }
    if ev.get("error_code"):
        projected["error_code"] = ev["error_code"]
    if ev.get("resource_id"):
        projected["canonical_resource_id"] = ev["resource_id"]
    if detail_level == "L3_TECHNICAL_AUDIT" and ev.get("evidence_id"):
        projected["evidence_id"] = ev["evidence_id"]
        projected["observed_at_utc"] = obs_iso

    if isinstance(raw_data, dict):
        if tool_name in SSH_REQUEST_TOOL_NAMES:
            reqs = raw_data.get("requests") or ([raw_data["request"]] if isinstance(raw_data.get("request"), dict) else [])
            compact_reqs: List[Dict[str, Any]] = []
            for r in reqs:
                if not isinstance(r, dict):
                    continue
                rec = r.get("recommendation") or {}
                item: Dict[str, Any] = {
                    "request_id": r.get("id"),
                    "username": r.get("username"),
                    "full_name": r.get("full_name"),
                    "member_code": r.get("member_code"),
                    "department_class": r.get("department_class"),
                    "member_category_vi": humanize_status_vi(r.get("member_category") or "STUDENT"),
                    "declared_supervisor_name": r.get("supervisor_name"),
                    "supervisor_confirmed_in_evidence": bool(r.get("supervisor_verified_by_system") is True),
                    "status_vi": humanize_status_vi(r.get("status")),
                    "submitted_at_vn": format_vn_datetime_human(r.get("submitted_at")),
                    "review_due_vn": format_vn_datetime_human(r.get("review_expires_at")),
                    "remaining_time_vi": format_vn_remaining_hours(r.get("remaining_review_seconds")),
                    "declared_purpose": str(r.get("ssh_purpose") or r.get("project_title") or r.get("registration_reason") or "").strip(),
                    "requested_duration_days": r.get("requested_duration_days"),
                    "gpu_requested": bool(r.get("gpu_requested")),
                    "gpu_justification": r.get("gpu_justification"),
                    "automated_precheck_note": (
                        "chưa gắn cờ cần kiểm tra thủ công thêm"
                        if not rec.get("manual_review_required")
                        else "cần kiểm tra thủ công"
                    ),
                    "recommended_host": r.get("recommended_host") or rec.get("recommended_host_id"),
                    "recommended_cpu_cores": rec.get("cpu_cores"),
                    "recommended_ram_gb": rec.get("ram_gb"),
                    "recommended_storage_gb": rec.get("storage_quota_gb"),
                    "recommended_gpu_mode": rec.get("gpu_mode"),
                    "recommended_gpu_vram_gb": rec.get("gpu_vram_gb"),
                }
                if detail_level == "L3_TECHNICAL_AUDIT":
                    item["recommended_pool_id"] = r.get("recommended_pool_id") or rec.get("recommended_pool_id")
                    item["recommended_mount_point"] = r.get("recommended_mount_point") or rec.get("recommended_mount_point")
                    item["recommended_gpu_uuid"] = rec.get("gpu_uuid")
                compact_reqs.append(item)
            out_d: Dict[str, Any] = {
                "pending_count": raw_data.get("pending_count", len(compact_reqs)),
                "requests": compact_reqs,
            }
            if isinstance(raw_data.get("decision_support"), dict):
                ds_dict = copy.deepcopy(raw_data["decision_support"])
                if active_warnings:
                    ds_obj = reconcile_decision_support_warnings(
                        AdministrativeDecisionSupportV51.model_validate(ds_dict),
                        previous_active_warnings=active_warnings,
                    )
                    ds_dict = ds_obj.model_dump(mode="json")
                # Avoid repeating full per-request profiles already included in `requests`
                ds_dict.pop("request_profiles", None)
                if detail_level != "L3_TECHNICAL_AUDIT":
                    ga_d = ds_dict.get("gpu_assessment")
                    if isinstance(ga_d, dict):
                        ga_d.pop("gpu_uuid", None)
                        ga_d.pop("telemetry_observed_at", None)
                out_d["decision_support"] = ds_dict
            projected["data"] = out_d
            return projected

        # General tool dict compaction for L1/L2
        if detail_level != "L3_TECHNICAL_AUDIT":
            cleaned = copy.deepcopy(raw_data)
            cleaned.pop("evidence_id", None)
            if "gpus" in cleaned and isinstance(cleaned["gpus"], list):
                for g in cleaned["gpus"]:
                    if isinstance(g, dict):
                        g["gpu_label_vi"] = humanize_gpu_label(
                            g.get("gpu_uuid"),
                            model=g.get("model") or g.get("name"),
                            host_id=g.get("host_id"),
                            detail_level=detail_level,
                        )
            projected["data"] = cleaned
        else:
            projected["data"] = raw_data
    else:
        projected["data"] = raw_data

    return projected


_RE_EVIDENCE_PARENS = re.compile(
    r"\s*\(\s*(?:mã chứng cứ\s*)?[`'\"]?(?:evd|evd51)-[a-z0-9]{6,}[`'\"]?(?:\s*(?:[,;:]|\s)+\s*observed_at[^)]*)?\s*\)",
    re.IGNORECASE,
)
_RE_OBSERVED_AT_CLAUSE = re.compile(
    r"(?:\(\s*\bobserved_at\b[:\s]*\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:\+00:00|Z)?(?:\s*,\s*(?:dữ liệu\s*)?(?:FRESH|STALE|UNKNOWN))?\s*\)|\s*[—\-,]?\s*\bobserved_at\b[:\s]*\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:\+00:00|Z)?(?:\s*,\s*(?:dữ liệu\s*)?(?:FRESH|STALE|UNKNOWN))?)",
    re.IGNORECASE,
)
_RE_ISO_UTC_FULL = re.compile(r"\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:\+00:00|Z)\b")
_RE_RAW_UUID = re.compile(
    r"\b(?:GPU-)?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)
_RE_FRESH_ENUM = re.compile(r"\b(?:dữ liệu|trạng thái)\s+[`'\"]?(?:FRESH|PENDING_APPROVAL)[`'\"]?", re.IGNORECASE)
_RE_RAW_FIELD_ASSIGN = re.compile(r"\b(?:manual_review_required\s*=\s*(?:false|true)|observed_at\s*:)\b", re.IGNORECASE)
_RE_TABLE_ROW = re.compile(r"^\s*\|.*\|\s*$")
_RE_TABLE_SEP = re.compile(r"^\s*\|[\s\-:|]+\|\s*$")
_RE_MD_HEADING = re.compile(r"^\s*#{1,6}\s*(.+?)\s*#*\s*$")
_RE_MD_BULLET = re.compile(r"^(\s*)([\*\-])\s+(.*)$")
_RE_TRAILING_BOILERPLATE = re.compile(
    r"(?:\n+|\A)(?:"
    r"Sếp muốn em kiểm tra mục nào trước ạ\??|"
    r"Sếp muốn (?:làm|xử lý|kiểm tra) (?:gì|việc gì|mục nào) tiếp theo[^.\n]*\??|"
    r"Bạn muốn (?:tôi|mình) làm gì tiếp theo\??|"
    r"Nếu (?:Sếp|bạn) muốn,? (?:em|mình) có thể[^.\n]*\.?"
    r")\s*$",
    re.IGNORECASE,
)


def _strip_decorative_asterisks(line: str) -> str:
    """Remove Markdown asterisks (`**`, `*`) while preserving arithmetic multiplication like `2 * 3`."""
    out = re.sub(r"\*\*([^\*\n]+?)\*\*", r"\1", line)
    out = out.replace("**", "")
    out = re.sub(r"(?<!\d)\*([^\s\*\n][^\*\n]*?[^\s\*\n]|[^\s\*\n])\*(?!\d)", r"\1", out)
    # Remove any leftover stray Markdown `*` except multiplication between digits
    chars: List[str] = []
    n = len(out)
    for idx, ch in enumerate(out):
        if ch != "*":
            chars.append(ch)
            continue
        left = out[:idx].rstrip()
        right = out[idx + 1 :].lstrip()
        if left and right and left[-1].isdigit() and right[0].isdigit():
            chars.append(ch)
    return "".join(chars)


def _strip_decorative_underscores(line: str) -> str:
    """Strip Markdown `_italic_` spans while strictly preserving identifiers (`aiot_ws1`, `vinh_test`, URLs, paths)."""
    def _repl(match: re.Match[str]) -> str:
        inner = match.group(1)
        if not inner or "_" in inner or "/" in inner or "@" in inner or "." in inner or "-" in inner or ":" in inner:
            return match.group(0)
        if " " in inner or inner.isalpha():
            return inner
        return match.group(0)

    return re.sub(r"(?<![\w@./:-])_([^_\n]+?)_(?![\w@/.-]|:[a-zA-Z0-9_/])", _repl, line)


def _convert_markdown_tables_to_bullets(lines: List[str]) -> List[str]:
    """Convert contiguous Markdown tables into mobile-friendly `• col1 — col2` lines."""
    out: List[str] = []
    idx = 0
    total = len(lines)
    while idx < total:
        line = lines[idx]
        if _RE_TABLE_ROW.match(line):
            block: List[str] = []
            while idx < total and _RE_TABLE_ROW.match(lines[idx]):
                block.append(lines[idx])
                idx += 1
            for r_idx, row in enumerate(block):
                if _RE_TABLE_SEP.match(row):
                    continue
                # Skip table header row immediately preceding `|---|---|`
                if r_idx + 1 < len(block) and _RE_TABLE_SEP.match(block[r_idx + 1]):
                    continue
                cells = [c.strip().strip("`") for c in row.strip().strip("|").split("|")]
                cells = [_strip_decorative_underscores(_strip_decorative_asterisks(c)) for c in cells if c]
                if not cells:
                    continue
                if len(cells) >= 2 and re.fullmatch(r"P[0-3]", cells[0], re.IGNORECASE):
                    rest = " — ".join(cells[1:])
                    out.append(f"• [{cells[0].upper()}] {rest}")
                else:
                    out.append("• " + " — ".join(cells))
            continue
        out.append(line)
        idx += 1
    return out


_RE_ADMIN_REASON_BLOCK = re.compile(
    r"(?m)(^[•\-]\s*(?:Lý do\s*/\s*Phản hồi từ Admin|Lý do từ chối từ Admin|Nội dung cần bổ sung|Lý do)\s*:[ \t]*\n?)"
    r"(.*?)"
    r"(?=\n(?:•\s*(?:Máy chủ|Tài nguyên|SSH Endpoint|Thời gian|Hiệu lực|Lưu ý|Trên Dashboard|Phạm vi|Hiện tại|Dự kiến|Người|Tài khoản|Thành viên)|🔗\s|⚠️\s|🔐\s|Anh có đồng ý|Sếp có đồng ý)|\Z)",
    re.DOTALL,
)


def format_zalo_plain_text(
    text: str,
    *,
    detail_level: DetailLevel = "L1_CONCISE",
    now_override: Optional[datetime] = None,
) -> str:
    """
    Convert any assistant/bot/alert reply to clean Zalo Plain Text:
    - Converts Markdown tables into clean bullets and headings (`#`/`###`) into UPPERCASE headers.
    - Strips `*`, `**`, `` ` ``, fenced blocks, and decorative `_italic_` markers.
    - Strictly preserves `_`, `-`, `/`, `@`, `.`, `:` inside usernames, repos, paths, and URLs.
    - Strictly preserves Admin SSH decision reason blocks verbatim (Vietnamese diacritics, punctuation,
      paragraphs, newlines, and symbols) without rewriting.
    - At L1/L2, localizes leaked enums/timestamps/IDs (`evd-*`, `FRESH`, `IN_USE`, `today_vn`, `PARTIAL/STALE`, ISO UTC)
      and strips trailing capability boilerplate questions without adding any LLM calls.
    """
    cleaned = scrub_secret_text(str(text or "").strip())
    if not cleaned:
        return ""

    # Protect Admin decision reason blocks verbatim before any markdown/enum/whitespace rewriting
    verbatim_slots: Dict[str, str] = {}

    def _hold_admin_reason(match: re.Match[str]) -> str:
        header = match.group(1)
        body = match.group(2)
        if not body:
            return match.group(0)
        token = f"LABOPSVERBATIMREASON{len(verbatim_slots)}END"
        verbatim_slots[token] = body
        return f"{header}{token}"

    cleaned = _RE_ADMIN_REASON_BLOCK.sub(_hold_admin_reason, cleaned)

    # Strip triple backtick fence lines cleanly while keeping content
    cleaned = re.sub(r"```[a-zA-Z0-9_-]*\s*\n?", "", cleaned)
    cleaned = re.sub(r"`([^`\n]+)`", r"\1", cleaned)
    cleaned = cleaned.replace("`", "")
    # Remove horizontal box drawing dividers often emitted in alerts if bare standalone lines become noisy
    # Keep line structure clean: convert tables -> bullets -> headings -> strip bold/italics
    raw_lines = _convert_markdown_tables_to_bullets(cleaned.splitlines())
    formatted_lines: List[str] = []
    for raw_line in raw_lines:
        line = raw_line.rstrip()
        m_hdr = _RE_MD_HEADING.match(line)
        if m_hdr:
            hdr_body = _strip_decorative_underscores(_strip_decorative_asterisks(m_hdr.group(1))).strip()
            if hdr_body and len(hdr_body) <= 80 and "/" not in hdr_body and "@" not in hdr_body and "http" not in hdr_body.lower():
                hdr_body = hdr_body.upper()
            formatted_lines.append(hdr_body)
            continue
        m_bul = _RE_MD_BULLET.match(line)
        if m_bul:
            indent, _, body = m_bul.groups()
            sub_indent = "  " if len(indent) >= 2 else ""
            body_clean = _strip_decorative_underscores(_strip_decorative_asterisks(body)).strip()
            formatted_lines.append(f"{sub_indent}• {body_clean}")
            continue
        line = _strip_decorative_underscores(_strip_decorative_asterisks(line))
        formatted_lines.append(line)

    cleaned = "\n".join(formatted_lines)

    if detail_level != "L3_TECHNICAL_AUDIT":
        cleaned = _RE_EVIDENCE_PARENS.sub("", cleaned)
        cleaned = _RE_OBSERVED_AT_CLAUSE.sub("", cleaned)
        cleaned = re.sub(r"[`'\"]?(?:evd|evd51)-[a-z0-9]{6,}[`'\"]?", "", cleaned, flags=re.IGNORECASE)
        cleaned = re.sub(r"\bmã chứng cứ\s*[,;:]?\s*", "", cleaned, flags=re.IGNORECASE)
        cleaned = re.sub(r"\(\s*[,;:\s]+", "(", cleaned)
        cleaned = _RE_FRESH_ENUM.sub(lambda m: "đang chờ duyệt" if "PENDING_APPROVAL" in m.group(0).upper() else "hiện tại", cleaned)
        cleaned = _RE_RAW_FIELD_ASSIGN.sub("", cleaned)

        def _repl_iso(match: re.Match[str]) -> str:
            return format_vn_datetime_human(match.group(0), now_override=now_override)

        cleaned = _RE_ISO_UTC_FULL.sub(_repl_iso, cleaned)
        cleaned = re.sub(
            r"\b([a-z0-9_-]+):(GPU-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b",
            r"trên \1",
            cleaned,
            flags=re.IGNORECASE,
        )
        cleaned = _RE_RAW_UUID.sub("thiết bị GPU/lưu trữ hệ thống", cleaned)

        # Localize raw uppercase technical enums / internal scopes
        enum_replacements = (
            (r"\btoday_vn\b", "hôm nay"),
            (r"\byesterday_vn\b", "hôm qua"),
            (r"\brolling_24h\b", "24 giờ qua"),
            (r"\bPARTIAL/STALE\b", "chưa cập nhật đầy đủ"),
            (r"\bNOT_CONFIGURED\b", "chưa cấu hình"),
            (r"\bPENDING_APPROVAL\b", "đang chờ duyệt"),
            (r"\bNEED_INFO\b", "cần bổ sung thông tin"),
            (r"\bREVIEW_REQUIRED\b", "cần kiểm duyệt"),
            (r"\bREAD_APPROVAL_REQUIRED\b", "cần xác nhận"),
            (r"\(\s*IN_USE\s*\)", "đang sử dụng"),
            (r"\btrạng thái\s+IN_USE\b", "đang sử dụng"),
            (r"\bIN_USE\b", "đang sử dụng"),
            (r"\bmất kết nối\s*\(OFFLINE\)", "mất kết nối"),
            (r"\btrạng thái\s+OFFLINE\b", "mất kết nối"),
            (r"\bOFFLINE\b", "mất kết nối"),
            (r"\bDEGRADED\b", "suy giảm hiệu năng"),
            (r"\bUNKNOWN\b", "chưa xác minh"),
            (r"\btrả(?:\s+trạng thái)?\s+FRESH\b", "cập nhật mới nhất"),
            (r"\(\s*(?:dữ liệu\s+)?FRESH\s*\)", ""),
            (r"\s*[—\-]\s*(?:dữ liệu\s+)?FRESH\b", ""),
            (r",\s*(?:dữ liệu\s+)?FRESH\b", ""),
            (r"\bFRESH\b", "mới nhất"),
        )
        for pat, repl in enum_replacements:
            cleaned = re.sub(pat, repl, cleaned)

    # Strip repetitive trailing chatbot prompts
    cleaned = _RE_TRAILING_BOILERPLATE.sub("", cleaned).strip()
    # Clean empty parens and redundant whitespace/punctuation
    cleaned = re.sub(r"\(\s*[,;:\s—\-]*\s*\)", "", cleaned)
    cleaned = re.sub(r"\s+([,.;:)])", r"\1", cleaned)
    cleaned = re.sub(r"[ \t]{2,}", " ", cleaned)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    for token, verbatim_body in verbatim_slots.items():
        cleaned = cleaned.replace(token, verbatim_body)
    return cleaned.strip()


def sanitize_assistant_reply_for_channel(
    text: str,
    *,
    detail_level: DetailLevel = "L1_CONCISE",
    channel: str = "zalo",
    now_override: Optional[datetime] = None,
) -> str:
    """
    Post-check defense-in-depth Layer C sanitizer (never replaces typed DTO projection or secret redaction):
    - Always runs scrub_secret_text.
    - On Zalo, enforces Plain Text formatting via `format_zalo_plain_text`.
    - At L1/L2, cleans leaked audit metadata (evd-*, raw 36-char UUIDs, ISO UTC timestamps, raw enums).
    """
    cleaned = scrub_secret_text(str(text or "").strip())
    if not cleaned:
        return cleaned
    if str(channel or "zalo").strip().lower() == "zalo":
        return format_zalo_plain_text(cleaned, detail_level=detail_level, now_override=now_override)
    if detail_level == "L3_TECHNICAL_AUDIT":
        return cleaned

    verbatim_slots: Dict[str, str] = {}

    def _hold_admin_reason_web(match: re.Match[str]) -> str:
        header = match.group(1)
        body = match.group(2)
        if not body:
            return match.group(0)
        token = f"LABOPSVERBATIMREASON{len(verbatim_slots)}END"
        verbatim_slots[token] = body
        return f"{header}{token}"

    cleaned = _RE_ADMIN_REASON_BLOCK.sub(_hold_admin_reason_web, cleaned)
    cleaned = _RE_EVIDENCE_PARENS.sub("", cleaned)
    cleaned = _RE_OBSERVED_AT_CLAUSE.sub("", cleaned)
    cleaned = re.sub(r"[`'\"]?(?:evd|evd51)-[a-z0-9]{6,}[`'\"]?", "", cleaned, flags=re.IGNORECASE)
    cleaned = _RE_FRESH_ENUM.sub(lambda m: "chờ duyệt" if "PENDING_APPROVAL" in m.group(0).upper() else "hiện tại", cleaned)
    cleaned = re.sub(r"\bPENDING_APPROVAL\b", "đang chờ duyệt", cleaned)
    cleaned = _RE_RAW_FIELD_ASSIGN.sub("", cleaned)

    def _repl_iso(match: re.Match[str]) -> str:
        return format_vn_datetime_human(match.group(0), now_override=now_override)

    cleaned = _RE_ISO_UTC_FULL.sub(_repl_iso, cleaned)
    cleaned = re.sub(
        r"\b([a-z0-9_-]+):(GPU-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b",
        r"trên \1",
        cleaned,
        flags=re.IGNORECASE,
    )
    cleaned = _RE_RAW_UUID.sub("thiết bị GPU/pool hệ thống", cleaned)
    cleaned = re.sub(r"\s+([,.;:)])", r"\1", cleaned)
    cleaned = re.sub(r"[ \t]{2,}", " ", cleaned)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    for token, verbatim_body in verbatim_slots.items():
        cleaned = cleaned.replace(token, verbatim_body)
    return cleaned.strip()


def format_pending_ssh_requests_reply(
    *,
    decision_support: AdministrativeDecisionSupportV51,
    detail_level: DetailLevel = "L2_OPERATIONAL",
    response_style: ResponseStyle = "COMPARISON_AND_REVIEW",
    now_override: Optional[datetime] = None,
) -> str:
    """Deterministic Vietnamese Zalo Plain-Text composer for SSH requests & GPU decision support."""
    profiles = decision_support.request_profiles
    if not profiles:
        return "Dạ Sếp, hiện chưa có đơn xin cấp SSH nào đang chờ xét duyệt ạ."

    if response_style == "DIRECT_ANSWER" and detail_level == "L1_CONCISE":
        names = ", ".join(f"{p.full_name} (@{p.username})" for p in profiles[:5])
        gpu_cnt = sum(1 for p in profiles if p.gpu_requested)
        earliest = min((p.remaining_sla_hours for p in profiles if p.remaining_sla_hours is not None), default=None)
        sla_note = f", hạn duyệt sớm nhất còn khoảng {earliest:.1f} giờ" if earliest is not None else ""
        gpu_note = f" (cả {gpu_cnt} đơn đều có yêu cầu GPU)" if gpu_cnt == len(profiles) else (f" ({gpu_cnt} đơn có yêu cầu GPU)" if gpu_cnt else "")
        return f"Dạ Sếp, hiện có {len(profiles)} đơn xin cấp SSH đang chờ duyệt: {names}{gpu_note}{sla_note}."

    # L3 Technical Audit view (authorized IDs, pools, mounts, GPU UUIDs — still Plain Text for Zalo readability)
    if detail_level == "L3_TECHNICAL_AUDIT":
        lines = [f"Dạ Sếp, thông tin kỹ thuật {len(profiles)} đơn SSH đang chờ duyệt:"]
        for idx, p in enumerate(profiles, 1):
            lines.append(f"\n{idx}. {p.request_id} — {p.full_name} (@{p.username})")
            lines.append(
                f"• Khai báo: MSSV {p.member_code or 'N/A'} | Lớp: {p.department_class or 'N/A'} | "
                f"GVHD (khai báo): {p.declared_supervisor_name or 'Chưa khai báo'}"
            )
            lines.append(
                f"• Thời gian: Nộp {p.submitted_at_vn} | Hạn duyệt: {p.review_expires_at_vn} "
                f"({format_vn_remaining_hours((p.remaining_sla_hours or 0) * 3600) if p.remaining_sla_hours is not None else 'chưa rõ'})"
            )
            lines.append(
                f"• Đề xuất hệ thống: host {p.recommended_host_id or 'N/A'} | "
                f"pool {p.recommended_pool_id or 'N/A'} | mount {p.recommended_mount_point or 'N/A'}"
            )
            lines.append(
                f"• Tài nguyên: {p.recommended_cpu_cores or '?'} vCPU, {p.recommended_ram_gb or '?'} GiB RAM, "
                f"{p.recommended_storage_gb or '?'} GiB disk, GPU {p.recommended_gpu_mode} "
                + (f"(UUID: {p.recommended_gpu_uuid}, {p.recommended_gpu_vram_gb} GiB soft)" if p.recommended_gpu_uuid else "")
            )
        return "\n".join(lines).strip()

    # L1 / L2 natural Vietnamese operational review & decision support (Plain Text)
    # Branch A: Focused Resource / GPU Decision-Support
    if response_style == "DECISION_SUPPORT" and detail_level != "L3_TECHNICAL_AUDIT":
        names_short = ", ".join(f"{p.full_name} (@{p.username})" for p in profiles[:4])
        ga = decision_support.gpu_assessment
        lines: List[str] = []
        if ga is None:
            lines.append(f"Dạ Sếp, hiện chưa có đủ dữ liệu hạ tầng GPU cho các đơn {names_short} nên em chưa thể khuyến nghị cấp GPU ạ.")
            return "\n".join(lines)

        has_blocker = bool(
            ga.host_online is False
            or ga.telemetry_freshness in {"STALE", "UNKNOWN", "OFFLINE"}
            or ga.active_thermal_or_gpu_incidents
            or not ga.current_vram_usage_available
        )
        lines.append("Dạ Sếp, em đã đối chiếu dữ liệu hạ tầng GPU thực tế cho yêu cầu này:\n\n🖥 ĐÁNH GIÁ HẠ TẦNG GPU\n")
        verdict = (
            f"Với {names_short}, phần cứng trên {ga.host_id} đang có rủi ro hoặc thiếu dữ liệu sống trước khi cấp chạy GPU ngay:"
            if has_blocker
            else f"Với {names_short}, trên {ga.host_id} có thể cân nhắc cấp GPU kèm kiểm soát lịch chạy:"
        )
        lines.append(verdict)

        if ga.physical_vram_verified:
            mode_lbl = "dùng chung (mềm)" if str(ga.gpu_sharing_mode).upper() == "SHARED" else ga.gpu_sharing_mode
            vram_line = f"• Phần cứng & phân bổ: GPU {ga.host_id} có {ga.physical_vram_total_gib} GiB VRAM vật lý; cấu hình đề xuất ở chế độ {mode_lbl} ({ga.recommended_vram_gib_per_request or 12} GiB mềm/đơn"
            if ga.combined_recommended_vram_gib:
                vram_line += f", tổng {ga.combined_recommended_vram_gib} GiB mềm, chưa giới hạn cứng)."
            else:
                vram_line += ")."
            lines.append(vram_line)
        else:
            lines.append(f"• Lưu ý phần cứng: chưa xác minh được tổng VRAM vật lý của GPU trên {ga.host_id}.")

        if ga.telemetry_freshness in {"STALE", "UNKNOWN", "OFFLINE"}:
            lines.append(
                f"• Trạng thái đo ({humanize_status_vi(ga.telemetry_freshness)} lúc {ga.telemetry_observed_at_vn}): dữ liệu giám sát chưa cập nhật mới nên chưa đủ cơ sở kết luận VRAM trống hay nguy cơ thiếu bộ nhớ."
            )
        elif ga.current_vram_usage_available:
            temp_seg = f", nhiệt độ {ga.temperature_c:.1f}°C" if ga.temperature_c is not None else ""
            lines.append(
                f"• Thực tế ({ga.telemetry_observed_at_vn}): đang dùng {ga.current_vram_usage_gib} GiB"
                + (f", còn trống {ga.available_vram_gib} GiB" if ga.available_vram_gib is not None else "")
                + f"{temp_seg}."
            )
        else:
            lines.append(
                "• Số liệu VRAM đang dùng thực tế hiện chưa khả dụng (chưa đủ dữ liệu kết luận đủ hay thiếu VRAM)"
                + (f"; nhiệt độ đo: {ga.temperature_c:.1f}°C." if ga.temperature_c is not None else ".")
            )

        if ga.existing_allocations_count or ga.current_workloads or ga.protected_workloads:
            wl_parts = []
            if ga.existing_allocations_count:
                wl_parts.append(f"{ga.existing_allocations_count} giữ chỗ/phân bổ trước ({ga.allocated_vram_gib or 0} GiB)")
            if ga.current_workloads:
                wl_parts.append(f"{len(ga.current_workloads)} tiến trình đang sử dụng GPU")
            if ga.protected_workloads:
                wl_parts.append(f"{len(ga.protected_workloads)} job huấn luyện được bảo vệ")
            lines.append("• Tải & giữ chỗ hiện hữu: " + "; ".join(wl_parts) + ".")

        if ga.stale_warning_cleared and ga.stale_warning_note:
            lines.append(f"• {ga.stale_warning_note}")
        if ga.thermal_recovered_but_incident_open and ga.thermal_incident_lifecycle_note:
            lines.append(f"• {ga.thermal_incident_lifecycle_note}")

        for risk in decision_support.related_risks[:2]:
            lines.append(f"• Rủi ro: {risk}")
        if not any(p.supervisor_confirmed_in_evidence for p in profiles if p.declared_supervisor_name):
            lines.append("• Điều kiện thiếu: chưa có xác nhận độc lập từ GVHD ngoài thông tin sinh viên tự khai.")

        if decision_support.grounded_recommendation:
            lines.append(f"\n📌 Phương án đề xuất: {decision_support.grounded_recommendation}")
        return "\n".join(lines).strip()

    # Branch B: L1 / L2 Operational Review (focus cleanly on requested single or multi SSH profile)
    if len(profiles) == 1:
        p0 = profiles[0]
        due_one = (
            f" (hạn duyệt {p0.review_expires_at_vn}, {format_vn_remaining_hours((p0.remaining_sla_hours or 0) * 3600)})"
            if p0.remaining_sla_hours is not None
            else ""
        )
        lines = [f"Dạ Sếp, em gửi thông tin đơn xin cấp SSH của {p0.full_name} (@{p0.username}){due_one}:"]
    else:
        earliest_p = min(
            (p for p in profiles if p.remaining_sla_hours is not None),
            key=lambda x: x.remaining_sla_hours or 0.0,
            default=None,
        )
        deadline_hdr = ""
        if earliest_p is not None:
            deadline_hdr = f", hạn sớm nhất {earliest_p.review_expires_at_vn} ({format_vn_remaining_hours((earliest_p.remaining_sla_hours or 0) * 3600)})"
        lines = [f"Dạ Sếp, hiện có {len(profiles)} đơn SSH chờ duyệt{deadline_hdr}:"]

    for idx, p in enumerate(profiles, 1):
        cls_info = f" ({p.department_class})" if p.department_class else ""
        sup_txt = f"GVHD khai báo: {p.declared_supervisor_name}" if p.declared_supervisor_name else "chưa ghi GVHD"
        dur_txt = f"{p.requested_duration_days} ngày" if p.requested_duration_days else "chưa nêu hạn"
        gpu_need = "xin GPU" if p.gpu_requested else "CPU/Storage"
        spec_txt = (
            f"{p.recommended_cpu_cores or 4}C/{p.recommended_ram_gb or 16}G RAM/{p.recommended_storage_gb or 50}G đĩa trên {p.recommended_host_id or 'workstation'}"
        )
        if p.recommended_gpu_mode == "SHARED":
            spec_txt += f", GPU dùng chung ({int(p.recommended_gpu_vram_gb or 12)} GiB mềm)"
        purpose_short = p.declared_purpose[:90] + ("..." if len(p.declared_purpose) > 90 else "")
        sla_diff = f" — hạn: {p.review_expires_at_vn}" if len({x.review_expires_at_vn for x in profiles}) > 1 else ""

        hdr_prefix = f"{idx}. " if len(profiles) > 1 else ""
        lines.append(f"\n📋 {hdr_prefix}{p.full_name} (@{p.username}{cls_info})")
        lines.append(f"• Mục đích: {purpose_short or 'Chưa ghi mục đích'} ({dur_txt}, {gpu_need}; {sup_txt}){sla_diff}.")
        lines.append(f"• Đề xuất hệ thống: {spec_txt} (sơ kiểm {'đạt' if p.automated_precheck_passed else 'cần rà soát'}).")

    ga = decision_support.gpu_assessment
    if ga is not None:
        lines.append("\n⚠️ Lưu ý hạ tầng:")
        if ga.physical_vram_verified:
            if ga.telemetry_freshness in {"STALE", "UNKNOWN", "OFFLINE"}:
                lines.append(
                    f"• GPU {ga.host_id} có {ga.physical_vram_total_gib} GiB VRAM vật lý; dữ liệu giám sát hiện chưa cập nhật mới ({ga.telemetry_observed_at_vn}), chưa đủ cơ sở chốt cấp GPU."
                )
            elif ga.current_vram_usage_available:
                temp_note = f", {ga.temperature_c:.1f}°C" if ga.temperature_c is not None else ""
                lines.append(
                    f"• GPU {ga.host_id} ({ga.physical_vram_total_gib} GiB): đang dùng {ga.current_vram_usage_gib} GiB (trống {ga.available_vram_gib} GiB){temp_note}."
                )
            else:
                temp_note = f", nhiệt độ {ga.temperature_c:.1f}°C" if ga.temperature_c is not None else ""
                lines.append(
                    f"• GPU {ga.host_id} ({ga.physical_vram_total_gib} GiB): VRAM đang dùng thực tế chưa khả dụng{temp_note}."
                )
        else:
            lines.append(f"• Chưa có số liệu VRAM vật lý của GPU trên {ga.host_id}.")
        if ga.stale_warning_cleared and ga.stale_warning_note:
            lines.append(f"• {ga.stale_warning_note}")
        if ga.thermal_recovered_but_incident_open and ga.thermal_incident_lifecycle_note:
            lines.append(f"• {ga.thermal_incident_lifecycle_note}")
        if decision_support.related_risks:
            lines.append(f"• Rủi ro: {decision_support.related_risks[0]}")
        if not any(p.supervisor_confirmed_in_evidence for p in profiles if p.declared_supervisor_name):
            lines.append("• Thiếu xác nhận độc lập từ GVHD (mới có thông tin sinh viên tự khai).")

    if decision_support.grounded_recommendation:
        lines.append(f"\n📌 Khuyến nghị: {decision_support.grounded_recommendation}")

    return "\n".join(lines).strip()
