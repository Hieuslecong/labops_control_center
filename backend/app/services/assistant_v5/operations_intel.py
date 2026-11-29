"""
LabOps V5.1 Operations Intelligence:
- Deterministic Vietnamese Persona (`Sếp / em`), Identity, Capability Summary, and Out-of-Scope responses.
- Daily Work Center (`build_admin_daily_briefing`): aggregates incidents (incl. overdue), pending approvals,
  MRAM SSH requests, repo/security reviews, tasks/watches, and resource warnings with per-source status.
- Authoritative System Topology (`host -> gpu_uuid -> (pid, start_time) -> container -> workspace -> member`)
  preventing PID reuse misattribution (`SEED-009`).
- Quota Delta vs Absolute (`tăng thêm` vs `tăng lên`, `SEED-014`/`015`), Target Disambiguation (`SEED-017`),
  and Contextual Follow-up Resolution (`SEED-021`, `022`, `023`).
"""
from __future__ import annotations

import re
import unicodedata
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from zoneinfo import ZoneInfo

from sqlalchemy import select

from app.db.models import (
    AgentToolAuditRecord,
    IncidentRecord,
    MemberProfileRecord,
    ServerAccessRequestRecord,
    V4ActionProposalRecord,
    V4AssistantTaskRecord,
    V4WatchRuleRecord,
    V5AdminDecisionAuditRecord,
    V5ExecutionRecord,
)
from app.db.session import DatabaseManager
from app.services.assistant_v4.admin_action_catalog import find_matching_members
from app.services.zalo_assistant.identity_rbac import ZaloPrincipal

VN_TZ = ZoneInfo("Asia/Ho_Chi_Minh")

_INFERENCE_DAEMON_BINARIES = frozenset({"ollama", "vllm", "tritonserver"})
_NON_TRAINING_BINARIES = frozenset(
    {
        "ollama",
        "bash",
        "sh",
        "zsh",
        "fish",
        "dash",
        "gpustat",
        "nvidia-smi",
        "nvtop",
        "htop",
        "top",
        "tmux",
        "screen",
        "sshd",
        "vllm",
        "tritonserver",
        "uvicorn",
        "gunicorn",
        "node",
        "code-server",
        "sleep",
        "tail",
        "watch",
        "jupyter",
        "jupyter-lab",
    }
)
_GENERIC_INTERPRETER_NAMES = frozenset({"python", "python3", "pt_main_thread", "compute-job", "job", "process"})
_TRAINING_EVIDENCE_RE = re.compile(
    r"(?i)(?:\b(?:train|training|finetune|fine[_-]?tune|pretrain|sft|lora|qlora|rlhf|deepspeed|accelerate|torchrun|lightning|trainer|yolo)\b|train[a-z0-9_.-]*\.py|fit\.py)"
)


def _extract_job_binary_name(job: Dict[str, Any]) -> str:
    raw = str(job.get("script") or job.get("name") or "").strip()
    if not raw:
        cmdline = str(job.get("cmdline") or job.get("command") or "").strip()
        if cmdline:
            raw = cmdline.split()[0]
    base = raw.rsplit("/", 1)[-1].split()[0].lower() if raw else ""
    return base


def _is_verified_training_job(job: Dict[str, Any]) -> bool:
    if str(job.get("status") or "").upper() not in {"RUNNING", "ACTIVE"}:
        return False
    if bool(job.get("verified_training")):
        return True
    kind_tok = str(job.get("workload_kind") or job.get("job_type") or job.get("kind") or "").strip().upper()
    cls_tok = str(job.get("classification") or "").strip().upper()
    if kind_tok in {"TRAINING", "TRAINING_JOB", "VERIFIED_TRAINING"} or cls_tok in {"TRAINING", "TRAINING_JOB", "VERIFIED_TRAINING"}:
        return True

    name = str(job.get("name") or "").strip()
    script = str(job.get("script") or "").strip()
    cmdline = str(job.get("cmdline") or job.get("command") or "").strip()
    job_id = str(job.get("id") or job.get("job_id") or "").strip().lower()
    base_bin = _extract_job_binary_name(job)
    has_training_evidence = bool(_TRAINING_EVIDENCE_RE.search(f"{name} {script} {cmdline}"))

    if base_bin in _NON_TRAINING_BINARIES:
        return has_training_evidence
    if (
        job_id.startswith("proc-")
        or cls_tok in {"GPU_PROCESS", "RESEARCH_JOB", "SYSTEM_PROCESS", "INTERACTIVE_SHELL"}
        or base_bin in _GENERIC_INTERPRETER_NAMES
        or not base_bin
    ):
        return has_training_evidence
    return True


def normalize_vi_text(text: str) -> str:
    raw = unicodedata.normalize("NFKC", str(text or "")).strip()
    no_acc = "".join(ch for ch in unicodedata.normalize("NFD", raw) if unicodedata.category(ch) != "Mn")
    norm = " ".join(no_acc.replace("đ", "d").replace("Đ", "D").lower().split())
    # Whole-word operational typo normalization ("ổng hợp", "việc gù", "khônh", "traing")
    norm = re.sub(r"\bong\s+hop\b", "tong hop", norm)
    norm = re.sub(r"\b(viec|cai|lam)\s+gu\b", r"\1 gi", norm)
    norm = re.sub(r"\b(?:khonh|khongh|khoong|khog)\b", "khong", norm)
    norm = re.sub(r"\b(?:traing|traning|trainning)\b", "training", norm)
    return norm


def format_v51_identity_reply(principal: ZaloPrincipal, *, mode: str = "active") -> str:
    if not principal.is_authorized:
        return "⛔ Tài khoản chưa được xác thực hoặc chưa được cấp quyền truy cập LabOps."
    if not principal.is_admin:
        return (
            "Xin chào, em là LabOps AI — trợ lý vận hành hệ thống của Lab AIoT. "
            "Hiện tại hệ thống đang giới hạn quyền thao tác quản trị cho Quản trị viên."
        )
    return (
        "Dạ Sếp, em là LabOps AI — trợ lý chuyên trách vận hành hệ thống của Lab AIoT.\n"
        "Em hỗ trợ Sếp kiểm tra máy chủ, GPU, lưu trữ, job/container, tổng hợp đầu việc, "
        "theo dõi sự cố và lập phương án quản trị để Sếp xác nhận trên Dashboard trước khi thực thi ạ."
    )


def format_v51_capabilities_reply(
    principal: ZaloPrincipal,
    *,
    capabilities: List[Dict[str, Any]],
    mode: str = "active",
    runtime_name: str = "native",
) -> str:
    if not principal.is_authorized:
        return "⛔ Tài khoản chưa được xác thực quyền sử dụng LabOps."
    if not principal.is_admin:
        return (
            "Hiện hệ thống LabOps đang ở chế độ chỉ dành cho Quản trị viên. "
            "Bạn chưa được cấp quyền thực hiện các công cụ quản trị trên kênh này."
        )
    ready_reads = [c for c in capabilities if c.get("class") == "OPERATIONAL_READ" and c.get("status") == "READY"]
    ready_drafts = [c for c in capabilities if c.get("class") == "DRAFT_PLAN" and c.get("status") in {"READY", "PREVIEW_ONLY"}]
    blocked = [c for c in capabilities if c.get("status") == "BLOCKED"]
    unavail = [c for c in capabilities if c.get("status") == "UNAVAILABLE"]

    mode_vi = {
        "shadow": "Shadow (chỉ quan sát thử nghiệm, không tác động hệ thống)",
        "read_only": "chỉ đọc dữ liệu vận hành",
        "proposal_only": "đọc dữ liệu và lập phương án chờ duyệt",
        "active_approved": "kiểm tra trực tiếp và lập phương án chờ Sếp duyệt một lần",
        "off": "dự phòng an toàn",
    }.get(mode, mode)

    lines = [
        f"Dạ Sếp, em đang hoạt động ở chế độ {mode_vi}:",
        f"• Kiểm tra chỉ đọc ({len(ready_reads)} công cụ): tình trạng máy chủ, GPU, lưu trữ, tiến trình/container, sự cố, đơn SSH, kho mã và báo cáo công việc ngày.",
        f"• Lập phương án chờ Sếp duyệt ({len(ready_drafts)} nhóm): xét duyệt đơn SSH, điều chỉnh quota, quản lý GPU/job/VPN, xử lý sự cố và theo dõi ngưỡng.",
    ]
    if unavail:
        lines.append(f"• Đang tạm không khả dụng: {len(unavail)} công cụ ({', '.join(c['capability_id'] for c in unavail[:5])}).")
    if blocked:
        lines.append("• Bị chặn tuyệt đối theo chính sách an toàn: tắt/khởi động lại máy chủ, sửa mạng/WireGuard/firewall/SSH daemon, chạy shell tự do hoặc dừng job training được bảo vệ.")
    return "\n".join(lines)


def format_v51_oos_reply(principal: ZaloPrincipal) -> str:
    if principal.is_admin:
        return (
            "Dạ Sếp, em chỉ phụ trách vận hành hệ thống LabOps (máy chủ, GPU, lưu trữ, sự cố và hồ sơ thành viên), "
            "không hỗ trợ viết bài báo, dạy lập trình hay quản lý lịch cá nhân ạ."
        )
    return "Em chỉ phụ trách vận hành hệ thống LabOps và không hỗ trợ các yêu cầu ngoài phạm vi quản trị hạ tầng."


_HOST_ALIAS_CANONICAL = {
    "rack": "track",
    "aiotlab-rack": "track",
    "track": "track",
    "aiot-ws1": "workstation",
    "workstation": "workstation",
}


def _canonical_host_name(raw_host: Optional[str], title: str = "") -> str:
    h = str(raw_host or "").strip().lower()
    if h in _HOST_ALIAS_CANONICAL:
        return _HOST_ALIAS_CANONICAL[h]
    if h:
        return h
    t_low = normalize_vi_text(title)
    for alias, canon in _HOST_ALIAS_CANONICAL.items():
        if re.search(rf"\b{re.escape(alias)}\b", t_low):
            return canon
    return ""


def _classify_incident_issue(inc: Dict[str, Any]) -> tuple[str, str, str]:
    """Return `(canonical_entity_id, issue_category, group_key)` without merging different categories on same host."""
    ev_type = str(inc.get("event_type") or "").upper()
    res_id = str(inc.get("resource_id") or "").strip()
    hid = str(inc.get("host_id") or "").strip()
    title = str(inc.get("title") or "")
    t_low = normalize_vi_text(title)
    canon_host = _canonical_host_name(hid or res_id, title)

    if ev_type in {"HOST_OFFLINE", "HOST_UNREACHABLE", "HEARTBEAT_LOST", "NODE_HEARTBEAT_LOST", "NODE_HEARTBEAT_STALE"} or (
        ("offline" in t_low or "mat ket noi" in t_low or "mat tin hieu" in t_low)
        and "repo" not in t_low
    ):
        return (f"host:{canon_host}" if canon_host else (res_id or inc["incident_id"])), "host_offline", "infrastructure"

    if "GPU" in ev_type or "TEMP" in ev_type or "THERMAL" in ev_type or (
        ("gpu" in t_low) and ("nhiet" in t_low or "temp" in t_low or "°c" in t_low or "c)" in t_low)
    ):
        gpu_ent = res_id if "GPU-" in res_id else (f"gpu:{canon_host}" if canon_host else inc["incident_id"])
        return gpu_ent, "gpu_thermal", "infrastructure"

    if "DISK" in ev_type or "STORAGE" in ev_type or any(k in t_low for k in ("o dia", "disk", "nvme", "storage", "dung luong")):
        return (f"disk:{canon_host or res_id}" if (canon_host or res_id) else inc["incident_id"]), "disk_pressure", "infrastructure"

    if "REPO" in ev_type or "SECURITY" in ev_type or any(k in t_low for k in ("repo ", "repository", "kho ma", "hau kiem", "clone")):
        m_repo = re.search(r"([a-z0-9_.-]+/[a-z0-9_.-]+)", title.lower())
        repo_ent = m_repo.group(1) if m_repo else (res_id or inc["incident_id"])
        return repo_ent, ("repo_rescan_failed" if "that bai" in t_low or "failed" in t_low else "repo_security"), "security_repo"

    cat = ev_type.lower() if ev_type else f"incident:{inc['incident_id']}"
    return (res_id or canon_host or inc["incident_id"]), cat, "infrastructure"


def _humanize_briefing_incident_title(inc: Dict[str, Any], *, issue_category: str, detail_level: str = "L1_CONCISE") -> str:
    raw_title = str(inc.get("title") or inc["incident_id"]).strip()
    if detail_level == "L3_TECHNICAL_AUDIT":
        return raw_title
    # Clean noisy GPU-uuid prefix inside titles while preserving key temperature/host/repo context
    cleaned = re.sub(
        r"\b([a-z0-9_-]+):GPU-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
        lambda m: "Workstation" if m.group(1).lower() in {"workstation", "aiot-ws1"} else f"máy {m.group(1)}",
        raw_title,
        flags=re.IGNORECASE,
    )
    cleaned = re.sub(
        r"\bGPU-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
        "GPU",
        cleaned,
        flags=re.IGNORECASE,
    )
    cleaned = re.sub(r"\s*\(track\)", "", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"\s*trạng thái\s+OFFLINE\b", " chưa xác minh được kết nối", cleaned, flags=re.IGNORECASE)
    return cleaned.strip()


def _extract_sla_due_dt(inc: Dict[str, Any]) -> Optional[datetime]:
    ev = inc.get("evidence_json") if isinstance(inc.get("evidence_json"), dict) else (
        inc.get("evidence") if isinstance(inc.get("evidence"), dict) else {}
    )
    for key in ("sla_due_at", "review_due_at", "deadline_at"):
        dt = _as_utc_dt(inc.get(key) or ev.get(key))
        if dt is not None:
            return dt
    return None


def build_admin_daily_briefing(
    *,
    db_manager: DatabaseManager,
    telemetry_collector: Any = None,
    incident_engine: Any = None,
    task_service: Any = None,
    service_context: Optional[Dict[str, Any]] = None,
    now_override: Optional[datetime] = None,
    detail_level: str = "L1_CONCISE",
) -> Dict[str, Any]:
    """
    Deterministic Daily Work Center (`SEED-003`, `SEED-004`, Response Intelligence):
    - Deduplicates across sources strictly by `(canonical_entity_id, issue_category)` without merging
      distinct issue categories on the same host.
    - Separates Incident severity, age, acknowledgement state, and actual SLA deadline vs SSH deadlines.
    - Builds exact post-dedup `presented_items` matching the rendered display order + `active_warnings`.
    """
    from app.services.assistant_v5.response_intelligence import format_vn_datetime_human, format_vn_remaining_hours

    now_utc = _as_utc_dt(now_override) or datetime.now(timezone.utc)
    now_vn = now_utc.astimezone(VN_TZ)
    ctx = dict(service_context or {})

    sources: Dict[str, Dict[str, Any]] = {}
    items: List[Dict[str, Any]] = []
    dedup_keys: Dict[tuple[str, str], Dict[str, Any]] = {}
    deduplicated_sources: List[Dict[str, Any]] = []
    active_warnings: List[Dict[str, Any]] = []

    # 1. Incidents (strict separation: OPEN/ACKED vs RESOLVED; actual SLA vs incident age)
    try:
        if incident_engine is not None:
            incs = incident_engine.list_incidents(limit=100)
        else:
            with db_manager.session_scope() as s:
                rows = s.execute(select(IncidentRecord).limit(100)).scalars().all()
                incs = [
                    {
                        "incident_id": r.incident_id,
                        "event_type": r.event_type,
                        "severity": r.severity,
                        "status": r.status,
                        "source": r.source,
                        "resource_id": r.resource_id,
                        "host_id": r.host_id,
                        "title": r.title,
                        "evidence_json": dict(r.evidence_json or {}),
                        "acknowledged_at": r.acknowledged_at.isoformat() if r.acknowledged_at else None,
                        "detected_at": r.detected_at.isoformat() if r.detected_at else None,
                        "last_observed_at": r.last_observed_at.isoformat() if r.last_observed_at else None,
                    }
                    for r in rows
                ]
        active_incs = [
            i for i in incs if str(i.get("status") or "").upper() in {"OPEN", "ACKNOWLEDGED", "RECOVERING", "INVESTIGATING"}
        ]
        sources["incidents"] = {"status": "OK" if active_incs else "EMPTY", "count": len(active_incs), "observed_at": now_utc.isoformat()}
        for i in active_incs:
            det_dt = _as_utc_dt(i.get("detected_at"))
            age_hours = round(max(0.0, (now_utc - det_dt).total_seconds() / 3600.0), 1) if det_dt else None
            sla_dt = _extract_sla_due_dt(i)
            overdue = bool(sla_dt is not None and now_utc > sla_dt)
            sev = str(i.get("severity") or "P1").upper()
            st = str(i.get("status") or "OPEN").upper()
            ack_state = "ACKNOWLEDGED" if st == "ACKNOWLEDGED" else "UNACKNOWLEDGED"
            canon_ent, issue_cat, group_key = _classify_incident_issue(i)
            disp_title = _humanize_briefing_incident_title(i, issue_category=issue_cat, detail_level=detail_level)

            entry = {
                "id": i["incident_id"],
                "entity_type": "INCIDENT",
                "source": "incidents",
                "canonical_entity_id": canon_ent,
                "issue_category": issue_cat,
                "group_key": group_key,
                "host_id": _canonical_host_name(i.get("host_id") or i.get("resource_id"), str(i.get("title") or "")) or None,
                "severity": sev,
                "overdue": overdue,
                "has_sla": sla_dt is not None,
                "sla_due_at": sla_dt.isoformat() if sla_dt else None,
                "age_hours": age_hours,
                "ack_state": ack_state,
                "status": st,
                "title": disp_title,
                "raw_title": str(i.get("title") or i["incident_id"]),
                "observed_at": str(i.get("last_observed_at") or i.get("detected_at") or now_utc.isoformat()),
            }
            items.append(entry)
            dedup_keys[(canon_ent, issue_cat)] = entry

            if group_key == "infrastructure":
                m_temp = re.search(r"(\d+(?:[.,]\d+)?)\s*°\s*C", str(i.get("title") or ""))
                active_warnings.append(
                    {
                        "warning_id": str(i["incident_id"]),
                        "canonical_entity_id": canon_ent,
                        "entity_type": "GPU" if issue_cat == "gpu_thermal" else "HOST",
                        "issue_category": issue_cat,
                        "severity": sev,
                        "summary": disp_title,
                        "host_id": entry["host_id"],
                        "gpu_uuid": i.get("resource_id") if "GPU-" in str(i.get("resource_id") or "") else None,
                        "observed_at": entry["observed_at"],
                        "freshness": "FRESH",
                        "lifecycle_state": "ACKNOWLEDGED" if ack_state == "ACKNOWLEDGED" else "OPEN",
                        "measured_value": float(m_temp.group(1).replace(",", ".")) if m_temp else None,
                    }
                )
    except Exception as exc:
        sources["incidents"] = {"status": "UNAVAILABLE", "count": 0, "error": str(exc)[:120], "observed_at": now_utc.isoformat()}

    # 2. Pending Approval Plans
    try:
        with db_manager.session_scope() as s:
            props = s.execute(
                select(V4ActionProposalRecord).where(V4ActionProposalRecord.state == "PENDING_CONFIRMATION")
            ).scalars().all()
            valid_props = []
            for p in props:
                exp = _as_utc_dt(p.expires_at)
                if exp is None or exp > now_utc:
                    valid_props.append(p)
        sources["approvals"] = {"status": "OK" if valid_props else "EMPTY", "count": len(valid_props), "observed_at": now_utc.isoformat()}
        for p in valid_props:
            exp = _as_utc_dt(p.expires_at)
            items.append(
                {
                    "id": p.action_id,
                    "entity_type": "PLAN",
                    "source": "approvals",
                    "canonical_entity_id": p.action_id,
                    "issue_category": "pending_plan_approval",
                    "group_key": "pending_decisions",
                    "severity": "P1",
                    "overdue": False,
                    "due_at_vn": format_vn_datetime_human(exp, now_override=now_utc) if exp else None,
                    "title": f"Phương án chờ xác nhận: {p.action_type} trên {p.target_id}",
                    "status": p.state,
                }
            )
    except Exception as exc:
        sources["approvals"] = {"status": "UNAVAILABLE", "count": 0, "error": str(exc)[:120], "observed_at": now_utc.isoformat()}

    # 3. MRAM SSH Access Requests (preserving exact individual deadline & metadata)
    try:
        mram_svc = ctx.get("mram_service")
        if mram_svc is not None:
            p_reqs = list(mram_svc.list_requests_for_admin(status_filter="PENDING_APPROVAL") or [])
            n_reqs = list(mram_svc.list_requests_for_admin(status_filter="NEED_INFO") or [])
            reqs = p_reqs + n_reqs
        else:
            with db_manager.session_scope() as s:
                rows = s.execute(
                    select(ServerAccessRequestRecord).where(
                        ServerAccessRequestRecord.status.in_(["PENDING_APPROVAL", "NEED_INFO"])
                    )
                ).scalars().all()
                prof_ids = [r.member_id for r in rows if r.member_id]
                profs = (
                    {
                        p.member_id: p
                        for p in s.execute(select(MemberProfileRecord).where(MemberProfileRecord.member_id.in_(prof_ids))).scalars().all()
                    }
                    if prof_ids
                    else {}
                )
                reqs = []
                for r in rows:
                    p_rec = profs.get(r.member_id)
                    exp_dt = _as_utc_dt(r.review_expires_at)
                    rem_sec = int((exp_dt - now_utc).total_seconds()) if exp_dt else None
                    reqs.append(
                        {
                            "id": r.id,
                            "username": r.username,
                            "full_name": p_rec.full_name if p_rec else r.username,
                            "status": r.status,
                            "submitted_at": r.submitted_at.isoformat() if r.submitted_at else None,
                            "review_expires_at": exp_dt.isoformat() if exp_dt else None,
                            "remaining_review_seconds": rem_sec,
                            "requested_duration_days": r.requested_duration_days,
                            "gpu_requested": bool(r.gpu_requested),
                            "recommended_host": "workstation" if r.gpu_requested else None,
                        }
                    )
        sources["ssh_requests"] = {"status": "OK" if reqs else "EMPTY", "count": len(reqs), "observed_at": now_utc.isoformat()}
        for r in reqs:
            exp_dt = _as_utc_dt(r.get("review_expires_at") or r.get("review_due_at"))
            rem_sec = r.get("remaining_review_seconds")
            if rem_sec is None and exp_dt is not None:
                rem_sec = (exp_dt - now_utc).total_seconds()
            req_overdue = bool(exp_dt is not None and now_utc > exp_dt)
            uname = str(r.get("username") or "unknown")
            fname = str(r.get("full_name") or uname)
            gpu_tag = " (kèm GPU)" if r.get("gpu_requested") else ""
            dur_tag = f", {r['requested_duration_days']} ngày" if r.get("requested_duration_days") else ""
            due_str = format_vn_remaining_hours(rem_sec) if rem_sec is not None else ""
            items.append(
                {
                    "id": str(r.get("id")),
                    "entity_type": "SSH_REQUEST",
                    "source": "ssh_requests",
                    "canonical_entity_id": str(r.get("id")),
                    "issue_category": "ssh_access_request",
                    "group_key": "pending_decisions",
                    "actor_or_member": uname,
                    "full_name": fname,
                    "host_id": (r.get("recommendation") or {}).get("recommended_host_id") or r.get("recommended_host") or ("workstation" if r.get("gpu_requested") else None),
                    "severity": "P0" if req_overdue else "P1",
                    "overdue": req_overdue,
                    "has_sla": exp_dt is not None,
                    "review_due_at": exp_dt.isoformat() if exp_dt else None,
                    "due_at_vn": format_vn_datetime_human(exp_dt, now_override=now_utc) if exp_dt else None,
                    "remaining_review_seconds": rem_sec,
                    "gpu_requested": bool(r.get("gpu_requested")),
                    "title": (
                        f"{fname} (@{uname}) — xin cấp SSH{gpu_tag}{dur_tag}"
                        + (f" ({due_str})" if due_str else "")
                    ),
                    "status": str(r.get("status") or "PENDING_APPROVAL"),
                }
            )
    except Exception as exc:
        sources["ssh_requests"] = {"status": "UNAVAILABLE", "count": 0, "error": str(exc)[:120], "observed_at": now_utc.isoformat()}

    # 4. Repository Guard / Security Scans (dedup if incident already opened for the same repo)
    try:
        repo_fetcher = ctx.get("repo_fetcher")
        if repo_fetcher is not None:
            r_reqs = list(repo_fetcher() or [])
        elif "repo_requests" in ctx:
            r_reqs = list(ctx["repo_requests"] or [])
        else:
            lsvc = ctx.get("labops_service")
            if lsvc is not None and hasattr(lsvc, "list_repository_requests"):
                r_reqs = list(lsvc.list_repository_requests() or [])
            else:
                r_reqs = []
        pending_repos = [
            r for r in r_reqs if str(r.get("status") or "").upper() in {"PENDING", "PENDING_APPROVAL", "REVIEW_REQUIRED", "RISK_FOUND"}
        ]
        sources["repositories"] = {"status": "OK" if pending_repos else "EMPTY", "count": len(pending_repos), "observed_at": now_utc.isoformat()}
        for r in pending_repos:
            repo_name = str(r.get("repo_name") or r.get("canonical_repo") or r.get("id") or "repo")
            repo_key = (repo_name.lower(), "repo_security")
            if repo_key in dedup_keys:
                deduplicated_sources.append({"dropped_id": str(r.get("id") or repo_name), "kept_id": dedup_keys[repo_key]["id"], "reason": "same_repo_security_incident"})
                continue
            entry = {
                "id": str(r.get("id") or repo_name),
                "entity_type": "REPO",
                "source": "repositories",
                "canonical_entity_id": repo_name.lower(),
                "issue_category": "repo_security",
                "group_key": "security_repo",
                "severity": "P1",
                "overdue": False,
                "title": f"Repo {repo_name} đang chờ kiểm duyệt bảo mật",
                "status": str(r.get("status")),
            }
            items.append(entry)
            dedup_keys[repo_key] = entry
    except Exception as exc:
        sources["repositories"] = {"status": "UNAVAILABLE", "count": 0, "error": str(exc)[:120], "observed_at": now_utc.isoformat()}

    # 5. Actionable Tasks / Reminders vs Passive Watches (never mix passive watches into actionable tasks)
    watch_count = 0
    try:
        if task_service is not None:
            all_tasks = task_service.list_tasks(is_admin=True)
        else:
            with db_manager.session_scope() as s:
                rows = s.execute(
                    select(V4AssistantTaskRecord).where(V4AssistantTaskRecord.status.in_(["ACTIVE", "WAITING_CONDITION"]))
                ).scalars().all()
                all_tasks = [
                    {
                        "task_id": r.task_id,
                        "title": r.title,
                        "task_type": r.task_type,
                        "status": r.status,
                        "next_run_at": r.next_run_at.isoformat() if r.next_run_at else None,
                    }
                    for r in rows
                ]
        active_tasks = [
            t
            for t in all_tasks
            if str(t.get("status") or "").upper() in {"ACTIVE", "WAITING_CONDITION"}
            and str(t.get("task_type") or "").upper() not in {"WATCH", "WATCH_RULE", "PASSIVE_WATCH"}
        ]
        watch_count = sum(
            1
            for t in all_tasks
            if str(t.get("status") or "").upper() in {"ACTIVE", "WAITING_CONDITION"}
            and str(t.get("task_type") or "").upper() in {"WATCH", "WATCH_RULE", "PASSIVE_WATCH"}
        )
        with db_manager.session_scope() as s:
            w_rows = s.execute(select(V4WatchRuleRecord).where(V4WatchRuleRecord.status == "ACTIVE")).scalars().all()
            watch_count += len(w_rows)
        sources["tasks"] = {"status": "OK" if active_tasks else "EMPTY", "count": len(active_tasks), "observed_at": now_utc.isoformat()}
        sources["watches"] = {"status": "OK" if watch_count else "EMPTY", "count": watch_count, "observed_at": now_utc.isoformat()}
        for t in active_tasks:
            items.append(
                {
                    "id": str(t.get("task_id")),
                    "entity_type": "TASK",
                    "source": "tasks",
                    "canonical_entity_id": str(t.get("task_id")),
                    "issue_category": "actionable_task",
                    "group_key": "tasks",
                    "severity": "P2",
                    "overdue": False,
                    "title": f"Nhắc việc/Tác vụ cá nhân: {t.get('title') or t.get('task_id')}",
                    "status": str(t.get("status")),
                }
            )
    except Exception as exc:
        sources["tasks"] = {"status": "UNAVAILABLE", "count": 0, "error": str(exc)[:120], "observed_at": now_utc.isoformat()}
        sources["watches"] = {"status": "UNAVAILABLE", "count": 0, "error": str(exc)[:120], "observed_at": now_utc.isoformat()}

    # 6. Resource / Telemetry Warnings (dedup against open incidents by `(canonical_entity_id, issue_category)`)
    try:
        if telemetry_collector is not None:
            snap = telemetry_collector.collect_snapshot()
            obs = snap.get("collected_at") or now_utc.isoformat()
            warnings_added = 0
            for h in snap.get("hosts") or []:
                hid = str(h.get("host_id") or "")
                hname = str(h.get("hostname") or hid)
                canon_h = _canonical_host_name(hid or hname, hname)
                st = str(h.get("status") or "").upper()
                if st in {"OFFLINE", "STALE", "DEGRADED", "UNKNOWN"}:
                    cat = "host_offline" if st in {"OFFLINE", "UNREACHABLE"} else f"host_{st.lower()}"
                    key = (f"host:{canon_h}", "host_offline" if st == "OFFLINE" else cat)
                    dedup_hit = dedup_keys.get(key) or dedup_keys.get((f"host:{canon_h}", "host_offline"))
                    if dedup_hit is not None:
                        dedup_hit["telemetry_confirmed"] = True
                        dedup_hit["telemetry_observed_at"] = obs
                        deduplicated_sources.append({"dropped_id": f"host:{hid}", "kept_id": dedup_hit["id"], "reason": "same_host_offline_incident"})
                    else:
                        warnings_added += 1
                        w_entry = {
                            "id": f"host:{hid}",
                            "entity_type": "HOST",
                            "source": "telemetry",
                            "canonical_entity_id": f"host:{canon_h}",
                            "issue_category": cat,
                            "group_key": "infrastructure",
                            "host_id": canon_h,
                            "severity": "P1",
                            "overdue": False,
                            "title": f"Máy chủ {hname} hiện {st.lower()}",
                            "status": st,
                            "observed_at": obs,
                        }
                        items.append(w_entry)
                        dedup_keys[key] = w_entry
                        active_warnings.append(
                            {
                                "warning_id": f"host:{hid}",
                                "canonical_entity_id": f"host:{canon_h}",
                                "entity_type": "HOST",
                                "issue_category": cat,
                                "severity": "P1",
                                "summary": w_entry["title"],
                                "host_id": canon_h,
                                "observed_at": str(obs),
                                "freshness": "FRESH",
                                "lifecycle_state": "OPEN",
                            }
                        )
                dp = h.get("disk_usage_percent")
                if dp is not None and float(dp) >= 85.0:
                    d_key = (f"disk:{canon_h}", "disk_pressure")
                    if d_key in dedup_keys:
                        dedup_keys[d_key]["telemetry_confirmed"] = True
                        deduplicated_sources.append({"dropped_id": f"disk:{hid}", "kept_id": dedup_keys[d_key]["id"], "reason": "same_disk_pressure_incident"})
                    else:
                        warnings_added += 1
                        d_entry = {
                            "id": f"disk:{hid}",
                            "entity_type": "HOST",
                            "source": "telemetry",
                            "canonical_entity_id": f"disk:{canon_h}",
                            "issue_category": "disk_pressure",
                            "group_key": "infrastructure",
                            "host_id": canon_h,
                            "severity": "P1",
                            "overdue": False,
                            "title": f"Ổ đĩa trên {hname} đạt {dp}%",
                            "status": "WARNING",
                            "observed_at": obs,
                        }
                        items.append(d_entry)
                        dedup_keys[d_key] = d_entry
            sources["telemetry"] = {"status": "OK" if warnings_added or deduplicated_sources else "EMPTY", "count": warnings_added, "observed_at": obs}
        else:
            sources["telemetry"] = {"status": "UNAVAILABLE", "count": 0, "error": "No telemetry collector", "observed_at": now_utc.isoformat()}
    except Exception as exc:
        sources["telemetry"] = {"status": "UNAVAILABLE", "count": 0, "error": str(exc)[:120], "observed_at": now_utc.isoformat()}

    # Order strictly by group priority -> severity -> overdue -> canonical id so display & working context stay 1:1
    group_rank = {"infrastructure": 0, "security_repo": 1, "pending_decisions": 2, "tasks": 3}
    sev_rank = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
    items.sort(
        key=lambda it: (
            group_rank.get(str(it.get("group_key") or "tasks"), 9),
            sev_rank.get(str(it.get("severity") or "P2"), 9),
            0 if it.get("overdue") else 1,
            str(it.get("id")),
        )
    )
    unavailable_sources = [k for k, v in sources.items() if v.get("status") == "UNAVAILABLE"]

    rendered = format_daily_briefing_reply(
        items=items,
        sources=sources,
        unavailable_sources=unavailable_sources,
        date_vn=now_vn.strftime("%d/%m/%Y"),
        detail_level=detail_level,
        now_override=now_utc,
    )

    shown_limit = 15
    presented_items: List[Dict[str, Any]] = []
    hidden_items: List[Dict[str, Any]] = []
    for idx, it in enumerate(items, 1):
        base_ref = {
            "ordinal": idx,
            "display_index": idx if idx <= shown_limit else 0,
            "entity_type": str(it.get("entity_type") or "ITEM"),
            "entity_id": str(it["id"]),
            "label": str(it.get("title") or it["id"])[:300],
            "displayed_text": str(it.get("title") or it["id"])[:450],
            "actor_or_member": it.get("actor_or_member"),
            "host_id": it.get("host_id"),
            "status": str(it.get("status") or "") or None,
            "issue_category": it.get("issue_category"),
            "group_key": it.get("group_key"),
            "presentation_status": "SHOWN" if idx <= shown_limit else "HIDDEN",
            "metadata": {
                k: it[k]
                for k in ("severity", "overdue", "has_sla", "sla_due_at", "review_due_at", "gpu_requested", "full_name")
                if k in it and it[k] is not None
            },
        }
        if idx <= shown_limit:
            presented_items.append(base_ref)
        else:
            hidden_items.append(base_ref)

    return {
        "observed_at": now_utc.isoformat(),
        "date_vn": now_vn.strftime("%d/%m/%Y"),
        "total_items": len(items),
        "overdue_count": sum(1 for i in items if i.get("overdue")),
        "items": items[:shown_limit],
        "presented_items": presented_items,
        "hidden_items": hidden_items,
        "deduplicated_sources": deduplicated_sources,
        "active_warnings": active_warnings,
        "sources": sources,
        "unavailable_sources": unavailable_sources,
        "summary_vi": rendered,
    }


def format_daily_briefing_reply(
    *,
    items: List[Dict[str, Any]],
    sources: Dict[str, Dict[str, Any]],
    unavailable_sources: List[str],
    date_vn: str,
    detail_level: str = "L1_CONCISE",
    now_override: Optional[datetime] = None,
) -> str:
    if not items and not unavailable_sources:
        return f"Dạ Sếp, hiện tất cả nguồn theo dõi hôm nay ({date_vn}) đều chưa có sự cố mở, đơn chờ duyệt hay cảnh báo tài nguyên nào ạ."

    shown = items[:15]
    if not shown:
        lines = [f"Hiện chưa ghi nhận đầu việc cần xử lý ở các nguồn đã truy xuất ({date_vn})."]
        if unavailable_sources:
            lines.append(
                f"⚠️ Lưu ý: nguồn {', '.join(unavailable_sources)} hiện UNAVAILABLE (chưa truy xuất được) nên thống kê trên chưa đầy đủ."
            )
        return "\n".join(lines)

    infra = [(idx, it) for idx, it in enumerate(shown, 1) if it.get("group_key") == "infrastructure"]
    repos = [(idx, it) for idx, it in enumerate(shown, 1) if it.get("group_key") == "security_repo"]
    decisions = [(idx, it) for idx, it in enumerate(shown, 1) if it.get("group_key") == "pending_decisions"]
    tasks = [(idx, it) for idx, it in enumerate(shown, 1) if it.get("group_key") not in {"infrastructure", "security_repo", "pending_decisions"}]

    headline_parts = []
    if infra:
        headline_parts.append(f"{len(infra)} sự cố hạ tầng")
    if repos:
        headline_parts.append(f"{len(repos)} kho mã chờ kiểm duyệt")
    if decisions:
        headline_parts.append(f"{len(decisions)} đơn/phương án chờ duyệt")
    if tasks:
        headline_parts.append(f"{len(tasks)} tác vụ cần chú ý")

    lines: List[str] = [f"Dạ Sếp, hiện có {len(shown)} việc cần chú ý ({', '.join(headline_parts)}):"]

    def _format_item_line(idx: int, it: Dict[str, Any]) -> str:
        sev = str(it.get("severity") or "").upper()
        st = str(it.get("status") or "").upper()
        src = str(it.get("source") or "")
        tags: List[str] = []
        if src == "incidents":
            if sev in {"P0", "P1"}:
                tags.append(sev)
            if it.get("overdue"):
                tags.append("QUÁ HẠN SLA")
            elif st == "ACKNOWLEDGED":
                tags.append("đã tiếp nhận")
            else:
                tags.append("chưa tiếp nhận")
        elif it.get("overdue"):
            tags.append("QUÁ HẠN")
        tag_prefix = f"[{' - '.join(tags)}] " if tags else ""
        id_suffix = f" ({it['id']})" if detail_level == "L3_TECHNICAL_AUDIT" else ""
        return f"{idx}. {tag_prefix}{it['title']}{id_suffix}"

    if infra:
        lines.append("\n🖥 HẠ TẦNG CẦN KIỂM TRA")
        for idx, it in infra:
            lines.append(_format_item_line(idx, it))

    if repos:
        lines.append("\n📋 KIỂM DUYỆT BẢO MẬT MÃ NGUỒN")
        for idx, it in repos:
            lines.append(_format_item_line(idx, it))

    if decisions:
        ssh_decisions = [it for _, it in decisions if it.get("entity_type") == "SSH_REQUEST"]
        deadlines = [it.get("due_at_vn") for it in ssh_decisions if it.get("due_at_vn")]
        due_note = ""
        if len(ssh_decisions) > 1 and len(set(deadlines)) == 1:
            due_note = f" (hạn duyệt trước {deadlines[0]})"
        elif len(ssh_decisions) > 1 and deadlines:
            earliest = min(ssh_decisions, key=lambda x: x.get("remaining_review_seconds") or 1e9)
            due_note = f" (hạn sớm nhất trước {earliest.get('due_at_vn')})"
        lines.append(f"\n📋 CHỜ SẾP PHÊ DUYỆT{due_note}")
        for idx, it in decisions:
            lines.append(_format_item_line(idx, it))

    if tasks:
        lines.append("\n📋 NHẮC VIỆC & TÁC VỤ KHÁC")
        for idx, it in tasks:
            lines.append(_format_item_line(idx, it))

    if len(items) > 15:
        lines.append(f"\n... và {len(items) - 15} mục khác.")

    has_gpu_or_host_risk = any(it.get("issue_category") in {"gpu_thermal", "host_offline"} for _, it in infra)
    gpu_ssh_reqs = [it for _, it in decisions if it.get("entity_type") == "SSH_REQUEST" and it.get("gpu_requested")]
    if infra and gpu_ssh_reqs:
        lines.append(
            f"\n📌 ĐỀ XUẤT: Sếp nên xem phần hạ tầng trước vì có {len(gpu_ssh_reqs)} đơn xin SSH đang đề xuất dùng GPU trên cùng cụm này."
        )
    elif has_gpu_or_host_risk and len(shown) > 1:
        lines.append("\n📌 ĐỀ XUẤT: Sếp ưu tiên kiểm tra nhóm sự cố hạ tầng trước ạ.")

    if unavailable_sources:
        lines.append(
            f"⚠️ Lưu ý: nguồn {', '.join(unavailable_sources)} hiện UNAVAILABLE (chưa truy xuất được) nên danh sách trên có thể chưa đầy đủ."
        )
    return "\n".join(lines).strip()


def _as_utc_dt(val: Any) -> Optional[datetime]:
    if val is None:
        return None
    if isinstance(val, datetime):
        return val if val.tzinfo else val.replace(tzinfo=timezone.utc)
    if isinstance(val, str) and val.strip():
        try:
            dt = datetime.fromisoformat(val.strip().replace("Z", "+00:00"))
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except Exception:
            return None
    return None


def _resolve_time_window(time_scope: str, now_utc: datetime) -> tuple[str, datetime, datetime, datetime, datetime]:
    scope = str(time_scope or "today_vn").strip().lower()
    now_vn = now_utc.astimezone(VN_TZ)
    if scope == "yesterday_vn":
        y_start_vn = (now_vn - timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
        y_end_vn = now_vn.replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(microseconds=1)
        return "yesterday_vn", y_start_vn.astimezone(timezone.utc), y_end_vn.astimezone(timezone.utc), y_start_vn, y_end_vn
    if scope in {"rolling_24h", "24h"}:
        start_utc = now_utc - timedelta(hours=24)
        return "rolling_24h", start_utc, now_utc, start_utc.astimezone(VN_TZ), now_vn
    if scope in {"7d", "week"}:
        start_utc = now_utc - timedelta(days=7)
        return "7d", start_utc, now_utc, start_utc.astimezone(VN_TZ), now_vn
    start_vn = now_vn.replace(hour=0, minute=0, second=0, microsecond=0)
    return "today_vn", start_vn.astimezone(timezone.utc), now_utc, start_vn, now_vn


def _in_utc_window(ts: Any, start_utc: datetime, end_utc: datetime) -> tuple[bool, bool]:
    dt = _as_utc_dt(ts)
    if dt is None:
        return False, True
    return (start_utc <= dt <= end_utc), False


def get_admin_work_summary(
    *,
    db_manager: DatabaseManager,
    telemetry_collector: Any = None,
    incident_engine: Any = None,
    task_service: Any = None,
    service_context: Optional[Dict[str, Any]] = None,
    time_scope: str = "today_vn",
    stale_ttl_seconds: int = 300,
    now_override: Optional[datetime] = None,
) -> Dict[str, Any]:
    """
    Operations Intelligence 8-bucket summary (`§12`, P4):
    separates actionable items vs passive monitoring, enforces Asia/Ho_Chi_Minh calendar day vs rolling 24h,
    retains dateless critical items explicitly, and distinguishes ACKED vs RESOLVED & APPROVED vs PROVISIONED.
    """
    now_utc = _as_utc_dt(now_override) or datetime.now(timezone.utc)
    scope_norm, win_start_utc, win_end_utc, win_start_vn, win_end_vn = _resolve_time_window(time_scope, now_utc)
    ctx = dict(service_context or {})

    pending_approvals: List[Dict[str, Any]] = []
    open_incidents: List[Dict[str, Any]] = []
    actionable_tasks_reminders: List[Dict[str, Any]] = []
    passive_monitoring: List[Dict[str, Any]] = []
    completed_admin_actions: List[Dict[str, Any]] = []
    active_gpu_workloads: List[Dict[str, Any]] = []
    security_findings: List[Dict[str, Any]] = []
    unresolved_or_unknown_executions: List[Dict[str, Any]] = []
    source_statuses: Dict[str, Dict[str, Any]] = {}

    # 1. Pending Approvals (Action Plans + SSH Access Requests)
    try:
        with db_manager.session_scope() as s:
            props = s.execute(
                select(V4ActionProposalRecord).where(V4ActionProposalRecord.state == "PENDING_CONFIRMATION")
            ).scalars().all()
            plan_cnt = 0
            for p in props:
                exp = _as_utc_dt(p.expires_at)
                if exp is None or exp > now_utc:
                    plan_cnt += 1
                    created_dt = _as_utc_dt(p.created_at)
                    pending_approvals.append(
                        {
                            "id": p.action_id,
                            "entity_type": "PLAN",
                            "action_type": p.action_type,
                            "target_id": p.target_id,
                            "risk_tier": p.risk_tier,
                            "confirmation_mode": p.confirmation_mode,
                            "status": p.state,
                            "timestamp_missing": created_dt is None,
                            "created_at": created_dt.isoformat() if created_dt else None,
                            "title": f"Phương án chờ duyệt ({p.risk_tier}): {p.action_type} trên {p.target_id}",
                        }
                    )
        source_statuses["approvals"] = {"status": "OK" if plan_cnt else "EMPTY", "count": plan_cnt, "observed_at": now_utc.isoformat()}
    except Exception as exc:
        source_statuses["approvals"] = {"status": "UNAVAILABLE", "count": 0, "error": str(exc)[:120], "observed_at": now_utc.isoformat()}

    try:
        mram_svc = ctx.get("mram_service")
        all_reqs: List[Dict[str, Any]] = []
        if mram_svc is not None and hasattr(mram_svc, "list_requests_for_admin"):
            for st_flt in ("PENDING_APPROVAL", "NEED_INFO", "APPROVED", "PROVISIONED", "ACTIVE", "REJECTED"):
                all_reqs.extend(list(mram_svc.list_requests_for_admin(status_filter=st_flt) or []))
        else:
            with db_manager.session_scope() as s:
                req_rows = s.execute(select(ServerAccessRequestRecord)).scalars().all()
                for r in req_rows:
                    meta = dict(r.metadata_json or {})
                    all_reqs.append(
                        {
                            "id": r.id,
                            "username": r.username,
                            "status": r.status,
                            "submitted_at": r.submitted_at,
                            "decided_at": r.decided_at,
                            "updated_at": r.updated_at,
                            "decided_by": r.decided_by,
                            "provisioned_at": meta.get("provisioned_at") or meta.get("ssh_provisioned_at"),
                            "ssh_state": meta.get("ssh_access_state") or meta.get("provisioning_status"),
                        }
                    )
        pend_req_cnt = 0
        for r in all_reqs:
            st = str(r.get("status") or "").upper()
            if st in {"PENDING_APPROVAL", "NEED_INFO", "PENDING"}:
                pend_req_cnt += 1
                sub_dt = _as_utc_dt(r.get("submitted_at"))
                pending_approvals.append(
                    {
                        "id": str(r["id"]),
                        "entity_type": "SSH_REQUEST",
                        "actor_or_member": str(r.get("username") or ""),
                        "status": st,
                        "timestamp_missing": sub_dt is None,
                        "submitted_at": sub_dt.isoformat() if sub_dt else None,
                        "title": f"Đơn SSH chờ duyệt: @{r.get('username', 'unknown')}",
                    }
                )
            elif st in {"APPROVED", "PROVISIONED", "ACTIVE", "REJECTED", "REVOKED"}:
                act_ts = r.get("decided_at") or r.get("updated_at")
                in_win, ts_miss = _in_utc_window(act_ts, win_start_utc, win_end_utc)
                if in_win:
                    prov_done = bool(
                        st in {"PROVISIONED", "ACTIVE"}
                        or str(r.get("ssh_state") or "").upper() in {"PROVISIONED", "ACTIVE"}
                        or r.get("provisioned_at")
                    )
                    if st == "APPROVED" and not prov_done:
                        stage = "APPROVED_PENDING_PROVISION"
                        label = f"Đã duyệt hồ sơ SSH cho @{r.get('username')} (chờ cấp tài khoản SSH)"
                    elif prov_done:
                        stage = "PROVISIONED"
                        label = f"Đã duyệt & hoàn tất cấp SSH cho @{r.get('username')}"
                    else:
                        stage = st
                        label = f"Đơn SSH @{r.get('username')}: trạng thái {st}"
                    act_dt = _as_utc_dt(act_ts)
                    completed_admin_actions.append(
                        {
                            "id": str(r["id"]),
                            "source": "ssh_requests",
                            "entity_type": "SSH_REQUEST",
                            "actor_or_member": str(r.get("username") or ""),
                            "action_stage": stage,
                            "status": st,
                            "provisioned": prov_done,
                            "timestamp_missing": ts_miss,
                            "acted_at": act_dt.isoformat() if act_dt else None,
                            "summary": label,
                        }
                    )
        source_statuses["ssh_requests"] = {"status": "OK" if pend_req_cnt else "EMPTY", "count": pend_req_cnt, "observed_at": now_utc.isoformat()}
    except PermissionError as exc:
        source_statuses["ssh_requests"] = {"status": "DENIED", "count": 0, "error": str(exc)[:120], "observed_at": now_utc.isoformat()}
    except Exception as exc:
        source_statuses["ssh_requests"] = {"status": "UNAVAILABLE", "count": 0, "error": str(exc)[:120], "observed_at": now_utc.isoformat()}

    # 2. Incidents (retain dateless critical items explicitly; separate ACKED vs RESOLVED; ONLY mark overdue with real SLA)
    inc_dedup_keys: set[tuple[str, str]] = set()
    try:
        if incident_engine is not None and hasattr(incident_engine, "list_incidents"):
            raw_incs = list(incident_engine.list_incidents(limit=200) or [])
        else:
            with db_manager.session_scope() as s:
                rows = s.execute(select(IncidentRecord).limit(200)).scalars().all()
                raw_incs = [
                    {
                        "incident_id": r.incident_id,
                        "event_type": r.event_type,
                        "severity": r.severity,
                        "status": r.status,
                        "resource_id": r.resource_id,
                        "title": r.title,
                        "host_id": r.host_id,
                        "evidence_json": dict(r.evidence_json or {}),
                        "detected_at": r.detected_at,
                        "acknowledged_at": r.acknowledged_at,
                        "resolved_at": r.resolved_at,
                        "acknowledged_by": r.acknowledged_by,
                        "resolved_by": r.resolved_by,
                    }
                    for r in rows
                ]
        for inc in raw_incs:
            st = str(inc.get("status") or "").upper()
            det_dt = _as_utc_dt(inc.get("detected_at"))
            if st in {"OPEN", "ACKNOWLEDGED", "RECOVERING", "INVESTIGATING"}:
                ts_missing = det_dt is None
                sla_dt = _extract_sla_due_dt(inc)
                overdue = bool(sla_dt is not None and now_utc > sla_dt)
                ack_state = "ACKED" if st == "ACKNOWLEDGED" else "OPEN"
                canon_ent, issue_cat, _ = _classify_incident_issue(inc)
                inc_dedup_keys.add((canon_ent, issue_cat))
                clean_title = _humanize_briefing_incident_title(inc, issue_category=issue_cat, detail_level="L1_CONCISE")
                tag_parts = [str(inc.get("severity") or "P1")]
                if overdue:
                    tag_parts.append("QUÁ HẠN SLA")
                elif ack_state == "ACKED":
                    tag_parts.append("đã tiếp nhận")
                if ts_missing:
                    tag_parts.append("thiếu mốc giờ")
                open_incidents.append(
                    {
                        "id": str(inc["incident_id"]),
                        "entity_type": "INCIDENT",
                        "canonical_entity_id": canon_ent,
                        "issue_category": issue_cat,
                        "severity": str(inc.get("severity") or "P1"),
                        "status": st,
                        "ack_state": ack_state,
                        "host_id": _canonical_host_name(inc.get("host_id") or inc.get("resource_id"), str(inc.get("title") or "")) or inc.get("host_id"),
                        "overdue": overdue,
                        "has_sla": sla_dt is not None,
                        "timestamp_missing": ts_missing,
                        "detected_at": det_dt.isoformat() if det_dt else None,
                        "title": f"[{' - '.join(tag_parts)}] {clean_title}",
                    }
                )
            # Track incident acknowledge vs resolve history within window
            if st in {"RESOLVED", "CLOSED"}:
                in_res, _ = _in_utc_window(inc.get("resolved_at") or inc.get("updated_at"), win_start_utc, win_end_utc)
                if in_res:
                    r_dt = _as_utc_dt(inc.get("resolved_at") or inc.get("updated_at"))
                    clean_t = _humanize_briefing_incident_title(inc, issue_category="resolved", detail_level="L1_CONCISE")
                    completed_admin_actions.append(
                        {
                            "id": str(inc["incident_id"]),
                            "source": "incidents",
                            "entity_type": "INCIDENT",
                            "action_stage": "RESOLVED",
                            "status": st,
                            "timestamp_missing": r_dt is None,
                            "acted_at": r_dt.isoformat() if r_dt else None,
                            "summary": f"Đã xử lý xong sự cố {inc['incident_id']}: {clean_t}",
                        }
                    )
            elif st == "ACKNOWLEDGED":
                in_ack, _ = _in_utc_window(inc.get("acknowledged_at"), win_start_utc, win_end_utc)
                if in_ack:
                    a_dt = _as_utc_dt(inc.get("acknowledged_at"))
                    clean_t = _humanize_briefing_incident_title(inc, issue_category="acked", detail_level="L1_CONCISE")
                    completed_admin_actions.append(
                        {
                            "id": str(inc["incident_id"]),
                            "source": "incidents",
                            "entity_type": "INCIDENT",
                            "action_stage": "ACKED",
                            "status": "ACKNOWLEDGED",
                            "timestamp_missing": a_dt is None,
                            "acted_at": a_dt.isoformat() if a_dt else None,
                            "summary": f"Đã tiếp nhận sự cố {inc['incident_id']} (đang xử lý, chưa đóng): {clean_t}",
                        }
                    )
        source_statuses["incidents"] = {"status": "OK" if open_incidents else "EMPTY", "count": len(open_incidents), "observed_at": now_utc.isoformat()}
    except Exception as exc:
        source_statuses["incidents"] = {"status": "UNAVAILABLE", "count": 0, "error": str(exc)[:120], "observed_at": now_utc.isoformat()}

    # 3 & 4. Actionable Tasks / Reminders vs Passive Monitoring Watches
    try:
        if task_service is not None:
            raw_tasks = list(task_service.list_tasks(is_admin=True) or [])
        else:
            with db_manager.session_scope() as s:
                t_rows = s.execute(select(V4AssistantTaskRecord)).scalars().all()
                raw_tasks = [
                    {
                        "task_id": r.task_id,
                        "task_type": r.task_type,
                        "title": r.title,
                        "status": r.status,
                        "owner_id": r.owner_id,
                        "next_run_at": r.next_run_at,
                        "last_run_at": r.last_run_at,
                        "deadline_at": r.deadline_at,
                    }
                    for r in t_rows
                ]
        for t in raw_tasks:
            st = str(t.get("status") or "").upper()
            ttype = str(t.get("task_type") or "").upper()
            is_watch = ttype in {"WATCH", "WATCH_RULE", "PASSIVE_WATCH"}
            if st in {"ACTIVE", "WAITING_CONDITION"}:
                if is_watch:
                    passive_monitoring.append(
                        {
                            "id": str(t.get("task_id")),
                            "entity_type": "WATCH",
                            "title": str(t.get("title") or t.get("task_id")),
                            "status": st,
                        }
                    )
                else:
                    n_dt = _as_utc_dt(t.get("next_run_at") or t.get("deadline_at"))
                    actionable_tasks_reminders.append(
                        {
                            "id": str(t.get("task_id")),
                            "entity_type": "TASK",
                            "task_type": ttype,
                            "status": st,
                            "timestamp_missing": n_dt is None,
                            "next_run_at": n_dt.isoformat() if n_dt else None,
                            "title": f"Nhắc việc: {t.get('title') or t.get('task_id')}",
                        }
                    )
        with db_manager.session_scope() as s:
            w_rows = s.execute(select(V4WatchRuleRecord).where(V4WatchRuleRecord.status == "ACTIVE")).scalars().all()
            seen_w = {w["id"] for w in passive_monitoring}
            for w in w_rows:
                if w.task_id in seen_w or w.rule_id in seen_w:
                    continue
                passive_monitoring.append(
                    {
                        "id": w.rule_id,
                        "entity_type": "WATCH_RULE",
                        "target_id": w.target_id,
                        "metric": w.metric,
                        "threshold": w.threshold,
                        "status": w.status,
                        "title": f"Theo dõi thụ động {w.target_id}: {w.metric} {w.comparator} {w.threshold}",
                    }
                )
        source_statuses["tasks"] = {"status": "OK" if actionable_tasks_reminders else "EMPTY", "count": len(actionable_tasks_reminders), "observed_at": now_utc.isoformat()}
        source_statuses["watches"] = {"status": "OK" if passive_monitoring else "EMPTY", "count": len(passive_monitoring), "observed_at": now_utc.isoformat()}
    except Exception as exc:
        source_statuses["tasks"] = {"status": "UNAVAILABLE", "count": 0, "error": str(exc)[:120], "observed_at": now_utc.isoformat()}
        source_statuses["watches"] = {"status": "UNAVAILABLE", "count": 0, "error": str(exc)[:120], "observed_at": now_utc.isoformat()}

    # 5 & 8. V5 Executions, Decisions & Audit History (keep real admin actions; do NOT bloat with read-only tool calls)
    try:
        with db_manager.session_scope() as s:
            ex_rows = s.execute(select(V5ExecutionRecord)).scalars().all()
            prop_map = {
                p.action_id: p
                for p in s.execute(select(V4ActionProposalRecord)).scalars().all()
            }
            act_label_vi = {
                "ack_incident": "tiếp nhận sự cố",
                "resolve_incident": "đóng sự cố",
                "update_storage_quota": "điều chỉnh dung lượng lưu trữ",
                "approve_ssh_request": "duyệt đơn cấp SSH",
                "reject_ssh_request": "từ chối đơn SSH",
                "rotate_ssh_key": "xoay khóa SSH",
                "create_watch": "tạo quy tắc theo dõi",
                "create_reminder": "tạo nhắc việc",
            }
            for ex in ex_rows:
                prop = prop_map.get(ex.approval_unit_id)
                st = str(ex.status or "").upper()
                ts_ref = ex.reconciled_at or ex.claimed_at
                in_win, ts_miss = _in_utc_window(ts_ref, win_start_utc, win_end_utc)
                act_type = prop.action_type if prop else "unknown_operation"
                tgt_id = prop.target_id if prop else ex.approval_unit_id
                act_vi = act_label_vi.get(act_type, act_type)
                if st in {"UNKNOWN", "PARTIAL", "FAILED", "EXECUTING"}:
                    unresolved_or_unknown_executions.append(
                        {
                            "id": ex.operation_id,
                            "plan_id": ex.approval_unit_id,
                            "entity_type": "EXECUTION",
                            "action_type": act_type,
                            "target_id": tgt_id,
                            "status": st,
                            "timestamp_missing": ts_miss,
                            "claimed_at": _as_utc_dt(ex.claimed_at).isoformat() if ex.claimed_at else None,
                            "title": f"Thao tác {act_vi} trên {tgt_id} chưa hoàn tất",
                        }
                    )
                if in_win and st in {"SUCCEEDED", "VERIFIED_SUCCEEDED", "ACCEPTED", "PARTIAL", "FAILED", "UNKNOWN"}:
                    dt_ref = _as_utc_dt(ts_ref)
                    completed_admin_actions.append(
                        {
                            "id": ex.operation_id,
                            "source": "v5_executions",
                            "entity_type": "EXECUTION",
                            "action_stage": st,
                            "status": st,
                            "action_type": act_type,
                            "target_id": tgt_id,
                            "timestamp_missing": ts_miss,
                            "acted_at": dt_ref.isoformat() if dt_ref else None,
                            "summary": f"Đã thực hiện {act_vi} trên {tgt_id}",
                        }
                    )
            aud_rows = s.execute(select(AgentToolAuditRecord).order_by(AgentToolAuditRecord.created_at.desc()).limit(100)).scalars().all()
            audit_in_win = 0
            for a in aud_rows:
                in_win, _ = _in_utc_window(a.created_at, win_start_utc, win_end_utc)
                if in_win:
                    audit_in_win += 1
        source_statuses["executions"] = {"status": "OK" if completed_admin_actions else "EMPTY", "count": len(completed_admin_actions), "observed_at": now_utc.isoformat()}
        source_statuses["audit_log"] = {"status": "OK" if audit_in_win else "EMPTY", "count": audit_in_win, "observed_at": now_utc.isoformat()}
    except Exception as exc:
        source_statuses["executions"] = {"status": "UNAVAILABLE", "count": 0, "error": str(exc)[:120], "observed_at": now_utc.isoformat()}
        source_statuses["audit_log"] = {"status": "UNAVAILABLE", "count": 0, "error": str(exc)[:120], "observed_at": now_utc.isoformat()}

    # 6. Active GPU Workloads & Telemetry Freshness (dedup against open incidents!)
    try:
        if telemetry_collector is None:
            source_statuses["telemetry"] = {"status": "NOT_CONFIGURED", "count": 0, "observed_at": now_utc.isoformat()}
            source_statuses["gpu_workloads"] = {"status": "NOT_CONFIGURED", "count": 0, "observed_at": now_utc.isoformat()}
        else:
            snap = telemetry_collector.collect_snapshot() or {}
            obs_dt = _as_utc_dt(snap.get("collected_at"))
            age_s = (now_utc - obs_dt).total_seconds() if obs_dt is not None else None
            stale = age_s is not None and age_s > stale_ttl_seconds
            host_issues: List[Dict[str, Any]] = []
            has_partial = False
            gpu_cnt = 0
            for h in snap.get("hosts") or []:
                hst = str(h.get("status") or "ONLINE").upper()
                hid = str(h.get("host_id") or h.get("hostname") or "unknown")
                hname = str(h.get("hostname") or hid)
                canon_h = _canonical_host_name(hid or hname, hname)
                if hst in {"OFFLINE", "STALE", "DEGRADED", "UNKNOWN"}:
                    has_partial = True
                    cat_h = "host_offline" if hst in {"OFFLINE", "UNREACHABLE"} else f"host_{hst.lower()}"
                    if (f"host:{canon_h}", "host_offline") not in inc_dedup_keys and (f"host:{canon_h}", cat_h) not in inc_dedup_keys:
                        host_issues.append({"id": f"host:{hid}", "entity_type": "HOST", "host_id": hid, "status": hst, "title": f"Máy chủ {hname} hiện chưa xác minh kết nối"})
                dp = h.get("disk_usage_percent")
                if dp is not None and float(dp) >= 85.0:
                    if (f"disk:{canon_h}", "disk_pressure") not in inc_dedup_keys:
                        host_issues.append({"id": f"disk:{hid}", "entity_type": "HOST", "host_id": hid, "status": "WARNING", "title": f"Ổ đĩa {hname} đạt {dp}%"})
                for p in (h.get("gpu_processes") or h.get("processes") or []):
                    gpu_cnt += 1
                    active_gpu_workloads.append(
                        {
                            "id": f"{hid}:pid:{p.get('pid')}",
                            "entity_type": "GPU_PROCESS",
                            "host_id": hid,
                            "pid": p.get("pid"),
                            "actor_or_member": p.get("username") or p.get("user"),
                            "status": str(p.get("state") or "IN_USE"),
                            "memory_used_mb": p.get("memory_used_mb") or p.get("vram_used_mb"),
                            "title": f"Tiến trình GPU PID {p.get('pid')} trên {hid} ({p.get('username') or 'chưa xác minh'})",
                        }
                    )
            lsvc = ctx.get("labops_service")
            if lsvc is not None and hasattr(lsvc, "list_jobs"):
                for jb in (lsvc.list_jobs() or []):
                    jst = str(jb.get("status") or "").upper()
                    jid = str(jb.get("job_id") or jb.get("id") or "")
                    if not jid:
                        continue
                    if jst in {"RUNNING", "ACTIVE", "QUEUED"}:
                        gpu_cnt += 1
                        active_gpu_workloads.append(
                            {
                                "id": jid,
                                "entity_type": "JOB",
                                "host_id": jb.get("host_id"),
                                "actor_or_member": jb.get("username") or jb.get("owner"),
                                "status": jst,
                                "title": f"Job GPU đang chạy {jid} ({jb.get('username') or 'chưa rõ'})",
                            }
                        )
            security_findings.extend(host_issues)
            t_status = "STALE" if stale else ("PARTIAL" if has_partial else ("OK" if (snap.get("hosts") or host_issues) else "EMPTY"))
            source_statuses["telemetry"] = {
                "status": t_status,
                "count": len(snap.get("hosts") or []),
                "observed_at": obs_dt.isoformat() if obs_dt else now_utc.isoformat(),
                "freshness_seconds": int(age_s) if age_s is not None else None,
            }
            source_statuses["gpu_workloads"] = {
                "status": "STALE" if stale else ("OK" if active_gpu_workloads else "EMPTY"),
                "count": len(active_gpu_workloads),
                "observed_at": obs_dt.isoformat() if obs_dt else now_utc.isoformat(),
            }
    except Exception as exc:
        source_statuses["telemetry"] = {"status": "UNAVAILABLE", "count": 0, "error": str(exc)[:120], "observed_at": now_utc.isoformat()}
        source_statuses["gpu_workloads"] = {"status": "UNAVAILABLE", "count": 0, "error": str(exc)[:120], "observed_at": now_utc.isoformat()}

    # 7. Repository Security Scans
    try:
        lsvc = ctx.get("labops_service")
        repo_fetcher = ctx.get("repo_fetcher")
        if repo_fetcher is not None:
            r_reqs = list(repo_fetcher() or [])
            configured = True
        elif "repo_requests" in ctx:
            r_reqs = list(ctx["repo_requests"] or [])
            configured = True
        elif lsvc is not None and hasattr(lsvc, "list_repository_requests"):
            r_reqs = list(lsvc.list_repository_requests() or [])
            configured = True
        else:
            r_reqs = []
            configured = False
        if not configured:
            source_statuses["repositories"] = {"status": "NOT_CONFIGURED", "count": 0, "observed_at": now_utc.isoformat()}
        else:
            pending_repos = [
                r
                for r in r_reqs
                if str(r.get("status") or "").upper() in {"PENDING", "PENDING_APPROVAL", "REVIEW_REQUIRED", "RISK_FOUND"}
            ]
            source_statuses["repositories"] = {"status": "OK" if pending_repos else "EMPTY", "count": len(pending_repos), "observed_at": now_utc.isoformat()}
            for r in pending_repos:
                rid = str(r.get("request_id") or r.get("id") or "repo")
                repo_lbl = str(r.get("repo_name") or r.get("canonical_repo") or r.get("repo_url") or rid)
                if (repo_lbl.lower(), "repo_security") in inc_dedup_keys or (repo_lbl.lower(), "repo_rescan_failed") in inc_dedup_keys:
                    continue
                security_findings.append(
                    {
                        "id": rid,
                        "entity_type": "REPO",
                        "status": str(r.get("status") or "REVIEW_REQUIRED"),
                        "title": f"Kiểm tra kho mã {repo_lbl}",
                    }
                )
    except PermissionError as exc:
        source_statuses["repositories"] = {"status": "DENIED", "count": 0, "error": str(exc)[:120], "observed_at": now_utc.isoformat()}
    except Exception as exc:
        source_statuses["repositories"] = {"status": "UNAVAILABLE", "count": 0, "error": str(exc)[:120], "observed_at": now_utc.isoformat()}

    # Ordered presented_items covering actionable / urgent items consistently
    ordered_candidates = (
        pending_approvals
        + unresolved_or_unknown_executions
        + open_incidents
        + actionable_tasks_reminders
        + security_findings
    )
    presented_items: List[Dict[str, Any]] = []
    for idx, item in enumerate(ordered_candidates[:25], 1):
        presented_items.append(
            {
                "ordinal": idx,
                "entity_type": str(item.get("entity_type") or "ITEM"),
                "entity_id": str(item.get("id") or ""),
                "label": str(item.get("title") or item.get("id") or "")[:300],
                "actor_or_member": item.get("actor_or_member"),
                "host_id": item.get("host_id"),
                "pid": item.get("pid"),
                "status": str(item.get("status") or "") or None,
            }
        )

    degraded_sources = [
        k for k, v in source_statuses.items() if str(v.get("status") or "").upper() in {"UNAVAILABLE", "STALE", "PARTIAL", "DENIED"}
    ]

    if not presented_items and not degraded_sources:
        summary_vi = "Dạ Sếp, hiện chưa ghi nhận đơn chờ duyệt, sự cố mở hay nhắc việc cần Sếp xử lý ngay ạ."
        if passive_monitoring:
            summary_vi += f" (Có {len(passive_monitoring)} quy tắc giám sát thụ động đang chạy nền bình thường.)"
    else:
        sum_lines = ["Dạ Sếp, em tổng hợp đầu việc vận hành đang cần xử lý:"]
        for it in presented_items[:15]:
            sum_lines.append(f"{it['ordinal']}. {it['label']} ({it['entity_id']})")
        if len(presented_items) > 15:
            sum_lines.append(f"... và {len(presented_items) - 15} mục khác.")
        if passive_monitoring:
            sum_lines.append(
                f"ℹ️ Giám sát thụ động đang bật ({len(passive_monitoring)} quy tắc chạy nền, không cần duyệt thủ công)."
            )
        if degraded_sources:
            sum_lines.append("⚠️ Một số nguồn giám sát chưa cập nhật đầy đủ nên số liệu có thể chưa hoàn chỉnh.")
        summary_vi = "\n".join(sum_lines)

    return {
        "observed_at": now_utc.isoformat(),
        "time_scope": scope_norm,
        "window_start_vn": win_start_vn.isoformat(),
        "window_end_vn": win_end_vn.isoformat(),
        "window_start_utc": win_start_utc.isoformat(),
        "window_end_utc": win_end_utc.isoformat(),
        "buckets": {
            "pending_approvals": pending_approvals,
            "open_incidents": open_incidents,
            "actionable_tasks_reminders": actionable_tasks_reminders,
            "passive_monitoring": passive_monitoring,
            "completed_admin_actions": completed_admin_actions,
            "active_gpu_workloads": active_gpu_workloads,
            "security_findings": security_findings,
            "unresolved_or_unknown_executions": unresolved_or_unknown_executions,
        },
        "counts": {
            "pending_approvals": len(pending_approvals),
            "open_incidents": len(open_incidents),
            "actionable_tasks_reminders": len(actionable_tasks_reminders),
            "passive_monitoring": len(passive_monitoring),
            "completed_admin_actions": len(completed_admin_actions),
            "active_gpu_workloads": len(active_gpu_workloads),
            "security_findings": len(security_findings),
            "unresolved_or_unknown_executions": len(unresolved_or_unknown_executions),
            "total_actionable": len(ordered_candidates),
        },
        "source_statuses": source_statuses,
        "degraded_sources": degraded_sources,
        "presented_items": presented_items,
        "summary_vi": summary_vi,
    }


def get_admin_work_history(
    *,
    db_manager: DatabaseManager,
    telemetry_collector: Any = None,
    incident_engine: Any = None,
    task_service: Any = None,
    service_context: Optional[Dict[str, Any]] = None,
    time_scope: str = "today_vn",
    now_override: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Chronological operations work-history report (`§12`) for `"lịch sử công việc"` / `"đã làm những gì"`."""
    from app.services.assistant_v5.response_intelligence import format_vn_datetime_human

    base = get_admin_work_summary(
        db_manager=db_manager,
        telemetry_collector=telemetry_collector,
        incident_engine=incident_engine,
        task_service=task_service,
        service_context=service_context,
        time_scope=time_scope,
        now_override=now_override,
    )
    b = base["buckets"]
    completed = b["completed_admin_actions"]
    unresolved = b["unresolved_or_unknown_executions"]
    pending = b["pending_approvals"] + b["open_incidents"]
    passive = b["passive_monitoring"]
    scope_vi = {
        "today_vn": "hôm nay",
        "yesterday_vn": "hôm qua",
        "rolling_24h": "24 giờ qua",
        "7d": "7 ngày qua",
    }.get(base["time_scope"], "hôm nay")
    stage_vi = {
        "VERIFIED_SUCCEEDED": "đã hoàn tất",
        "SUCCEEDED": "đã hoàn tất",
        "ACCEPTED": "đã tiếp nhận xử lý",
        "RESOLVED": "đã xử lý xong",
        "ACKED": "đã tiếp nhận",
        "PROVISIONED": "đã cấp tài khoản SSH",
        "APPROVED_PENDING_PROVISION": "đã duyệt, chờ cấp tài khoản",
    }

    lines = [f"Dạ Sếp, em gửi lịch sử công việc quản trị {scope_vi}:"]
    lines.append("\n📋 CÔNG VIỆC QUẢN TRỊ ĐÃ GHI NHẬN")
    if completed:
        for idx, act in enumerate(completed[:15], 1):
            ts_note = "chưa có mốc giờ" if act.get("timestamp_missing") else format_vn_datetime_human(act.get("acted_at"), now_override=now_override)
            st_lbl = stage_vi.get(str(act.get("action_stage") or "").upper(), "đã ghi nhận")
            lines.append(f"• {act['summary']} ({st_lbl}, {ts_note})")
    else:
        lines.append("• Chưa ghi nhận thao tác quản trị hoặc phê duyệt nào hoàn tất trong khoảng thời gian này.")

    if unresolved:
        lines.append(f"\n⚠️ THAO TÁC CHƯA HOÀN TẤT ({len(unresolved)})")
        for u in unresolved[:5]:
            lines.append(f"• {u['title']}")

    if pending:
        lines.append("\n📋 CÔNG VIỆC ĐANG CHỜ XỬ LÝ")
        lines.append(
            f"• Hiện còn {len(b['pending_approvals'])} đơn/phương án chờ duyệt và {len(b['open_incidents'])} sự cố đang mở."
        )
    if passive:
        lines.append(f"\nℹ️ Hệ thống có {len(passive)} quy tắc theo dõi tự động đang chạy nền.")
    if base["degraded_sources"]:
        lines.append("\nMột số nguồn dữ liệu giám sát hiện chưa cập nhật đầy đủ nên lịch sử hiển thị theo các nguồn đang truy xuất được.")

    base["summary_vi"] = "\n".join(lines).strip()
    return base


def get_admin_pending_decisions(
    *,
    db_manager: DatabaseManager,
    telemetry_collector: Any = None,
    incident_engine: Any = None,
    task_service: Any = None,
    service_context: Optional[Dict[str, Any]] = None,
    time_scope: str = "today_vn",
    now_override: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Pending-decisions summary separating urgent admin decisions from passive watches (`§12`)."""
    base = get_admin_work_summary(
        db_manager=db_manager,
        telemetry_collector=telemetry_collector,
        incident_engine=incident_engine,
        task_service=task_service,
        service_context=service_context,
        time_scope=time_scope,
        now_override=now_override,
    )
    b = base["buckets"]
    presented = base["presented_items"]
    passive = b["passive_monitoring"]

    if not presented and not base["degraded_sources"]:
        msg = "Dạ Sếp, hiện chưa có đơn chờ duyệt, sự cố mở hay nhắc việc cần Sếp xử lý ngay ạ."
        if passive:
            msg += f" (Có {len(passive)} quy tắc giám sát thụ động đang chạy nền bình thường.)"
    else:
        lines = ["Dạ Sếp, các đầu việc và quyết định đang chờ Sếp xử lý:"]
        for it in presented[:15]:
            lines.append(f"{it['ordinal']}. {it['label']} ({it['entity_id']})")
        if passive:
            lines.append(f"ℹ️ Giám sát thụ động đang bật ({len(passive)} quy tắc chạy nền) — không cần duyệt thủ công.")
        if base["degraded_sources"]:
            lines.append("⚠️ Lưu ý một số nguồn dữ liệu giám sát hiện chưa cập nhật đầy đủ.")
        msg = "\n".join(lines)

    base["summary_vi"] = msg
    return base


def _fmt_vi_num(val: Any, decimals: int = 1) -> str:
    try:
        num = round(float(val), decimals)
    except (TypeError, ValueError):
        return "chưa rõ"
    if abs(num - round(num)) < 1e-6:
        return str(int(round(num)))
    txt = f"{num:.{decimals}f}".rstrip("0").rstrip(".")
    return txt.replace(".", ",")


def build_admin_system_status_report(
    *,
    db_manager: DatabaseManager,
    telemetry_collector: Any = None,
    incident_engine: Any = None,
    task_service: Any = None,
    service_context: Optional[Dict[str, Any]] = None,
    now_override: Optional[datetime] = None,
    detail_level: str = "L1_CONCISE",
) -> Dict[str, Any]:
    """
    Fast backend-aggregated Daily & System Status Report matching Zalo Plain Text style:
    - Clean Vietnamese header (`sáng`/`chiều`/`tối dd/mm, cập nhật lúc HH:MM`)
    - `🖥 TÌNH TRẠNG HỆ THỐNG` (Workstation CPU/RAM/Disk, Rack status, GPU temp + staleness guard)
    - `📋 CÔNG VIỆC CHỜ XỬ LÝ` (deduplicated SSH approvals + repo findings + remaining actionable tasks)
    - `📌 ĐỀ XUẤT` (priority action + honest incomplete telemetry note)
    """
    now_utc = _as_utc_dt(now_override) or datetime.now(timezone.utc)
    now_vn = now_utc.astimezone(VN_TZ)
    tod = "sáng" if now_vn.hour < 12 else ("chiều" if now_vn.hour < 18 else "tối")
    date_short = now_vn.strftime("%d/%m")
    time_short = now_vn.strftime("%H:%M")

    briefing = build_admin_daily_briefing(
        db_manager=db_manager,
        telemetry_collector=telemetry_collector,
        incident_engine=incident_engine,
        task_service=task_service,
        service_context=service_context,
        now_override=now_utc,
        detail_level=detail_level,
    )

    snap: Dict[str, Any] = {}
    if telemetry_collector is not None:
        try:
            snap = dict(telemetry_collector.collect_snapshot() or {})
        except Exception:
            snap = {}

    hosts_by_canon: Dict[str, Dict[str, Any]] = {}
    for h in snap.get("hosts") or []:
        if not isinstance(h, dict):
            continue
        ch = _canonical_host_name(str(h.get("host_id") or h.get("hostname") or ""))
        if ch:
            hosts_by_canon[ch] = h

    obs_dt = _as_utc_dt(snap.get("collected_at"))
    snap_stale = bool(obs_dt is not None and (now_utc - obs_dt).total_seconds() > 300)

    lines: List[str] = [f"Dạ Sếp, em gửi báo cáo tình hình hệ thống {tod} {date_short}, cập nhật lúc {time_short}.\n"]
    lines.append("🖥 TÌNH TRẠNG HỆ THỐNG")

    has_incomplete_data = bool(briefing.get("unavailable_sources")) or telemetry_collector is None or snap_stale

    # 1. Workstation summary
    ws = hosts_by_canon.get("workstation")
    if ws is None and snap.get("hosts"):
        ws = next((h for h in snap["hosts"] if "ws" in str(h.get("host_id") or "").lower()), None)
    if ws:
        ws_st = str(ws.get("status") or ws.get("freshness_status") or "UNKNOWN").upper()
        ws_cpu = ws.get("cpu_usage_percent") if ws.get("cpu_usage_percent") is not None else ws.get("cpu_percent")
        ws_ram = ws.get("ram_usage_percent") if ws.get("ram_usage_percent") is not None else ws.get("ram_percent")
        if ws_ram is None and ws.get("ram_used_gb") is not None and ws.get("ram_total_gb"):
            try:
                ws_ram = round(float(ws["ram_used_gb"]) / float(ws["ram_total_gb"]) * 100.0, 1)
            except Exception:
                ws_ram = None
        ws_disk = ws.get("disk_usage_percent")
        ws_stale = ws_st in {"STALE", "UNKNOWN", "OFFLINE"} or snap_stale
        if ws_st in {"OFFLINE", "UNKNOWN"}:
            lines.append("\n🔴 Workstation hiện chưa xác minh được kết nối.")
            has_incomplete_data = True
        else:
            over_85 = any(v is not None and float(v) >= 85.0 for v in (ws_cpu, ws_ram, ws_disk))
            if ws_stale:
                has_incomplete_data = True
            icon_ws = "⚠️" if (over_85 or ws_stale) else "🟢"
            if over_85:
                lead_ws = "Workstation ghi nhận mức tải tài nguyên cao cần chú ý."
            elif ws_stale:
                lead_ws = "Workstation đang trực tuyến nhưng dữ liệu giám sát chưa phải thời gian thực."
            else:
                lead_ws = "Workstation hoạt động ổn định về CPU, RAM và lưu trữ."
            lines.append(f"\n{icon_ws} {lead_ws}")
            if ws_cpu is not None:
                lines.append(f"• CPU: {_fmt_vi_num(ws_cpu)}%")
            if ws_ram is not None:
                lines.append(f"• RAM: {_fmt_vi_num(ws_ram)}%")
            if ws_disk is not None:
                lines.append(f"• Ổ cứng: {_fmt_vi_num(ws_disk)}%")
    else:
        lines.append("\n⚠️ Chưa có dữ liệu giám sát trực tiếp từ Workstation.")
        has_incomplete_data = True

    # 2. Rack summary
    rack = hosts_by_canon.get("track")
    rack_inc = next((it for it in briefing["items"] if it.get("issue_category") == "host_offline" and it.get("host_id") == "track"), None)
    rack_st = str((rack or {}).get("status") or (rack or {}).get("freshness_status") or ("OFFLINE" if rack_inc else "")).upper()
    if rack_st in {"OFFLINE", "STALE", "UNKNOWN", "UNREACHABLE"} or rack_inc:
        lines.append("\n🔴 Máy chủ Rack vẫn chưa xác minh được kết nối.")
        has_incomplete_data = True
    elif rack:
        lines.append("\n🟢 Máy chủ Rack kết nối ổn định.")

    # 3. GPU Workstation summary (honest about 89-90°C & missing/stale live temp)
    ws_gpus = [g for g in (snap.get("gpus") or []) if _canonical_host_name(str(g.get("host_id") or "")) in {"", "workstation"}]
    if not ws_gpus and ws and isinstance(ws.get("gpus"), list):
        ws_gpus = list(ws["gpus"])
    gpu_row = (
        max(
            ws_gpus,
            key=lambda g: float(
                g.get("temp_celsius")
                if g.get("temp_celsius") is not None
                else (g.get("temperature_c") if g.get("temperature_c") is not None else -1.0)
            ),
        )
        if ws_gpus
        else {}
    )
    live_temp = gpu_row.get("temp_celsius") if gpu_row.get("temp_celsius") is not None else gpu_row.get("temperature_c")
    live_util = gpu_row.get("utilization_gpu") if gpu_row.get("utilization_gpu") is not None else gpu_row.get("utilization_percent")
    gpu_fresh = bool(gpu_row) and not snap_stale and (ws is None or str(ws.get("status") or "").upper() in {"ONLINE", "DEGRADED"}) and live_temp is not None
    gpu_inc = next((it for it in briefing["items"] if it.get("issue_category") == "gpu_thermal"), None)
    inc_temp = None
    if gpu_inc:
        m_t = re.search(r"(\d+(?:[.,]\d+)?)\s*°\s*C", str(gpu_inc.get("raw_title") or gpu_inc.get("title") or ""))
        if m_t:
            inc_temp = float(m_t.group(1).replace(",", "."))

    if gpu_inc is not None and not gpu_fresh:
        t_show = _fmt_vi_num(inc_temp) if inc_temp is not None else "90"
        lines.append(f"\n⚠️ GPU Workstation có cảnh báo nhiệt độ cao kéo dài ở mức {t_show}°C. Chưa có dữ liệu mới để xác nhận nhiệt độ hiện tại.")
        has_incomplete_data = True
    elif gpu_fresh and (float(live_temp) >= 85.0 or gpu_inc is not None):
        util_seg = f", tải {_fmt_vi_num(live_util)}%" if live_util is not None else ""
        if float(live_temp) >= 85.0:
            lines.append(f"\n⚠️ GPU Workstation đang ở nhiệt độ cao {_fmt_vi_num(live_temp)}°C{util_seg} (đang có cảnh báo nhiệt độ cao kéo dài — cần kiểm tra tản nhiệt và tải GPU).")
        else:
            lines.append(f"\n⚠️ GPU Workstation hiện đo được {_fmt_vi_num(live_temp)}°C{util_seg}, nhưng cảnh báo nhiệt độ cao trước đó vẫn đang mở chưa đóng.")
    elif gpu_fresh:
        util_seg = f", tải {_fmt_vi_num(live_util)}%" if live_util is not None else ""
        lines.append(f"\n🟢 GPU Workstation hoạt động ổn định ở mức {_fmt_vi_num(live_temp)}°C{util_seg}.")
    else:
        lines.append("\n⚠️ Chưa có dữ liệu nhiệt độ mới cho GPU Workstation.")
        has_incomplete_data = True

    # 4. Pending operational work items (clean, grouped, no duplicates, no raw UUIDs)
    lines.append("\n📋 CÔNG VIỆC CHỜ XỬ LÝ\n")
    work_bullets: List[str] = []
    ssh_items = [it for it in briefing["items"] if it.get("entity_type") == "SSH_REQUEST"]
    if ssh_items:
        names = [str(it.get("full_name") or it.get("actor_or_member") or "").strip() for it in ssh_items if (it.get("full_name") or it.get("actor_or_member"))]
        if len(names) == 1:
            work_bullets.append(f"• Xét duyệt đơn cấp SSH của {names[0]}.")
        elif len(names) == 2:
            work_bullets.append(f"• Xét duyệt đơn cấp SSH của {names[0]} và {names[1]}.")
        elif names:
            work_bullets.append(f"• Xét duyệt {len(ssh_items)} đơn cấp SSH ({', '.join(names[:2])} và {len(names) - 2} đơn khác).")
        else:
            work_bullets.append(f"• Xét duyệt {len(ssh_items)} đơn cấp SSH đang chờ.")

    for it in briefing["items"]:
        cat = str(it.get("issue_category") or "")
        etype = str(it.get("entity_type") or "")
        if etype == "SSH_REQUEST":
            continue
        if cat in {"host_offline", "gpu_thermal"}:
            continue
        if cat in {"repo_security", "repo_rescan_failed"}:
            raw_t = str(it.get("raw_title") or it.get("title") or "")
            m_repo = re.search(r"([a-z0-9_.-]+/[a-z0-9_.-]+)", raw_t, re.IGNORECASE)
            repo_disp = m_repo.group(1) if m_repo else str(it.get("canonical_entity_id") or "repository")
            if cat == "repo_rescan_failed":
                work_bullets.append(f"• Kiểm tra lại lỗi quét bảo mật repository {repo_disp}.")
            else:
                m_hi = re.search(r"(\d+)\s*High", raw_t, re.IGNORECASE)
                if m_hi:
                    work_bullets.append(f"• Kiểm duyệt {m_hi.group(1)} cảnh báo bảo mật mức cao của repository {repo_disp}.")
                else:
                    work_bullets.append(f"• Kiểm duyệt cảnh báo bảo mật của repository {repo_disp}.")
            continue
        work_bullets.append(f"• {it['title']}.")

    if work_bullets:
        lines.extend(work_bullets)
    else:
        lines.append("• Hiện chưa có đơn chờ duyệt, cảnh báo kho mã hay tác vụ tồn đọng khác.")

    # 5. Grounded recommendation & limitation notice
    lines.append("\n📌 ĐỀ XUẤT\n")
    prio_parts: List[str] = []
    if rack_st in {"OFFLINE", "STALE", "UNKNOWN", "UNREACHABLE"} or rack_inc:
        prio_parts.append("kết nối Rack")
    if gpu_inc is not None or (gpu_fresh and float(live_temp) >= 85.0):
        prio_parts.append("tình trạng GPU")

    if prio_parts and ssh_items:
        ssh_cnt_vi = "hai đơn cấp SSH" if len(ssh_items) == 2 else ("đơn cấp SSH" if len(ssh_items) == 1 else f"{len(ssh_items)} đơn cấp SSH")
        lines.append(f"Em đề xuất ưu tiên kiểm tra {' và '.join(prio_parts)}, sau đó xem xét {ssh_cnt_vi}.")
    elif prio_parts:
        lines.append(f"Em đề xuất ưu tiên kiểm tra {' và '.join(prio_parts)} trước ạ.")
    elif work_bullets:
        lines.append("Em đề xuất Sếp xử lý trước các đơn cấp SSH và cảnh báo bảo mật kho mã đang chờ duyệt ạ.")
    else:
        lines.append("Hệ thống đang vận hành ổn định, chưa cần can thiệp khẩn cấp ạ.")

    if has_incomplete_data:
        lines.append("\nMột số dữ liệu giám sát chưa được cập nhật đầy đủ nên em chưa thể xác nhận toàn bộ tình trạng hiện tại của hệ thống.")

    briefing["summary_vi"] = "\n".join(lines).strip()
    briefing["report_kind"] = "SYSTEM_STATUS_REPORT"
    return briefing


def build_gpu_workload_inspection_report(
    *,
    db_manager: DatabaseManager,
    telemetry_collector: Any = None,
    incident_engine: Any = None,
    service_context: Optional[Dict[str, Any]] = None,
    host_id: Optional[str] = None,
    now_override: Optional[datetime] = None,
    detail_level: str = "L1_CONCISE",
) -> Dict[str, Any]:
    """
    Focused GPU & Workload Inspection (`Kiểm tra GPU ai đang training`):
    - Distinguishes GPU processes occupying VRAM (IN_USE telemetry) vs verified training jobs.
    - Never labels 89–90°C GPU temperature as normal training.
    - Renders strictly in Zalo Plain Text with no raw UUIDs, ISO UTC timestamps, or leaked enums.
    """
    now_utc = _as_utc_dt(now_override) or datetime.now(timezone.utc)
    ctx = dict(service_context or {})
    snap: Dict[str, Any] = {}
    if telemetry_collector is not None:
        try:
            snap = dict(telemetry_collector.collect_snapshot() or {})
        except Exception:
            snap = {}

    obs_dt = _as_utc_dt(snap.get("collected_at"))
    snap_stale = bool(obs_dt is not None and (now_utc - obs_dt).total_seconds() > 300)
    gpus = [dict(g) for g in (snap.get("gpus") or []) if isinstance(g, dict)]
    if not gpus:
        for h_obj in (snap.get("hosts") or []):
            if isinstance(h_obj, dict) and isinstance(h_obj.get("gpus"), list):
                for ng in h_obj["gpus"]:
                    if isinstance(ng, dict):
                        gd = dict(ng)
                        if not gd.get("host_id") and h_obj.get("host_id"):
                            gd["host_id"] = h_obj["host_id"]
                        gpus.append(gd)
    if host_id:
        hid_f = _canonical_host_name(host_id)
        gpus = [g for g in gpus if _canonical_host_name(str(g.get("host_id") or "")) in {"", hid_f}]

    # Collect GPU processes from topology / telemetry / labops_service, preserving raw script/VRAM fields
    topo = build_system_topology(telemetry_collector=telemetry_collector, service_context=ctx)
    topo_procs = [dict(p) for p in (topo.get("gpu_processes") or []) if isinstance(p, dict)]
    lsvc = ctx.get("labops_service")
    live_allocs: List[Dict[str, Any]] = []
    if lsvc is not None and hasattr(lsvc, "get_gpu_account_allocations"):
        try:
            live_allocs = list(lsvc.get_gpu_account_allocations() or [])
        except Exception:
            live_allocs = []

    raw_proc_candidates: List[Dict[str, Any]] = []
    raw_proc_candidates.extend(dict(p) for p in (ctx.get("gpu_processes") or []) if isinstance(p, dict))
    raw_proc_candidates.extend(dict(p) for p in (snap.get("gpu_processes") or []) if isinstance(p, dict))
    for h_obj in (snap.get("hosts") or []):
        if isinstance(h_obj, dict):
            raw_proc_candidates.extend(dict(p) for p in (h_obj.get("gpu_processes") or []) if isinstance(p, dict))
    if lsvc is not None and hasattr(lsvc, "get_server_gpu_processes"):
        target_servers: List[str] = []
        if host_id:
            target_servers.append(str(host_id))
        for g_obj in gpus:
            hid_g = _canonical_host_name(str(g_obj.get("host_id") or ""))
            if hid_g and hid_g not in target_servers:
                target_servers.append(hid_g)
        if not target_servers:
            target_servers.append("workstation")
        for srv_id in target_servers:
            try:
                gp_res = lsvc.get_server_gpu_processes(srv_id)
                if isinstance(gp_res, dict):
                    gp_list = (
                        gp_res.get("actual_observations")
                        or gp_res.get("gpu_processes")
                        or gp_res.get("processes")
                        or []
                    )
                elif isinstance(gp_res, list):
                    gp_list = gp_res
                else:
                    gp_list = []
                raw_proc_candidates.extend(dict(p) for p in gp_list if isinstance(p, dict))
            except Exception:
                continue

    raw_proc_by_pid: Dict[str, Dict[str, Any]] = {}
    unkeyed_raw_procs: List[Dict[str, Any]] = []
    for rp in raw_proc_candidates:
        pid_val = rp.get("pid")
        if pid_val is not None and str(pid_val).strip():
            pid_k = str(pid_val).strip()
            existing = raw_proc_by_pid.get(pid_k)
            if existing is None:
                raw_proc_by_pid[pid_k] = dict(rp)
            else:
                for k, v in rp.items():
                    if v not in (None, "") and existing.get(k) in (None, ""):
                        existing[k] = v
        else:
            unkeyed_raw_procs.append(dict(rp))

    merged_procs: List[Dict[str, Any]] = []
    seen_pids: set[str] = set()
    preserve_keys = (
        "script",
        "name",
        "command",
        "memory_used_mb",
        "vram_used_mb",
        "vramMb",
        "vram_used_gb",
        "username",
        "user",
        "member_id",
    )
    for tp in topo_procs:
        item = dict(tp)
        pid_val = item.get("pid")
        if pid_val is not None and str(pid_val).strip():
            pid_k = str(pid_val).strip()
            seen_pids.add(pid_k)
            rp = raw_proc_by_pid.get(pid_k)
            if rp:
                for k in preserve_keys:
                    if rp.get(k) not in (None, "") and item.get(k) in (None, ""):
                        item[k] = rp[k]
        merged_procs.append(item)
    for pid_k, rp in raw_proc_by_pid.items():
        if pid_k not in seen_pids:
            seen_pids.add(pid_k)
            merged_procs.append(dict(rp))
    if not merged_procs and unkeyed_raw_procs:
        merged_procs.extend(unkeyed_raw_procs)
    topo_procs = merged_procs

    raw_jobs: List[Dict[str, Any]] = [dict(j) for j in (snap.get("jobs") or []) if isinstance(j, dict)]
    if not raw_jobs and lsvc is not None and hasattr(lsvc, "list_jobs"):
        try:
            raw_jobs = [dict(j) for j in (lsvc.list_jobs() or []) if isinstance(j, dict)]
        except Exception:
            raw_jobs = []
    active_raw_jobs = [
        j for j in raw_jobs if str(j.get("status") or "").upper() in {"RUNNING", "ACTIVE"}
    ]
    verified_training_jobs = [j for j in active_raw_jobs if _is_verified_training_job(j)]
    verified_job_ids = {str(j.get("id") or j.get("job_id") or "") for j in verified_training_jobs}

    # Collect active thermal incidents (with DB fallback if incident_engine is None)
    gpu_incidents: List[Dict[str, Any]] = []
    try:
        if incident_engine is not None and hasattr(incident_engine, "list_incidents"):
            all_incs = list(incident_engine.list_incidents(limit=100) or [])
        else:
            with db_manager.session_scope() as s:
                rows_inc = s.execute(select(IncidentRecord).limit(100)).scalars().all()
                all_incs = [
                    {
                        "incident_id": r.incident_id,
                        "event_type": r.event_type,
                        "severity": r.severity,
                        "status": r.status,
                        "resource_id": r.resource_id,
                        "title": r.title,
                        "host_id": r.host_id,
                    }
                    for r in rows_inc
                ]
        for inc in all_incs:
            if str(inc.get("status") or "").upper() in {"OPEN", "ACKNOWLEDGED", "RECOVERING"}:
                _, cat, _ = _classify_incident_issue(inc)
                if cat == "gpu_thermal":
                    gpu_incidents.append(inc)
    except Exception:
        gpu_incidents = []

    lines: List[str] = ["Dạ Sếp, em đã kiểm tra tình trạng GPU và các tiến trình đang chạy:\n", "🖥 TÌNH TRẠNG GPU\n"]
    hot_warning = False
    if not gpus:
        lines.append("⚠️ Hiện chưa lấy được thông số GPU trực tiếp từ telemetry.")
    else:
        for g in gpus[:4]:
            model = str(g.get("model") or g.get("name") or "GPU").strip()
            g_host = "Workstation" if _canonical_host_name(str(g.get("host_id") or "")) in {"", "workstation"} else str(g.get("host_id"))
            temp = g.get("temp_celsius") if g.get("temp_celsius") is not None else g.get("temperature_c")
            util = g.get("utilization_gpu") if g.get("utilization_gpu") is not None else g.get("utilization_percent")
            v_used_mb = g.get("vram_used_mb")
            v_tot_mb = g.get("vram_total_mb")
            v_used_gib = round(float(v_used_mb) / 1024.0, 1) if v_used_mb is not None else None
            v_tot_gib = round(float(v_tot_mb) / 1024.0, 1) if v_tot_mb else None
            v_pct = g.get("vram_percent")
            if v_pct is None and v_used_mb is not None and v_tot_mb:
                v_pct = round(float(v_used_mb) / float(v_tot_mb) * 100.0, 1)

            is_hot = (temp is not None and float(temp) >= 85.0) or bool(gpu_incidents)
            if is_hot:
                hot_warning = True
            icon = "⚠️" if (is_hot or snap_stale) else "🟢"
            header = f"{icon} {model} trên {g_host}"
            if detail_level == "L3_TECHNICAL_AUDIT" and g.get("gpu_uuid"):
                header += f" ({g['gpu_uuid']})"
            lines.append(header)
            if util is not None:
                lines.append(f"• Mức tải GPU: {_fmt_vi_num(util)}%")
            if v_used_gib is not None and v_tot_gib is not None:
                pct_seg = f" ({_fmt_vi_num(v_pct)}%)" if v_pct is not None else ""
                lines.append(f"• VRAM đang dùng: {_fmt_vi_num(v_used_gib)} / {_fmt_vi_num(v_tot_gib)} GiB{pct_seg}")
            elif v_tot_gib is not None:
                lines.append(f"• Tổng VRAM vật lý: {_fmt_vi_num(v_tot_gib)} GiB (chưa có số liệu VRAM đang dùng)")
            if temp is not None:
                t_val = float(temp)
                if t_val >= 88.0:
                    lines.append(f"• Nhiệt độ: {_fmt_vi_num(t_val)}°C (mức cao gần/chạm ngưỡng giới hạn — cần kiểm tra tản nhiệt và tải ngay)")
                elif t_val >= 85.0:
                    lines.append(f"• Nhiệt độ: {_fmt_vi_num(t_val)}°C (đang ở ngưỡng cảnh báo nhiệt cao — cần theo dõi sát)")
                else:
                    lines.append(f"• Nhiệt độ: {_fmt_vi_num(t_val)}°C")
            if snap_stale:
                lines.append("• Lưu ý: dữ liệu giám sát GPU chưa phải thời gian thực.")

    # 2. Occupants / Processes vs Verified Training Jobs
    lines.append("\n📋 TIẾN TRÌNH & TÁC VỤ TRÊN GPU\n")
    usage_entries: List[str] = []
    seen_users: set[str] = set()
    seen_user_procs: set[tuple[str, str]] = set()

    # Source 1: topology / telemetry gpu_processes
    for p in topo_procs:
        usr = str(p.get("member_id") or p.get("username") or p.get("user") or "").strip()
        usr_norm = usr.lstrip("@")
        cmd = str(p.get("script") or p.get("name") or p.get("command") or "").strip()
        vm = p.get("memory_used_mb") or p.get("vram_used_mb") or p.get("vramMb")
        v_gb_proc = p.get("vram_used_gb")
        if vm:
            v_txt = f"~{_fmt_vi_num(float(vm) / 1024.0)} GiB VRAM"
        elif v_gb_proc:
            v_txt = f"~{_fmt_vi_num(float(v_gb_proc))} GiB VRAM"
        else:
            v_txt = "đang chiếm GPU"
        who = (usr if usr.startswith("@") else f"@{usr}") if usr else "chưa xác minh được chủ sở hữu"
        cmd_seg = f" ({cmd})" if cmd else ""
        pid_seg = f" (PID {p['pid']})" if (detail_level == "L3_TECHNICAL_AUDIT" and p.get("pid")) else ""
        usage_entries.append(f"• Người dùng {who}{cmd_seg}{pid_seg}: {v_txt} (trạng thái tiến trình đang sử dụng GPU).")
        if usr_norm:
            seen_users.add(usr_norm)
            proc_bin = cmd.rsplit("/", 1)[-1].split()[0].lower() if cmd else ""
            if proc_bin:
                seen_user_procs.add((usr_norm, proc_bin))

    # Source 2: telemetry gpu allocations (`IN_USE` / `vram_used_gb > 0`) + live_allocs script info
    alloc_script_map = {str(a.get("username") or "").lstrip("@"): a for a in live_allocs if a.get("username")}
    for g in gpus:
        for al in (g.get("allocations") or []):
            usr = str(al.get("username") or "").strip()
            usr_norm = usr.lstrip("@")
            v_gb = al.get("vram_used_gb")
            st_al = str(al.get("status") or "").upper()
            if (st_al == "IN_USE" or (v_gb is not None and float(v_gb) > 0)) and usr_norm not in seen_users:
                seen_users.add(usr_norm)
                extra_a = alloc_script_map.get(usr_norm, {})
                script_nm = str(extra_a.get("primary_script") or "").strip()
                cmd_seg = f" — tiến trình {script_nm}" if script_nm and script_nm not in {"Chưa có tiến trình", "Python Workload"} else ""
                v_txt = f"~{_fmt_vi_num(v_gb)} GiB VRAM" if v_gb else "đang sử dụng GPU"
                who_al = usr if usr.startswith("@") else f"@{usr}"
                usage_entries.append(f"• {who_al}{cmd_seg}: {v_txt} (telemetry ghi nhận đang dùng GPU, chưa đủ căn cứ khẳng định là job training).")

    # Source 3: non-training GPU processes surfaced in active_raw_jobs (e.g. ollama serve, unverified GPU shells)
    for jb in active_raw_jobs:
        jid = str(jb.get("id") or jb.get("job_id") or "")
        if jid and jid in verified_job_ids:
            continue
        if jb in verified_training_jobs:
            continue
        v_mb = jb.get("vram_used_mb") if jb.get("vram_used_mb") is not None else (jb.get("vramUsedMb") or 0)
        try:
            v_mb_f = float(v_mb or 0)
        except (TypeError, ValueError):
            v_mb_f = 0.0
        cls_jb = str(jb.get("classification") or "").upper()
        is_gpu_jb = bool(jb.get("is_gpu") or jb.get("isGpu") or v_mb_f > 0 or cls_jb == "GPU_PROCESS")
        if not is_gpu_jb:
            continue
        usr = str(jb.get("owner") or jb.get("username") or "").strip()
        usr_norm = usr.lstrip("@")
        base_bin = _extract_job_binary_name(jb)
        if usr_norm and base_bin and (usr_norm, base_bin) in seen_user_procs:
            continue
        if usr_norm and usr_norm in seen_users and not base_bin:
            continue
        if usr_norm:
            seen_users.add(usr_norm)
            if base_bin:
                seen_user_procs.add((usr_norm, base_bin))
        proc_lbl = str(jb.get("script") or jb.get("name") or base_bin or "").strip()
        who_jb = (usr if usr.startswith("@") else f"@{usr}") if usr else "chưa xác minh chủ sở hữu"
        cmd_seg = f" ({proc_lbl})" if proc_lbl else ""
        v_txt = f"~{_fmt_vi_num(v_mb_f / 1024.0)} GiB VRAM" if v_mb_f > 0 else "đang sử dụng GPU"
        note = (
            "tiến trình/dịch vụ suy luận đang dùng GPU, không phải job training"
            if base_bin in _INFERENCE_DAEMON_BINARIES
            else "tiến trình đang sử dụng GPU, chưa đủ căn cứ khẳng định là job training"
        )
        usage_entries.append(f"• {who_jb}{cmd_seg}: {v_txt} ({note}).")

    if not usage_entries and gpus and any(float(g.get("vram_used_mb") or 0) > 1024 for g in gpus):
        lines.append("• GPU đang có tiến trình chiếm dụng VRAM nhưng chưa ánh xạ được tên tiến trình hay tài khoản cụ thể trong telemetry.")
    elif usage_entries:
        lines.extend(usage_entries)
    else:
        lines.append("• Hiện không ghi nhận tiến trình người dùng nào đang chiếm VRAM GPU.")

    if verified_training_jobs:
        for jb in verified_training_jobs[:5]:
            j_owner = jb.get("owner") or jb.get("username") or "chưa rõ"
            j_name = jb.get("name") or jb.get("job_id") or jb.get("id")
            lines.append(f"• Job training đã xác minh: {j_name} (tài khoản {j_owner}).")
    else:
        lines.append("• Chưa ghi nhận job training chính thức nào được xác minh trong trình quản lý job.")

    lines.append("\n📌 ĐÁNH GIÁ\n")
    if hot_warning and usage_entries:
        lines.append("GPU đang chịu tải kèm cảnh báo nhiệt độ cao; em đề xuất kiểm tra tiến trình thực tế đang chiếm VRAM và tình trạng tản nhiệt trước khi cấp thêm tác vụ GPU.")
    elif hot_warning:
        lines.append("Nhiệt độ GPU đang cao hoặc vẫn còn cảnh báo nhiệt chưa đóng; cần kiểm tra lại tản nhiệt và cảm biến trước khi cho chạy thêm workload mới.")
    elif verified_training_jobs:
        lines.append("Đang có tác vụ huấn luyện chính thức chạy trên GPU; Sếp cân nhắc tránh cấp trùng tài nguyên gây tranh chấp VRAM.")
    elif usage_entries:
        lines.append("Đã xác nhận GPU đang được sử dụng qua telemetry nhưng chưa đủ bằng chứng phân loại chắc chắn là job training hay tác vụ suy luận.")
    else:
        lines.append("GPU hiện chưa ghi nhận workload nặng đang chạy.")

    return {
        "observed_at": snap.get("collected_at") or now_utc.isoformat(),
        "gpus": gpus,
        "gpu_processes": topo_procs,
        "verified_jobs": verified_training_jobs,
        "active_gpu_incidents": gpu_incidents,
        "summary_vi": "\n".join(lines).strip(),
    }


def build_system_topology(
    *,
    telemetry_collector: Any = None,
    service_context: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Build authoritative relational topology:
    host -> gpu_uuid -> (pid, process_start_time) -> container -> workspace -> member.
    Protects against PID reuse (`SEED-009`): mismatched process_start_time yields UNVERIFIED_PID_REUSED.
    """
    ctx = dict(service_context or {})
    snap = telemetry_collector.collect_snapshot() if telemetry_collector is not None else {"hosts": [], "gpus": [], "workspaces": [], "jobs": []}
    lsvc = ctx.get("labops_service")
    workspaces = list(snap.get("workspaces") or [])
    if not workspaces and lsvc is not None and hasattr(lsvc, "workspace_controller"):
        try:
            workspaces = list(lsvc.workspace_controller.list_workspaces() or [])
        except Exception:
            workspaces = []

    gpu_procs: List[Dict[str, Any]] = list(ctx.get("gpu_processes") or snap.get("gpu_processes") or [])
    jobs = list(snap.get("jobs") or [])
    job_by_pid = {str(j.get("pid")): j for j in jobs if j.get("pid") is not None}
    ws_by_id = {str(w.get("container_id") or w.get("id") or w.get("name")): w for w in workspaces}

    resolved_gpu_users: List[Dict[str, Any]] = []
    for gp in gpu_procs:
        pid = gp.get("pid")
        proc_start = gp.get("process_start_time") or gp.get("start_time")
        matched_job = job_by_pid.get(str(pid)) if pid is not None else None
        ws = ws_by_id.get(str(gp.get("container_id") or gp.get("workspace_id") or ""))

        ownership_status = "VERIFIED"
        owner = None
        if matched_job is not None:
            job_start = matched_job.get("process_start_time") or matched_job.get("start_time")
            if job_start and proc_start and str(job_start) != str(proc_start):
                ownership_status = "UNVERIFIED_PID_REUSED"
                owner = None
            else:
                owner = matched_job.get("owner")
        elif ws is not None and not gp.get("pid_reused"):
            owner = ws.get("owner")
        else:
            ownership_status = "UNVERIFIED"

        resolved_gpu_users.append(
            {
                "host_id": gp.get("host_id"),
                "gpu_uuid": gp.get("gpu_uuid"),
                "pid": pid,
                "process_start_time": proc_start,
                "container_id": gp.get("container_id"),
                "workspace_id": ws.get("id") if ws else None,
                "member_id": owner,
                "ownership_status": ownership_status,
            }
        )

    return {
        "observed_at": snap.get("collected_at"),
        "hosts": [{"host_id": h.get("host_id"), "hostname": h.get("hostname"), "status": h.get("status")} for h in (snap.get("hosts") or [])],
        "gpus": [
            {
                k: v
                for k, v in {
                    "gpu_key": g.get("gpu_key"),
                    "gpu_uuid": g.get("gpu_uuid"),
                    "host_id": g.get("host_id"),
                    "model": g.get("model"),
                    "vram_total_mb": g.get("vram_total_mb"),
                    "vram_used_mb": g.get("vram_used_mb"),
                    "vram_percent": g.get("vram_percent"),
                    "temp_celsius": g.get("temp_celsius"),
                }.items()
                if v is not None or k in {"gpu_key", "gpu_uuid", "host_id"}
            }
            for g in (snap.get("gpus") or [])
        ],
        "gpu_processes": resolved_gpu_users,
        "workspaces": [{"id": w.get("id"), "name": w.get("name"), "owner": w.get("owner"), "host_id": w.get("host_id")} for w in workspaces],
    }


def resolve_quota_request(
    *,
    text: str,
    target_query: Optional[str],
    service_context: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Parse absolute (`lên X GB`) vs delta (`tăng thêm X GB`) quota changes accurately (`SEED-014`, `SEED-015`)
    and enforce disambiguation (`SEED-017`).
    """
    norm = normalize_vi_text(text)
    m_qty = re.search(r"(\d+(?:[.,]\d+)?)\s*(gib|gb|tb|tib)\b", norm)
    if not m_qty:
        return {"status": "CLARIFY", "missing": ["quota_value"], "message": "Dạ Sếp muốn tăng hạn mức thêm hoặc lên bao nhiêu GB/GiB ạ?"}

    raw_num = float(m_qty.group(1).replace(",", "."))
    unit = m_qty.group(2).upper()
    if unit in {"TB", "TIB"}:
        qty_gb = int(round(raw_num * 1024))
    else:
        qty_gb = int(round(raw_num))

    is_delta = any(p in norm for p in ("tang them", "them ", "cong them", "bo sung them")) and "len " not in norm
    lsvc = (service_context or {}).get("labops_service")
    if not target_query:
        m_u = re.search(r"\b(?:cho|cua|tai\s+khoan|thanh\s+vien)\s+([a-z0-9_.-]+)\b", norm)
        target_query = m_u.group(1) if m_u else None

    if not target_query:
        return {"status": "CLARIFY", "missing": ["target_id"], "message": "Dạ Sếp muốn điều chỉnh hạn mức cho thành viên nào ạ?"}

    matches = find_matching_members(lsvc, target_query) if lsvc is not None else []
    if len(matches) > 1:
        opts = [f"- {m.get('full_name') or m.get('fullName') or m.get('username')} (`@{m.get('username')}`)" for m in matches[:6]]
        return {
            "status": "CLARIFY",
            "clarification_kind": "TARGET_AMBIGUITY",
            "candidates": matches,
            "message": f"Dạ Sếp, từ khóa `{target_query}` khớp nhiều thành viên:\n" + "\n".join(opts) + "\nSếp chọn đúng `@username` giúp em nhé ạ.",
        }

    member = matches[0] if len(matches) == 1 else None
    current_gb = int(member.get("storage_quota_gb") or 0) if member else 0
    if is_delta and member is None:
        return {"status": "CLARIFY", "missing": ["current_quota"], "message": f"Dạ em chưa lấy được dung lượng hiện tại của `{target_query}` để cộng thêm {qty_gb} {unit} ạ."}

    target_gb = (current_gb + qty_gb) if is_delta else qty_gb
    canon_id = str(member.get("username") if member else target_query)
    return {
        "status": "OK",
        "mode": "DELTA" if is_delta else "ABSOLUTE",
        "target_id": canon_id,
        "current_quota_gb": current_gb,
        "requested_delta_gb": qty_gb if is_delta else None,
        "target_quota_gb": target_gb,
        "unit": unit,
    }


def extract_turn_constraints_and_scope(
    text: str,
    *,
    previous_scope: Optional[str] = None,
    existing_flags: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Extract Vietnamese turn constraints, time-scope hints, and read-only negations."""
    norm = normalize_vi_text(text)
    flags: Dict[str, Any] = dict(existing_flags or {})

    # Read-only negation phrases for the current turn ("chi kiem tra, dung sua", etc.)
    read_only_turn = any(
        p in norm
        for p in (
            "chi kiem tra",
            "chi xem",
            "dung sua",
            "khong sua",
            "khong thay doi",
            "dung thay doi",
            "dung xoa",
            "khong xoa",
            "dung chay",
            "khong duoc sua",
            "chi hoi",
            "chi tra cuu",
        )
    )
    if read_only_turn:
        flags["read_only_turn"] = True
    else:
        flags.pop("read_only_turn", None)

    # Persistent/sticky constraint against interrupting GPU training jobs
    if any(
        p in norm
        for p in (
            "khong duoc dung training",
            "khong dung training",
            "dung lam gian doan training",
            "khong anh huong job training",
            "khong anh huong training",
            "tranh dung training",
            "khong duoc dung job",
        )
    ):
        flags["no_training_interruption"] = True

    time_scope = str(previous_scope or "today_vn")
    if any(p in norm for p in ("hom qua", "ngay hom qua")):
        time_scope = "yesterday_vn"
    elif any(p in norm for p in ("7 ngay", "tuan nay", "tuan qua", "bay ngay")):
        time_scope = "7d"
    elif any(p in norm for p in ("24h", "24 gio", "mot ngay qua")):
        time_scope = "rolling_24h"
    elif any(p in norm for p in ("hom nay", "trong ngay", "sang nay", "chieu nay", "toi nay")):
        time_scope = "today_vn"

    return {
        "time_scope": time_scope,
        "constraint_flags": flags,
        "read_only_turn": bool(flags.get("read_only_turn")),
        "no_training_interruption": bool(flags.get("no_training_interruption")),
    }


def _match_ordinal_index(norm: str) -> Optional[int]:
    """Return 0-based index (or -1 for last) when user references an ordinal item."""
    if any(p in norm for p in ("cuoi cung", "cai cuoi", "don cuoi", "ban cuoi", "muc cuoi", "thu cuoi")):
        return -1
    if any(p in norm for p in ("dau tien", "thu nhat", "so 1", "thu 1", "cai 1", "don 1")):
        return 0
    if any(p in norm for p in ("thu hai", "so 2", "thu 2", "cai 2", "don 2")):
        return 1
    if any(p in norm for p in ("thu ba", "so 3", "thu 3", "cai 3", "don 3")):
        return 2
    if any(p in norm for p in ("thu tu", "so 4", "thu 4", "cai 4", "don 4")):
        return 3
    if any(p in norm for p in ("thu nam", "so 5", "thu 5", "cai 5", "don 5")):
        return 4
    return None


def _item_to_dict(item: Any) -> Dict[str, Any]:
    if hasattr(item, "model_dump"):
        return item.model_dump()
    return dict(item) if isinstance(item, dict) else {}


def _visible_presented_items(working_context: Any) -> List[Any]:
    raw = list(getattr(working_context, "last_presented_items", None) or [])
    vis = [it for it in raw if str(getattr(it, "presentation_status", "SHOWN") or "SHOWN") != "HIDDEN"]
    vis.sort(key=lambda it: int(getattr(it, "display_index", 0) or getattr(it, "ordinal", 0) or 999))
    return vis


def resolve_followup_reference(
    *,
    text: str,
    recent_entities: List[Dict[str, Any]],
    known_hosts: Optional[List[str]] = None,
    last_operation_status: Optional[str] = None,
    working_context: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    Resolve conversational references safely against WorkingContext (`SEED-021..023`, Response Intelligence):
    - Uses displayed post-deduplication order (`display_index`), never raw un-deduped DB records.
    - Supports ordinals, single/plural/group references (`hai bạn này`, `hai đơn vừa xem`, `cả hai`),
      host references (`máy vừa nói`, `máy kia`), previous work (`việc lúc nãy`), repeat check (`kiểm tra lại`),
      and continuation (`làm tiếp đi`).
    - Fails closed into `CLARIFY` with candidates rather than silently guessing when ambiguous.
    """
    norm = normalize_vi_text(text)
    if last_operation_status == "UNKNOWN" and any(p in norm for p in ("lam tiep", "tiep tuc", "viec hom qua")):
        return {
            "status": "RECONCILE_REQUIRED",
            "message": "Dạ Sếp, thao tác trước đó đang ở trạng thái chưa rõ kết quả (`UNKNOWN`). Em cần đối chiếu (reconcile) trạng thái thực tế trước khi thực hiện bước tiếp theo ạ.",
        }

    # 0. Plural / group references ("hai bạn này", "2 đơn vừa xem", "cả hai")
    is_group_ref = any(
        p in norm
        for p in (
            "hai ban nay",
            "2 ban nay",
            "hai ban do",
            "2 ban do",
            "hai ban vua roi",
            "2 ban vua roi",
            "hai ban vua noi",
            "2 ban vua noi",
            "hai ban vua neu",
            "2 ban vua neu",
            "hai don nay",
            "2 don nay",
            "hai don do",
            "2 don do",
            "hai don vua xem",
            "2 don vua xem",
            "hai don vua roi",
            "2 don vua roi",
            "hai don vua noi",
            "2 don vua noi",
            "hai cai do",
            "2 cai do",
            "ca hai",
            "ca 2",
            "2 ban ay",
            "hai ban ay",
        )
    )
    if is_group_ref:
        if working_context is None:
            return {
                "status": "CLARIFY",
                "reason": "NO_PRESENTED_LIST",
                "message": "Dạ em chưa thấy danh sách hai đơn hoặc hai bạn nào vừa trao đổi trong phiên này. Sếp nói rõ tên hoặc mở lại danh sách giúp em nhé.",
            }
        if bool(getattr(working_context, "presented_list_superseded", False)):
            return {
                "status": "CLARIFY",
                "reason": "PRESENTED_LIST_SUPERSEDED",
                "message": "Danh sách hiển thị trước đó đã được thay thế hoặc hết hạn. Sếp cho em lấy lại danh sách mới nhất để tránh xử lý nhầm mục nhé.",
            }
        vis = _visible_presented_items(working_context)
        if not vis:
            return {
                "status": "CLARIFY",
                "reason": "NO_PRESENTED_LIST",
                "message": "Hiện chưa có mục nào trong danh sách vừa hiển thị để đối chiếu. Sếp nêu rõ tên hoặc loại yêu cầu giúp em ạ.",
            }
        if any(
            (not bool(getattr(it, "verified_delivered", True)))
            or str(getattr(it, "presentation_status", "") or "").upper() == "DELIVERY_FAILED"
            for it in vis
        ):
            return {
                "status": "CLARIFY",
                "reason": "PRESENTED_LIST_UNDELIVERED",
                "message": "Dạ tin nhắn danh sách trước đó chưa được gửi hoàn tất tới Sếp; Sếp vui lòng nêu rõ tên hoặc mã đối tượng cần thao tác giúp em ạ.",
            }
        ssh_cands = [
            it for it in vis
            if str(getattr(it, "entity_type", "")).upper() == "SSH_REQUEST" or bool(getattr(it, "actor_or_member", None))
        ]
        wants_people_or_req = any(k in norm for k in ("ban", "don", "ssh", "gpu", "cap ", "duyet", "ca hai", "ca 2"))
        chosen = ssh_cands if (wants_people_or_req and len(ssh_cands) == 2) else (vis if len(vis) == 2 else [])
        if len(chosen) == 2:
            d_items = [_item_to_dict(it) for it in chosen]
            return {
                "status": "RESOLVED",
                "resolution_type": "GROUP",
                "kind": str(getattr(chosen[0], "entity_type", "")),
                "target_id": str(getattr(chosen[0], "entity_id", "")),
                "target_ids": [str(getattr(it, "entity_id", "")) for it in chosen],
                "actors": [getattr(it, "actor_or_member", None) for it in chosen if getattr(it, "actor_or_member", None)],
                "group_targets": d_items,
                "item": d_items[0],
            }
        cand_labels = [getattr(it, "label", "") or getattr(it, "entity_id", "") for it in (ssh_cands or vis)[:6]]
        return {
            "status": "CLARIFY",
            "reason": "AMBIGUOUS_GROUP_REFERENCE",
            "candidates": [getattr(it, "entity_id", "") for it in (ssh_cands or vis)[:6]],
            "message": "Em chưa chắc chắn Sếp muốn chọn đúng hai mục nào"
            + (f" trong số: {'; '.join(cand_labels)}. Sếp nêu rõ tên giúp em ạ." if cand_labels else ". Sếp nêu rõ giúp em ạ."),
        }

    # 0b. Singular applicant/request pronoun references ("bạn này", "người này", "đơn này", ...)
    if (
        not is_group_ref
        and working_context is not None
        and any(p in norm for p in ("ban nay", "ban ay", "nguoi nay", "nguoi do", "don nay", "don vua xem", "don vua roi", "ho so nay"))
    ):
        vis = _visible_presented_items(working_context)
        ssh_vis = [it for it in vis if str(getattr(it, "entity_type", "")).upper() == "SSH_REQUEST"]
        if len(ssh_vis) == 1:
            return {
                "status": "RESOLVED",
                "resolution_type": "SINGULAR_REF",
                "kind": "SSH_REQUEST",
                "target_id": str(getattr(ssh_vis[0], "entity_id", "")),
                "actor_or_member": getattr(ssh_vis[0], "actor_or_member", None),
                "host_id": getattr(ssh_vis[0], "host_id", None),
                "item": _item_to_dict(ssh_vis[0]),
            }
        members_ref = list((getattr(working_context, "canonical_entity_refs", {}) or {}).get("members") or [])
        if len(members_ref) == 1:
            return {
                "status": "RESOLVED",
                "resolution_type": "SINGULAR_REF",
                "kind": "MEMBER",
                "target_id": str(members_ref[0]),
                "actor_or_member": str(members_ref[0]),
            }

    # 1. Ordinal resolution against persisted WorkingContext.last_presented_items (actual displayed order)
    ord_idx = _match_ordinal_index(norm)
    if ord_idx is not None:
        if working_context is not None:
            if bool(getattr(working_context, "presented_list_superseded", False)):
                return {
                    "status": "CLARIFY",
                    "reason": "PRESENTED_LIST_SUPERSEDED",
                    "message": "Dạ Sếp, danh sách hiển thị trước đó đã được thay thế hoặc hết hạn. Để tránh thao tác nhầm mục, Sếp cho em lấy lại danh sách mới nhất hoặc nêu rõ tên/ID giúp em ạ.",
                }
            presented = _visible_presented_items(working_context)
            if not presented:
                return {
                    "status": "CLARIFY",
                    "reason": "NO_PRESENTED_LIST",
                    "message": "Dạ Sếp, hiện em chưa có danh sách đã liệt kê nào trong ngữ cảnh gần đây để đối chiếu số thứ tự. Sếp nêu rõ mã hoặc tên đối tượng giúp em ạ.",
                }
            pos = (len(presented) - 1) if ord_idx == -1 else ord_idx
            if pos < 0 or pos >= len(presented):
                return {
                    "status": "CLARIFY",
                    "reason": "ORDINAL_OUT_OF_RANGE",
                    "candidates": [getattr(it, "entity_id", "") for it in presented],
                    "message": f"Dạ Sếp, danh sách gần nhất chỉ có {len(presented)} mục ạ. Sếp chọn giúp em từ mục 1 đến {len(presented)} ạ.",
                }
            target_item = presented[pos]
            if (
                (not bool(getattr(target_item, "verified_delivered", True)))
                or str(getattr(target_item, "presentation_status", "") or "").upper() == "DELIVERY_FAILED"
            ):
                return {
                    "status": "CLARIFY",
                    "reason": "PRESENTED_LIST_UNDELIVERED",
                    "message": "Dạ tin nhắn danh sách trước đó chưa được gửi hoàn tất tới Sếp; Sếp vui lòng nêu rõ mã hoặc tên đối tượng cần thao tác giúp em ạ.",
                }
            return {
                "status": "RESOLVED",
                "resolution_type": "ORDINAL",
                "ordinal": int(getattr(target_item, "display_index", 0) or getattr(target_item, "ordinal", pos + 1)),
                "kind": str(getattr(target_item, "entity_type", "")),
                "target_id": str(getattr(target_item, "entity_id", "")),
                "actor_or_member": getattr(target_item, "actor_or_member", None),
                "host_id": getattr(target_item, "host_id", None),
                "pid": getattr(target_item, "pid", None),
                "item": _item_to_dict(target_item),
            }
        if len(recent_entities) == 0:
            return {
                "status": "CLARIFY",
                "reason": "NO_RECENT_ENTITIES",
                "message": "Dạ Sếp, em chưa rõ mục số thứ tự nào cần xử lý ạ. Sếp nêu rõ tên hoặc mã giúp em nhé.",
            }

    # 2. Same-host follow-up ("máy vừa nói", "server vừa nói", "node vừa nói") & opposite-host ("máy kia")
    if any(p in norm for p in ("may vua noi", "server vua noi", "node vua noi", "may nay", "con vua noi")):
        prev_hosts: List[str] = []
        if working_context is not None:
            prev_hosts = list((getattr(working_context, "canonical_entity_refs", {}) or {}).get("hosts") or [])
            if not prev_hosts:
                for it in _visible_presented_items(working_context):
                    if getattr(it, "host_id", None) and it.host_id not in prev_hosts:
                        prev_hosts.append(str(it.host_id))
        if not prev_hosts:
            prev_hosts = [str(e.get("id")) for e in recent_entities if e.get("kind") == "HOST" and e.get("id")]
        uniq_hosts = list(dict.fromkeys(prev_hosts))
        if len(uniq_hosts) == 1:
            return {"status": "RESOLVED", "resolution_type": "HOST_REF", "kind": "HOST", "target_id": uniq_hosts[0]}
        if len(uniq_hosts) > 1:
            return {
                "status": "RESOLVED",
                "resolution_type": "HOST_REF",
                "kind": "HOST",
                "target_id": uniq_hosts[-1],
                "note": "most_recent_of_multiple_hosts",
            }
        return {"status": "CLARIFY", "kind": "HOST", "message": "Em chưa rõ Sếp đang nhắc tới máy chủ nào (`workstation` hay `track`/`rack`) ạ?"}

    if any(p in norm for p in ("may kia", "server kia", "host kia")):
        hosts = list(known_hosts or ["workstation", "track"])
        prev_hosts = [str(e.get("id")) for e in recent_entities if e.get("kind") == "HOST"]
        if working_context is not None and not prev_hosts:
            ctx_hosts = list((getattr(working_context, "canonical_entity_refs", {}) or {}).get("hosts") or [])
            prev_hosts = [str(h) for h in ctx_hosts]
        if len(prev_hosts) >= 1:
            last_h = prev_hosts[-1]
            norm_hosts = [h for h in hosts if h.lower() != last_h.lower()]
            if last_h.lower() in {"rack", "track"}:
                norm_hosts = [h for h in hosts if h.lower() not in {"rack", "track"}]
            if len(norm_hosts) == 1:
                return {"status": "RESOLVED", "kind": "HOST", "target_id": norm_hosts[0]}
            if len(norm_hosts) > 1:
                return {
                    "status": "CLARIFY",
                    "kind": "HOST",
                    "candidates": norm_hosts,
                    "message": f"Dạ Sếp đang muốn hỏi cụ thể máy chủ nào trong số: {', '.join(norm_hosts)} ạ?",
                }
        return {"status": "CLARIFY", "message": "Dạ Sếp đang muốn hỏi cụ thể máy chủ nào (`workstation` hay `track`/`rack`) ạ?"}

    # 3. Repeat check ("kiểm tra lại", "check lại", "xem lại") & Continue ("làm tiếp đi") & Previous work ("việc lúc nãy")
    cleaned_norm = re.sub(r"[^a-z0-9\s]", " ", norm).strip()
    if any(p in cleaned_norm for p in ("kiem tra lai", "check lai", "xem lai giup", "xem lai di")) or cleaned_norm in {"xem lai", "kiem tra lai"}:
        if working_context is not None:
            vis = _visible_presented_items(working_context)
            hosts = list((getattr(working_context, "canonical_entity_refs", {}) or {}).get("hosts") or [])
            reqs = list((getattr(working_context, "canonical_entity_refs", {}) or {}).get("requests") or [])
            return {
                "status": "RESOLVED",
                "resolution_type": "REPEAT_CHECK",
                "kind": "CONTEXT_REFRESH",
                "target_id": reqs[-1] if reqs else (hosts[-1] if hosts else (getattr(vis[0], "entity_id", "") if vis else "system")),
                "host_id": hosts[-1] if len(hosts) == 1 else None,
                "target_ids": [str(getattr(it, "entity_id", "")) for it in vis],
                "group_targets": [_item_to_dict(it) for it in vis],
                "topic": getattr(working_context, "current_topic", "general"),
            }

    if any(p in cleaned_norm for p in ("lam tiep di", "tiep tuc di", "xu ly tiep")) or cleaned_norm in {"lam tiep", "tiep tuc"}:
        if working_context is not None:
            commitments = list(getattr(working_context, "unresolved_commitments", None) or [])
            pending_plans = list(getattr(working_context, "pending_plan_refs", None) or [])
            vis = _visible_presented_items(working_context)
            if len(pending_plans) == 1:
                return {
                    "status": "RESOLVED",
                    "resolution_type": "CONTINUE_PENDING",
                    "kind": "PLAN",
                    "target_id": str(pending_plans[0].get("plan_id") or ""),
                    "plan_ref": pending_plans[0],
                }
            if len(commitments) == 1:
                return {
                    "status": "RESOLVED",
                    "resolution_type": "CONTINUE_PENDING",
                    "kind": "COMMITMENT",
                    "target_id": str(commitments[0].get("commitment_id") or commitments[0].get("summary") or "commitment"),
                    "commitment": commitments[0],
                }
            if len(vis) == 1:
                it0 = vis[0]
                return {
                    "status": "RESOLVED",
                    "resolution_type": "CONTINUE_PENDING",
                    "kind": str(getattr(it0, "entity_type", "")),
                    "target_id": str(getattr(it0, "entity_id", "")),
                    "actor_or_member": getattr(it0, "actor_or_member", None),
                    "host_id": getattr(it0, "host_id", None),
                    "item": _item_to_dict(it0),
                }
            if len(vis) > 1 or len(pending_plans) > 1:
                opts = [getattr(it, "label", "") or getattr(it, "entity_id", "") for it in vis[:4]]
                return {
                    "status": "CLARIFY",
                    "reason": "AMBIGUOUS_CONTINUE",
                    "candidates": [getattr(it, "entity_id", "") for it in vis[:4]],
                    "message": "Hiện đang có nhiều đầu việc/mục dở dang"
                    + (f" ({'; '.join(opts)}). Sếp muốn em làm tiếp việc nào trước ạ?" if opts else ". Sếp nêu rõ việc cần làm tiếp giúp em nhé."),
                }
        return {"status": "CLARIFY", "reason": "NOTHING_TO_CONTINUE", "message": "Em chưa thấy đầu việc dở dang nào từ lượt trước; Sếp muốn kiểm tra hoặc xử lý việc gì ạ?"}

    if any(p in norm for p in ("viec luc nay", "cai luc nay", "viec vua nay", "viec vua roi")):
        if working_context is not None:
            vis = _visible_presented_items(working_context)
            if len(vis) == 1:
                it0 = vis[0]
                return {
                    "status": "RESOLVED",
                    "resolution_type": "PREVIOUS_WORK",
                    "kind": str(getattr(it0, "entity_type", "")),
                    "target_id": str(getattr(it0, "entity_id", "")),
                    "actor_or_member": getattr(it0, "actor_or_member", None),
                    "host_id": getattr(it0, "host_id", None),
                    "item": _item_to_dict(it0),
                }
            if len(vis) > 1:
                opts = [getattr(it, "label", "") or getattr(it, "entity_id", "") for it in vis[:5]]
                return {
                    "status": "CLARIFY",
                    "reason": "AMBIGUOUS_PREVIOUS_WORK",
                    "candidates": [getattr(it, "entity_id", "") for it in vis[:5]],
                    "message": f"Lúc nãy em liệt kê {len(vis)} mục ({'; '.join(opts)}). Sếp muốn nhắc tới mục nào ạ?",
                }
        return {"status": "CLARIFY", "reason": "NO_PREVIOUS_WORK", "message": "Em chưa lưu danh sách việc lúc nãy; Sếp nêu rõ tên hoặc nội dung giúp em ạ."}

    # 4. Singular demonstrative / pronoun resolution ("bạn ấy", "đơn đó", "sự cố đó", "tiến trình đó", "job đó")
    pronoun_groups = [
        (("ban ay", "nguoi do", "thanh vien do", "ban do"), "MEMBER", "members", "thành viên"),
        (("don do", "don vua xem", "yeu cau do", "phieu do"), "SSH_REQUEST", "requests", "đơn/yêu cầu"),
        (("su co do", "canh bao do", "incident do"), "INCIDENT", "incidents", "sự cố"),
        (("tien trinh do", "process do"), "GPU_PROCESS", "processes", "tiến trình"),
        (("job do", "tac vu do"), "JOB", "jobs", "job"),
    ]
    for triggers, ent_kind, bucket_key, label_vi in pronoun_groups:
        if any(p in norm for p in triggers):
            cands: List[str] = []
            for e in recent_entities:
                if str(e.get("kind") or "").upper() == ent_kind and e.get("id"):
                    val = str(e["id"])
                    if val not in cands:
                        cands.append(val)
            if working_context is not None and not cands:
                refs = list((getattr(working_context, "canonical_entity_refs", {}) or {}).get(bucket_key) or [])
                for r in refs:
                    if r not in cands:
                        cands.append(r)
                if not cands:
                    for it in _visible_presented_items(working_context):
                        if ent_kind == "MEMBER" and getattr(it, "actor_or_member", None):
                            v = str(it.actor_or_member)
                            if v not in cands:
                                cands.append(v)
                        elif str(getattr(it, "entity_type", "")).upper() == ent_kind and getattr(it, "entity_id", None):
                            v = str(it.entity_id)
                            if v not in cands:
                                cands.append(v)
            if len(cands) == 1:
                return {"status": "RESOLVED", "resolution_type": "PRONOUN", "kind": ent_kind, "target_id": cands[0]}
            if len(cands) > 1:
                return {
                    "status": "CLARIFY",
                    "kind": ent_kind,
                    "candidates": cands,
                    "message": f"Dạ Sếp đang muốn nhắc tới {label_vi} nào trong số: {', '.join(cands)} ạ?",
                }
            return {
                "status": "CLARIFY",
                "kind": ent_kind,
                "message": f"Dạ Sếp, em chưa thấy {label_vi} cụ thể nào được nhắc gần đây để đối chiếu ạ. Sếp nêu rõ mã hoặc tên giúp em nhé.",
            }

    if any(p in norm for p in ("tai khoan do", "user do", "ban do", "nguoi do")):
        prev_users = list(dict.fromkeys(str(e.get("id")) for e in recent_entities if e.get("kind") == "MEMBER"))
        if len(prev_users) == 1:
            return {"status": "RESOLVED", "kind": "MEMBER", "target_id": prev_users[0]}
        return {
            "status": "CLARIFY",
            "candidates": prev_users,
            "message": (
                f"Dạ Sếp đang nhắc tới tài khoản nào trong số `{', '.join(prev_users)}` ạ?"
                if prev_users
                else "Dạ Sếp vui lòng nêu rõ `@username` tài khoản giúp em nhé ạ."
            ),
        }

    return {"status": "NONE"}
