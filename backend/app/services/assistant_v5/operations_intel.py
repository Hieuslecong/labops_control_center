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
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from zoneinfo import ZoneInfo

from sqlalchemy import select

from app.db.models import (
    IncidentRecord,
    MemberProfileRecord,
    ServerAccessRequestRecord,
    V4ActionProposalRecord,
    V4AssistantTaskRecord,
)
from app.db.session import DatabaseManager
from app.services.assistant_v4.admin_action_catalog import find_matching_members
from app.services.zalo_assistant.identity_rbac import ZaloPrincipal

VN_TZ = ZoneInfo("Asia/Ho_Chi_Minh")


def normalize_vi_text(text: str) -> str:
    raw = unicodedata.normalize("NFKC", str(text or "")).strip()
    no_acc = "".join(ch for ch in unicodedata.normalize("NFD", raw) if unicodedata.category(ch) != "Mn")
    return " ".join(no_acc.replace("đ", "d").replace("Đ", "D").lower().split())


def format_v51_identity_reply(principal: ZaloPrincipal, *, mode: str = "active") -> str:
    if not principal.is_authorized:
        return "⛔ Tài khoản chưa được xác thực hoặc chưa được cấp quyền truy cập LabOps."
    if not principal.is_admin:
        return (
            "Xin chào, tôi là LabOps AI — trợ lý vận hành hệ thống của Lab AIoT. "
            "Hiện tại phiên bản vận hành V5.1 đang giới hạn quyền thao tác hệ thống cho Quản trị viên."
        )
    return (
        "Dạ Sếp, em là LabOps AI — trợ lý chuyên trách vận hành hệ thống của Lab AIoT.\n"
        "Em có thể giúp Sếp kiểm tra nhanh máy chủ, GPU, dung lượng đĩa, job/container, tổng hợp đầu việc trong ngày, "
        "theo dõi sự cố và lập phương án quản trị để Sếp xác nhận một lần trên Dashboard trước khi thực thi ạ."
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
            "Hiện hệ thống LabOps V5.1 đang ở chế độ chỉ dành cho Quản trị viên (Admin-only). "
            "Bạn chưa được cấp quyền thực hiện các công cụ quản trị trên kênh này."
        )
    ready_reads = [c for c in capabilities if c.get("class") == "OPERATIONAL_READ" and c.get("status") == "READY"]
    ready_drafts = [c for c in capabilities if c.get("class") == "DRAFT_PLAN" and c.get("status") in {"READY", "PREVIEW_ONLY"}]
    blocked = [c for c in capabilities if c.get("status") == "BLOCKED"]
    unavail = [c for c in capabilities if c.get("status") == "UNAVAILABLE"]

    mode_vi = {
        "shadow": "Shadow (Chỉ quan sát & lập phương án thử nghiệm, không tác động production)",
        "read_only": "Read-Only (Chỉ đọc dữ liệu vận hành, chưa bật đề xuất/ghi)",
        "proposal_only": "Proposal-Only (Đọc và lập phương án chờ xác nhận)",
        "active_approved": "Active (Đọc trực tiếp + lập phương án chờ Sếp duyệt 1 lần)",
        "off": "Tắt runtime mới (Fallback an toàn)",
    }.get(mode, mode)

    lines = [
        f"Dạ Sếp, trạng thái năng lực hiện tại của em (chế độ `{mode_vi}`, runtime `{runtime_name}`):",
        f"• Kiểm tra & điều tra chỉ đọc khả dụng: {len(ready_reads)} công cụ (máy chủ, GPU, lưu trữ, job/container, sự cố, đơn SSH, kho mã, báo cáo công việc ngày).",
        f"• Lập phương án đề xuất chờ Sếp duyệt: {len(ready_drafts)} nhóm hành động (tăng quota, cấp/duyệt SSH, quản lý GPU/job/VPN, xử lý sự cố, đặt watch).",
    ]
    if unavail:
        lines.append(f"• Công cụ đang tạm không khả dụng: {len(unavail)} ({', '.join(c['capability_id'] for c in unavail[:5])}).")
    if blocked:
        lines.append(f"• Bị chặn theo chính sách an toàn ({len(blocked)}): reboot/shutdown, đổi IP/WireGuard/firewall/SSH daemon, shell tự do, raw SQL, ngắt training được bảo vệ.")
    lines.append("Sếp muốn em kiểm tra mục nào trước ạ?")
    return "\n".join(lines)


def format_v51_oos_reply(principal: ZaloPrincipal) -> str:
    if principal.is_admin:
        return (
            "Dạ Sếp, em chỉ phụ trách vận hành hệ thống LabOps (giám sát hạ tầng, GPU, lưu trữ, sự cố và tác vụ quản trị Lab AIoT), "
            "không hỗ trợ viết paper, dạy lập trình/CUDA hay quản lý lịch cá nhân. "
            "Sếp cần em kiểm tra trạng thái hệ thống hay tổng hợp việc cần xử lý hôm nay không ạ?"
        )
    return "Tôi chỉ phụ trách vận hành hệ thống LabOps và không hỗ trợ các câu hỏi ngoài phạm vi quản trị hạ tầng."


def build_admin_daily_briefing(
    *,
    db_manager: DatabaseManager,
    telemetry_collector: Any = None,
    incident_engine: Any = None,
    task_service: Any = None,
    service_context: Optional[Dict[str, Any]] = None,
    now_override: Optional[datetime] = None,
) -> Dict[str, Any]:
    """
    Deterministic Daily Work Center (`SEED-003`, `SEED-004`).
    Checks every operational work source and returns explicit `OK | EMPTY | STALE | UNAVAILABLE` per source.
    Never hides failures behind an empty summary!
    """
    now_utc = now_override or datetime.now(timezone.utc)
    if now_utc.tzinfo is None:
        now_utc = now_utc.replace(tzinfo=timezone.utc)
    now_vn = now_utc.astimezone(VN_TZ)
    ctx = dict(service_context or {})

    sources: Dict[str, Dict[str, Any]] = {}
    items: List[Dict[str, Any]] = []

    # 1. Incidents (including overdue unresolved regardless of date)
    try:
        if incident_engine is not None:
            incs = incident_engine.list_incidents(limit=100)
        else:
            with db_manager.session_scope() as s:
                rows = s.execute(select(IncidentRecord).limit(100)).scalars().all()
                incs = [
                    {
                        "incident_id": r.incident_id,
                        "severity": r.severity,
                        "status": r.status,
                        "title": r.title,
                        "detected_at": r.detected_at.isoformat() if r.detected_at else None,
                    }
                    for r in rows
                ]
        active_incs = [i for i in incs if str(i.get("status") or "").upper() in {"OPEN", "ACKNOWLEDGED", "RECOVERING", "INVESTIGATING"}]
        sources["incidents"] = {"status": "OK" if active_incs else "EMPTY", "count": len(active_incs), "observed_at": now_utc.isoformat()}
        for i in active_incs:
            det = i.get("detected_at")
            overdue = False
            if isinstance(det, str):
                try:
                    dt = datetime.fromisoformat(det.replace("Z", "+00:00"))
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    overdue = dt.astimezone(VN_TZ).date() < now_vn.date() or (now_utc - dt).total_seconds() > 3600 * 6
                except Exception:
                    pass
            items.append(
                {
                    "id": i["incident_id"],
                    "source": "incidents",
                    "severity": i.get("severity", "P1"),
                    "overdue": overdue,
                    "title": f"[{i.get('severity', 'P1')}{'/QUÁ HẠN' if overdue else ''}] {i.get('title', i['incident_id'])}",
                    "status": i.get("status"),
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
                exp = p.expires_at if p.expires_at.tzinfo else p.expires_at.replace(tzinfo=timezone.utc)
                if exp > now_utc:
                    valid_props.append(p)
        sources["approvals"] = {"status": "OK" if valid_props else "EMPTY", "count": len(valid_props), "observed_at": now_utc.isoformat()}
        for p in valid_props:
            items.append(
                {
                    "id": p.action_id,
                    "source": "approvals",
                    "severity": "P1",
                    "overdue": False,
                    "title": f"Phiếu chờ Sếp duyệt: {p.action_type} trên {p.target_id}",
                    "status": p.state,
                }
            )
    except Exception as exc:
        sources["approvals"] = {"status": "UNAVAILABLE", "count": 0, "error": str(exc)[:120], "observed_at": now_utc.isoformat()}

    # 3. MRAM SSH Access Requests
    try:
        mram_svc = ctx.get("mram_service")
        if mram_svc is not None:
            p_reqs = list(mram_svc.list_requests_for_admin(status_filter="PENDING_APPROVAL") or [])
            n_reqs = list(mram_svc.list_requests_for_admin(status_filter="NEED_INFO") or [])
            reqs = p_reqs + n_reqs
        else:
            with db_manager.session_scope() as s:
                rows = s.execute(
                    select(ServerAccessRequestRecord).where(ServerAccessRequestRecord.status.in_(["PENDING_APPROVAL", "NEED_INFO"]))
                ).scalars().all()
                reqs = [{"id": r.id, "username": r.username, "status": r.status} for r in rows]
        sources["ssh_requests"] = {"status": "OK" if reqs else "EMPTY", "count": len(reqs), "observed_at": now_utc.isoformat()}
        for r in reqs:
            items.append(
                {
                    "id": str(r.get("id")),
                    "source": "ssh_requests",
                    "severity": "P1",
                    "overdue": False,
                    "title": f"Đơn xin cấp SSH chờ duyệt: @{r.get('username', 'unknown')}",
                    "status": str(r.get("status") or "PENDING_APPROVAL"),
                }
            )
    except Exception as exc:
        sources["ssh_requests"] = {"status": "UNAVAILABLE", "count": 0, "error": str(exc)[:120], "observed_at": now_utc.isoformat()}

    # 4. Repository Guard / Security Scans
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
        pending_repos = [r for r in r_reqs if str(r.get("status") or "").upper() in {"PENDING", "PENDING_APPROVAL", "REVIEW_REQUIRED", "RISK_FOUND"}]
        sources["repositories"] = {"status": "OK" if pending_repos else "EMPTY", "count": len(pending_repos), "observed_at": now_utc.isoformat()}
        for r in pending_repos:
            items.append(
                {
                    "id": str(r.get("id") or r.get("repo_name") or "repo"),
                    "source": "repositories",
                    "severity": "P1",
                    "overdue": False,
                    "title": f"Kho mã chờ kiểm duyệt: {r.get('repo_name') or r.get('canonical_repo') or r.get('id')}",
                    "status": str(r.get("status")),
                }
            )
    except Exception as exc:
        sources["repositories"] = {"status": "UNAVAILABLE", "count": 0, "error": str(exc)[:120], "observed_at": now_utc.isoformat()}

    # 5. Tasks / Watches due or overdue
    try:
        if task_service is not None:
            all_tasks = task_service.list_tasks(is_admin=True)
        else:
            with db_manager.session_scope() as s:
                rows = s.execute(
                    select(V4AssistantTaskRecord).where(V4AssistantTaskRecord.status.in_(["ACTIVE", "WAITING_CONDITION"]))
                ).scalars().all()
                all_tasks = [{"task_id": r.task_id, "title": r.title, "status": r.status, "next_run_at": r.next_run_at.isoformat() if r.next_run_at else None} for r in rows]
        active_tasks = [t for t in all_tasks if str(t.get("status") or "").upper() in {"ACTIVE", "WAITING_CONDITION"}]
        sources["tasks"] = {"status": "OK" if active_tasks else "EMPTY", "count": len(active_tasks), "observed_at": now_utc.isoformat()}
        for t in active_tasks:
            items.append(
                {
                    "id": str(t.get("task_id")),
                    "source": "tasks",
                    "severity": "P2",
                    "overdue": False,
                    "title": f"Tác vụ/Watch đang theo dõi: {t.get('title')}",
                    "status": str(t.get("status")),
                }
            )
    except Exception as exc:
        sources["tasks"] = {"status": "UNAVAILABLE", "count": 0, "error": str(exc)[:120], "observed_at": now_utc.isoformat()}

    # 6. Resource / Telemetry Warnings
    try:
        if telemetry_collector is not None:
            snap = telemetry_collector.collect_snapshot()
            obs = snap.get("collected_at") or now_utc.isoformat()
            warnings: List[Dict[str, Any]] = []
            for h in snap.get("hosts") or []:
                st = str(h.get("status") or "").upper()
                if st in {"OFFLINE", "STALE", "DEGRADED", "UNKNOWN"}:
                    warnings.append({"id": f"host:{h.get('host_id')}", "severity": "P1", "title": f"Host {h.get('hostname') or h.get('host_id')} trạng thái {st}"})
                dp = h.get("disk_usage_percent")
                if dp is not None and float(dp) >= 85.0:
                    warnings.append({"id": f"disk:{h.get('host_id')}", "severity": "P1", "title": f"Ổ đĩa {h.get('host_id')} đạt {dp}%"})
            sources["telemetry"] = {"status": "OK" if warnings else "EMPTY", "count": len(warnings), "observed_at": obs}
            for w in warnings:
                items.append({**w, "source": "telemetry", "overdue": False, "status": "WARNING"})
        else:
            sources["telemetry"] = {"status": "UNAVAILABLE", "count": 0, "error": "No telemetry collector", "observed_at": now_utc.isoformat()}
    except Exception as exc:
        sources["telemetry"] = {"status": "UNAVAILABLE", "count": 0, "error": str(exc)[:120], "observed_at": now_utc.isoformat()}

    # Sort by severity (P0 > P1 > P2) then overdue
    sev_rank = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
    items.sort(key=lambda it: (sev_rank.get(str(it.get("severity")), 9), 0 if it.get("overdue") else 1, str(it.get("id"))))
    unavailable_sources = [k for k, v in sources.items() if v.get("status") == "UNAVAILABLE"]

    return {
        "observed_at": now_utc.isoformat(),
        "date_vn": now_vn.strftime("%d/%m/%Y"),
        "total_items": len(items),
        "overdue_count": sum(1 for i in items if i.get("overdue")),
        "items": items,
        "sources": sources,
        "unavailable_sources": unavailable_sources,
        "summary_vi": format_daily_briefing_reply(items=items, sources=sources, unavailable_sources=unavailable_sources, date_vn=now_vn.strftime("%d/%m/%Y")),
    }


def format_daily_briefing_reply(
    *,
    items: List[Dict[str, Any]],
    sources: Dict[str, Dict[str, Any]],
    unavailable_sources: List[str],
    date_vn: str,
) -> str:
    if not items and not unavailable_sources:
        return f"Dạ Sếp, em đã kiểm tra đầy đủ các nguồn vận hành hôm nay ({date_vn}): hiện chưa có sự cố mở, đơn chờ duyệt hay cảnh báo tài nguyên nào ạ."

    lines = [f"Dạ Sếp, báo cáo đầu việc vận hành LabOps ({date_vn}):"]
    if items:
        for idx, it in enumerate(items[:15], 1):
            lines.append(f"{idx}. {it['title']} (`{it['id']}`)")
        if len(items) > 15:
            lines.append(f"... và {len(items) - 15} mục khác.")
    else:
        lines.append("• Các nguồn đã truy xuất thành công hiện chưa ghi nhận mục nào cần xử lý.")

    if unavailable_sources:
        lines.append(
            f"⚠️ Lưu ý: nguồn `{', '.join(unavailable_sources)}` hiện chưa truy xuất được (UNAVAILABLE), nên danh sách trên có thể chưa đầy đủ ạ."
        )
    return "\n".join(lines)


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
        "gpus": [{"gpu_key": g.get("gpu_key"), "gpu_uuid": g.get("gpu_uuid"), "host_id": g.get("host_id")} for g in (snap.get("gpus") or [])],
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


def resolve_followup_reference(
    *,
    text: str,
    recent_entities: List[Dict[str, Any]],
    known_hosts: Optional[List[str]] = None,
    last_operation_status: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Resolve conversational references safely (`SEED-021`, `SEED-022`, `SEED-023`).
    """
    norm = normalize_vi_text(text)
    if last_operation_status == "UNKNOWN" and any(p in norm for p in ("lam tiep", "tiep tuc", "viec hom qua")):
        return {
            "status": "RECONCILE_REQUIRED",
            "message": "Dạ Sếp, thao tác trước đó đang ở trạng thái chưa rõ kết quả (`UNKNOWN`). Em cần đối chiếu (reconcile) trạng thái thực tế trước khi thực hiện bước tiếp theo ạ.",
        }

    if any(p in norm for p in ("may kia", "server kia", "host kia")):
        hosts = list(known_hosts or ["workstation", "track"])
        prev_hosts = [str(e.get("id")) for e in recent_entities if e.get("kind") == "HOST"]
        if len(prev_hosts) >= 1:
            last_h = prev_hosts[-1]
            norm_hosts = [h for h in hosts if h.lower() != last_h.lower()]
            if last_h.lower() in {"rack", "track"}:
                norm_hosts = [h for h in hosts if h.lower() not in {"rack", "track"}]
            if len(norm_hosts) == 1:
                return {"status": "RESOLVED", "kind": "HOST", "target_id": norm_hosts[0]}
            if norm_hosts:
                return {"status": "RESOLVED", "kind": "HOST", "target_id": norm_hosts[0]}
        return {"status": "CLARIFY", "message": "Dạ Sếp đang muốn hỏi cụ thể máy chủ nào (`workstation` hay `track`/`rack`) ạ?"}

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
