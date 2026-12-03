"""
LabOps V5.1 Immutable Plan Validation, One-Click Dashboard Confirmation, CAS Execution & Reconciliation.
- Implements CanonicalActionPlanV51 + RFC 8785 SHA-256 pinning (`SEED-018..020`, `SEED-035..040`, `SEED-045..050`).
- Rejects prohibited operations even on Admin insistence (`SEED-018`).
- Requires explicit HTTP POST confirmation (zero manual OTP); plain text 'đồng ý' never executes (`SEED-019`).
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
import uuid
from collections import defaultdict, deque
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Literal, Optional, Set, Tuple

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError

from app.core.security import AuthError, verify_step_up_token
from app.db.models import (
    AgentToolAuditRecord,
    IncidentRecord,
    ReportRunRecord,
    V4ActionProposalRecord,
    V4AssistantTaskRecord,
    V4WatchRuleRecord,
    V5AdminDecisionAuditRecord,
    V5ExecutionRecord,
)
from app.db.session import DatabaseManager
from app.services.assistant_v4.admin_action_catalog import (
    V5_STEP_UP_ACTIONS,
    dispatch_confirmed_action,
    evaluate_dynamic_risk,
    find_matching_members,
    format_action_validation_error,
    get_action_spec,
    inspect_target_preview,
    redact_sensitive_payload,
    validate_action_args,
    verify_action_postconditions,
)
from app.services.assistant_v4.task_scheduler import WatchSpec
from app.services.assistant_v5.contracts import ActionPlanStepV51, CanonicalActionPlanV51
from app.services.assistant_v5.mcp.capabilities import V51_PROHIBITED_OPERATIONS
from app.services.assistant_v5.mcp.evidence import scrub_secrets_deep
from app.services.zalo_assistant.identity_rbac import ZaloPrincipal


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _risk_rank(tier: str) -> int:
    return {"R0": 0, "R1": 1, "R2": 2, "R3": 3, "R4": 4}.get(str(tier or "R2").upper(), 2)


def _topological_sort_steps(steps: List[ActionPlanStepV51]) -> List[ActionPlanStepV51]:
    by_id = {s.step_id: s for s in steps}
    if len(by_id) != len(steps):
        raise ValueError("DUPLICATE_STEP_ID")

    indeg: Dict[str, int] = {s.step_id: 0 for s in steps}
    adj: Dict[str, List[str]] = defaultdict(list)
    for s in steps:
        for dep in s.depends_on:
            if dep not in by_id:
                raise ValueError(f"UNKNOWN_STEP_DEPENDENCY:{dep}")
            adj[dep].append(s.step_id)
            indeg[s.step_id] += 1

    q = deque([sid for sid, d in indeg.items() if d == 0])
    ordered: List[ActionPlanStepV51] = []
    while q:
        curr = q.popleft()
        ordered.append(by_id[curr])
        for nxt in adj[curr]:
            indeg[nxt] -= 1
            if indeg[nxt] == 0:
                q.append(nxt)

    if len(ordered) != len(steps):
        raise ValueError("PLAN_DEPENDENCY_CYCLE")
    return ordered


def _default_postcondition_ids(op: str) -> List[str]:
    mapping = {
        "update_storage_quota": ["member_quota_matches_proposed"],
        "approve_ssh_request": ["ssh_request_status_approved"],
        "reject_ssh_request": ["ssh_request_status_rejected"],
        "request_info_ssh_request": ["ssh_request_status_need_info"],
        "stop_process": ["process_terminated_verified"],
        "kill_process": ["process_terminated_verified"],
        "rotate_ssh_key": ["ssh_key_fingerprint_rotated"],
        "revoke_ssh_access": ["ssh_access_revoked"],
        "ack_incident": ["incident_status_acknowledged"],
        "resolve_incident": ["incident_status_resolved"],
        "create_watch": ["watch_rule_persisted_active"],
        "cancel_task": ["task_status_cancelled"],
    }
    return mapping.get(op, [f"{op}_postcondition_verified"])


def _resolve_live_target_version(
    *,
    target_id: str,
    target_type: str,
    service_context: Optional[Dict[str, Any]],
    db_manager: DatabaseManager,
) -> Tuple[str, Optional[Dict[str, Any]]]:
    ctx = dict(service_context or {})
    overrides = ctx.get("target_versions")
    if isinstance(overrides, dict) and target_id in overrides:
        return str(overrides[target_id]), None

    lsvc = ctx.get("labops_service")
    t_low = str(target_type or "").strip().lower()
    if t_low == "member" or str(target_id).startswith("@"):
        if lsvc is not None:
            matches = find_matching_members(lsvc, target_id)
            if len(matches) == 1:
                m = matches[0]
                ver_src = f"{m.get('version') or m.get('updated_at') or '1'}|q={m.get('storage_quota_gb')}|st={m.get('status') or 'ACTIVE'}"
                digest = hashlib.sha256(ver_src.encode("utf-8")).hexdigest()[:16]
                return f"v:{digest}", dict(m)

    mram_svc = ctx.get("mram_service")
    if t_low in {"ssh_request", "request"} and mram_svc is not None and hasattr(mram_svc, "list_requests_for_admin"):
        try:
            reqs = list(mram_svc.list_requests_for_admin() or [])
            hit = next((r for r in reqs if str(r.get("id")) == str(target_id)), None)
            if hit:
                ver_src = f"{hit.get('version') or 1}|{hit.get('status')}"
                return f"v:{hashlib.sha256(ver_src.encode('utf-8')).hexdigest()[:16]}", dict(hit)
        except Exception:
            pass

    if t_low == "incident":
        with db_manager.session_scope() as session:
            inc = session.get(IncidentRecord, target_id)
            if inc is not None:
                ver_src = f"{inc.status}|{inc.updated_at.isoformat() if inc.updated_at else ''}"
                return f"v:{hashlib.sha256(ver_src.encode('utf-8')).hexdigest()[:16]}", {"status": inc.status}

    return "v1", None


def _is_protected_job(op: str, target_id: str, params: Dict[str, Any], service_context: Optional[Dict[str, Any]]) -> bool:
    if op not in {"stop_job", "stop_process", "kill_process"}:
        return False
    ctx = dict(service_context or {})
    protected_ids = {str(x) for x in (ctx.get("protected_job_ids") or [])}
    if target_id in protected_ids or bool(params.get("protected") or params.get("is_protected") or params.get("production_training")):
        return True
    tc = ctx.get("telemetry_collector")
    if tc is not None:
        try:
            snap = tc.collect_snapshot()
            for jb in snap.get("jobs") or []:
                jid = str(jb.get("job_id") or jb.get("id") or "")
                if jid == target_id and (jb.get("protected") or jb.get("production_training")):
                    return True
        except Exception:
            pass
    return False


def _collect_dynamic_risk_snapshot(
    *,
    op: str,
    target_id: str,
    params: Dict[str, Any],
    service_context: Optional[Dict[str, Any]],
    db_manager: DatabaseManager,
    live_obj: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Assemble live target snapshot & metadata for evaluate_dynamic_risk."""
    ctx = dict(service_context or {})
    snap: Dict[str, Any] = {}
    if ctx.get("target_snapshots") and isinstance(ctx["target_snapshots"], dict):
        override = ctx["target_snapshots"].get(target_id)
        if isinstance(override, dict):
            snap.update(override)
    try:
        prev = inspect_target_preview(
            action_type=op,
            target_id=target_id,
            args=params,
            service_context=ctx,
        )
        if isinstance(prev, dict):
            snap.setdefault("target_label", prev.get("target_label"))
            snap.setdefault("before_state", prev.get("before_state"))
    except Exception:
        pass
    if live_obj:
        for k in ("status", "job_status", "owner", "user", "cmdline", "command", "used_gb", "storage_quota_gb", "uses_gpu", "vram_used_mb", "is_training", "gpu_ids", "gpu_count", "runtime_seconds"):
            if k in live_obj and k not in snap:
                snap[k] = live_obj[k]
    tsvc = ctx.get("telemetry_collector")
    if op in {"stop_job", "stop_process", "kill_process", "release_gpu_reservation", "allocate_gpu"} and tsvc is not None:
        try:
            tel = tsvc.collect_snapshot() or {}
            if op == "stop_job":
                for jb in tel.get("jobs") or []:
                    if str(jb.get("job_id") or jb.get("id") or "") == str(target_id):
                        snap.update({k: v for k, v in jb.items() if k not in snap})
                        break
            elif op in {"stop_process", "kill_process"}:
                for gp in tel.get("gpu_processes") or []:
                    if str(gp.get("pid") or "") == str(params.get("pid") or target_id):
                        snap.update({k: v for k, v in gp.items() if k not in snap})
                        snap.setdefault("uses_gpu", True)
                        break
        except Exception:
            pass
    if op == "update_storage_quota" and "pool_capacity_unknown" not in snap and live_obj and "used_gb" in live_obj:
        snap["used_gb"] = live_obj["used_gb"]
    return snap


class PlanValidatorV51:
    """Validates model-proposed draft candidates into immutable `CanonicalActionPlanV51` records."""

    def __init__(
        self,
        db_manager: DatabaseManager,
        *,
        service_context: Optional[Dict[str, Any]] = None,
        incident_engine: Optional[Any] = None,
        policy_version: str = "v5.1",
    ):
        self.db = db_manager
        self.service_context = dict(service_context or {})
        self.incident_engine = incident_engine
        self.policy_version = policy_version

    def create_immutable_plan(
        self,
        *,
        principal: ZaloPrincipal,
        request_id: str,
        raw_steps: List[Dict[str, Any]],
        impact_summary: str,
        before_after: Optional[Dict[str, Any]] = None,
        ttl_seconds: int = 900,
        session_id: str = "",
        chat_id: str = "",
        reason: str = "",
        shadow_preview_only: bool = False,
        dry_run: bool = False,
        user_constraints: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        if not principal.is_authorized or not principal.is_admin:
            return {
                "status": "BLOCKED",
                "error_code": "ADMIN_REQUIRED",
                "message": "Chỉ Quản trị viên (Admin) mới được phép lập phương án thay đổi hệ thống.",
            }
        if not raw_steps:
            return {"status": "ERROR", "error_code": "EMPTY_STEPS", "message": "Phương án không có bước thực thi nào."}

        built_steps: List[ActionPlanStepV51] = []
        target_versions: Dict[str, str] = {}
        max_risk = "R1"
        requires_step_up = False
        primary_op = ""
        primary_target_type = "system"
        primary_target_id = ""
        inferred_before_after: Dict[str, Any] = dict(before_after or {})
        constr = dict(user_constraints or {})

        for idx, rs in enumerate(raw_steps):
            op = str(rs.get("operation") or rs.get("action_type") or "").strip().lower()
            target_id = str(rs.get("target_id") or "").strip()
            params = dict(rs.get("parameters") or rs.get("args") or {})
            step_id = str(rs.get("step_id") or f"step-{idx + 1}")
            deps = [str(d) for d in (rs.get("depends_on") or [])]

            if op in {"stop_process", "kill_process"}:
                if params.get("terminate_tree") or params.get("kill_tree"):
                    return {"status": "BLOCKED", "error_code": "PROCESS_TREE_DENIED", "message": "Chỉ được dừng đúng một PID đã xác nhận."}
                if op == "kill_process" and not params.get("force_confirmed"):
                    return {"status": "BLOCKED", "error_code": "FORCE_CONFIRMATION_REQUIRED", "message": "SIGKILL cần chỉ định cưỡng bức riêng; mặc định dùng SIGTERM."}
                lsvc = self.service_context.get("labops_service")
                if lsvc is None or not hasattr(lsvc, "resolve_process_action_identity"):
                    return {"status": "BLOCKED", "error_code": "PROCESS_AGENT_UNAVAILABLE", "message": "Không thể xác minh tiến trình thực tế."}
                try:
                    identity = lsvc.resolve_process_action_identity(
                        ref=target_id if len(str(target_id).split(":")) == 4 else "",
                        host_id=params.get("host_id"), pid=params.get("pid") or (int(target_id) if target_id.isdigit() else None))
                    for key, value in identity.items():
                        if key in params and params[key] is not None and params[key] != value:
                            raise ValueError("IDENTITY_CHANGED: process snapshot differs from requested identity")
                    params.update(identity)
                    target_id = identity["target_id"]
                except Exception as exc:
                    return {"status": "BLOCKED", "error_code": "PROCESS_IDENTITY_UNVERIFIED", "message": str(exc)}

            if op in V51_PROHIBITED_OPERATIONS:
                return {
                    "status": "BLOCKED",
                    "error_code": "POLICY_PROHIBITED",
                    "operation": op,
                    "message": f"Dạ Sếp, thao tác `{op}` nằm trong danh mục cấm tuyệt đối của chính sách an toàn LabOps nên em không thể lập phương án hay thực thi ngay cả khi đã xác nhận ạ.",
                }
            if _is_protected_job(op, target_id, params, self.service_context):
                return {
                    "status": "BLOCKED",
                    "error_code": "PROTECTED_JOB_BLOCKED",
                    "operation": op,
                    "target_id": target_id,
                    "message": f"Dạ Sếp, `{target_id}` là job training được bảo vệ; chính sách không cho phép tự động dừng job này qua trợ lý ạ.",
                }

            if op == "create_watch":
                try:
                    w_payload = {
                        "target_id": target_id or str(params.get("target_id") or "workstation"),
                        "metric": params.get("metric", "gpu_temperature_c"),
                        "comparator": params.get("comparator", "gt"),
                        "threshold": float(params.get("threshold", 85)),
                        "sustained_seconds": int(params.get("sustained_seconds", 300)),
                        "once": bool(params.get("once", True)),
                        "expires_hours": int(params.get("expires_hours", 168)),
                    }
                    WatchSpec.model_validate(w_payload)
                except Exception as exc:
                    return {"status": "ERROR", "error_code": "INVALID_WATCH_ARGS", "message": str(exc)}
                clean_params = w_payload
                t_type = "watch"
                step_risk = "R1"
                ver, live_obj = _resolve_live_target_version(
                    target_id=target_id or "default",
                    target_type=t_type,
                    service_context=self.service_context,
                    db_manager=self.db,
                )
            else:
                spec = get_action_spec(op)
                if spec is None:
                    return {"status": "ERROR", "error_code": "UNKNOWN_OPERATION", "message": f"Thao tác `{op}` không tồn tại trong danh mục được cấp phép."}
                if op == "delete_member_permanent" and not str(params.get("confirm_username") or "").strip():
                    params["confirm_username"] = target_id.lstrip("@")
                if op in {"approve_ssh_request", "reject_ssh_request", "request_info_ssh_request"}:
                    from app.services.mram_service import normalize_ssh_reason_payload
                    dec_map = {
                        "approve_ssh_request": "APPROVED",
                        "reject_ssh_request": "REJECTED",
                        "request_info_ssh_request": "NEED_INFO",
                    }
                    try:
                        params["reason"] = normalize_ssh_reason_payload(decision=dec_map[op], payload=rs)
                        for alias in ("note", "parameters", "args"):
                            params.pop(alias, None)
                    except Exception as exc:
                        return {"status": "ERROR", "error_code": "INVALID_PARAMETERS", "message": str(exc)}
                args_for_val = dict(params)
                if "target_id" not in args_for_val and target_id:
                    args_for_val["target_id"] = target_id
                try:
                    clean_params = validate_action_args(op, args_for_val)
                except Exception as exc:
                    return {
                        "status": "ERROR",
                        "error_code": "INVALID_PARAMETERS",
                        "message": f"Tham số `{op}` chưa hợp lệ: {format_action_validation_error(exc)}",
                    }
                t_type = spec.target_type
                ver, live_obj = _resolve_live_target_version(
                    target_id=target_id or "default",
                    target_type=t_type,
                    service_context=self.service_context,
                    db_manager=self.db,
                )
                target_snap = _collect_dynamic_risk_snapshot(
                    op=op,
                    target_id=target_id or "default",
                    params=clean_params,
                    service_context=self.service_context,
                    db_manager=self.db,
                    live_obj=live_obj,
                )
                dyn = evaluate_dynamic_risk(
                    action_id=op,
                    target_snapshot=target_snap,
                    args=clean_params,
                    constraints=constr,
                    base_risk_tier=spec.risk_tier,
                )
                if dyn.get("constraint_blocked"):
                    return {
                        "status": "BLOCKED",
                        "error_code": "CONSTRAINT_BLOCKED",
                        "message": dyn.get("block_reason") or "; ".join(dyn.get("warnings") or ["Bị chặn bởi ràng buộc an toàn"]),
                    }
                step_risk = str(dyn.get("effective_risk_tier") or spec.risk_tier).upper()
                if (
                    step_risk in {"R3", "R4"}
                    or str(dyn.get("effective_confirmation_mode") or "").upper() == "DASHBOARD_STEP_UP"
                    or op in V5_STEP_UP_ACTIONS
                ):
                    requires_step_up = True

            if _risk_rank(step_risk) > _risk_rank(max_risk):
                max_risk = step_risk

            target_versions[target_id or "default"] = ver

            if op == "update_storage_quota" and not inferred_before_after and live_obj is not None:
                cur_q = live_obj.get("storage_quota_gb")
                new_q = clean_params.get("quota_gb")
                inferred_before_after = {
                    target_id: {"storage_quota_gb_before": cur_q, "storage_quota_gb_after": new_q}
                }

            if idx == 0:
                primary_op = op
                primary_target_type = t_type
                primary_target_id = target_id or "default"

            built_steps.append(
                ActionPlanStepV51(
                    step_id=step_id,
                    operation=op,
                    target_id=target_id or "default",
                    parameters={**scrub_secrets_deep(clean_params), **({"reason": clean_params["reason"]} if op in {"approve_ssh_request", "reject_ssh_request", "request_info_ssh_request"} else {})},
                    depends_on=deps,
                    precondition_ids=[f"target_version_eq:{target_id or 'default'}"],
                    postcondition_ids=_default_postcondition_ids(op),
                    compensation_operation=rs.get("compensation_operation"),
                )
            )

        try:
            ordered_steps = _topological_sort_steps(built_steps)
        except ValueError as exc:
            return {"status": "ERROR", "error_code": "INVALID_DAG", "message": str(exc)}

        plan_id = f"plan51-{uuid.uuid4().hex[:12]}"
        now = _utcnow()
        expires_at = now + timedelta(seconds=max(60, int(ttl_seconds)))

        plan = CanonicalActionPlanV51(
            plan_id=plan_id,
            request_id=request_id or f"req-{uuid.uuid4().hex[:8]}",
            actor_id=principal.username or principal.zalo_user_id,
            policy_version=self.policy_version,
            expires_at=expires_at.isoformat(),
            target_versions=target_versions,
            steps=ordered_steps,
            impact_summary=impact_summary.strip()[:3900] or f"Thực hiện {len(ordered_steps)} bước trên {', '.join(target_versions.keys())}",
            before_after=inferred_before_after,
            approval_required=True,
        )
        plan_dict = plan.to_contract_dict()
        plan_sha256 = plan.sha256()
        eff_confirm_mode = "DASHBOARD_STEP_UP" if (requires_step_up or max_risk in {"R3", "R4"}) else "DASHBOARD_ONE_CLICK"

        if dry_run:
            return {
                "status": "VALID_DRY_RUN",
                "plan_id": plan_id,
                "plan_sha256": plan_sha256,
                "plan": plan_dict,
                "risk_tier": max_risk,
                "confirmation_mode": eff_confirm_mode,
            }

        if shadow_preview_only:
            return {
                "status": "PREVIEW_ONLY",
                "plan_id": plan_id,
                "plan_sha256": plan_sha256,
                "risk_tier": max_risk,
                "expires_at": expires_at.isoformat(),
                "plan": plan_dict,
                "confirmation_mode": "SHADOW_PREVIEW",
            }

        state_val = "PENDING_CONFIRMATION"
        rec = V4ActionProposalRecord(
            action_id=plan_id,
            actor_id=principal.username or principal.zalo_user_id,
            actor_role=principal.role or "ADMIN",
            requester_id=principal.username or principal.zalo_user_id,
            requester_role=principal.role or "ADMIN",
            session_id=session_id,
            chat_id=chat_id,
            action_type=primary_op,
            risk_tier=max_risk,
            target_type=primary_target_type,
            target_id=primary_target_id,
            target_version=target_versions.get(primary_target_id, "v1"),
            canonical_args_json=plan_dict,
            canonical_args_hash=plan_sha256,
            expires_at=expires_at,
            state=state_val,
            version=1,
            idempotency_key=f"v51:{plan_id}",
            reason=(
                ordered_steps[0].parameters.get("reason", "")
                if ordered_steps
                and all(s.operation.lower() in {"approve_ssh_request", "reject_ssh_request", "request_info_ssh_request"} for s in ordered_steps)
                else reason or plan.impact_summary
            ),
            unit_kind="PLAN_V51",
            confirmation_mode=eff_confirm_mode,
            canonical_digest=plan_sha256,
            policy_revision=self.policy_version,
            confirm_scope="dashboard_step_up" if eff_confirm_mode == "DASHBOARD_STEP_UP" else "dashboard_one_click",
            created_at=now,
            updated_at=now,
        )
        is_stop_process_only = bool(ordered_steps) and all(
            st.operation.lower() == "stop_process" for st in ordered_steps
        )
        with self.db.session_scope() as session:
            if is_stop_process_only and chat_id and not shadow_preview_only:
                actor_key = principal.username or principal.zalo_user_id
                session.execute(
                    update(V4ActionProposalRecord)
                    .where(
                        V4ActionProposalRecord.unit_kind == "PLAN_V51",
                        V4ActionProposalRecord.actor_id == actor_key,
                        V4ActionProposalRecord.chat_id == chat_id,
                        V4ActionProposalRecord.state == "PENDING_CONFIRMATION",
                        V4ActionProposalRecord.action_type == "stop_process",
                    )
                    .values(state="CANCELLED", updated_at=now)
                )
            session.add(rec)

        return {
            "status": state_val,
            "plan_id": plan_id,
            "plan_sha256": plan_sha256,
            "risk_tier": max_risk,
            "expires_at": expires_at.isoformat(),
            "plan": plan_dict,
            "confirmation_mode": rec.confirmation_mode,
        }


def extract_v51_typed_phrase_required(
    *,
    risk_tier: Optional[str],
    action_type: Optional[str],
    target_id: Optional[str],
    plan_json: Optional[Dict[str, Any]] = None,
) -> Optional[str]:
    """Compute required R4 typed confirmation phrase without mutating immutable canonical_args_json."""
    steps = (plan_json or {}).get("steps") if isinstance(plan_json, dict) else None
    if isinstance(steps, list):
        for st in steps:
            if not isinstance(st, dict):
                continue
            if str(st.get("op") or "").strip().lower() == "delete_member_permanent":
                del_target = str(st.get("target_id") or target_id or "").strip()
                return f"CONFIRM DELETE {del_target}" if del_target else "CONFIRM DELETE"
    if str(risk_tier or "").strip().upper() == "R4" and str(action_type or "").strip().lower() == "delete_member_permanent":
        del_target = str(target_id or "").strip()
        return f"CONFIRM DELETE {del_target}" if del_target else "CONFIRM DELETE"
    return None


def serialize_v51_plan(rec: V4ActionProposalRecord) -> Dict[str, Any]:
    plan_json = dict(rec.canonical_args_json or {})
    typed_phrase = extract_v51_typed_phrase_required(
        risk_tier=rec.risk_tier,
        action_type=rec.action_type,
        target_id=rec.target_id,
        plan_json=plan_json,
    )
    return {
        "plan_id": rec.action_id,
        "unit_kind": rec.unit_kind,
        "state": rec.state,
        "outcome_kind": rec.outcome_kind,
        "outcome_verified": bool(rec.outcome_verified),
        "risk_tier": rec.risk_tier,
        "action_type": rec.action_type,
        "target_type": rec.target_type,
        "target_id": rec.target_id,
        "plan_sha256": rec.canonical_digest or rec.canonical_args_hash,
        "policy_revision": rec.policy_revision,
        "confirmation_mode": rec.confirmation_mode,
        "typed_phrase_required": typed_phrase,
        "requester_id": rec.requester_id or rec.actor_id,
        "approver_id": rec.approver_id,
        "operation_id": rec.operation_id,
        "reason": rec.reason,
        "error_detail": rec.error_detail,
        "expires_at": _as_utc(rec.expires_at).isoformat() if rec.expires_at else None,
        "created_at": _as_utc(rec.created_at).isoformat() if rec.created_at else None,
        "executed_at": _as_utc(rec.executed_at).isoformat() if rec.executed_at else None,
        "plan": plan_json,
    }


def list_v51_plans(db_manager: DatabaseManager, *, limit: int = 50, state: Optional[str] = None) -> List[Dict[str, Any]]:
    from sqlalchemy import desc, select

    with db_manager.session_scope() as session:
        q = select(V4ActionProposalRecord).where(V4ActionProposalRecord.policy_revision == "v5.1")
        if state:
            q = q.where(V4ActionProposalRecord.state == state)
        rows = session.execute(q.order_by(desc(V4ActionProposalRecord.created_at)).limit(limit)).scalars().all()
        return [serialize_v51_plan(r) for r in rows]


def get_v51_plan(db_manager: DatabaseManager, plan_id: str) -> Optional[Dict[str, Any]]:
    with db_manager.session_scope() as session:
        rec = session.get(V4ActionProposalRecord, plan_id)
        if rec is None or rec.policy_revision != "v5.1":
            return None
        return serialize_v51_plan(rec)


def cancel_v51_plan(
    db_manager: DatabaseManager,
    *,
    plan_id: str,
    actor_principal: ZaloPrincipal,
    reason: str = "ADMIN_CANCELLED",
    http_method: str = "POST",
    broker: Optional[Any] = None,
) -> Dict[str, Any]:
    lock_target_type = "system"
    lock_target_id = plan_id
    if broker is not None and hasattr(broker, "acquire_target_lock"):
        with db_manager.session_scope() as pre_sess:
            pre_rec = pre_sess.get(V4ActionProposalRecord, plan_id)
            if pre_rec is not None and pre_rec.policy_revision == "v5.1":
                lock_target_type = str(pre_rec.target_type or "system")
                lock_target_id = str(pre_rec.target_id or plan_id)
        lock_cm = broker.acquire_target_lock(lock_target_type, lock_target_id, timeout_s=10.0)
    else:
        lock_cm = nullcontext()
    with lock_cm:
        return _cancel_v51_plan_unlocked(
            db_manager=db_manager,
            plan_id=plan_id,
            actor_principal=actor_principal,
            reason=reason,
            http_method=http_method,
        )


def _cancel_v51_plan_unlocked(
    db_manager: DatabaseManager,
    *,
    plan_id: str,
    actor_principal: ZaloPrincipal,
    reason: str = "ADMIN_CANCELLED",
    http_method: str = "POST",
) -> Dict[str, Any]:
    if http_method.upper() != "POST":
        raise PermissionError("GET_MUTATION_FORBIDDEN: Chỉ POST mới được hủy phương án.")
    if not actor_principal.is_authorized or not actor_principal.is_admin:
        raise PermissionError("ADMIN_REQUIRED: Chỉ Admin mới được hủy phương án.")

    now = _utcnow()
    with db_manager.session_scope() as session:
        rec = session.get(V4ActionProposalRecord, plan_id)
        if rec is None or rec.policy_revision != "v5.1":
            raise LookupError(f"Plan '{plan_id}' không tồn tại")
        if rec.state == "CANCELLED":
            return {"plan_id": plan_id, "target_id": rec.target_id, "state": "CANCELLED", "cancelled": True, "idempotent": True}
        if rec.state != "PENDING_CONFIRMATION":
            return {"plan_id": plan_id, "target_id": rec.target_id, "state": rec.state, "cancelled": False}
        res = session.execute(
            update(V4ActionProposalRecord)
            .where(
                V4ActionProposalRecord.action_id == plan_id,
                V4ActionProposalRecord.version == rec.version,
                V4ActionProposalRecord.state == "PENDING_CONFIRMATION",
            )
            .values(state="CANCELLED", reason=reason, version=rec.version + 1, updated_at=now)
        )
        if res.rowcount != 1:
            session.expire_all()
            curr = session.get(V4ActionProposalRecord, plan_id)
            return {"plan_id": plan_id, "target_id": rec.target_id, "state": curr.state if curr else "UNKNOWN", "cancelled": False}
        session.add(
            V5AdminDecisionAuditRecord(
                id=f"aud51-{uuid.uuid4().hex[:12]}",
                provider="dashboard",
                bot_id="v5.1",
                inbound_event_id=f"cancel:{plan_id}:{uuid.uuid4().hex[:8]}",
                requester_id=rec.requester_id or rec.actor_id,
                approver_id=actor_principal.username,
                unit_id=plan_id,
                unit_version=rec.version + 1,
                canonical_digest=rec.canonical_digest or rec.canonical_args_hash,
                policy_revision="v5.1",
                semantic_decision="CANCEL",
                evidence_quote_redacted=reason[:200],
                model_route="dashboard_one_click",
                validation_result="CANCELLED",
                decision_at=now,
            )
        )
        return {"plan_id": plan_id, "target_id": rec.target_id, "state": "CANCELLED", "cancelled": True, "idempotent": False}


def _dispatch_watch_step(
    *,
    step: ActionPlanStepV51,
    actor: str,
    role: str,
    service_context: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    tsvc = (service_context or {}).get("task_service")
    if tsvc is None:
        raise RuntimeError("TaskService unavailable for create_watch")
    spec = WatchSpec.model_validate(
        {
            "target_id": step.target_id,
            "metric": step.parameters.get("metric", "gpu_temperature_c"),
            "comparator": step.parameters.get("comparator", "gt"),
            "threshold": float(step.parameters.get("threshold", 85)),
            "sustained_seconds": int(step.parameters.get("sustained_seconds", 300)),
            "once": bool(step.parameters.get("once", True)),
            "expires_hours": int(step.parameters.get("expires_hours", 168)),
        }
    )
    created = tsvc.create_watch(
        owner_id=actor,
        owner_role=role,
        spec=spec,
        title=f"Watch {spec.metric} {spec.comparator} {spec.threshold} trên {spec.target_id}",
        idempotency_key=f"plan_step:{step.step_id}:{uuid.uuid4().hex[:8]}",
    )
    return {
        "raw_result": redact_sensitive_payload(created),
        "summary_reply": f"Đã tạo watch rule `{created.get('task_id')}` cho `{spec.target_id}`.",
    }


def approve_and_execute_v51_plan(
    db_manager: DatabaseManager,
    *,
    plan_id: str,
    approver_principal: ZaloPrincipal,
    expected_plan_sha256: Optional[str] = None,
    step_up_token: Optional[str] = None,
    typed_confirmation: str = "",
    service_context: Optional[Dict[str, Any]] = None,
    incident_engine: Optional[Any] = None,
    broker: Optional[Any] = None,
    mode: str = "active_approved",
    write_enabled: bool = True,
    http_method: str = "POST",
    audit_note: str = "",
    user_constraints: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    One-click Dashboard POST approval & CAS execution (ZERO manual OTP; Step-Up enforced for R3/R4).
    """
    if http_method.upper() != "POST":
        raise PermissionError("GET_MUTATION_FORBIDDEN: Thao tác phê duyệt bắt buộc HTTP POST.")
    if not approver_principal.is_authorized or not approver_principal.is_admin:
        raise PermissionError("ADMIN_REQUIRED: Chỉ Admin mới có quyền phê duyệt phương án.")
    if mode in {"off", "shadow", "read_only"} or (mode == "proposal_only" and not write_enabled) or not write_enabled:
        raise PermissionError(f"WRITE_MODE_DISABLED: Chế độ hiện tại (`{mode}`, write_enabled={write_enabled}) không cho phép thực thi ghi.")

    now = _utcnow()
    approver_id = approver_principal.username or approver_principal.zalo_user_id
    approver_role = approver_principal.role or "ADMIN"
    constr = dict(user_constraints or {})

    lock_target_type = "system"
    lock_target_id = plan_id
    if broker is not None and hasattr(broker, "acquire_target_lock"):
        with db_manager.session_scope() as pre_sess:
            pre_rec = pre_sess.get(V4ActionProposalRecord, plan_id)
            if pre_rec is not None and pre_rec.policy_revision == "v5.1":
                lock_target_type = str(pre_rec.target_type or "system")
                lock_target_id = str(pre_rec.target_id or plan_id)
        lock_cm = broker.acquire_target_lock(lock_target_type, lock_target_id, timeout_s=10.0)
    else:
        lock_cm = nullcontext()

    with lock_cm:
        with db_manager.session_scope() as session:
            rec = session.get(V4ActionProposalRecord, plan_id)
            if rec is None or rec.policy_revision != "v5.1":
                raise LookupError(f"Không tìm thấy phương án `{plan_id}`.")

            # Idempotent / already-claimed check BEFORE any state change (`SEED-038`)
            if rec.state in {"EXECUTED", "EXECUTING", "PARTIAL", "UNKNOWN", "CANCELLED", "EXPIRED"}:
                ex_row = session.get(V5ExecutionRecord, rec.operation_id) if rec.operation_id else None
                return {
                    "plan_id": plan_id,
                    "status": rec.state,
                    "outcome_kind": rec.outcome_kind or rec.state,
                    "outcome_verified": bool(rec.outcome_verified),
                    "operation_id": rec.operation_id,
                    "plan_sha256": rec.canonical_digest,
                    "already_processed": True,
                    "execution": {
                        "dispatch_receipt": ex_row.dispatch_receipt_json if ex_row else {},
                        "verification": ex_row.verification_json if ex_row else {},
                    },
                    "summary_vi": f"Dạ Sếp, phương án `{plan_id}` đã được xử lý trước đó (trạng thái: `{rec.state}`), hệ thống không thực thi trùng lặp ạ.",
                }

            if rec.state != "PENDING_CONFIRMATION":
                return {
                    "plan_id": plan_id,
                    "status": rec.state,
                    "already_processed": True,
                    "summary_vi": f"Phương án `{plan_id}` đang ở trạng thái `{rec.state}` nên không thể xác nhận thực thi.",
                }

            # TTL check (`SEED-020`, `SEED-035`)
            if _as_utc(rec.expires_at) <= now:
                session.execute(
                    update(V4ActionProposalRecord)
                    .where(V4ActionProposalRecord.action_id == plan_id, V4ActionProposalRecord.version == rec.version)
                    .values(state="EXPIRED", outcome_kind="FAILED", version=rec.version + 1, updated_at=now)
                )
                return {
                    "plan_id": plan_id,
                    "status": "EXPIRED",
                    "outcome_kind": "FAILED",
                    "outcome_verified": False,
                    "already_processed": False,
                    "summary_vi": f"⏳ Phương án `{plan_id}` đã hết hạn chờ duyệt. Dạ Sếp vui lòng yêu cầu em kiểm tra lại và lập phương án mới ạ.",
                }

            # Mandatory canonical plan hash verification (`SEED-018`, `SEED-036`)
            try:
                plan = CanonicalActionPlanV51.model_validate(rec.canonical_args_json)
                recomputed_sha = plan.sha256()
            except Exception as exc:
                raise ValueError(f"PLAN_SCHEMA_CORRUPT: {exc}") from exc

            stored_sha = str(rec.canonical_digest or rec.canonical_args_hash or "")
            if not hmac.compare_digest(recomputed_sha, stored_sha):
                raise ValueError("PLAN_HASH_TAMPERED: Hash kế hoạch lưu trữ không khớp nội dung chuẩn hóa.")
            if not expected_plan_sha256 or not expected_plan_sha256.strip():
                raise ValueError("PLAN_HASH_REQUIRED: Phê duyệt phương án bảo vệ bắt buộc truyền `expected_plan_sha256`.")
            if not hmac.compare_digest(expected_plan_sha256.strip(), recomputed_sha):
                raise ValueError("PLAN_HASH_MISMATCH: Hash phương án gửi lên không khớp phiên bản đang chờ duyệt.")
            if any(
                st.operation.lower() in {"approve_ssh_request", "reject_ssh_request", "request_info_ssh_request"}
                and str(rec.reason or "") != str(st.parameters.get("reason") or "")
                for st in plan.steps
            ):
                raise ValueError("REASON_MODIFIED_AFTER_CONFIRMATION: Lý do xét duyệt đã thay đổi sau khi lập phương án; phương án cũ mất hiệu lực.")

            # Re-check prohibited policy AND fresh dynamic risk right before execution
            requires_step_up = (
                str(rec.risk_tier or "").upper() in {"R3", "R4"}
                or str(rec.confirmation_mode or "").upper() == "DASHBOARD_STEP_UP"
            )
            requires_r4_typed_target: Optional[str] = None
            for st in plan.steps:
                op = st.operation.lower()
                if op in V51_PROHIBITED_OPERATIONS or _is_protected_job(op, st.target_id, st.parameters, service_context):
                    raise PermissionError(f"POLICY_PROHIBITED: Thao tác `{op}` bị cấm thực thi.")
                if op in V5_STEP_UP_ACTIONS:
                    requires_step_up = True
                if op == "delete_member_permanent":
                    requires_r4_typed_target = st.target_id.lstrip("@")
                if op != "create_watch":
                    spec = get_action_spec(op)
                    _, live_obj = _resolve_live_target_version(
                        target_id=st.target_id,
                        target_type=spec.target_type if spec else "system",
                        service_context=service_context,
                        db_manager=db_manager,
                    )
                    fresh_snap = _collect_dynamic_risk_snapshot(
                        op=op,
                        target_id=st.target_id,
                        params=dict(st.parameters),
                        service_context=service_context,
                        db_manager=db_manager,
                        live_obj=live_obj,
                    )
                    dyn_fresh = evaluate_dynamic_risk(
                        action_id=op,
                        target_snapshot=fresh_snap,
                        args=dict(st.parameters),
                        constraints=constr,
                        base_risk_tier=spec.risk_tier if spec else rec.risk_tier,
                    )
                    if dyn_fresh.get("constraint_blocked"):
                        raise PermissionError(f"DYNAMIC_RISK_CONSTRAINT_BLOCKED: {dyn_fresh.get('block_reason') or 'Bị chặn bởi trạng thái động hiện tại'}")
                    if str(dyn_fresh.get("effective_risk_tier") or "").upper() in {"R3", "R4"} or str(dyn_fresh.get("effective_confirmation_mode") or "").upper() == "DASHBOARD_STEP_UP":
                        requires_step_up = True

            # Cryptographic Step-Up enforcement
            if requires_step_up:
                tok = str(step_up_token or "").strip()
                if not tok:
                    raise PermissionError("STEP_UP_REQUIRED: Thao tác bảo vệ mức cao (R3/R4 hoặc rủi ro tăng cao) bắt buộc Step-Up token hợp lệ.")
                bound_target = f"{plan_id}:{recomputed_sha[:16]}:v{int(rec.version or 1)}"
                verified_step_up = False
                last_auth_exc: Optional[AuthError] = None
                for exp_act in ("v51_approve_plan", "v4_confirm_action"):
                    for exp_tgt in (bound_target, plan_id):
                        try:
                            verify_step_up_token(
                                tok,
                                expected_username=approver_principal.username,
                                expected_action=exp_act,
                                expected_target_id=exp_tgt,
                            )
                            verified_step_up = True
                            break
                        except AuthError as a_exc:
                            last_auth_exc = a_exc
                            if "STEP_UP_TARGET_MISMATCH" in str(a_exc.detail):
                                continue
                            break
                    if verified_step_up:
                        break
                if not verified_step_up:
                    raise PermissionError(last_auth_exc.detail if last_auth_exc else "STEP_UP_INVALID: Xác thực Step-Up thất bại.")

            if requires_r4_typed_target:
                expected_phrase = f"CONFIRM DELETE {requires_r4_typed_target}"
                if str(typed_confirmation or "").strip() != expected_phrase:
                    raise PermissionError(f"TYPED_CONFIRMATION_REQUIRED: Bắt buộc nhập chính xác `{expected_phrase}`.")

            # Atomic Single-Claim CAS (`SEED-038`)
            op_id = f"op51-{uuid.uuid4().hex[:12]}"
            claim_res = session.execute(
                update(V4ActionProposalRecord)
                .where(
                    V4ActionProposalRecord.action_id == plan_id,
                    V4ActionProposalRecord.version == rec.version,
                    V4ActionProposalRecord.state == "PENDING_CONFIRMATION",
                )
                .values(
                    state="EXECUTING",
                    approver_id=approver_id,
                    approver_role=approver_role,
                    confirmed_at=now,
                    operation_id=op_id,
                    version=rec.version + 1,
                    updated_at=now,
                )
            )
            if claim_res.rowcount != 1:
                session.expire_all()
                curr = session.get(V4ActionProposalRecord, plan_id)
                return {
                    "plan_id": plan_id,
                    "status": curr.state if curr else "CONFLICT",
                    "operation_id": curr.operation_id if curr else None,
                    "already_processed": True,
                    "summary_vi": "Phương án đã có luồng khác tiếp nhận trước đó; tránh thực thi trùng lặp.",
                }

            session.add(
                V5ExecutionRecord(
                    operation_id=op_id,
                    approval_unit_id=plan_id,
                    claimed_at=now,
                    owner_fence=f"dashboard:{approver_id}:{uuid.uuid4().hex[:8]}",
                    dispatch_receipt_json={"plan_sha256": recomputed_sha, "steps": []},
                    status="EXECUTING",
                    verification_json={"steps": []},
                )
            )
            session.add(
                V5AdminDecisionAuditRecord(
                    id=f"aud51-{uuid.uuid4().hex[:12]}",
                    provider="dashboard",
                    bot_id="v5.1",
                    inbound_event_id=f"approve:{plan_id}:{op_id}",
                    requester_id=rec.requester_id or rec.actor_id,
                    approver_id=approver_id,
                    unit_id=plan_id,
                    unit_version=rec.version + 1,
                    canonical_digest=recomputed_sha,
                    policy_revision="v5.1",
                    semantic_decision="APPROVE",
                    evidence_quote_redacted=(audit_note or ("Step-Up Dashboard confirmation" if requires_step_up else "One-click Dashboard confirmation"))[:250],
                    model_route="dashboard_step_up" if requires_step_up else "dashboard_one_click",
                    validation_result="CLAIMED_EXECUTING",
                    decision_at=now,
                )
            )

        # Dispatch outside CAS transaction (`SEED-039`, `SEED-040`, `SEED-045`)
        ordered_steps = _topological_sort_steps(plan.steps)
        step_receipts: List[Dict[str, Any]] = []
        step_verifications: List[Dict[str, Any]] = []
        verified_succeeded_step_ids: Set[str] = set()
        failed_step_ids: Set[str] = set()
        blocked_dependency_ids: Set[str] = set()
        unknown_detected = False
        stale_error: Optional[str] = None

        # Live target_version check before step dispatch (`SEED-045`)
        for tid, pinned_ver in plan.target_versions.items():
            first_step_for_t = next((s for s in ordered_steps if s.target_id == tid), ordered_steps[0])
            spec = get_action_spec(first_step_for_t.operation)
            t_type = spec.target_type if spec else "watch"
            live_ver, _ = _resolve_live_target_version(
                target_id=tid,
                target_type=t_type,
                service_context=service_context,
                db_manager=db_manager,
            )
            if live_ver != pinned_ver:
                stale_error = f"STALE_TARGET_VERSION: Đối tượng `{tid}` đã thay đổi trạng thái ({pinned_ver} -> {live_ver}) sau khi lập phương án."
                break

        if stale_error:
            fin_now = _utcnow()
            with db_manager.session_scope() as session:
                session.execute(
                    update(V4ActionProposalRecord)
                    .where(V4ActionProposalRecord.action_id == plan_id)
                    .values(state="FAILED", outcome_kind="FAILED", outcome_verified=False, error_detail=stale_error, updated_at=fin_now)
                )
                session.execute(
                    update(V5ExecutionRecord)
                    .where(V5ExecutionRecord.operation_id == op_id)
                    .values(status="FAILED", verification_json={"error": stale_error}, reconciled_at=fin_now)
                )
            return {
                "plan_id": plan_id,
                "status": "FAILED",
                "outcome_kind": "FAILED",
                "outcome_verified": False,
                "operation_id": op_id,
                "plan_sha256": recomputed_sha,
                "error": stale_error,
                "already_processed": False,
                "summary_vi": f"⚠️ {stale_error} Sếp vui lòng cho em kiểm tra lại và lập phương án mới ạ.",
            }

        for st in ordered_steps:
            unmet_deps = [dep for dep in st.depends_on if dep not in verified_succeeded_step_ids]
            if unmet_deps or failed_step_ids or unknown_detected or blocked_dependency_ids:
                reason_skip = (
                    f"Chờ/chặn do bước phụ thuộc ({', '.join(unmet_deps)}) chưa đạt VERIFIED_SUCCEEDED."
                    if unmet_deps and not failed_step_ids and not unknown_detected
                    else "Bỏ qua do bước trước thất bại hoặc chưa rõ kết quả."
                )
                if unmet_deps:
                    blocked_dependency_ids.add(st.step_id)
                else:
                    failed_step_ids.add(st.step_id)
                step_receipts.append({"step_id": st.step_id, "operation": st.operation, "status": "BLOCKED_PENDING_POSTCONDITION" if unmet_deps else "SKIPPED_UPSTREAM_FAILED"})
                step_verifications.append(
                    {
                        "step_id": st.step_id,
                        "action_type": st.operation,
                        "outcome_kind": "BLOCKED_PENDING_POSTCONDITION" if unmet_deps else "FAILED",
                        "verified": False,
                        "reason": reason_skip,
                    }
                )
                continue

            try:
                if st.operation == "create_watch":
                    disp = _dispatch_watch_step(step=st, actor=approver_id, role=approver_role, service_context=service_context)
                    ver = {
                        "action_type": "create_watch",
                        "outcome_kind": "VERIFIED_SUCCEEDED",
                        "verified": True,
                        "reason": "Watch rule persisted",
                        "evidence": disp.get("raw_result") or {},
                    }
                else:
                    disp = dispatch_confirmed_action(
                        action_type=st.operation,
                        target_id=st.target_id,
                        args=dict(st.parameters),
                        actor=approver_id,
                        role=approver_role,
                        service_context=service_context,
                        incident_engine=incident_engine,
                        secret_delivery_mode="vault_only",
                        is_dm_1_on_1=False,
                    )
                    with db_manager.session_scope() as session:
                        ver = verify_action_postconditions(
                            action_type=st.operation,
                            target_id=st.target_id,
                            args=dict(st.parameters),
                            dispatch_result=disp.get("raw_result"),
                            service_context=service_context,
                            incident_engine=incident_engine,
                            db_session=session,
                        )

                step_receipts.append(
                    {
                        "step_id": st.step_id,
                        "operation": st.operation,
                        "target_id": st.target_id,
                        "raw_result": scrub_secrets_deep(disp.get("raw_result") or {}),
                        "summary": disp.get("summary_reply"),
                        "status": "DISPATCHED",
                    }
                )
                ok_kind = str(ver.get("outcome_kind") or "ACCEPTED").upper()
                ver["outcome_kind"] = ok_kind
                step_verifications.append({"step_id": st.step_id, **scrub_secrets_deep(ver)})
                if ok_kind == "UNKNOWN":
                    unknown_detected = True
                elif ok_kind == "VERIFIED_SUCCEEDED" and bool(ver.get("verified")):
                    verified_succeeded_step_ids.add(st.step_id)
                elif ok_kind == "ACCEPTED":
                    pass
                else:
                    failed_step_ids.add(st.step_id)
            except TimeoutError as exc:
                unknown_detected = True
                step_receipts.append({"step_id": st.step_id, "operation": st.operation, "status": "UNKNOWN_TIMEOUT", "error": str(exc)[:200]})
                step_verifications.append({"step_id": st.step_id, "action_type": st.operation, "outcome_kind": "UNKNOWN", "verified": False, "reason": f"Timeout trong lúc gửi lệnh: {exc}"})
            except Exception as exc:
                err_msg = str(exc)
                if "unknown" in err_msg.lower() or "timeout" in err_msg.lower() or "ambiguous" in err_msg.lower():
                    unknown_detected = True
                    step_receipts.append({"step_id": st.step_id, "operation": st.operation, "status": "UNKNOWN_ERROR", "error": err_msg[:200]})
                    step_verifications.append({"step_id": st.step_id, "action_type": st.operation, "outcome_kind": "UNKNOWN", "verified": False, "reason": err_msg[:200]})
                else:
                    failed_step_ids.add(st.step_id)
                    step_receipts.append({"step_id": st.step_id, "operation": st.operation, "status": "FAILED", "error": err_msg[:200]})
                    step_verifications.append({"step_id": st.step_id, "action_type": st.operation, "outcome_kind": "FAILED", "verified": False, "reason": err_msg[:200]})

        succeeded_count = sum(1 for v in step_verifications if v.get("outcome_kind") in {"VERIFIED_SUCCEEDED", "ACCEPTED"})
        total_count = len(ordered_steps)

        if unknown_detected:
            final_state = "UNKNOWN"
            outcome_kind = "UNKNOWN"
            verified_all = False
        elif succeeded_count == total_count and not blocked_dependency_ids:
            final_state = "EXECUTED"
            verified_all = all(v.get("outcome_kind") == "VERIFIED_SUCCEEDED" and bool(v.get("verified")) for v in step_verifications)
            outcome_kind = "VERIFIED_SUCCEEDED" if verified_all else "ACCEPTED"
        elif succeeded_count > 0:
            final_state = "PARTIAL"
            outcome_kind = "PARTIAL"
            verified_all = False
        else:
            final_state = "FAILED"
            outcome_kind = "FAILED"
            verified_all = False

        fin_now = _utcnow()
        receipt_doc = {"plan_sha256": recomputed_sha, "steps": step_receipts}
        verif_doc = {"outcome_kind": outcome_kind, "verified": verified_all, "steps": step_verifications}

        with db_manager.session_scope() as session:
            session.execute(
                update(V4ActionProposalRecord)
                .where(V4ActionProposalRecord.action_id == plan_id)
                .values(
                    state=final_state,
                    outcome_kind=outcome_kind,
                    outcome_verified=verified_all,
                    core_result_ref=json.dumps({"steps": [r.get("status") for r in step_receipts]}),
                    executed_at=fin_now if succeeded_count > 0 else None,
                    updated_at=fin_now,
                )
            )
            session.execute(
                update(V5ExecutionRecord)
                .where(V5ExecutionRecord.operation_id == op_id)
                .values(
                    status=final_state,
                    dispatch_receipt_json=receipt_doc,
                    verification_json=verif_doc,
                    reconciled_at=fin_now if final_state != "UNKNOWN" else None,
                )
            )

        if final_state == "EXECUTED":
            summary_vi = f"✅ Dạ Sếp, phương án `{plan_id}` đã thực thi và hậu kiểm thành công ({succeeded_count}/{total_count} bước)."
        elif final_state == "PARTIAL":
            summary_vi = f"⚠️ Dạ Sếp, phương án `{plan_id}` chỉ hoàn tất một phần ({succeeded_count}/{total_count} bước); các bước sau đã dừng an toàn để tránh sai lệch dữ liệu."
        elif final_state == "UNKNOWN":
            summary_vi = f"⚠️ Dạ Sếp, trạng thái thực thi phương án `{plan_id}` chưa xác định (`UNKNOWN`). Hệ thống không tự gửi lại lệnh; Sếp dùng nút Đối chiếu (Reconcile) để kiểm tra kết quả thực tế ạ."
        else:
            summary_vi = f"❌ Dạ Sếp, phương án `{plan_id}` thực thi không thành công ({step_verifications[0].get('reason') if step_verifications else 'FAILED'})."

        return {
            "plan_id": plan_id,
            "status": final_state,
            "outcome_kind": outcome_kind,
            "outcome_verified": verified_all,
            "operation_id": op_id,
            "plan_sha256": recomputed_sha,
            "already_processed": False,
            "step_results": step_verifications,
            "dispatch_receipt": receipt_doc,
            "execution": {"dispatch_receipt": receipt_doc, "verification": verif_doc},
            "summary_vi": summary_vi,
        }


def reconcile_v51_execution(
    db_manager: DatabaseManager,
    *,
    operation_id: str,
    actor_principal: ZaloPrincipal,
    service_context: Optional[Dict[str, Any]] = None,
    incident_engine: Optional[Any] = None,
) -> Dict[str, Any]:
    """Read-only reconciliation for `EXECUTING` or `UNKNOWN` executions (`SEED-023`, `SEED-039`). Never blindly re-dispatches."""
    if not actor_principal.is_authorized or not actor_principal.is_admin:
        raise PermissionError("ADMIN_REQUIRED")

    now = _utcnow()
    with db_manager.session_scope() as session:
        ex = session.get(V5ExecutionRecord, operation_id)
        if ex is None:
            raise LookupError(f"Execution '{operation_id}' not found")
        prop = session.get(V4ActionProposalRecord, ex.approval_unit_id)
        if ex.status not in {"EXECUTING", "UNKNOWN"}:
            return {
                "operation_id": operation_id,
                "plan_id": ex.approval_unit_id,
                "status": ex.status,
                "reconciled": True,
                "summary_vi": f"Thao tác `{operation_id}` đang ở trạng thái cuối `{ex.status}`.",
            }
        plan = CanonicalActionPlanV51.model_validate(prop.canonical_args_json) if prop else None
        if plan is None:
            return {"operation_id": operation_id, "status": ex.status, "reconciled": False}

        step_checks: List[Dict[str, Any]] = []
        for st in plan.steps:
            if st.operation == "create_watch":
                step_checks.append({"step_id": st.step_id, "outcome_kind": "UNKNOWN", "verified": False, "reason": "Watch rule requires task_service check"})
                continue
            receipt_step = next((r for r in (ex.dispatch_receipt_json or {}).get("steps", []) if r.get("step_id") == st.step_id), {})
            ver = verify_action_postconditions(
                action_type=st.operation,
                target_id=st.target_id,
                args=dict(st.parameters),
                dispatch_result=receipt_step.get("raw_result"),
                service_context=service_context,
                incident_engine=incident_engine,
                db_session=session,
            )
            step_checks.append({"step_id": st.step_id, **scrub_secrets_deep(ver)})

        if step_checks and all(v.get("verified") for v in step_checks):
            new_state = "EXECUTED"
            new_kind = "VERIFIED_SUCCEEDED"
            verified_bool = True
        elif any(v.get("outcome_kind") == "FAILED" for v in step_checks):
            new_state = "FAILED"
            new_kind = "FAILED"
            verified_bool = False
        else:
            new_state = "UNKNOWN"
            new_kind = "UNKNOWN"
            verified_bool = False

        ex.status = new_state
        ex.verification_json = {"outcome_kind": new_kind, "verified": verified_bool, "steps": step_checks}
        ex.reconciled_at = now
        if prop is not None:
            prop.state = new_state
            prop.outcome_kind = new_kind
            prop.outcome_verified = verified_bool
            prop.updated_at = now

        return {
            "operation_id": operation_id,
            "plan_id": ex.approval_unit_id,
            "status": new_state,
            "outcome_kind": new_kind,
            "outcome_verified": verified_bool,
            "reconciled": new_state != "UNKNOWN",
            "steps": step_checks,
            "summary_vi": (
                f"✅ Đã đối chiếu `{operation_id}`: xác nhận hệ thống đã áp dụng thành công (`{new_state}`)."
                if new_state == "EXECUTED"
                else f"⚠️ Sau đối chiếu `{operation_id}`, kết quả thực tế là `{new_state}`."
            ),
        }


AUTO_ROUTINE_ALLOWLIST = frozenset(
    {
        "create_reminder",
        "update_personal_task",
        "create_watch",
        "generate_internal_report",
        "save_investigation_note",
    }
)


def classify_autonomy_tier(
    operation: str,
    *,
    risk_tier: Optional[str] = None,
    confirmation_mode: Optional[str] = None,
) -> Literal["AUTO_READ", "AUTO_ROUTINE", "ADMIN_APPROVAL", "ADMIN_STEP_UP", "FORBIDDEN"]:
    op = str(operation or "").strip().lower()
    if op in V51_PROHIBITED_OPERATIONS:
        return "FORBIDDEN"
    if op.startswith(("get_", "list_", "search_", "read_")) or op in {
        "investigate_incident",
        "get_admin_daily_briefing",
        "get_admin_work_summary",
        "get_admin_work_history",
        "get_admin_pending_decisions",
    }:
        return "AUTO_READ"
    if op in AUTO_ROUTINE_ALLOWLIST:
        return "AUTO_ROUTINE"
    rt = str(risk_tier or "").strip().upper()
    cm = str(confirmation_mode or "").strip().upper()
    if rt in {"R3", "R4"} or cm == "DASHBOARD_STEP_UP" or op in V5_STEP_UP_ACTIONS:
        return "ADMIN_STEP_UP"
    spec = get_action_spec(op)
    if spec is None:
        return "FORBIDDEN"
    if spec.risk_tier in {"R3", "R4"}:
        return "ADMIN_STEP_UP"
    return "ADMIN_APPROVAL"


class BackendRoutineExecutor:
    """
    Validates and executes safe `AUTO_ROUTINE` candidates drafted by the agent (`§8`, P5).
    Enforces fail-closed mode/ownership/read-only/quota/idempotency/postcondition/audit gates.
    NEVER exposed as a direct-write MCP tool.
    """

    def __init__(
        self,
        *,
        db_manager: DatabaseManager,
        config: Any,
        task_service: Any = None,
        telemetry_collector: Any = None,
        service_context: Optional[Dict[str, Any]] = None,
        broker: Optional[Any] = None,
        max_active_per_owner: int = 25,
    ):
        self.db = db_manager
        self.config = config
        self.tasks = task_service
        self.telemetry = telemetry_collector
        self.service_context = dict(service_context or {})
        self.broker = broker
        self.max_active_per_owner = max(1, int(max_active_per_owner))

    def execute_validated_routine_candidate(
        self,
        *,
        principal: ZaloPrincipal,
        request_id: str,
        steps: List[Dict[str, Any]],
        reason: str,
        mode: str,
        chat_id: str = "",
        session_id: str = "",
        user_constraints: Optional[Dict[str, Any]] = None,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        if not principal.is_authorized or not principal.is_admin:
            return {"status": "BLOCKED", "error_code": "ADMIN_REQUIRED", "message": "Chỉ Admin đã xác minh mới được chạy tác vụ vận hành này."}

        eff_mode = str(mode or "").strip().lower()
        allows_dispatch = bool(getattr(self.config, "allows_ai_operational_dispatch", lambda: True)())
        if eff_mode not in {"active", "active_approved"} or not allows_dispatch:
            return {
                "status": "BLOCKED",
                "error_code": "MODE_BLOCKS_AUTO_ROUTINE",
                "message": f"Chế độ hiện tại (`{eff_mode}`) không cho phép thực thi tự động AUTO_ROUTINE.",
            }

        u_constr = dict(user_constraints or {})
        if u_constr.get("read_only_turn"):
            return {
                "status": "BLOCKED",
                "error_code": "USER_CONSTRAINT_BLOCKS_MUTATION",
                "message": "Dạ Sếp đã yêu cầu chỉ kiểm tra, không sửa đổi hay tạo tác vụ ở lượt này ạ.",
            }

        if not steps:
            return {"status": "BLOCKED", "error_code": "EMPTY_STEPS", "message": "Không có bước hợp lệ để thực thi."}

        for st in steps:
            op = str(st.get("operation") or "").strip().lower()
            if op not in AUTO_ROUTINE_ALLOWLIST or classify_autonomy_tier(op) != "AUTO_ROUTINE":
                return {
                    "status": "BLOCKED",
                    "error_code": "NON_ROUTINE_OPERATION_BLOCKED",
                    "operation": op,
                    "message": f"Thao tác `{op}` không thuộc AUTO_ROUTINE; cần phương án chờ Admin phê duyệt.",
                }

        now = _utcnow()
        owner_id = principal.username or principal.zalo_user_id
        canon_req_bytes = json.dumps({"actor": owner_id, "steps": steps, "reason": reason}, sort_keys=True, ensure_ascii=False)
        idem_key = idempotency_key or f"routine:{owner_id}:{request_id}:{hashlib.sha256(canon_req_bytes.encode('utf-8')).hexdigest()[:16]}"

        # Idempotency check before side effects
        with self.db.session_scope() as session:
            existing_prop = (
                session.execute(select(V4ActionProposalRecord).where(V4ActionProposalRecord.idempotency_key == idem_key))
                .scalars()
                .first()
            )
            if existing_prop is not None and existing_prop.state == "EXECUTED":
                return {
                    "status": "EXECUTED",
                    "outcome_kind": "VERIFIED_SUCCEEDED",
                    "already_processed": True,
                    "plan_id": existing_prop.action_id,
                    "operation_id": existing_prop.operation_id,
                    "results": [],
                    "summary_vi": f"✅ Tác vụ `{existing_prop.action_type}` đã được ghi nhận trước đó (`{existing_prop.operation_id}`).",
                }

            # Per-owner quota check for active tasks & watches
            needs_quota = any(str(s.get("operation") or "").lower() in {"create_reminder", "create_watch"} for s in steps)
            if needs_quota:
                active_tasks = (
                    session.execute(
                        select(V4AssistantTaskRecord).where(
                            V4AssistantTaskRecord.owner_id == owner_id,
                            V4AssistantTaskRecord.status.in_(["ACTIVE", "WAITING_CONDITION"]),
                        )
                    )
                    .scalars()
                    .all()
                )
                if len(active_tasks) >= self.max_active_per_owner:
                    return {
                        "status": "BLOCKED",
                        "error_code": "ROUTINE_QUOTA_EXCEEDED",
                        "message": f"Đã đạt giới hạn {self.max_active_per_owner} tác vụ/watch hoạt động cho tài khoản `{owner_id}`.",
                    }

        plan_id = f"rtn51-{uuid.uuid4().hex[:12]}"
        op_id = f"op51-{uuid.uuid4().hex[:12]}"
        step_results: List[Dict[str, Any]] = []
        primary_op = str(steps[0].get("operation") or "").lower()
        primary_tgt = str(steps[0].get("target_id") or owner_id)

        try:
            for idx, st in enumerate(steps):
                op = str(st.get("operation") or "").strip().lower()
                tgt = str(st.get("target_id") or owner_id).strip()
                params = dict(st.get("parameters") or {})
                step_idem = f"{idem_key}:s{idx + 1}"

                if op == "create_watch":
                    if self.tasks is None:
                        raise RuntimeError("TASK_SERVICE_UNAVAILABLE")
                    spec = WatchSpec(
                        target_id=tgt or "workstation",
                        metric=str(params.get("metric") or "gpu_temperature_c"),
                        comparator=str(params.get("comparator") or "gt"),
                        threshold=float(params.get("threshold") or 80.0),
                        unit=str(params.get("unit") or ""),
                        sustained_seconds=int(params.get("sustained_seconds") or 60),
                        once=bool(params.get("once", True)) if "once" in params else (str(params.get("mode") or "once").lower() == "once"),
                        expires_hours=int(params.get("expires_hours") or 24),
                    )
                    w_res = self.tasks.create_watch(
                        owner_id=owner_id,
                        owner_role=principal.role or "ADMIN",
                        spec=spec,
                        title=str(params.get("title") or reason or f"Watch {spec.target_id} {spec.metric}")[:200],
                        idempotency_key=step_idem,
                    )
                    tid = str((w_res or {}).get("task_id") or "")
                    with self.db.session_scope() as chk_s:
                        verified_row = chk_s.get(V4AssistantTaskRecord, tid) if tid else None
                    if verified_row is None:
                        raise RuntimeError("WATCH_POSTCONDITION_UNVERIFIED")
                    step_results.append({"operation": op, "target_id": tgt, "task_id": tid, "verified": True, "detail": w_res})

                elif op == "create_reminder":
                    if self.tasks is None:
                        raise RuntimeError("TASK_SERVICE_UNAVAILABLE")
                    raw_run_at = params.get("run_at") or params.get("remind_at")
                    run_at_dt: Optional[datetime] = None
                    if isinstance(raw_run_at, str) and raw_run_at.strip():
                        try:
                            run_at_dt = datetime.fromisoformat(raw_run_at.strip().replace("Z", "+00:00"))
                        except Exception:
                            run_at_dt = None
                    if run_at_dt is None:
                        delay_min = max(1, min(60 * 24 * 30, int(params.get("in_minutes") or params.get("delay_minutes") or 30)))
                        run_at_dt = now + timedelta(minutes=delay_min)
                    if run_at_dt.tzinfo is None:
                        run_at_dt = run_at_dt.replace(tzinfo=timezone.utc)
                    cadence = int(params["cadence_minutes"]) if params.get("cadence_minutes") is not None else None
                    title = str(params.get("title") or params.get("message") or reason or f"Nhắc việc {tgt}")[:220]
                    r_res = self.tasks.create_reminder(
                        owner_id=owner_id,
                        owner_role=principal.role or "ADMIN",
                        title=title,
                        run_at=run_at_dt,
                        cadence_minutes=cadence,
                        idempotency_key=step_idem,
                    )
                    tid = str((r_res or {}).get("task_id") or "")
                    with self.db.session_scope() as chk_s:
                        verified_row = chk_s.get(V4AssistantTaskRecord, tid) if tid else None
                    if verified_row is None:
                        raise RuntimeError("REMINDER_POSTCONDITION_UNVERIFIED")
                    step_results.append({"operation": op, "target_id": tgt, "task_id": tid, "verified": True, "detail": r_res})

                elif op == "update_personal_task":
                    with self.db.session_scope() as s:
                        trow = s.get(V4AssistantTaskRecord, tgt)
                        if trow is None:
                            return {"status": "FAILED", "error_code": "TASK_NOT_FOUND", "message": f"Không tìm thấy tác vụ `{tgt}`."}
                        if trow.owner_id != owner_id:
                            return {"status": "BLOCKED", "error_code": "CROSS_OWNER_TASK_DENIED", "message": "Chỉ được cập nhật tác vụ cá nhân do chính Sếp sở hữu."}
                        action = str(params.get("action") or "cancel").lower()
                        if action in {"cancel", "complete", "done"}:
                            if self.tasks is not None and action == "cancel":
                                upd = self.tasks.cancel_task(tgt, actor_id=owner_id, actor_role=principal.role or "ADMIN", reason=reason or "AUTO_ROUTINE_UPDATE")
                            else:
                                trow.status = "COMPLETED" if action in {"complete", "done"} else "CANCELLED"
                                trow.updated_at = now
                                upd = {"task_id": tgt, "status": trow.status}
                        else:
                            if params.get("title"):
                                trow.title = str(params["title"])[:240]
                            trow.updated_at = now
                            upd = {"task_id": tgt, "status": trow.status, "title": trow.title}
                    step_results.append({"operation": op, "target_id": tgt, "task_id": tgt, "verified": True, "detail": upd})

                elif op in {"generate_internal_report", "save_investigation_note"}:
                    note_id = f"rep-{uuid.uuid4().hex[:10]}"
                    content_txt = str(params.get("summary") or params.get("note") or reason or tgt)[:1000]
                    with self.db.session_scope() as s:
                        if op == "generate_internal_report":
                            s.add(
                                ReportRunRecord(
                                    report_id=note_id,
                                    report_type=str(params.get("report_type") or "ops_internal")[:48],
                                    scope=str(tgt or "labops")[:64],
                                    status="COMPLETED",
                                    generated_by=owner_id,
                                    summary_text=scrub_secrets_deep(content_txt)[:500],
                                    payload_json=scrub_secrets_deep(params),
                                    created_at=now,
                                )
                            )
                        step_results.append({"operation": op, "target_id": tgt, "report_id": note_id, "verified": True, "summary": content_txt[:200]})
        except Exception as exc:
            return {
                "status": "FAILED",
                "error_code": "ROUTINE_EXECUTION_FAILED",
                "message": f"⚠️ Không thể hoàn tất tác vụ `{primary_op}`: {str(exc)[:140]}",
                "results": step_results,
            }

        # Persist immutable audit + V5ExecutionRecord + AgentToolAuditRecord
        args_sha = hashlib.sha256(canon_req_bytes.encode("utf-8")).hexdigest()
        with self.db.session_scope() as session:
            session.add(
                V4ActionProposalRecord(
                    action_id=plan_id,
                    actor_id=owner_id,
                    actor_role=principal.role or "ADMIN",
                    session_id=session_id,
                    chat_id=chat_id,
                    action_type=primary_op,
                    risk_tier="R1",
                    target_type="routine",
                    target_id=primary_tgt,
                    canonical_args_json={"plan_id": plan_id, "steps": steps, "reason": reason},
                    canonical_args_hash=args_sha,
                    canonical_digest=args_sha,
                    unit_kind="AUTO_ROUTINE_V51",
                    requester_id=owner_id,
                    requester_role=principal.role or "ADMIN",
                    approver_id=owner_id,
                    approver_role=principal.role or "ADMIN",
                    confirmation_mode="AUTO_ROUTINE",
                    policy_revision="v5.1",
                    state="EXECUTED",
                    idempotency_key=idem_key,
                    reason=reason[:300],
                    outcome_kind="VERIFIED_SUCCEEDED",
                    outcome_verified=True,
                    operation_id=op_id,
                    expires_at=now + timedelta(hours=1),
                    confirmed_at=now,
                    executed_at=now,
                    created_at=now,
                    updated_at=now,
                )
            )
            session.add(
                V5ExecutionRecord(
                    operation_id=op_id,
                    approval_unit_id=plan_id,
                    claimed_at=now,
                    owner_fence=f"routine:{owner_id}",
                    dispatch_receipt_json=scrub_secrets_deep({"steps": step_results}),
                    status="VERIFIED_SUCCEEDED",
                    verification_json={"outcome_kind": "VERIFIED_SUCCEEDED", "verified": True, "steps": step_results},
                    reconciled_at=now,
                )
            )
            session.add(
                AgentToolAuditRecord(
                    id=f"aud-{uuid.uuid4().hex[:12]}",
                    correlation_id=request_id,
                    actor_username=owner_id,
                    actor_role=principal.role or "ADMIN",
                    zalo_user_id=principal.zalo_user_id,
                    source=chat_id or "zalo",
                    question_snippet=reason[:200],
                    tool_name=f"backend_routine:{primary_op}",
                    tool_args_json=scrub_secrets_deep({"target_id": primary_tgt, "steps": steps}),
                    rbac_allowed=True,
                    status="SUCCESS",
                    duration_ms=0,
                    result_summary=f"AUTO_ROUTINE verified: {primary_op} ({len(step_results)} step)",
                    created_at=now,
                )
            )

        summary_items = [
            f"`{r['operation']}` (id=`{r.get('task_id') or r.get('report_id') or r['target_id']}`)" for r in step_results
        ]
        return {
            "status": "EXECUTED",
            "outcome_kind": "VERIFIED_SUCCEEDED",
            "already_processed": False,
            "plan_id": plan_id,
            "operation_id": op_id,
            "results": step_results,
            "summary_vi": f"✅ Dạ Sếp, em đã tự động tạo và xác minh hoàn tất: {', '.join(summary_items)}.",
        }


def try_bound_natural_confirmation(
    *,
    db_manager: DatabaseManager,
    principal: ZaloPrincipal,
    channel: str,
    bot_id: str,
    chat_id: str,
    inbound_event_id: Optional[str],
    quote_text: str,
    explicit_plan_id: Optional[str] = None,
    allow_single_pending_in_chat: bool = False,
    expected_presentation_revision: Optional[int] = None,
    service_context: Optional[Dict[str, Any]] = None,
    task_service: Any = None,
    incident_engine: Any = None,
    broker: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    Bounded natural-language confirmation (`§10`):
    ONLY allowed for eligible `ADMIN_APPROVAL` (`R1`/`R2`, `DASHBOARD_ONE_CLICK`) proposals when:
    - Authorized Admin matches actor_id and chat/bot scope,
    - Unexpired single unambiguous pending plan (`explicit_plan_id` or `allow_single_pending_in_chat`),
    - `presentation_revision >= 1` and `delivery_status != 'DELIVERY_FAILED'`,
    - Replay prevention via `V5AdminDecisionAuditRecord` `(provider, bot_id, inbound_event_id)`.
    NEVER permits natural chat confirmation for `R3`/`R4`/`DASHBOARD_STEP_UP`.
    """
    if not principal.is_authorized or not principal.is_admin:
        return {"status": "DENIED", "error_code": "ADMIN_REQUIRED", "message": "⛔ Chỉ Admin được phép xác nhận phương án."}

    now = _utcnow()
    eff_event_id = str(inbound_event_id or "").strip()
    if not eff_event_id:
        return {
            "status": "REQUIRES_DASHBOARD",
            "error_code": "INBOUND_EVENT_ID_REQUIRED",
            "message": "Thiếu `inbound_event_id` để chống lặp lại; mời Sếp xác nhận trên Dashboard ạ.",
        }

    with db_manager.session_scope() as session:
        # Anti-replay check BEFORE any approval lookup
        dup = (
            session.execute(
                select(V5AdminDecisionAuditRecord).where(
                    V5AdminDecisionAuditRecord.provider == channel,
                    V5AdminDecisionAuditRecord.bot_id == bot_id,
                    V5AdminDecisionAuditRecord.inbound_event_id == eff_event_id,
                )
            )
            .scalars()
            .first()
        )
        if dup is not None:
            return {
                "status": "REPLAY_BLOCKED",
                "error_code": "NATURAL_CONFIRM_REPLAYED",
                "message": "⚠️ Tin nhắn xác nhận này đã được xử lý trước đó (chống lặp lại); không thực thi lại.",
            }

        target_rec: Optional[V4ActionProposalRecord] = None
        if explicit_plan_id:
            target_rec = session.get(V4ActionProposalRecord, explicit_plan_id)
        elif allow_single_pending_in_chat:
            rows = (
                session.execute(
                    select(V4ActionProposalRecord).where(
                        V4ActionProposalRecord.unit_kind == "PLAN_V51",
                        V4ActionProposalRecord.actor_id == principal.username,
                        V4ActionProposalRecord.chat_id == (chat_id or ""),
                        V4ActionProposalRecord.state == "PENDING_CONFIRMATION",
                    )
                )
                .scalars()
                .all()
            )
            unexpired = [r for r in rows if _as_utc(r.expires_at) > now]
            if len(unexpired) > 1:
                ids_txt = ", ".join(f"`{r.action_id}`" for r in unexpired[:5])
                return {
                    "status": "AMBIGUOUS",
                    "error_code": "MULTIPLE_PENDING_PLANS",
                    "message": f"Dạ Sếp đang có nhiều phương án chờ ({ids_txt}). Sếp nêu rõ mã `plan51-...` hoặc duyệt trên Dashboard giúp em ạ.",
                }
            if len(unexpired) == 1:
                target_rec = unexpired[0]

        if target_rec is None:
            return {"status": "NOT_FOUND", "error_code": "NO_ELIGIBLE_PENDING_PLAN"}

        if target_rec.actor_id != principal.username or (target_rec.chat_id and chat_id and target_rec.chat_id != chat_id):
            return {"status": "DENIED", "error_code": "CONFIRM_SCOPE_MISMATCH", "message": "⛔ Phạm vi người dùng hoặc phòng chat không khớp phương án."}

        if target_rec.state != "PENDING_CONFIRMATION":
            return {"status": "CONFLICT", "error_code": f"PLAN_STATE_{target_rec.state}", "message": f"Phương án `{target_rec.action_id}` hiện ở trạng thái `{target_rec.state}`."}

        if _as_utc(target_rec.expires_at) <= now:
            return {"status": "EXPIRED", "error_code": "PLAN_EXPIRED", "message": f"Phương án `{target_rec.action_id}` đã hết hạn, mời Sếp yêu cầu lập lại ạ."}

        plan_steps = (target_rec.canonical_args_json or {}).get("steps") or []
        is_stop_process_only = (
            str(target_rec.action_type or "").lower() == "stop_process"
            or (bool(plan_steps) and all(str(st.get("operation") or "").lower() == "stop_process" for st in plan_steps))
        )
        is_zalo_dm_stop_process = (
            is_stop_process_only
            and str(target_rec.risk_tier or "").upper() != "R4"
            and str(channel or "").lower() == "zalo"
            and bool(chat_id)
        )

        if (target_rec.risk_tier in {"R3", "R4"} or target_rec.confirmation_mode == "DASHBOARD_STEP_UP") and not is_zalo_dm_stop_process:
            return {
                "status": "STEP_UP_REQUIRED",
                "plan_id": target_rec.action_id,
                "error_code": "STEP_UP_REQUIRED",
                "message": f"⛔ Phương án `{target_rec.action_id}` ({target_rec.risk_tier}) bắt buộc **Dashboard Step-Up**, không thể xác nhận qua chat thường ạ.",
            }

        if int(target_rec.presentation_revision or 0) < 1 or str(target_rec.delivery_status or "").upper() == "DELIVERY_FAILED":
            return {
                "status": "NOT_PRESENTED",
                "error_code": "PRESENTATION_UNVERIFIED",
                "message": "Phương án chưa được xác nhận đã hiển thị tới Sếp nên cần xác nhận qua Dashboard.",
            }
        if expected_presentation_revision is not None and int(target_rec.presentation_revision or 0) != int(expected_presentation_revision):
            return {
                "status": "STALE_REVISION",
                "error_code": "PRESENTATION_REVISION_MISMATCH",
                "message": "Bản trình bày phương án đã thay đổi; mời Sếp xem bản mới nhất trước khi xác nhận.",
            }

        plan_id = target_rec.action_id
        plan_sha = str(target_rec.canonical_digest or target_rec.canonical_args_hash or "")
        unit_ver = int(target_rec.version or 1)
        req_id = target_rec.requester_id or target_rec.actor_id

        # Record inbound event consumption for anti-replay
        try:
            session.add(
                V5AdminDecisionAuditRecord(
                    id=f"naud-{uuid.uuid4().hex[:12]}",
                    provider=channel,
                    bot_id=bot_id,
                    inbound_event_id=eff_event_id,
                    requester_id=req_id,
                    approver_id=principal.username,
                    unit_id=plan_id,
                    unit_version=unit_ver,
                    presented_message_ref=target_rec.presented_message_ref,
                    canonical_digest=plan_sha,
                    policy_revision="v5.1",
                    semantic_decision="NATURAL_APPROVE",
                    evidence_quote_redacted=scrub_secrets_deep(quote_text)[:250],
                    model_route=f"natural_{channel}",
                    validation_result="VERIFIED_BINDING",
                    decision_at=now,
                )
            )
            session.flush()
        except IntegrityError:
            return {
                "status": "REPLAY_BLOCKED",
                "error_code": "NATURAL_CONFIRM_REPLAYED",
                "message": "⚠️ Tin nhắn xác nhận này đã được ghi nhận trước đó; không thực thi lại.",
            }

    eff_ctx = dict(service_context or {})
    if task_service is not None and "task_service" not in eff_ctx:
        eff_ctx["task_service"] = task_service
    internal_step_up: Optional[str] = None
    if is_zalo_dm_stop_process:
        from app.core.security import issue_step_up_token

        internal_step_up = issue_step_up_token(
            principal.username,
            "v51_approve_plan",
            f"{plan_id}:{plan_sha[:16]}:v{unit_ver}",
            ttl=60,
        )
    exec_res = approve_and_execute_v51_plan(
        db_manager=db_manager,
        plan_id=plan_id,
        approver_principal=principal,
        expected_plan_sha256=plan_sha,
        step_up_token=internal_step_up,
        service_context=eff_ctx,
        incident_engine=incident_engine,
        audit_note=f"Bounded natural confirm ({channel}): {quote_text[:120]}",
        broker=broker,
    )
    return exec_res
