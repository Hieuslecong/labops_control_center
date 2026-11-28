"""
LabOps V5.1 Immutable Plan Validation, One-Click Dashboard Confirmation, CAS Execution & Reconciliation.
- Implements CanonicalActionPlanV51 + RFC 8785 SHA-256 pinning (`SEED-018..020`, `SEED-035..040`, `SEED-045..050`).
- Rejects prohibited operations even on Admin insistence (`SEED-018`).
- Requires explicit HTTP POST confirmation (zero manual OTP); plain text 'đồng ý' never executes (`SEED-019`).
"""
from __future__ import annotations

import copy
import hashlib
import json
import uuid
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import update

from app.db.models import (
    IncidentRecord,
    V4ActionProposalRecord,
    V5AdminDecisionAuditRecord,
    V5ExecutionRecord,
)
from app.db.session import DatabaseManager
from app.services.assistant_v4.admin_action_catalog import (
    dispatch_confirmed_action,
    evaluate_dynamic_risk,
    find_matching_members,
    get_action_spec,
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
    if target_id in protected_ids or bool(params.get("protected")):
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
        primary_op = ""
        primary_target_type = "system"
        primary_target_id = ""
        inferred_before_after: Dict[str, Any] = dict(before_after or {})

        for idx, rs in enumerate(raw_steps):
            op = str(rs.get("operation") or rs.get("action_type") or "").strip().lower()
            target_id = str(rs.get("target_id") or "").strip()
            params = dict(rs.get("parameters") or rs.get("args") or {})
            step_id = str(rs.get("step_id") or f"step-{idx + 1}")
            deps = [str(d) for d in (rs.get("depends_on") or [])]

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
            else:
                spec = get_action_spec(op)
                if spec is None:
                    return {"status": "ERROR", "error_code": "UNKNOWN_OPERATION", "message": f"Thao tác `{op}` không tồn tại trong danh mục được cấp phép."}
                if op == "delete_member_permanent" and not str(params.get("confirm_username") or "").strip():
                    params["confirm_username"] = target_id.lstrip("@")
                args_for_val = dict(params)
                if "target_id" not in args_for_val and target_id:
                    args_for_val["target_id"] = target_id
                try:
                    clean_params = validate_action_args(op, args_for_val)
                except Exception as exc:
                    return {"status": "ERROR", "error_code": "INVALID_PARAMETERS", "message": f"Tham số `{op}` chưa hợp lệ: {exc}"}
                dyn = evaluate_dynamic_risk(action_id=op, args=clean_params, base_risk_tier=spec.risk_tier)
                if dyn.get("constraint_blocked"):
                    return {"status": "BLOCKED", "error_code": "CONSTRAINT_BLOCKED", "message": "; ".join(dyn.get("warnings") or ["Bị chặn bởi ràng buộc an toàn"])}
                t_type = spec.target_type
                step_risk = str(dyn.get("effective_risk_tier") or spec.risk_tier)

            if _risk_rank(step_risk) > _risk_rank(max_risk):
                max_risk = step_risk

            ver, live_obj = _resolve_live_target_version(
                target_id=target_id or "default",
                target_type=t_type,
                service_context=self.service_context,
                db_manager=self.db,
            )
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
                    parameters=scrub_secrets_deep(clean_params),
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

        if dry_run:
            return {
                "status": "VALID_DRY_RUN",
                "plan_id": plan_id,
                "plan_sha256": plan_sha256,
                "plan": plan_dict,
                "risk_tier": max_risk,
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
            reason=reason or plan.impact_summary,
            unit_kind="PLAN_V51",
            confirmation_mode="DASHBOARD_ONE_CLICK",
            canonical_digest=plan_sha256,
            policy_revision=self.policy_version,
            confirm_scope="dashboard_one_click",
            created_at=now,
            updated_at=now,
        )
        with self.db.session_scope() as session:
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


def serialize_v51_plan(rec: V4ActionProposalRecord) -> Dict[str, Any]:
    plan_json = dict(rec.canonical_args_json or {})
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
            return {"plan_id": plan_id, "state": "CANCELLED", "cancelled": True, "idempotent": True}
        if rec.state != "PENDING_CONFIRMATION":
            return {"plan_id": plan_id, "state": rec.state, "cancelled": False}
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
            return {"plan_id": plan_id, "state": curr.state if curr else "UNKNOWN", "cancelled": False}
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
        return {"plan_id": plan_id, "state": "CANCELLED", "cancelled": True, "idempotent": False}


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
    service_context: Optional[Dict[str, Any]] = None,
    incident_engine: Optional[Any] = None,
    mode: str = "active_approved",
    write_enabled: bool = True,
    http_method: str = "POST",
    audit_note: str = "",
) -> Dict[str, Any]:
    """
    One-click Dashboard POST approval & CAS execution (ZERO manual OTP).
    Enforces: POST-only (`SEED-050`), Admin RBAC (`SEED-037`), mode/write gate (`SEED-035..039`),
    canonical SHA-256 verification (`SEED-036`), TTL check (`SEED-020`), single-claim CAS (`SEED-038`),
    live target_version check (`SEED-045`), and postcondition verification (`SEED-040`).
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

        # Canonical plan hash verification (`SEED-018`, `SEED-036`)
        try:
            plan = CanonicalActionPlanV51.model_validate(rec.canonical_args_json)
            recomputed_sha = plan.sha256()
        except Exception as exc:
            raise ValueError(f"PLAN_SCHEMA_CORRUPT: {exc}") from exc

        stored_sha = str(rec.canonical_digest or rec.canonical_args_hash or "")
        if recomputed_sha != stored_sha:
            raise ValueError("PLAN_HASH_TAMPERED: Hash kế hoạch lưu trữ không khớp nội dung chuẩn hóa.")
        if expected_plan_sha256 and expected_plan_sha256.strip() != recomputed_sha:
            raise ValueError("PLAN_HASH_MISMATCH: Hash phương án gửi lên không khớp phiên bản đang chờ duyệt.")

        # Re-check prohibited policy dynamically
        for st in plan.steps:
            op = st.operation.lower()
            if op in V51_PROHIBITED_OPERATIONS or _is_protected_job(op, st.target_id, st.parameters, service_context):
                raise PermissionError(f"POLICY_PROHIBITED: Thao tác `{op}` bị cấm thực thi.")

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
                evidence_quote_redacted=(audit_note or "One-click Dashboard confirmation")[:250],
                model_route="dashboard_one_click",
                validation_result="CLAIMED_EXECUTING",
                decision_at=now,
            )
        )

    # Dispatch outside CAS transaction (`SEED-039`, `SEED-040`, `SEED-045`)
    ordered_steps = _topological_sort_steps(plan.steps)
    step_receipts: List[Dict[str, Any]] = []
    step_verifications: List[Dict[str, Any]] = []
    failed_step_ids: set[str] = set()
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
        if any(dep in failed_step_ids for dep in st.depends_on) or failed_step_ids or unknown_detected:
            failed_step_ids.add(st.step_id)
            step_receipts.append({"step_id": st.step_id, "operation": st.operation, "status": "SKIPPED_UPSTREAM_FAILED"})
            step_verifications.append({"step_id": st.step_id, "outcome_kind": "FAILED", "verified": False, "reason": "Bỏ qua do bước trước thất bại hoặc chưa rõ kết quả."})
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
            ok_kind = str(ver.get("outcome_kind") or "ACCEPTED")
            step_verifications.append({"step_id": st.step_id, **scrub_secrets_deep(ver)})
            if ok_kind == "UNKNOWN":
                unknown_detected = True
            elif ok_kind in {"FAILED", "PARTIAL"} or (not ver.get("verified") and ok_kind == "FAILED"):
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
    elif succeeded_count == total_count:
        final_state = "EXECUTED"
        outcome_kind = "VERIFIED_SUCCEEDED" if all(v.get("verified") for v in step_verifications) else "ACCEPTED"
        verified_all = all(bool(v.get("verified")) for v in step_verifications)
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
