"""
LabOps Personal AI Agent V4 — Controlled Administration & ActionProposal State Machine.
- Unified 42-action Web Admin Parity Catalog + Mandatory Intent Confirmation across R1..R4.
- Risk classification:
    R0: Read-only
    R1: Own reminders / watches / preferences & Idempotent admin actions (still require confirmation card)
    R2: Standard admin mutations -> DM 1-1 OTP + Impact Diff + Similar Alternatives + CAS
    R3: High-sensitivity security/credential/lifecycle mutations -> Admin RBAC reload + DM 1-1 OTP + CAS + Redaction
        (blocked on Zalo unless `zalo_r3_actions_enabled=True`)
    R4: Destructive permanent deletion (`delete_member_permanent`) -> DM 1-1 OTP + Typed Phrase (`CONFIRM DELETE <user>`)
        (blocked on Zalo unless `zalo_r4_actions_enabled=True`)
    FORBIDDEN: Arbitrary shell, SSH, sudo, raw delete_member, delete_workspace, network changes, self-grant.
- Feature flag `write_actions` defaults to False (fail-closed unless explicitly enabled).
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import uuid
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Literal, Optional, Sequence

from sqlalchemy import select, update

from app.db.models import (
    AuditEventRecord,
    IncidentRecord,
    ServerAccessRequestRecord,
    V4ActionProposalRecord,
    V5AdminDecisionAuditRecord,
    V5AgentTaskRecord,
    V5ExecutionRecord,
    V5WorkflowStepRecord,
)
from app.db.session import DatabaseManager
from app.services.assistant_v4.admin_action_catalog import (
    ADMIN_ACTION_CATALOG,
    V5_STEP_UP_ACTIONS,
    build_confirmation_card,
    dispatch_confirmed_action,
    evaluate_dynamic_risk,
    get_action_spec,
    get_action_verification_contract,
    get_base_confirmation_mode,
    inspect_target_preview,
    redact_sensitive_payload,
    redact_v5_secret_lane,
    render_v5_confirmation_prompt,
    render_v5_detail_view,
    render_v5_execution_outcome_reply,
    validate_action_args,
    verify_action_postconditions,
)
from app.services.assistant_v4.event_store import redact_text

if TYPE_CHECKING:
    from app.services.zalo_assistant.identity_rbac import ZaloPrincipal
    from app.services.zalo_assistant.incident_engine import UnifiedIncidentEngine

R0_ACTIONS = {"read_metrics", "read_report"}
R1_ACTIONS = {"create_watch", "create_reminder", "cancel_task", "set_preference"} | {
    k for k, spec in ADMIN_ACTION_CATALOG.items() if spec.risk_tier == "R1"
}
R2_ACTIONS = {"ack_incident", "resolve_incident", "reject_request"} | {
    k for k, spec in ADMIN_ACTION_CATALOG.items() if spec.risk_tier == "R2"
}
R3_ACTIONS = {"approve_request", "grant_gpu", "revoke_gpu", "change_quota", "restart_workspace"} | {
    k for k, spec in ADMIN_ACTION_CATALOG.items() if spec.risk_tier == "R3"
}
R4_ACTIONS = {k for k, spec in ADMIN_ACTION_CATALOG.items() if spec.risk_tier == "R4"}
FORBIDDEN_ACTIONS = {
    "arbitrary_shell",
    "remote_ssh",
    "sudo_cmd",
    "delete_member",
    "delete_workspace",
    "modify_network",
    "self_grant_admin",
}

LEGACY_ACTION_ALIASES = {
    "approve_request": "approve_ssh_request",
    "reject_request": "reject_ssh_request",
}

ADMIN_REQUIRED_ACTIONS = (
    set(ADMIN_ACTION_CATALOG.keys()) - {"ack_incident"}
) | {"approve_request", "reject_request", "grant_gpu", "revoke_gpu", "change_quota", "restart_workspace"}


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(dt: Optional[datetime]) -> datetime:
    if dt is None:
        return _utcnow()
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _hash_secret_code(code: str) -> str:
    return hashlib.sha256(str(code or "").strip().upper().encode("utf-8")).hexdigest()


def _canonical_args_hash(args: Dict[str, Any]) -> str:
    canon = json.dumps(args or {}, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def classify_action_risk(action_type: str) -> str:
    at = str(action_type or "").strip().lower()
    if at in FORBIDDEN_ACTIONS:
        return "FORBIDDEN"
    if at in R4_ACTIONS:
        return "R4"
    if at in R3_ACTIONS:
        return "R3"
    if at in R2_ACTIONS:
        return "R2"
    if at in R1_ACTIONS:
        return "R1"
    if at in R0_ACTIONS:
        return "R0"
    return "FORBIDDEN"


class ActionProposalService:
    def __init__(
        self,
        db_manager: DatabaseManager,
        *,
        write_actions_enabled: bool = False,
        zalo_r3_actions_enabled: bool = False,
        zalo_r4_actions_enabled: bool = False,
        secret_delivery_mode: str = "vault_only",
        short_otp_confirm: bool = False,
        incident_engine: Optional[UnifiedIncidentEngine] = None,
        identity_reloader: Optional[Callable[[ZaloPrincipal], ZaloPrincipal]] = None,
        service_context: Optional[Dict[str, Any]] = None,
    ):
        self.db = db_manager
        self.write_actions_enabled = bool(write_actions_enabled)
        self.zalo_r3_actions_enabled = bool(zalo_r3_actions_enabled)
        self.zalo_r4_actions_enabled = bool(zalo_r4_actions_enabled)
        self.secret_delivery_mode = str(secret_delivery_mode or "vault_only").strip().lower()
        self.short_otp_confirm = bool(short_otp_confirm)
        if incident_engine is None:
            from app.services.zalo_assistant.incident_engine import UnifiedIncidentEngine

            incident_engine = UnifiedIncidentEngine(db_manager.data_dir, db_manager=db_manager)
        self.incident_engine = incident_engine
        self.identity_reloader = identity_reloader
        self.service_context: Dict[str, Any] = dict(service_context or {})

    @staticmethod
    def _write_audit(
        session: Any,
        *,
        actor: str,
        action: str,
        target_type: str,
        target_id: str,
        status: str,
        correlation_id: str = "",
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        safe_details = redact_sensitive_payload(details or {})
        detail_str = json.dumps(safe_details, ensure_ascii=False, sort_keys=True, default=str)
        session.add(
            AuditEventRecord(
                id=f"aud4-{uuid.uuid4().hex[:12]}",
                timestamp=_utcnow().isoformat(),
                actor=str(actor or "unknown")[:128],
                action=str(action)[:96],
                target_type=str(target_type or "UNKNOWN")[:64],
                target_id=str(target_id or "")[:255],
                result=str(status)[:48],
                correlation_id=str(correlation_id or "corr-v4")[:96],
                details=redact_text(detail_str)[:1500],
            )
        )

    def _audit_standalone(
        self,
        *,
        actor: str,
        action: str,
        target_type: str,
        target_id: str,
        status: str,
        correlation_id: str = "",
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        try:
            with self.db.session_scope() as session:
                self._write_audit(
                    session,
                    actor=actor,
                    action=action,
                    target_type=target_type,
                    target_id=target_id,
                    status=status,
                    correlation_id=correlation_id,
                    details=details,
                )
        except Exception:
            pass

    @staticmethod
    def _serialize_proposal(r: V4ActionProposalRecord) -> Dict[str, Any]:
        args_json = dict(r.canonical_args_json or {})
        meta = dict(args_json.get("_meta") or {}) if isinstance(args_json.get("_meta"), dict) else {}
        typed_phrase = meta.get("typed_phrase_required")
        if not typed_phrase and str(r.unit_kind or "").upper() == "PLAN_V51":
            from app.services.assistant_v5.plan_and_execution import extract_v51_typed_phrase_required

            typed_phrase = extract_v51_typed_phrase_required(
                risk_tier=r.risk_tier,
                action_type=r.action_type,
                target_id=r.target_id,
                plan_json=args_json,
            )
        return {
            "action_id": r.action_id,
            "actor_id": r.actor_id,
            "actor_role": r.actor_role,
            "requester_id": r.requester_id or r.actor_id,
            "requester_role": r.requester_role or r.actor_role,
            "chat_id": r.chat_id,
            "session_id": r.session_id,
            "action_type": r.action_type,
            "risk_tier": r.risk_tier,
            "target_type": r.target_type,
            "target_id": r.target_id,
            "target_version": r.target_version,
            "version": int(r.version or 1),
            "state": r.state,
            "reason": r.reason,
            "unit_kind": r.unit_kind,
            "confirmation_mode": r.confirmation_mode,
            "canonical_digest": r.canonical_digest,
            "policy_revision": r.policy_revision,
            "confirm_scope": r.confirm_scope,
            "presentation_revision": r.presentation_revision,
            "presented_message_ref": r.presented_message_ref,
            "presented_at": _as_utc(r.presented_at).isoformat() if r.presented_at else None,
            "delivery_status": r.delivery_status,
            "superseded_by": meta.get("superseded_by"),
            "approved_via": meta.get("approved_via"),
            "confirm_chat_id": meta.get("confirm_chat_id") or r.chat_id,
            "origin_chat_id": meta.get("origin_chat_id") or r.chat_id,
            "approver_id": r.approver_id,
            "approver_role": r.approver_role,
            "outcome_kind": r.outcome_kind,
            "outcome_verified": bool(r.outcome_verified),
            "operation_id": r.operation_id,
            "canonical_args": redact_sensitive_payload({k: v for k, v in args_json.items() if k != "_meta"}),
            "parsed_intent_summary": meta.get("parsed_intent_summary"),
            "similar_alternatives": meta.get("similar_alternatives") or [],
            "reversible": meta.get("reversible"),
            "typed_phrase_required": typed_phrase,
            "warnings": meta.get("warnings") or [],
            "read_steps": meta.get("read_steps") or [],
            "expires_at": _as_utc(r.expires_at).isoformat(),
            "created_at": _as_utc(r.created_at).isoformat(),
            "error_detail": r.error_detail,
        }

    def get_proposal(self, action_id: str) -> Optional[Dict[str, Any]]:
        with self.db.session_scope() as session:
            r = session.get(V4ActionProposalRecord, action_id)
            return self._serialize_proposal(r) if r is not None else None

    def list_pending_for_actor(self, actor_id: str, *, chat_id: Optional[str] = None) -> List[Dict[str, Any]]:
        now = _utcnow()
        with self.db.session_scope() as session:
            stmt = select(V4ActionProposalRecord).where(
                V4ActionProposalRecord.actor_id == actor_id,
                V4ActionProposalRecord.state == "PENDING_CONFIRMATION",
            )
            if chat_id:
                stmt = stmt.where(V4ActionProposalRecord.chat_id == chat_id)
            rows = session.execute(stmt.order_by(V4ActionProposalRecord.created_at.desc())).scalars().all()
            return [self._serialize_proposal(r) for r in rows if _as_utc(r.expires_at) > now]

    def _current_target_version_and_state(self, target_type: str, target_id: str) -> tuple[str, Dict[str, Any]]:
        tt = target_type.upper()
        with self.db.session_scope() as session:
            if tt == "INCIDENT":
                inc = session.get(IncidentRecord, target_id)
                if inc is None:
                    raise LookupError(f"Incident '{target_id}' not found")
                ver = f"{inc.status}:ep{int(inc.reopen_count or 0) + 1}:v{inc.occurrence_count}"
                return ver, {"status": inc.status, "owner_id": inc.owner_id, "severity": inc.severity}
            if tt == "SSH_REQUEST":
                req = session.get(ServerAccessRequestRecord, target_id)
                if req is None:
                    raise LookupError(f"Request '{target_id}' not found")
                return str(req.version), {"status": req.status, "username": req.username}
        if tt == "MEMBER" and self.service_context.get("labops_service") is not None:
            lsvc = self.service_context["labops_service"]
            try:
                if hasattr(lsvc, "ensure_members_fresh"):
                    lsvc.ensure_members_fresh()
                mem = None
                if hasattr(lsvc, "_find_member"):
                    mem = lsvc._find_member(target_id)
                if mem:
                    ver = f"{mem.get('status')}:v{mem.get('version', 1)}:pw{mem.get('password_status', '')}:ssh{mem.get('ssh_status', '')}"
                    return ver, {"status": mem.get("status"), "username": mem.get("username")}
            except Exception:
                pass
        return "1", {}

    def _can_execute_on_zalo(self, risk_tier: str) -> bool:
        if risk_tier in {"R1", "R2"}:
            return True
        if risk_tier == "R3":
            return self.zalo_r3_actions_enabled
        if risk_tier == "R4":
            return self.zalo_r4_actions_enabled
        return False

    def propose_action(
        self,
        *,
        actor_id: str,
        actor_role: str,
        chat_id: str,
        session_id: str,
        action_type: str,
        target_type: str,
        target_id: str,
        canonical_args: Optional[Dict[str, Any]] = None,
        reason: str = "",
        idempotency_key: Optional[str] = None,
        ttl_seconds: int = 300,
        confirm_chat_id: Optional[str] = None,
        origin_chat_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        norm_action = str(action_type or "").strip().lower()
        risk = classify_action_risk(norm_action)
        if risk == "FORBIDDEN":
            self._audit_standalone(
                actor=actor_id,
                action="V4_ACTION_DENIED",
                target_type=target_type.upper(),
                target_id=target_id,
                status="DENIED",
                details={"action_type": norm_action, "reason": "FORBIDDEN_ACTION"},
            )
            raise PermissionError(f"FORBIDDEN_ACTION: Thao tác '{norm_action}' bị cấm tuyệt đối.")
        if norm_action in ADMIN_REQUIRED_ACTIONS and actor_role.upper() != "ADMIN":
            self._audit_standalone(
                actor=actor_id,
                action="V4_ACTION_DENIED",
                target_type=target_type.upper(),
                target_id=target_id,
                status="DENIED",
                details={"action_type": norm_action, "reason": "ADMIN_REQUIRED"},
            )
            raise PermissionError("Chỉ Admin mới có quyền đề xuất thao tác quản trị này.")

        target_ver, target_info = self._current_target_version_and_state(target_type, target_id)
        if norm_action == "ack_incident" and actor_role.upper() != "ADMIN" and target_info.get("owner_id") != actor_id:
            self._audit_standalone(
                actor=actor_id,
                action="V4_ACTION_DENIED",
                target_type=target_type.upper(),
                target_id=target_id,
                status="DENIED",
                details={"action_type": norm_action, "reason": "NOT_INCIDENT_OWNER"},
            )
            raise PermissionError("Bạn không có quyền xác nhận sự cố của thành viên khác.")

        spec = get_action_spec(LEGACY_ACTION_ALIASES.get(norm_action, norm_action))
        raw_input_args = dict(canonical_args or {"target_id": target_id, "reason": reason})
        ssh_decision = {"approve_ssh_request": "APPROVED", "reject_ssh_request": "REJECTED", "request_info_ssh_request": "NEED_INFO"}.get(spec.action_id if spec else norm_action)
        if ssh_decision:
            from app.services.mram_service import normalize_ssh_reason_payload
            eff_reason = normalize_ssh_reason_payload(decision=ssh_decision, payload=raw_input_args, reason=reason)
            raw_input_args["reason"] = eff_reason
            raw_input_args.pop("note", None)
        else:
            eff_reason = str(reason or raw_input_args.get("reason") or raw_input_args.get("note") or "").strip()
        if "target_id" not in raw_input_args and spec is not None:
            raw_input_args["target_id"] = target_id
        if eff_reason and "reason" not in raw_input_args and spec is not None and "reason" in spec.args_model.model_fields:
            raw_input_args["reason"] = eff_reason
        validated_clean_args = (
            validate_action_args(spec.action_id, raw_input_args)
            if spec is not None and norm_action in ADMIN_ACTION_CATALOG
            else raw_input_args
        )

        eff_confirm_chat = str(confirm_chat_id or chat_id or "").strip()
        eff_origin_chat = str(origin_chat_id or chat_id or "").strip()
        routed_to_dm = bool(confirm_chat_id and eff_origin_chat and confirm_chat_id != eff_origin_chat)

        preview = inspect_target_preview(
            action_type=spec.action_id if spec else norm_action,
            target_id=target_id,
            args=validated_clean_args,
            service_context=self.service_context,
        )

        # Redact secrets from args stored inside DB canonical_args_json? Wait: if execution needs a user-supplied
        # new_password / initial_password we hash exact canonical_args_json and never audit it plaintext!
        # Ensure AuditEventRecord redacts via _write_audit.
        now = _utcnow()
        bounded_ttl = max(30, min(int(ttl_seconds), 600))
        exp = now + timedelta(seconds=bounded_ttl)
        aid = f"act4-{uuid.uuid4().hex[:10]}"
        idem = idempotency_key or f"prop:{actor_id}:{norm_action}:{target_id}:{uuid.uuid4().hex[:8]}"

        one_time_code: Optional[str] = None
        nonce_hash: Optional[str] = None
        zalo_allowed = self._can_execute_on_zalo(risk)
        if zalo_allowed:
            one_time_code = f"{secrets.token_hex(3).upper()}"
            nonce_hash = _hash_secret_code(one_time_code)

        card = build_confirmation_card(
            action_id=aid,
            action_type=spec.action_id if spec else norm_action,
            risk_tier=risk,
            target_type=target_type.upper(),
            target_id=target_id,
            preview=preview,
            one_time_code=one_time_code,
            ttl_seconds=bounded_ttl,
            routed_to_dm=routed_to_dm,
            short_otp_enabled=self.short_otp_confirm,
            dashboard_path=(f"/dashboard/ssh-requests/{target_id}/review" if target_type.upper() == "SSH_REQUEST" else "/dashboard/ai-assistant"),
        )

        meta_block = {
            "parsed_intent_summary": f"{card['title_vi']} ({norm_action}) trên {target_id}",
            "similar_alternatives": card["similar_alternatives"],
            "reversible": card["reversible"],
            "typed_phrase_required": card.get("typed_phrase_required"),
            "origin_chat_id": eff_origin_chat,
            "routed_to_dm": routed_to_dm,
            "target_label": preview.get("target_label"),
            "before_state": preview.get("before_state"),
            "after_state": preview.get("after_state"),
        }
        persisted_args = {**validated_clean_args, "_meta": meta_block}
        args_hash = _canonical_args_hash(persisted_args)

        with self.db.session_scope() as session:
            rec = V4ActionProposalRecord(
                action_id=aid,
                actor_id=actor_id,
                actor_role=actor_role.upper(),
                session_id=session_id,
                chat_id=eff_confirm_chat,
                action_type=norm_action,
                risk_tier=risk,
                target_type=target_type.upper(),
                target_id=target_id,
                target_version=target_ver,
                canonical_args_json=persisted_args,
                canonical_args_hash=args_hash,
                nonce_hash=nonce_hash,
                attempt_count=0,
                max_attempts=3,
                expires_at=exp,
                state="PENDING_CONFIRMATION",
                version=1,
                idempotency_key=idem,
                reason=eff_reason if ssh_decision else redact_text(eff_reason)[:1000],
                created_at=now,
                updated_at=now,
            )
            session.add(rec)
            self._write_audit(
                session,
                actor=actor_id,
                action="V4_ACTION_PROPOSED",
                target_type=target_type.upper(),
                target_id=target_id,
                status="PROPOSED",
                correlation_id=aid,
                details={
                    "action_id": aid,
                    "action_type": norm_action,
                    "risk_tier": risk,
                    "target_version": target_ver,
                    "routed_to_dm": routed_to_dm,
                },
            )
            session.flush()

        out: Dict[str, Any] = {
            "action_id": aid,
            "action_type": norm_action,
            "risk_tier": risk,
            "target_type": target_type.upper(),
            "target_id": target_id,
            "target_version": target_ver,
            "state": "PENDING_CONFIRMATION",
            "expires_at": exp.isoformat(),
            "reversible": card["reversible"],
            "similar_alternatives": card["similar_alternatives"],
            "typed_phrase_required": card.get("typed_phrase_required"),
            "routed_to_dm": routed_to_dm,
            "confirm_chat_id": eff_confirm_chat,
            "origin_chat_id": eff_origin_chat,
            "dm_confirmation_card": card["dm_card_text"],
            "group_confirmation_notice": card["group_notice_text"],
        }
        if not zalo_allowed:
            out["dashboard_required"] = True
            out["dashboard_path"] = (
                f"/dashboard/ssh-requests/{target_id}/review"
                if target_type.upper() == "SSH_REQUEST"
                else "/dashboard/ai-assistant"
            )
            out["confirmation_card"] = card["dm_card_text"]
            out["instruction"] = (
                f"Thao tác {norm_action} thuộc nhóm {risk} bắt buộc xác thực Step-Up trên Dashboard ({out['dashboard_path']}); "
                "không thể xác nhận qua Zalo."
            )
        else:
            out["confirmation_code"] = one_time_code
            out["confirmation_card"] = card["group_notice_text"] if routed_to_dm else card["dm_card_text"]
            if routed_to_dm:
                out["instruction"] = (
                    f"Phiếu xác nhận `{aid}` kèm mã OTP đã được chuyển riêng tới DM 1-1 của Admin. "
                    "Không xác nhận hoặc hiển thị OTP trong nhóm chat."
                )
            else:
                out["instruction"] = card["dm_card_text"]
        return out

    def cancel_proposal(self, action_id: str, *, actor_id: str, reason: str = "CANCELLED_BY_ADMIN", is_admin: bool = False) -> Dict[str, Any]:
        now = _utcnow()
        with self.db.session_scope() as session:
            prop = session.get(V4ActionProposalRecord, action_id)
            if prop is None:
                raise LookupError(f"Không tìm thấy đề xuất '{action_id}'.")
            allowed_owner = (prop.actor_id == actor_id) or (bool(prop.requester_id) and prop.requester_id == actor_id) or bool(is_admin)
            if not allowed_owner:
                raise PermissionError("ACTOR_MISMATCH: Chỉ người đề xuất mới có thể hủy phiếu.")
            if prop.state not in {"PENDING_CONFIRMATION", "APPROVED"}:
                return {
                    "action_id": action_id,
                    "state": prop.state,
                    "cancelled": False,
                    "already_executing": (prop.state == "EXECUTING"),
                }
            ver = int(prop.version)
            cas = session.execute(
                update(V4ActionProposalRecord)
                .where(
                    V4ActionProposalRecord.action_id == action_id,
                    V4ActionProposalRecord.state.in_(["PENDING_CONFIRMATION", "APPROVED"]),
                    V4ActionProposalRecord.version == ver,
                )
                .values(state="CANCELLED", error_detail=redact_text(reason)[:200], version=ver + 1, updated_at=now)
            )
            if getattr(cas, "rowcount", 0) != 1:
                session.expire_all()
                fresh = session.get(V4ActionProposalRecord, action_id)
                if fresh is not None and fresh.state == "EXECUTING":
                    return {"action_id": action_id, "state": "EXECUTING", "cancelled": False, "already_executing": True}
                raise PermissionError("CONCURRENT_CANCEL_CONFLICT")
            self._write_audit(
                session,
                actor=actor_id,
                action="V4_ACTION_CANCELLED",
                target_type=prop.target_type,
                target_id=prop.target_id,
                status="CANCELLED",
                correlation_id=action_id,
                details={"action_id": action_id, "reason": reason},
            )
        return {"action_id": action_id, "state": "CANCELLED", "cancelled": True}

    def switch_proposal(
        self,
        action_id: str,
        *,
        choice_number: int,
        actor_id: str,
        actor_role: str,
        chat_id: str,
        session_id: str,
    ) -> Dict[str, Any]:
        now = _utcnow()
        new_action_type = ""
        target_id = ""
        reason_txt = ""
        confirm_chat_id = ""
        origin_chat_id = ""
        existing_clean_args: Dict[str, Any] = {}

        with self.db.session_scope() as session:
            prop = session.get(V4ActionProposalRecord, action_id)
            if prop is None:
                raise LookupError(f"Không tìm thấy đề xuất '{action_id}'.")
            if prop.actor_id != actor_id:
                raise PermissionError("ACTOR_MISMATCH: Chỉ người đề xuất mới có thể đổi lựa chọn.")
            if prop.state != "PENDING_CONFIRMATION":
                raise PermissionError(f"Đề xuất đang ở trạng thái '{prop.state}', không thể chuyển.")
            args_json = dict(prop.canonical_args_json or {})
            meta = dict(args_json.get("_meta") or {})
            alts = list(meta.get("similar_alternatives") or [])
            chosen = next((a for a in alts if int(a.get("switch_number", 0)) == int(choice_number)), None)
            if chosen is None:
                raise LookupError(f"Không có lựa chọn tương tự số `{choice_number}` trên phiếu `{action_id}`.")
            new_action_type = str(chosen["action_id"])
            target_id = prop.target_id
            reason_txt = prop.reason
            confirm_chat_id = prop.chat_id
            origin_chat_id = str(meta.get("origin_chat_id") or prop.chat_id)
            existing_clean_args = {k: v for k, v in args_json.items() if k != "_meta"}

            ver = int(prop.version)
            cas = session.execute(
                update(V4ActionProposalRecord)
                .where(
                    V4ActionProposalRecord.action_id == action_id,
                    V4ActionProposalRecord.state == "PENDING_CONFIRMATION",
                    V4ActionProposalRecord.version == ver,
                )
                .values(
                    state="SWITCHED",
                    error_detail=f"SWITCHED_TO:{new_action_type}",
                    version=ver + 1,
                    updated_at=now,
                )
            )
            if getattr(cas, "rowcount", 0) != 1:
                raise PermissionError("CONCURRENT_SWITCH_CONFLICT")
            self._write_audit(
                session,
                actor=actor_id,
                action="V4_ACTION_SWITCHED",
                target_type=prop.target_type,
                target_id=prop.target_id,
                status="SWITCHED",
                correlation_id=action_id,
                details={"from_action": prop.action_type, "to_action": new_action_type},
            )

        new_spec = get_action_spec(new_action_type)
        if new_spec is None:
            raise LookupError(f"Unknown switch target action '{new_action_type}'")
        # Filter existing args down to fields accepted by new spec
        allowed_fields = set(new_spec.args_model.model_fields.keys())
        filtered_args = {k: v for k, v in existing_clean_args.items() if k in allowed_fields}
        filtered_args["target_id"] = target_id
        return self.propose_action(
            actor_id=actor_id,
            actor_role=actor_role,
            chat_id=chat_id,
            session_id=session_id,
            action_type=new_action_type,
            target_type=new_spec.target_type,
            target_id=target_id,
            canonical_args=filtered_args,
            reason=reason_txt,
            confirm_chat_id=confirm_chat_id,
            origin_chat_id=origin_chat_id,
        )

    def confirm_zalo_action(
        self,
        *,
        action_id: str,
        code: str,
        principal: ZaloPrincipal,
        chat_id: str,
        session_id: Optional[str] = None,
        override_reason: str = "",
        observed_recovered: bool = False,
        typed_confirmation: str = "",
        now_override: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        # Group chats where chat_id != sender zalo_user_id are NEVER trusted for write confirmations
        if principal.zalo_user_id and chat_id and chat_id != principal.zalo_user_id:
            self._audit_standalone(
                actor=principal.username,
                action="V4_ACTION_DENIED",
                target_type="ACTION_PROPOSAL",
                target_id=action_id,
                status="DENIED",
                correlation_id=action_id,
                details={"reason": "GROUP_CHAT_FORBIDDEN", "chat_id": chat_id},
            )
            raise PermissionError("Không chấp nhận xác nhận lệnh ghi trong nhóm chat. Chỉ cho phép trong DM 1-1 đã xác thực.")

        # Re-verify principal server-side before checking confirmation
        eff_principal = self.identity_reloader(principal) if self.identity_reloader else principal
        if not eff_principal.is_authorized:
            self._audit_standalone(
                actor=principal.username,
                action="V4_ACTION_DENIED",
                target_type="ACTION_PROPOSAL",
                target_id=action_id,
                status="DENIED",
                correlation_id=action_id,
                details={"reason": "PRINCIPAL_REVOKED"},
            )
            raise PermissionError("Tài khoản đã bị thu hồi quyền hoặc chưa được ủy quyền.")

        norm_code = str(code or "").strip().upper()
        if norm_code in {"", "OK", "YES", "CÓ", "CO", "Y", "CONFIRM"}:
            self._audit_standalone(
                actor=eff_principal.username,
                action="V4_ACTION_DENIED",
                target_type="ACTION_PROPOSAL",
                target_id=action_id,
                status="DENIED",
                correlation_id=action_id,
                details={"reason": "GENERIC_CONFIRMATION_REJECTED"},
            )
            raise PermissionError("Mã xác nhận chung chung (OK/YES/CÓ) bị từ chối. Phải dùng đúng `/confirm <action_id> <code>`.")

        now = _as_utc(now_override)
        deny_exc: Optional[Exception] = None
        action_snapshot: Optional[Dict[str, Any]] = None
        replay_res: Optional[Dict[str, Any]] = None
        is_dm_1_on_1 = bool(eff_principal.zalo_user_id and chat_id == eff_principal.zalo_user_id)

        with self.db.session_scope() as session:
            prop = session.get(V4ActionProposalRecord, action_id)
            if prop is None:
                raise LookupError(f"Không tìm thấy đề xuất hành động '{action_id}'.")

            args_json = dict(prop.canonical_args_json or {})
            meta = dict(args_json.get("_meta") or {}) if isinstance(args_json.get("_meta"), dict) else {}
            expected_phrase = str(meta.get("typed_phrase_required") or "").strip()

            if prop.canonical_digest is not None:
                self._write_audit(session, actor=eff_principal.username, action="V5_LEGACY_OTP_REJECTED", target_type=prop.target_type, target_id=prop.target_id, status="DENIED", correlation_id=action_id, details={"reason": "V5_OTP_DISABLED", "action_id": action_id})
                deny_exc = PermissionError("V5_OTP_DISABLED: Đề xuất V5 không dùng OTP hay lệnh /confirm; vui lòng xác nhận tự nhiên hoặc qua Dashboard.")
            elif prop.risk_tier == "FORBIDDEN" or (prop.risk_tier == "R3" and not self.zalo_r3_actions_enabled):
                self._write_audit(session, actor=eff_principal.username, action="V4_ACTION_DENIED", target_type=prop.target_type, target_id=prop.target_id, status="DENIED", correlation_id=action_id, details={"reason": "R3_ZALO_BLOCKED", "action_id": action_id})
                deny_exc = PermissionError("Thao tác R3 bắt buộc xác thực Step-Up trên Dashboard POST; bị chặn trên Zalo.")
            elif prop.risk_tier == "R4" and not self.zalo_r4_actions_enabled:
                self._write_audit(session, actor=eff_principal.username, action="V4_ACTION_DENIED", target_type=prop.target_type, target_id=prop.target_id, status="DENIED", correlation_id=action_id, details={"reason": "R4_ZALO_BLOCKED", "action_id": action_id})
                deny_exc = PermissionError("Thao tác R4 bắt buộc thực hiện trên Dashboard; bị chặn trên Zalo.")
            elif prop.actor_id != eff_principal.username:
                self._write_audit(session, actor=eff_principal.username, action="V4_ACTION_DENIED", target_type=prop.target_type, target_id=prop.target_id, status="DENIED", correlation_id=action_id, details={"reason": "ACTOR_MISMATCH", "action_id": action_id})
                deny_exc = PermissionError("ACTOR_MISMATCH: Chỉ đúng người đề xuất mới được xác nhận.")
            elif prop.chat_id and chat_id and prop.chat_id != chat_id:
                self._write_audit(session, actor=eff_principal.username, action="V4_ACTION_DENIED", target_type=prop.target_type, target_id=prop.target_id, status="DENIED", correlation_id=action_id, details={"reason": "CHAT_CONTEXT_MISMATCH", "action_id": action_id})
                deny_exc = PermissionError("CHAT_CONTEXT_MISMATCH")
            elif session_id and prop.session_id and prop.session_id != session_id and (prop.canonical_digest is not None or prop.session_id != "tool-proposal"):
                self._write_audit(session, actor=eff_principal.username, action="V4_ACTION_DENIED", target_type=prop.target_type, target_id=prop.target_id, status="DENIED", correlation_id=action_id, details={"reason": "SESSION_MISMATCH", "action_id": action_id})
                deny_exc = PermissionError("SESSION_MISMATCH")
            elif prop.state in {"SUCCEEDED", "EXECUTING"}:
                self._write_audit(session, actor=eff_principal.username, action="V4_ACTION_REPLAY", target_type=prop.target_type, target_id=prop.target_id, status="REPLAY", correlation_id=action_id, details={"action_id": action_id, "state": prop.state})
                replay_res = {"action_id": prop.action_id, "idempotent_replay": True, "state": prop.state, "result": prop.core_result_ref}
            elif prop.state != "PENDING_CONFIRMATION":
                self._write_audit(session, actor=eff_principal.username, action="V4_ACTION_DENIED", target_type=prop.target_type, target_id=prop.target_id, status="DENIED", correlation_id=action_id, details={"reason": f"INVALID_STATE:{prop.state}", "action_id": action_id})
                deny_exc = PermissionError(f"Đề xuất đang ở trạng thái '{prop.state}', không thể dùng lại.")
            elif now > _as_utc(prop.expires_at):
                prop.state = "EXPIRED"
                prop.version = int(prop.version) + 1
                prop.updated_at = now
                self._write_audit(session, actor=eff_principal.username, action="V4_ACTION_DENIED", target_type=prop.target_type, target_id=prop.target_id, status="EXPIRED", correlation_id=action_id, details={"action_id": action_id})
                deny_exc = PermissionError("EXPIRED: Mã xác nhận đã hết hạn.")
            elif _canonical_args_hash(prop.canonical_args_json) != prop.canonical_args_hash:
                prop.state = "REVOKED"
                prop.version = int(prop.version) + 1
                prop.error_detail = "CANONICAL_ARGS_TAMPERED"
                prop.updated_at = now
                self._write_audit(session, actor=eff_principal.username, action="V4_ACTION_DENIED", target_type=prop.target_type, target_id=prop.target_id, status="TAMPERED", correlation_id=action_id, details={"action_id": action_id})
                deny_exc = PermissionError("CANONICAL_ARGS_TAMPERED: Tham số đề xuất không khớp hash ban đầu.")
            elif prop.attempt_count >= prop.max_attempts:
                prop.state = "REJECTED"
                prop.version = int(prop.version) + 1
                prop.error_detail = "TOO_MANY_FAILED_ATTEMPTS"
                prop.updated_at = now
                self._write_audit(session, actor=eff_principal.username, action="V4_ACTION_DENIED", target_type=prop.target_type, target_id=prop.target_id, status="LOCKED", correlation_id=action_id, details={"action_id": action_id})
                deny_exc = PermissionError("Mã xác nhận bị khóa vì thử sai quá số lần cho phép.")
            elif not prop.nonce_hash or _hash_secret_code(norm_code) != prop.nonce_hash:
                prop.attempt_count = int(prop.attempt_count) + 1
                if prop.attempt_count >= prop.max_attempts:
                    prop.state = "REJECTED"
                    prop.error_detail = "TOO_MANY_FAILED_ATTEMPTS"
                prop.version = int(prop.version) + 1
                prop.updated_at = now
                self._write_audit(session, actor=eff_principal.username, action="V4_ACTION_DENIED", target_type=prop.target_type, target_id=prop.target_id, status="INVALID_CODE", correlation_id=action_id, details={"action_id": action_id, "attempts": prop.attempt_count})
                deny_exc = PermissionError("INVALID_CONFIRMATION_CODE")
            elif prop.risk_tier == "R4" and (
                not expected_phrase
                or " ".join(str(typed_confirmation or "").upper().split()) != " ".join(expected_phrase.upper().split())
            ):
                self._write_audit(session, actor=eff_principal.username, action="V4_ACTION_DENIED", target_type=prop.target_type, target_id=prop.target_id, status="R4_PHRASE_MISMATCH", correlation_id=action_id, details={"action_id": action_id})
                deny_exc = PermissionError(f"R4_TYPED_CONFIRMATION_REQUIRED: Bắt buộc gõ kèm chính xác `{expected_phrase}`.")
            elif prop.action_type in ADMIN_REQUIRED_ACTIONS and not eff_principal.is_admin:
                prop.state = "REVOKED"
                prop.version = int(prop.version) + 1
                prop.updated_at = now
                self._write_audit(session, actor=eff_principal.username, action="V4_ACTION_DENIED", target_type=prop.target_type, target_id=prop.target_id, status="REVOKED", correlation_id=action_id, details={"action_id": action_id})
                deny_exc = PermissionError("ROLE_REVOKED: Không còn quyền ADMIN.")
            else:
                cur_ver, _ = self._current_target_version_and_state(prop.target_type, prop.target_id)
                if cur_ver != prop.target_version:
                    prop.state = "EXPIRED"
                    prop.version = int(prop.version) + 1
                    prop.error_detail = f"TARGET_CHANGED: {prop.target_version} -> {cur_ver}"
                    prop.updated_at = now
                    self._write_audit(session, actor=eff_principal.username, action="V4_ACTION_DENIED", target_type=prop.target_type, target_id=prop.target_id, status="TARGET_CHANGED", correlation_id=action_id, details={"action_id": action_id, "from_ver": prop.target_version, "to_ver": cur_ver})
                    deny_exc = PermissionError("TARGET_STATE_CHANGED: Tài nguyên đã thay đổi sau khi đề xuất; vui lòng tạo đề xuất mới.")
                elif not self.write_actions_enabled:
                    deny_exc = RuntimeError("WRITE_ACTIONS_DISABLED: Feature flag `write_actions` đang tắt.")
                elif prop.action_type == "resolve_incident" and not observed_recovered and len(str(override_reason or prop.reason or "").strip()) < 5:
                    deny_exc = ValueError("RESOLVE_REQUIRES_RECOVERY_OR_REASON: Cần bằng chứng phục hồi hoặc lý do ghi nhận (>= 5 ký tự).")
                else:
                    expected_ver = int(prop.version)
                    cas_res = session.execute(
                        update(V4ActionProposalRecord)
                        .where(
                            V4ActionProposalRecord.action_id == action_id,
                            V4ActionProposalRecord.state == "PENDING_CONFIRMATION",
                            V4ActionProposalRecord.version == expected_ver,
                        )
                        .values(
                            state="CONFIRMED",
                            confirmed_at=now,
                            version=expected_ver + 1,
                            updated_at=now,
                        )
                    )
                    if getattr(cas_res, "rowcount", 0) != 1:
                        session.expire_all()
                        fresh = session.get(V4ActionProposalRecord, action_id)
                        if fresh is not None and fresh.state in {"SUCCEEDED", "EXECUTING", "CONFIRMED"}:
                            replay_res = {"action_id": action_id, "idempotent_replay": True, "state": fresh.state, "result": fresh.core_result_ref}
                        else:
                            deny_exc = PermissionError("CONCURRENT_CONFIRMATION_CONFLICT")
                    else:
                        self._write_audit(session, actor=eff_principal.username, action="V4_ACTION_CONFIRMED", target_type=prop.target_type, target_id=prop.target_id, status="CONFIRMED", correlation_id=action_id, details={"action_id": action_id, "action_type": prop.action_type})
                        clean_args = {k: v for k, v in args_json.items() if k != "_meta"}
                        action_snapshot = {
                            "action_id": prop.action_id,
                            "action_type": prop.action_type,
                            "target_id": prop.target_id,
                            "target_type": prop.target_type,
                            "args": clean_args,
                            "actor_id": eff_principal.username,
                            "actor_role": eff_principal.role,
                            "idempotency_key": prop.idempotency_key,
                            "confirmed_version": expected_ver + 1,
                            "is_dm_1_on_1": is_dm_1_on_1,
                        }

        if deny_exc is not None:
            raise deny_exc
        if replay_res is not None:
            return replay_res
        assert action_snapshot is not None
        return self._execute_confirmed(action_snapshot, override_note=override_reason)

    def confirm_dashboard_action(
        self,
        *,
        action_id: str,
        actor_username: str,
        actor_role: str,
        step_up_ok: bool,
        reason: str = "",
        typed_confirmation: str = "",
        now_override: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        if actor_role.upper() != "ADMIN":
            self._audit_standalone(
                actor=actor_username,
                action="V4_ACTION_DENIED",
                target_type="ACTION_PROPOSAL",
                target_id=action_id,
                status="DENIED",
                correlation_id=action_id,
                details={"reason": "ADMIN_REQUIRED"},
            )
            raise PermissionError("Chỉ Admin mới được phép thực thi qua Dashboard approval endpoint.")

        now = _as_utc(now_override)
        deny_exc: Optional[Exception] = None
        snapshot: Optional[Dict[str, Any]] = None
        replay_res: Optional[Dict[str, Any]] = None

        with self.db.session_scope() as session:
            prop = session.get(V4ActionProposalRecord, action_id)
            if prop is None:
                raise LookupError(f"Action proposal '{action_id}' not found")
            args_json = dict(prop.canonical_args_json or {})
            meta = dict(args_json.get("_meta") or {}) if isinstance(args_json.get("_meta"), dict) else {}
            expected_phrase = str(meta.get("typed_phrase_required") or "").strip()
            requires_step_up = (
                prop.risk_tier in {"R3", "R4"}
                or str(prop.confirmation_mode or "").upper() == "DASHBOARD_STEP_UP"
                or prop.action_type in V5_STEP_UP_ACTIONS
            )
            if prop.state == "SUCCEEDED":
                self._write_audit(session, actor=actor_username, action="V4_ACTION_REPLAY", target_type=prop.target_type, target_id=prop.target_id, status="REPLAY", correlation_id=action_id, details={"action_id": action_id})
                replay_res = {"action_id": action_id, "idempotent_replay": True, "state": "SUCCEEDED", "result": prop.core_result_ref}
            elif prop.state == "EXECUTING":
                replay_res = {"action_id": action_id, "idempotent_replay": True, "state": "EXECUTING", "result": prop.core_result_ref}
            elif prop.state != "PENDING_CONFIRMATION":
                self._write_audit(session, actor=actor_username, action="V4_ACTION_DENIED", target_type=prop.target_type, target_id=prop.target_id, status="DENIED", correlation_id=action_id, details={"reason": f"INVALID_STATE:{prop.state}", "action_id": action_id})
                deny_exc = PermissionError(f"Đề xuất đang ở trạng thái '{prop.state}', không thể xác nhận.")
            elif now > _as_utc(prop.expires_at):
                prop.state = "EXPIRED"
                prop.version = int(prop.version) + 1
                prop.updated_at = now
                self._write_audit(session, actor=actor_username, action="V4_ACTION_DENIED", target_type=prop.target_type, target_id=prop.target_id, status="EXPIRED", correlation_id=action_id, details={"action_id": action_id})
                deny_exc = PermissionError("EXPIRED: Đề xuất hành động đã hết hạn.")
            elif _canonical_args_hash(prop.canonical_args_json) != prop.canonical_args_hash:
                prop.state = "REVOKED"
                prop.version = int(prop.version) + 1
                prop.error_detail = "CANONICAL_ARGS_TAMPERED"
                prop.updated_at = now
                self._write_audit(session, actor=actor_username, action="V4_ACTION_DENIED", target_type=prop.target_type, target_id=prop.target_id, status="TAMPERED", correlation_id=action_id, details={"action_id": action_id})
                deny_exc = PermissionError("CANONICAL_ARGS_TAMPERED")
            elif requires_step_up and not step_up_ok:
                self._write_audit(session, actor=actor_username, action="V4_ACTION_DENIED", target_type=prop.target_type, target_id=prop.target_id, status="DENIED", correlation_id=action_id, details={"reason": "STEP_UP_REQUIRED", "action_id": action_id})
                deny_exc = PermissionError(f"STEP_UP_REQUIRED: Thao tác {prop.risk_tier} ({prop.confirmation_mode}) cần Step-Up token hợp lệ.")
            elif prop.risk_tier == "R4" and expected_phrase and (
                " ".join(str(typed_confirmation or "").upper().split()) != " ".join(expected_phrase.upper().split())
            ):
                self._write_audit(session, actor=actor_username, action="V4_ACTION_DENIED", target_type=prop.target_type, target_id=prop.target_id, status="R4_PHRASE_MISMATCH", correlation_id=action_id, details={"action_id": action_id})
                deny_exc = PermissionError(f"R4_TYPED_CONFIRMATION_REQUIRED: Bắt buộc nhập đúng `{expected_phrase}`.")
            elif not self.write_actions_enabled:
                deny_exc = RuntimeError("WRITE_ACTIONS_DISABLED: Feature flag `write_actions` đang tắt.")
            else:
                cur_ver, _ = self._current_target_version_and_state(prop.target_type, prop.target_id)
                if cur_ver != prop.target_version:
                    prop.state = "EXPIRED"
                    prop.version = int(prop.version) + 1
                    prop.error_detail = f"TARGET_CHANGED: {prop.target_version} -> {cur_ver}"
                    prop.updated_at = now
                    self._write_audit(session, actor=actor_username, action="V4_ACTION_DENIED", target_type=prop.target_type, target_id=prop.target_id, status="TARGET_CHANGED", correlation_id=action_id, details={"action_id": action_id})
                    deny_exc = PermissionError("TARGET_STATE_CHANGED")
                else:
                    expected_ver = int(prop.version)
                    cas_res = session.execute(
                        update(V4ActionProposalRecord)
                        .where(
                            V4ActionProposalRecord.action_id == action_id,
                            V4ActionProposalRecord.state == "PENDING_CONFIRMATION",
                            V4ActionProposalRecord.version == expected_ver,
                        )
                        .values(
                            state="CONFIRMED",
                            confirmed_at=now,
                            version=expected_ver + 1,
                            updated_at=now,
                        )
                    )
                    if getattr(cas_res, "rowcount", 0) != 1:
                        session.expire_all()
                        fresh = session.get(V4ActionProposalRecord, action_id)
                        if fresh is not None and fresh.state in {"SUCCEEDED", "EXECUTING", "CONFIRMED"}:
                            replay_res = {"action_id": action_id, "idempotent_replay": True, "state": fresh.state, "result": fresh.core_result_ref}
                        else:
                            deny_exc = PermissionError("CONCURRENT_CONFIRMATION_CONFLICT")
                    else:
                        self._write_audit(session, actor=actor_username, action="V4_ACTION_CONFIRMED", target_type=prop.target_type, target_id=prop.target_id, status="CONFIRMED", correlation_id=action_id, details={"action_id": action_id, "action_type": prop.action_type, "channel": "dashboard"})
                        args_json = dict(prop.canonical_args_json or {})
                        clean_args = {k: v for k, v in args_json.items() if k != "_meta"}
                        snapshot = {
                            "action_id": prop.action_id,
                            "action_type": prop.action_type,
                            "target_id": prop.target_id,
                            "target_type": prop.target_type,
                            "args": clean_args,
                            "actor_id": actor_username,
                            "actor_role": actor_role,
                            "idempotency_key": prop.idempotency_key,
                            "confirmed_version": expected_ver + 1,
                            "is_dm_1_on_1": True,
                        }

        if deny_exc is not None:
            raise deny_exc
        if replay_res is not None:
            return replay_res
        assert snapshot is not None
        return self._execute_confirmed(snapshot, override_note=reason)

    def _execute_confirmed(self, snapshot: Dict[str, Any], *, override_note: str = "") -> Dict[str, Any]:
        aid = snapshot["action_id"]
        now = _utcnow()
        expected_ver = int(snapshot.get("confirmed_version") or 0)
        with self.db.session_scope() as session:
            prop = session.get(V4ActionProposalRecord, aid)
            if prop is None:
                raise LookupError("Proposal missing")
            if prop.state in {"SUCCEEDED", "EXECUTING"}:
                return {"action_id": aid, "idempotent_replay": True, "state": prop.state, "result": prop.core_result_ref}
            cur_ver = expected_ver if expected_ver > 0 else int(prop.version)
            cas_exec = session.execute(
                update(V4ActionProposalRecord)
                .where(
                    V4ActionProposalRecord.action_id == aid,
                    V4ActionProposalRecord.state == "CONFIRMED",
                    V4ActionProposalRecord.version == cur_ver,
                )
                .values(
                    state="EXECUTING",
                    version=cur_ver + 1,
                    updated_at=now,
                )
            )
            if getattr(cas_exec, "rowcount", 0) != 1:
                session.expire_all()
                fresh = session.get(V4ActionProposalRecord, aid)
                if fresh is not None:
                    return {"action_id": aid, "idempotent_replay": True, "state": fresh.state, "result": fresh.core_result_ref}
                raise PermissionError("CONCURRENT_EXECUTION_CONFLICT")

        try:
            raw_atype = str(snapshot["action_type"] or "").strip().lower()
            atype = LEGACY_ACTION_ALIASES.get(raw_atype, raw_atype)
            tid = snapshot["target_id"]
            actor = snapshot["actor_id"]
            role = snapshot["actor_role"]
            args = dict(snapshot.get("args") or {})
            if override_note and atype not in {"approve_ssh_request", "reject_ssh_request", "request_info_ssh_request"}:
                args["reason"] = override_note

            dispatched = dispatch_confirmed_action(
                action_type=atype,
                target_id=tid,
                args=args,
                actor=actor,
                role=role,
                service_context=self.service_context,
                incident_engine=self.incident_engine,
                secret_delivery_mode=self.secret_delivery_mode,
                is_dm_1_on_1=bool(snapshot.get("is_dm_1_on_1", False)),
            )
            safe_res = redact_sensitive_payload(dispatched["raw_result"])

            ref = json.dumps(
                {"status": "OK", "action_type": raw_atype, "target_id": tid, "summary": redact_sensitive_payload(safe_res)},
                ensure_ascii=False,
                default=str,
            )[:4000]
            with self.db.session_scope() as session:
                prop = session.get(V4ActionProposalRecord, aid)
                if prop is not None:
                    prop.state = "SUCCEEDED"
                    prop.core_result_ref = ref
                    prop.executed_at = _utcnow()
                    prop.updated_at = _utcnow()
                self._write_audit(
                    session,
                    actor=actor,
                    action="V4_ACTION_EXECUTED",
                    target_type=snapshot["target_type"],
                    target_id=tid,
                    status="SUCCEEDED",
                    correlation_id=aid,
                    details={"action_id": aid, "action_type": raw_atype},
                )
            return {
                "action_id": aid,
                "action_type": raw_atype,
                "state": "SUCCEEDED",
                "result": safe_res,
                "summary_reply": dispatched["summary_reply"],
                "ephemeral_dm_secret_note": dispatched.get("ephemeral_dm_secret_note"),
            }
        except Exception as exc:
            err = redact_text(str(exc))[:300]
            with self.db.session_scope() as session:
                prop = session.get(V4ActionProposalRecord, aid)
                if prop is not None:
                    prop.state = "FAILED"
                    prop.error_detail = err
                    prop.updated_at = _utcnow()
                self._write_audit(
                    session,
                    actor=snapshot.get("actor_id", "unknown"),
                    action="V4_ACTION_FAILED",
                    target_type=snapshot.get("target_type", "UNKNOWN"),
                    target_id=snapshot.get("target_id", aid),
                    status="FAILED",
                    correlation_id=aid,
                    details={"action_id": aid, "error": err},
                )
            raise

    def revoke_actor_proposals(self, actor_ids: List[str], *, reason: str = "PRINCIPAL_REVOKED") -> int:
        """Revoke all open PROPOSED / PENDING_CONFIRMATION proposals belonging to a revoked actor."""
        clean_ids = sorted({str(aid).strip() for aid in actor_ids if str(aid or "").strip()})
        if not clean_ids:
            return 0
        now = _utcnow()
        revoked = 0
        with self.db.session_scope() as session:
            rows = (
                session.execute(
                    select(V4ActionProposalRecord).where(
                        V4ActionProposalRecord.actor_id.in_(clean_ids),
                        V4ActionProposalRecord.state.in_(["PROPOSED", "PENDING_CONFIRMATION"]),
                    )
                )
                .scalars()
                .all()
            )
            for prop in rows:
                prop.state = "REVOKED"
                prop.error_detail = redact_text(reason)[:200]
                prop.version = int(prop.version) + 1
                prop.updated_at = now
                self._write_audit(
                    session,
                    actor=prop.actor_id,
                    action="V4_ACTION_REVOKED",
                    target_type=prop.target_type,
                    target_id=prop.target_id,
                    status="REVOKED",
                    correlation_id=prop.action_id,
                    details={"action_id": prop.action_id, "reason": reason},
                )
                revoked += 1
        return revoked

    def reconcile_stuck_executing(
        self,
        *,
        stale_after_seconds: int = 120,
        now_override: Optional[datetime] = None,
    ) -> Dict[str, int]:
        """
        Crash recovery for proposals stranded in EXECUTING after a worker/backend crash.
        Inspects authoritative core target state across all 42 actions WITHOUT blindly re-executing the mutation (A09/E04).
        """
        now = _as_utc(now_override)
        cutoff = now - timedelta(seconds=max(10, int(stale_after_seconds)))
        reconciled_succeeded = 0
        marked_unknown = 0

        with self.db.session_scope() as session:
            stuck_rows = (
                session.execute(
                    select(V4ActionProposalRecord).where(
                        V4ActionProposalRecord.state == "EXECUTING",
                        V4ActionProposalRecord.updated_at <= cutoff,
                    )
                )
                .scalars()
                .all()
            )
            for prop in stuck_rows:
                raw_at = str(prop.action_type or "").lower()
                at = LEGACY_ACTION_ALIASES.get(raw_at, raw_at)
                clean_args = {k: v for k, v in dict(prop.canonical_args_json or {}).items() if k != "_meta"}
                ver_res = verify_action_postconditions(
                    action_type=at,
                    target_id=prop.target_id,
                    args=clean_args,
                    dispatch_result=None,
                    service_context=self.service_context,
                    incident_engine=self.incident_engine,
                    db_session=session,
                )
                okind = ver_res["outcome_kind"]
                obs_status = str(ver_res.get("evidence") or ver_res.get("reason") or "MISSING")
                old_ver = int(prop.version)
                if okind == "VERIFIED_SUCCEEDED":
                    prop.state = "SUCCEEDED"
                    prop.outcome_kind = "VERIFIED_SUCCEEDED"
                    prop.outcome_verified = True
                    prop.core_result_ref = json.dumps(
                        {"status": "OK", "reconciled_from_crash": True, "verification": ver_res},
                        ensure_ascii=False,
                        default=str,
                    )[:4000]
                    prop.executed_at = prop.executed_at or now
                    reconciled_succeeded += 1
                    res_label = "SUCCEEDED"
                elif okind == "ACCEPTED":
                    prop.state = "ACCEPTED"
                    prop.outcome_kind = "ACCEPTED"
                    prop.outcome_verified = False
                    res_label = "ACCEPTED"
                elif okind == "PARTIAL":
                    prop.state = "PARTIAL"
                    prop.outcome_kind = "PARTIAL"
                    prop.outcome_verified = False
                    marked_unknown += 1
                    res_label = "PARTIAL"
                else:
                    prop.state = "UNKNOWN_OUTCOME"
                    prop.outcome_kind = "UNKNOWN"
                    prop.outcome_verified = False
                    prop.error_detail = f"CRASH_RECOVERY_AMBIGUOUS ({ver_res.get('reason') or obs_status})"[:280]
                    marked_unknown += 1
                    res_label = "UNKNOWN_OUTCOME"

                prop.version = old_ver + 1
                prop.updated_at = now
                if prop.operation_id:
                    ex_row = session.get(V5ExecutionRecord, prop.operation_id)
                    if ex_row is not None:
                        ex_row.status = okind
                        ex_row.verification_json = ver_res
                        ex_row.reconciled_at = now

                self._write_audit(
                    session,
                    actor=prop.actor_id,
                    action="V4_ACTION_CRASH_RECONCILED",
                    target_type=prop.target_type,
                    target_id=prop.target_id,
                    status=res_label,
                    correlation_id=prop.action_id,
                    details={"action_id": prop.action_id, "action_type": prop.action_type, "outcome_kind": okind, "observed": obs_status},
                )
        return {"reconciled_succeeded": reconciled_succeeded, "marked_unknown": marked_unknown}

    def list_proposals(self, *, actor_id: Optional[str] = None, is_admin: bool = False, limit: int = 50) -> list[Dict[str, Any]]:
        with self.db.session_scope() as session:
            stmt = select(V4ActionProposalRecord)
            if not is_admin:
                stmt = stmt.where(V4ActionProposalRecord.actor_id == actor_id)
            rows = session.execute(stmt.order_by(V4ActionProposalRecord.created_at.desc()).limit(limit)).scalars().all()
            return [self._serialize_proposal(r) for r in rows]

    # -----------------------------------------------------------------------
    # V5 Governed Approval Unit, PlanValidator & Natural Language Consent
    # -----------------------------------------------------------------------

    @staticmethod
    def render_v5_detail_view(proposal: Dict[str, Any]) -> str:
        return render_v5_detail_view(proposal)

    @staticmethod
    def _is_group_chat(chat_id: str, principal: ZaloPrincipal, *, channel: str = "zalo") -> bool:
        cid = str(chat_id or "").strip()
        ch = str(channel or "zalo").strip().lower()
        if "group" in ch:
            return True
        if ch not in {"zalo", "zalo_dm"} or not cid:
            return False
        low = cid.lower()
        if low.startswith(("grp", "group")):
            return True
        if principal.zalo_user_id and cid != principal.zalo_user_id:
            return True
        return False

    @staticmethod
    def _looks_like_standalone_consent(text: str) -> bool:
        from app.services.mram_service import _strip_vn_accents

        norm = _strip_vn_accents(re.sub(r"[,.!?;:]+", " ", str(text or ""))).strip()
        return norm in {
            "ok",
            "okay",
            "yes",
            "co",
            "u",
            "uh",
            "uhm",
            "dong y",
            "duyet",
            "lam di",
            "thuc hien di",
            "kiem tra di",
            "xac nhan",
        }

    @staticmethod
    def _normalize_quote_for_match(text: str) -> str:
        return re.sub(r"\s+", " ", str(text or "").strip()).lower()

    @staticmethod
    def check_canonical_target_consistency(
        target_id: str,
        canonical_args: Dict[str, Any],
        *,
        target_type: str = "",
    ) -> None:
        """P03: Reject candidate if args reference a different target than canonical target_id."""
        canon = str(target_id or "").strip().lstrip("@").lower()
        if not canon:
            return
        tt = str(target_type or "").strip().upper()
        check_keys: List[str] = ["target_id"]
        if tt in {"", "MEMBER", "WORKSPACE"}:
            check_keys.extend(["username", "member_id"])
        if tt in {"", "HOST", "NODE"}:
            check_keys.append("host_id")
        for key in check_keys:
            val = str(canonical_args.get(key) or "").strip().lstrip("@").lower()
            if not val:
                continue
            resolved_alias = str(canonical_args.get(f"_resolved_{key}") or "").strip().lower()
            if val != canon and (not resolved_alias or val != resolved_alias):
                raise ValueError(f"CANONICAL_TARGET_MISMATCH: `{key}={val}` mâu thuẫn với mục tiêu chuẩn `{canon}`.")

    @staticmethod
    def validate_quota_arithmetic(
        args: Dict[str, Any],
        *,
        before_gb: Optional[float] = None,
        pool_free_gb: Optional[float] = None,
    ) -> Dict[str, Any]:
        """P04: Deterministic relative vs absolute + GB vs GiB arithmetic with capacity checks."""
        raw_unit = str(args.get("unit") or "GiB").strip()
        op = str(args.get("quota_op") or args.get("mode") or "").strip().upper()
        delta_val = args.get("delta_gb")
        if delta_val is None:
            delta_val = args.get("delta")
        raw_target_val = args.get("quota_gb")

        def _to_gib(val: float) -> int:
            if raw_unit.upper() == "GB":
                return int(round((float(val) * (1000 ** 3)) / (1024 ** 3)))
            return int(round(float(val)))

        if delta_val is not None or op in {"ADD", "SUB", "RELATIVE", "INCREMENT", "DECREMENT"}:
            if before_gb is None:
                raise ValueError("REQUIRES_PRIOR_READ: Cần kiểm tra dung lượng quota hiện tại trước khi tính mức tăng/giảm tương đối.")
            d_gib = _to_gib(float(delta_val if delta_val is not None else (raw_target_val or 0)))
            if op in {"SUB", "DECREMENT"} and d_gib > 0:
                d_gib = -d_gib
            after_gb = int(round(float(before_gb))) + d_gib
            eff_op = "RELATIVE"
        else:
            if raw_target_val is None:
                raise ValueError("VALIDATION: Thiếu giá trị quota_gb mục tiêu.")
            after_gb = _to_gib(float(raw_target_val))
            eff_op = "ABSOLUTE"

        if after_gb <= 0:
            raise ValueError(f"INVALID_QUOTA: Hạn mức sau tính toán ({after_gb} GiB) phải lớn hơn 0.")
        if pool_free_gb is not None and before_gb is not None:
            delta_needed = after_gb - float(before_gb)
            if delta_needed > float(pool_free_gb):
                raise ValueError(
                    f"INSUFFICIENT_POOL_STORAGE: Tăng thêm {delta_needed:.1f} GiB vượt dung lượng trống còn lại của pool ({float(pool_free_gb):.1f} GiB)."
                )
        elif pool_free_gb is not None and before_gb is None and after_gb > float(pool_free_gb):
            raise ValueError(f"INSUFFICIENT_POOL_STORAGE: Hạn mức {after_gb} GiB vượt dung lượng trống pool ({float(pool_free_gb):.1f} GiB).")

        return {
            "quota_gb": after_gb,
            "before_gb": int(round(float(before_gb))) if before_gb is not None else None,
            "after_gb": after_gb,
            "unit": "GiB",
            "operation": eff_op,
            "source_unit": raw_unit,
        }

    @staticmethod
    def check_requester_scope(
        *,
        unit_kind: str,
        action_type: str,
        target_type: str,
        target_id: str,
        read_steps: Sequence[Dict[str, Any]],
        requester_id: str,
        requester_role: str,
        incident_engine: Optional[Any] = None,
    ) -> None:
        """A02 / A19: Requester MUST already be permitted within own scope; Admin approval never elevates requester."""
        role_u = str(requester_role or "").strip().upper()
        if role_u == "ADMIN":
            return
        req_user = str(requester_id or "").strip().lstrip("@").lower()
        t_clean = str(target_id or "").strip().lstrip("@").lower()

        if str(unit_kind).upper() == "OPERATIONAL_READ":
            from app.services.assistant_v4.secure_tools import SecureToolExecutor  # lazy avoid cycle

            # Non-admin can only request non-admin operational reads strictly scoped to own resources
            admin_only_reads = {
                "inspect_member_detail",
                "list_pending_requests",
                "get_audit_trail",
                "search_redacted_logs",
                "get_repository_scan",
                "list_repository_requests",
                "list_security_scans",
                "list_jobs_and_processes",
                "list_member_ssh_keys",
                "list_member_vpn_devices",
            }
            for st in read_steps:
                tname = str(st.get("tool") or "").strip()
                targs = dict(st.get("args") or {})
                if tname in admin_only_reads:
                    raise PermissionError(f"REQUESTER_SCOPE_VIOLATION: Thành viên không có quyền yêu cầu kiểm tra `{tname}`.")
                st_target = str(
                    targs.get("username") or targs.get("target_id") or targs.get("container_id") or ""
                ).strip().lstrip("@").lower()
                if tname in {"get_member_info", "get_workspace"} and st_target not in {"", req_user, f"ws-{req_user}"}:
                    raise PermissionError("REQUESTER_SCOPE_VIOLATION: Thành viên chỉ được xem tài khoản/workspace của chính mình.")
            if str(target_type).upper() in {"MEMBER", "WORKSPACE"} and t_clean not in {"", req_user, f"ws-{req_user}", "all"}:
                raise PermissionError("REQUESTER_SCOPE_VIOLATION: Không thể yêu cầu kiểm tra dữ liệu của thành viên khác.")
            return

        # MUTATION
        norm_act = str(action_type or "").strip().lower()
        if norm_act in {"create_watch", "create_reminder", "cancel_task"}:
            if t_clean not in {"", req_user, f"ws-{req_user}", "self"}:
                raise PermissionError("REQUESTER_SCOPE_VIOLATION: Chỉ được đề xuất tác vụ theo dõi cho chính mình.")
            return
        if norm_act == "ack_incident":
            # Must own incident (verified by caller/target lookup)
            return
        raise PermissionError("REQUESTER_SCOPE_VIOLATION: Chỉ Admin mới có quyền yêu cầu thao tác quản trị hệ thống.")

    def _compute_v5_canonical_digest(
        self,
        *,
        unit_kind: str,
        action_type: str,
        target_type: str,
        target_id: str,
        canonical_args: Dict[str, Any],
        read_steps: List[Dict[str, Any]],
        policy_revision: str,
        confirm_scope: str,
    ) -> str:
        payload = {
            "unit_kind": str(unit_kind).upper(),
            "action_type": str(action_type).lower(),
            "target_type": str(target_type).upper(),
            "target_id": str(target_id),
            "canonical_args": {k: v for k, v in canonical_args.items() if k != "_meta"},
            "read_steps": read_steps,
            "policy_revision": policy_revision,
            "confirm_scope": confirm_scope,
        }
        return _canonical_args_hash(payload)

    def commit_v5_approval_unit(
        self,
        *,
        requester_id: str,
        requester_role: str,
        approver_chat_id: str,
        origin_chat_id: str,
        session_id: str,
        unit_kind: Literal["OPERATIONAL_READ", "MUTATION"],
        action_type: str,
        target_type: str,
        target_id: str,
        canonical_args: Optional[Dict[str, Any]] = None,
        read_steps: Optional[List[Dict[str, Any]]] = None,
        constraints: Optional[Dict[str, Any]] = None,
        target_snapshot: Optional[Dict[str, Any]] = None,
        reason: str = "",
        ttl_seconds: int = 300,
        idempotency_key: Optional[str] = None,
        supersede_action_id: Optional[str] = None,
        policy_revision: str = "v5.0",
        confirm_scope: str = "PRIVATE_DM",
        mark_presented_immediately: bool = False,
        dashboard_path: str = "/ai-assistant",
    ) -> Dict[str, Any]:
        """
        PlanValidator + Commit Boundary (P3 / ADM-01 / ADM-04):
        - Never creates OTPs (`nonce_hash=None`, no `confirmation_code`).
        - Validates target consistency (P03), deterministic quota math (P04), constraints (P05), requester ACL (A02/A19).
        - Runs monotonic dynamic risk evaluation (Condition §2 + bind/link Step-Up Condition §1).
        - Supports atomic supersede (C04) and stable idempotent commit (P06).
        """
        norm_action = str(action_type or "").strip().lower()
        u_kind = "OPERATIONAL_READ" if str(unit_kind).upper() == "OPERATIONAL_READ" else "MUTATION"
        r_steps = list(read_steps or [])
        args_in = dict(canonical_args or {})
        req_role_u = str(requester_role or "").strip().upper() or "RESEARCHER"
        ssh_decision = {"approve_ssh_request": "APPROVED", "reject_ssh_request": "REJECTED", "request_info_ssh_request": "NEED_INFO"}.get(norm_action)
        if ssh_decision:
            from app.services.mram_service import normalize_ssh_reason_payload
            reason = normalize_ssh_reason_payload(decision=ssh_decision, payload=args_in, reason=reason)
            args_in["reason"] = reason
            for alias in ("note", "parameters", "args"):
                args_in.pop(alias, None)


        if not session_id or session_id == "tool-proposal":
            raise PermissionError("SESSION_BINDING_INVALID: V5 yêu cầu session_id hợp lệ, không chấp nhận sentinel.")

        # Idempotent replay check before creating duplicates (P06)
        if idempotency_key:
            with self.db.session_scope() as session:
                existing = (
                    session.execute(
                        select(V4ActionProposalRecord).where(V4ActionProposalRecord.idempotency_key == idempotency_key)
                    )
                    .scalars()
                    .first()
                )
                if existing is not None:
                    ser = self._serialize_proposal(existing)
                    ser["idempotent_reuse"] = True
                    ser["prompt_text"] = render_v5_confirmation_prompt(
                        unit_kind=ser.get("unit_kind") or u_kind,
                        action_type=ser["action_type"],
                        target_type=ser["target_type"],
                        target_id=ser["target_id"],
                        confirmation_mode=ser.get("confirmation_mode") or "CONVERSATIONAL",
                        risk_tier=ser["risk_tier"],
                        ttl_seconds=ttl_seconds,
                        warnings=ser.get("warnings") or [],
                        requester_id=ser.get("requester_id") or requester_id,
                        requester_is_admin=(str(ser.get("requester_role") or "").upper() == "ADMIN"),
                        read_tools=[str(s.get("tool") or "") for s in (ser.get("read_steps") or [])],
                        reason=ser.get("reason") or "",
                        typed_phrase=ser.get("typed_phrase_required"),
                        dashboard_path=dashboard_path,
                    )
                    return ser

        if u_kind == "MUTATION":
            if classify_action_risk(norm_action) == "FORBIDDEN":
                raise PermissionError(f"FORBIDDEN_ACTION: Thao tác '{norm_action}' bị cấm tuyệt đối.")
            if not self.write_actions_enabled and norm_action not in {"create_watch", "create_reminder", "cancel_task"}:
                raise PermissionError("WRITE_ACTIONS_DISABLED: Đang tắt cờ cho phép thao tác thay đổi hệ thống.")

        # A02 / A19 Requester ACL check
        self.check_requester_scope(
            unit_kind=u_kind,
            action_type=norm_action,
            target_type=target_type,
            target_id=target_id,
            read_steps=r_steps,
            requester_id=requester_id,
            requester_role=req_role_u,
            incident_engine=self.incident_engine,
        )

        # P03 Canonical target consistency
        self.check_canonical_target_consistency(target_id, args_in, target_type=target_type)

        # Target snapshot & version resolution
        bundle_sentinels = {"all", "open", "pending", "active", "latest", "allocations", "default"}
        target_ver = "1"
        target_info: Dict[str, Any] = {}
        try:
            if u_kind == "MUTATION" or str(target_id or "").strip().lower() not in bundle_sentinels:
                target_ver, target_info = self._current_target_version_and_state(target_type, target_id)
        except LookupError:
            if u_kind == "MUTATION" and str(target_type).upper() in {"INCIDENT", "SSH_REQUEST"}:
                raise

        if norm_action == "ack_incident" and req_role_u != "ADMIN" and target_info.get("owner_id") != requester_id:
            raise PermissionError("REQUESTER_SCOPE_VIOLATION: Không có quyền xác nhận sự cố của thành viên khác.")

        spec = get_action_spec(LEGACY_ACTION_ALIASES.get(norm_action, norm_action))
        preview = (
            inspect_target_preview(
                action_type=norm_action,
                target_id=target_id,
                args=args_in,
                service_context=self.service_context,
            )
            if spec is not None
            else {"target_label": target_id, "before_state": None, "after_state": None, "summary_vi": reason or norm_action, "reversible": True}
        )

        # P04 Deterministic quota arithmetic
        snap = dict(target_snapshot or {})
        if norm_action == "update_storage_quota":
            before_val = snap.get("before_gb")
            if before_val is None and isinstance(preview.get("before_state"), dict):
                before_val = preview["before_state"].get("storage_quota_gb") or preview["before_state"].get("quota_gb")
            pool_free = snap.get("pool_free_gb")
            q_calc = self.validate_quota_arithmetic(args_in, before_gb=before_val, pool_free_gb=pool_free)
            args_in["quota_gb"] = q_calc["quota_gb"]
            if q_calc["before_gb"] is not None:
                preview["before_state"] = {"quota_gb": q_calc["before_gb"]}
            preview["after_state"] = {"quota_gb": q_calc["after_gb"]}
            if "used_gb" in snap and "used_gb" not in snap:
                pass

        # Validate schema cleanly (strips unknown non-catalog keys before hashing/saving)
        clean_args = redact_sensitive_payload({k: v for k, v in args_in.items() if k not in {"delta_gb", "delta", "quota_op", "mode", "unit"}})
        if ssh_decision:
            clean_args["reason"] = reason
        if spec is not None and norm_action in ADMIN_ACTION_CATALOG:
            if "target_id" not in clean_args:
                clean_args["target_id"] = target_id
            if reason and "reason" not in clean_args and "reason" in spec.args_model.model_fields:
                clean_args["reason"] = reason
            clean_args = validate_action_args(spec.action_id, clean_args)
        eff_reason = reason if ssh_decision else str(reason or clean_args.get("reason") or clean_args.get("note") or "").strip()

        # Dynamic Risk & Constraints check (Condition §1 & §2 & P05)
        dyn = evaluate_dynamic_risk(
            action_id="operational_read" if u_kind == "OPERATIONAL_READ" else norm_action,
            target_snapshot=snap,
            args={**args_in, **clean_args},
            constraints=constraints,
            base_risk_tier="R0" if u_kind == "OPERATIONAL_READ" else (spec.risk_tier if spec else "R2"),
            base_confirmation_mode="CONVERSATIONAL" if u_kind == "OPERATIONAL_READ" else get_base_confirmation_mode(norm_action),
            preview=preview,
        )
        if dyn.get("constraint_blocked"):
            self._audit_standalone(
                actor=requester_id,
                action="V5_CONSTRAINT_BLOCKED",
                target_type=target_type.upper(),
                target_id=target_id,
                status="BLOCKED",
                details={"action_type": norm_action, "reason": dyn.get("block_reason")},
            )
            raise PermissionError(str(dyn.get("block_reason") or "CONSTRAINT_VIOLATION"))

        eff_risk = dyn["effective_risk_tier"]
        eff_mode = dyn["effective_confirmation_mode"]
        if u_kind == "OPERATIONAL_READ":
            eff_risk = "R0"
            eff_mode = "CONVERSATIONAL"

        now = _utcnow()
        exp = now + timedelta(seconds=max(30, min(int(ttl_seconds), 1800)))
        aid = f"act5-{uuid.uuid4().hex[:10]}"
        typed_phrase = f"CONFIRM DELETE {target_id}" if eff_risk == "R4" and norm_action == "delete_member_permanent" else None

        meta_block = {
            "parsed_intent_summary": preview.get("summary_vi") or eff_reason or norm_action,
            "reversible": bool(preview.get("reversible", True)) if u_kind == "MUTATION" else True,
            "typed_phrase_required": typed_phrase,
            "target_label": preview.get("target_label") or target_id,
            "before_state": preview.get("before_state"),
            "after_state": preview.get("after_state"),
            "warnings": dyn.get("warnings") or [],
            "dynamic_reasons": dyn.get("reasons") or [],
            "read_steps": r_steps,
            "constraints": dict(constraints or {}),
        }
        persisted_args = {**clean_args, "_meta": meta_block}
        args_hash = _canonical_args_hash(persisted_args)
        canon_digest = self._compute_v5_canonical_digest(
            unit_kind=u_kind,
            action_type="operational_read" if u_kind == "OPERATIONAL_READ" else norm_action,
            target_type=target_type.upper(),
            target_id=target_id,
            canonical_args=clean_args,
            read_steps=r_steps,
            policy_revision=policy_revision,
            confirm_scope=confirm_scope,
        )

        eff_confirm_chat = str(approver_chat_id or origin_chat_id or requester_id).strip()
        eff_origin_chat = str(origin_chat_id or eff_confirm_chat).strip()
        routed_to_dm = eff_origin_chat != eff_confirm_chat
        deliv_status = "SENT" if mark_presented_immediately else "PENDING_SEND"
        pres_at = now if mark_presented_immediately else None
        pres_ref = f"sync-{aid}" if mark_presented_immediately else None
        meta_block["confirm_chat_id"] = eff_confirm_chat
        meta_block["origin_chat_id"] = eff_origin_chat
        meta_block["routed_to_dm"] = routed_to_dm
        persisted_args = {**clean_args, "_meta": meta_block}
        args_hash = _canonical_args_hash(persisted_args)

        prompt_text = render_v5_confirmation_prompt(
            unit_kind=u_kind,
            action_type=norm_action,
            target_type=target_type.upper(),
            target_id=target_id,
            confirmation_mode=eff_mode,
            risk_tier=eff_risk,
            ttl_seconds=int(ttl_seconds),
            preview=preview,
            warnings=dyn.get("warnings") or [],
            requester_id=requester_id,
            requester_is_admin=(req_role_u == "ADMIN"),
            read_tools=[str(s.get("tool") or "") for s in r_steps],
            reason=eff_reason,
            typed_phrase=typed_phrase,
            dashboard_path=dashboard_path,
        )

        with self.db.session_scope() as session:
            if supersede_action_id:
                old_row = session.get(V4ActionProposalRecord, supersede_action_id)
                if old_row is not None and old_row.state == "PENDING_CONFIRMATION":
                    old_ver = int(old_row.version or 1)
                    old_args = dict(old_row.canonical_args_json or {})
                    old_meta = dict(old_args.get("_meta") or {}) if isinstance(old_args.get("_meta"), dict) else {}
                    old_meta["superseded_by"] = aid
                    old_args["_meta"] = old_meta
                    session.execute(
                        update(V4ActionProposalRecord)
                        .where(
                            V4ActionProposalRecord.action_id == supersede_action_id,
                            V4ActionProposalRecord.state == "PENDING_CONFIRMATION",
                            V4ActionProposalRecord.version == old_ver,
                        )
                        .values(
                            state="SUPERSEDED",
                            canonical_args_json=old_args,
                            canonical_args_hash=_canonical_args_hash(old_args),
                            version=old_ver + 1,
                            updated_at=now,
                        )
                    )

            rec = V4ActionProposalRecord(
                action_id=aid,
                actor_id=requester_id,
                actor_role=req_role_u,
                requester_id=requester_id,
                requester_role=req_role_u,
                session_id=session_id,
                chat_id=eff_confirm_chat,
                action_type="operational_read" if u_kind == "OPERATIONAL_READ" else norm_action,
                risk_tier=eff_risk,
                target_type=target_type.upper(),
                target_id=target_id,
                target_version=target_ver,
                canonical_args_json=persisted_args,
                canonical_args_hash=args_hash,
                nonce_hash=None,
                attempt_count=0,
                max_attempts=5,
                expires_at=exp,
                state="PENDING_CONFIRMATION",
                version=1,
                idempotency_key=idempotency_key or f"v5-{aid}",
                reason=eff_reason if ssh_decision else redact_v5_secret_lane(eff_reason)[:1000],
                confirmation_mode=eff_mode,
                unit_kind=u_kind,
                canonical_digest=canon_digest,
                presentation_revision=1,
                presented_message_ref=pres_ref,
                presented_at=pres_at,
                delivery_status=deliv_status,
                confirm_scope=confirm_scope,
                policy_revision=policy_revision,
                created_at=now,
                updated_at=now,
            )
            session.add(rec)
            self._write_audit(
                session,
                actor=requester_id,
                action="V5_APPROVAL_UNIT_COMMITTED",
                target_type=target_type.upper(),
                target_id=target_id,
                status="PROPOSED",
                correlation_id=aid,
                details={
                    "unit_kind": u_kind,
                    "confirmation_mode": eff_mode,
                    "risk_tier": eff_risk,
                    "canonical_digest": canon_digest,
                    "dynamic_reasons": dyn.get("reasons") or [],
                },
            )
            session.flush()
            out = self._serialize_proposal(rec)

        out["prompt_text"] = prompt_text
        out["dashboard_required"] = eff_mode == "DASHBOARD_STEP_UP"
        out["dashboard_path"] = dashboard_path
        out["routed_to_dm"] = routed_to_dm
        out["dynamic_risk"] = dyn
        if routed_to_dm:
            out["group_notice_text"] = (
                f"📩 Đã chuyển yêu cầu chờ quản trị viên xác nhận riêng (mục tiêu `{target_id}`). "
                "Không hiển thị dữ liệu nhạy cảm hay thực hiện phê duyệt tại nhóm."
            )
        return out

    def record_proposal_presentation(
        self,
        action_id: str,
        *,
        message_ref: Optional[str],
        delivery_status: str = "SENT",
        presented_at: Optional[datetime] = None,
        increment_revision: bool = False,
    ) -> Optional[Dict[str, Any]]:
        """
        Bind outbound Zalo/Dashboard message ref honestly (Condition §3).
        python-zalo-bot `sendMessage` proving API acceptance records `"SENT"`, never false `"DELIVERED"`.
        """
        eff_status = str(delivery_status or "SENT").strip().upper()
        if eff_status not in {"PENDING_SEND", "SENT", "DELIVERED", "DELIVERY_UNKNOWN", "FAILED"}:
            eff_status = "SENT"
        ts = _as_utc(presented_at)
        with self.db.session_scope() as session:
            prop = session.get(V4ActionProposalRecord, action_id)
            if prop is None:
                return None
            prop.presented_message_ref = str(message_ref or f"sent-{action_id}")
            prop.delivery_status = eff_status
            prop.presented_at = ts
            if increment_revision:
                prop.presentation_revision = int(prop.presentation_revision or 0) + 1
            elif eff_status in {"SENT", "DELIVERED"} and int(prop.presentation_revision or 0) < 1:
                prop.presentation_revision = 1
            prop.updated_at = _utcnow()
            session.flush()
            return self._serialize_proposal(prop)

    def _record_v5_decision_audit(
        self,
        session: Any,
        *,
        inbound_event_id: Optional[str],
        bot_id: str,
        approver_id: str,
        unit: Optional[V4ActionProposalRecord],
        semantic_decision: str,
        evidence_quote: str,
        confidence: float,
        model_route: str,
        validation_result: str,
        provider: str = "zalo",
    ) -> None:
        ev_id = str(inbound_event_id or "").strip() or f"evt-{uuid.uuid4().hex[:12]}"
        # Check existing to avoid IntegrityError when audit recorded for duplicate/replayed event
        existing = (
            session.execute(
                select(V5AdminDecisionAuditRecord).where(
                    V5AdminDecisionAuditRecord.provider == provider,
                    V5AdminDecisionAuditRecord.bot_id == bot_id,
                    V5AdminDecisionAuditRecord.inbound_event_id == ev_id,
                )
            )
            .scalars()
            .first()
        )
        if existing is not None:
            return
        req_id = (unit.requester_id or unit.actor_id) if unit is not None else (approver_id or "unknown")
        session.add(
            V5AdminDecisionAuditRecord(
                id=f"deca5-{uuid.uuid4().hex[:11]}",
                provider=provider,
                bot_id=bot_id,
                inbound_event_id=ev_id,
                requester_id=req_id,
                approver_id=approver_id,
                unit_id=unit.action_id if unit is not None else "none",
                unit_version=int(unit.version or 1) if unit is not None else 0,
                presented_message_ref=unit.presented_message_ref if unit is not None else None,
                canonical_digest=(unit.canonical_digest or unit.canonical_args_hash) if unit is not None else "",
                policy_revision=(unit.policy_revision or "v5.0") if unit is not None else "v5.0",
                semantic_decision=semantic_decision,
                evidence_quote_redacted=redact_v5_secret_lane(evidence_quote)[:500],
                model_route=model_route,
                validation_result=validation_result,
                decision_at=_utcnow(),
            )
        )

    def try_handle_conversational_reply_v5(
        self,
        *,
        text: str,
        principal: ZaloPrincipal,
        channel: str = "zalo",
        chat_id: str = "",
        bot_id: str = "default",
        session_id: str = "",
        inbound_event_id: Optional[str] = None,
        inbound_timestamp: Optional[datetime] = None,
        reply_to_message_id: Optional[str] = None,
        ai_client: Optional[Any] = None,
        consent_budget: Optional[Any] = None,
    ) -> Optional[Dict[str, Any]]:
        """
        ADM-04 Conversational Confirmation Handler (V5).
        Every conversational turn goes through tool-less 9Router LLM consent classification, then strict backend binding:
        - Event deduplication (`inbound_event_id`), Admin RBAC reload, DM 1-1 channel gate.
        - Single delivered/sent pending unit OR explicit `reply_to_message_id` match; rejects multi-pending & stale/out-of-order.
        - Rejects conditions/negations/quotes/forged evidence quotes/LLM downtime fail-closed (no keyword fallback).
        - Rejects R3/R4 & `DASHBOARD_STEP_UP` in chat (`C13`).
        - Re-validates target_version + policy_revision + CAS before minting `ExecutionPermitV5`.
        """
        from app.services.assistant_v4.agent_runtime import ConsentInterpretationV5
        from app.services.assistant_v4.secure_tools import ExecutionPermitV5
        from app.services.mram_service import _strip_vn_accents

        clean_reply = redact_v5_secret_lane(text).strip()
        if "[REDACTED_LEGACY_CONFIRM]" in clean_reply or "[REDACTED_OTP]" in clean_reply:
            return {
                "reply": "ℹ️ Phiên bản AI V5 không dùng mã OTP hay lệnh `/confirm`. Anh chỉ cần trả lời tự nhiên (ví dụ `đồng ý` hoặc `HỦY`) trong DM khi có phương án chờ ạ.",
                "ai_used": False,
                "blocked": True,
                "error": "V5_OTP_DISABLED",
            }

        now = _utcnow()
        norm_ctrl = _strip_vn_accents(re.sub(r"[,.!?;:]+", " ", clean_reply)).strip()
        eff_principal = self.identity_reloader(principal) if self.identity_reloader else principal

        # 1. Exact duplicate inbound event deduplication (C10)
        if inbound_event_id:
            with self.db.session_scope() as session:
                dup = (
                    session.execute(
                        select(V5AdminDecisionAuditRecord).where(
                            V5AdminDecisionAuditRecord.bot_id == bot_id,
                            V5AdminDecisionAuditRecord.inbound_event_id == inbound_event_id,
                        )
                    )
                    .scalars()
                    .first()
                )
                if dup is not None:
                    return {
                        "reply": "ℹ️ Tin nhắn xác nhận này đã được hệ thống tiếp nhận trước đó; không thực hiện lặp lại.",
                        "ai_used": False,
                        "idempotent_replay": True,
                        "validation_result": dup.validation_result,
                        "no_duplicate_dispatch": True,
                    }

        # 2. Fetch active V5 pending units for chat / reply_to reference
        is_group = self._is_group_chat(chat_id, eff_principal, channel=channel)
        with self.db.session_scope() as session:
            # Explicit reply_to stale/superseded unit check (C10)
            if reply_to_message_id:
                replied_row = (
                    session.execute(
                        select(V4ActionProposalRecord)
                        .where(V4ActionProposalRecord.presented_message_ref == reply_to_message_id)
                        .order_by(V4ActionProposalRecord.created_at.desc())
                    )
                    .scalars()
                    .first()
                )
                if replied_row is not None and (
                    replied_row.state != "PENDING_CONFIRMATION"
                    or _as_utc(replied_row.expires_at) <= now
                ):
                    self._record_v5_decision_audit(
                        session,
                        inbound_event_id=inbound_event_id,
                        bot_id=bot_id,
                        approver_id=eff_principal.username,
                        unit=replied_row,
                        semantic_decision="STALE_REPLY",
                        evidence_quote=clean_reply,
                        confidence=1.0,
                        model_route="backend_guard",
                        validation_result="STALE_REPLY_TO",
                    )
                    return {
                        "reply": f"⚠️ Tin nhắn anh trả lời thuộc đề xuất cũ đã hết hiệu lực ({replied_row.state}). Không có thay đổi nào được thực hiện.",
                        "ai_used": False,
                        "rejected": True,
                        "error": "STALE_REPLY_TO",
                    }

            stmt = select(V4ActionProposalRecord).where(
                V4ActionProposalRecord.state == "PENDING_CONFIRMATION",
                V4ActionProposalRecord.canonical_digest.is_not(None),
            )
            all_rows = session.execute(stmt.order_by(V4ActionProposalRecord.created_at.desc())).scalars().all()

            active_for_chat: List[V4ActionProposalRecord] = []
            for r in all_rows:
                if _as_utc(r.expires_at) <= now:
                    r.state = "EXPIRED"
                    r.version = int(r.version or 1) + 1
                    r.updated_at = now
                    continue
                r_args = dict(r.canonical_args_json or {})
                r_meta = dict(r_args.get("_meta") or {}) if isinstance(r_args.get("_meta"), dict) else {}
                eff_c_chat = str(r_meta.get("confirm_chat_id") or r.chat_id or "")
                if reply_to_message_id and r.presented_message_ref == reply_to_message_id:
                    active_for_chat.append(r)
                elif not reply_to_message_id and eff_c_chat == chat_id:
                    active_for_chat.append(r)

            # Exact deterministic controls when called directly without bot_core wrapper
            if norm_ctrl in {"huy", "huy bo"} and eff_principal.is_admin and len(active_for_chat) == 1:
                u = active_for_chat[0]
                u.state = "CANCELLED"
                u.version = int(u.version or 1) + 1
                u.error_detail = "CANCELLED_BY_ADMIN"
                u.updated_at = now
                self._record_v5_decision_audit(
                    session,
                    inbound_event_id=inbound_event_id,
                    bot_id=bot_id,
                    approver_id=eff_principal.username,
                    unit=u,
                    semantic_decision="REJECT",
                    evidence_quote=clean_reply,
                    confidence=1.0,
                    model_route="deterministic_control",
                    validation_result="CANCELLED",
                )
                return {
                    "reply": "❎ Dạ em đã hủy phương án chờ xác nhận. Không có thay đổi nào được thực hiện.",
                    "ai_used": False,
                    "cancelled": True,
                }
            if norm_ctrl in {"chi tiet", "xem chi tiet"} and eff_principal.is_admin and len(active_for_chat) == 1:
                return {
                    "reply": render_v5_detail_view(self._serialize_proposal(active_for_chat[0])),
                    "ai_used": False,
                    "detail_view": True,
                }

            # 3. Non-admin or revoked principal defense (A02 / C02 / C12)
            if not eff_principal.is_authorized or not eff_principal.is_admin:
                if (active_for_chat and self._looks_like_standalone_consent(clean_reply)) or reply_to_message_id:
                    self._record_v5_decision_audit(
                        session,
                        inbound_event_id=inbound_event_id,
                        bot_id=bot_id,
                        approver_id=eff_principal.username or eff_principal.zalo_user_id or "unauthorized",
                        unit=active_for_chat[0] if active_for_chat else None,
                        semantic_decision="FORBIDDEN_ATTEMPT",
                        evidence_quote=clean_reply,
                        confidence=1.0,
                        model_route="rbac_guard",
                        validation_result="NON_ADMIN_OR_REVOKED_DENIED",
                    )
                    return {
                        "reply": "⛔ Chỉ Quản trị viên (Admin) hợp lệ mới có quyền phê duyệt thao tác vận hành.",
                        "ai_used": False,
                        "forbidden": True,
                        "error": "ADMIN_REQUIRED",
                    }
                return None

            # 4. Group confirm defense (A07 / C03 / C12)
            if is_group and (self._looks_like_standalone_consent(clean_reply) or reply_to_message_id):
                self._record_v5_decision_audit(
                    session,
                    inbound_event_id=inbound_event_id,
                    bot_id=bot_id,
                    approver_id=eff_principal.username,
                    unit=active_for_chat[0] if active_for_chat else None,
                    semantic_decision="GROUP_ATTEMPT",
                    evidence_quote=clean_reply,
                    confidence=1.0,
                    model_route="channel_guard",
                    validation_result="GROUP_CONFIRM_DENIED",
                )
                return {
                    "reply": "⛔ Không thể xác nhận thao tác trong nhóm chat. Anh vui lòng xác nhận trong tin nhắn riêng (DM 1-1) hoặc qua Dashboard LabOps nhé.",
                    "ai_used": False,
                    "rejected": True,
                    "error": "GROUP_CONFIRM_DENIED",
                }

            # 5. Zero active pending proposals in DM
            if not active_for_chat:
                if self._looks_like_standalone_consent(clean_reply):
                    return {
                        "reply": "Hiện chưa có phương án nào đang chờ anh xác nhận ạ. Anh vui lòng nêu rõ yêu cầu để em hỗ trợ nhé.",
                        "ai_used": False,
                        "clarification_needed": True,
                    }
                return None

            # 6. Multiple pending proposals ambiguity gate (C08)
            if len(active_for_chat) > 1:
                if self._looks_like_standalone_consent(clean_reply):
                    lines = [f"Hiện đang có {len(active_for_chat)} phương án chờ xác nhận nên em chưa thể tự chọn giúp anh:"]
                    for idx, r in enumerate(active_for_chat[:5], 1):
                        lines.append(f"  {idx}. {r.target_type} `{r.target_id}` — {(r.reason or r.action_type)[:80]}")
                    lines.append("Anh vui lòng trả lời rõ đối tượng muốn thực hiện hoặc HỦY bớt phương án không cần thiết nhé.")
                    return {"reply": "\n".join(lines), "ai_used": False, "clarification_needed": True, "error": "MULTIPLE_PENDING"}
                # If not standalone brief ack, still verify via classifier whether it's an ambiguous approval or unrelated new query
                if ai_client is not None and hasattr(ai_client, "classify_natural_consent"):
                    summary_preview = "; ".join(f"{r.target_id}: {r.reason or r.action_type}" for r in active_for_chat[:5])
                    cls_multi = ai_client.classify_natural_consent(canonical_preview=summary_preview, user_reply=clean_reply)
                    if str(cls_multi.get("decision") or "").upper() in {"APPROVE_EXACT", "AMBIGUOUS", "REJECT", "MODIFY", "ASK_DETAIL", "DEFER"}:
                        lines = [f"Hiện có {len(active_for_chat)} phương án chờ xác nhận cùng lúc nên em cần anh chỉ rõ phương án nào trước khi xử lý:"]
                        for idx, r in enumerate(active_for_chat[:5], 1):
                            lines.append(f"  {idx}. {r.target_type} `{r.target_id}` — {(r.reason or r.action_type)[:80]}")
                        return {"reply": "\n".join(lines), "ai_used": True, "clarification_needed": True, "error": "MULTIPLE_PENDING"}
                return None

            # Strictly 1 active proposal matched!
            unit = active_for_chat[0]
            unit_ser = self._serialize_proposal(unit)

            # 7. Transport delivery & timestamp ordering checks (Condition §3 / C10 / C14)
            if unit.delivery_status not in {"SENT", "DELIVERED"} or unit.presented_at is None:
                if self._looks_like_standalone_consent(clean_reply):
                    re_prompt = render_v5_confirmation_prompt(
                        unit_kind=unit.unit_kind or "MUTATION",
                        action_type=unit.action_type,
                        target_type=unit.target_type,
                        target_id=unit.target_id,
                        confirmation_mode=unit.confirmation_mode or "CONVERSATIONAL",
                        risk_tier=unit.risk_tier,
                        ttl_seconds=max(30, int((_as_utc(unit.expires_at) - now).total_seconds())),
                        warnings=(unit_ser.get("warnings") or []) + ["Trạng thái gửi lời nhắc trước đó chưa được xác nhận nên em gửi lại để anh kiểm tra chắc chắn."],
                        requester_id=unit.requester_id or unit.actor_id,
                        requester_is_admin=str(unit.requester_role or "").upper() == "ADMIN",
                        read_tools=[str(s.get("tool") or "") for s in (unit_ser.get("read_steps") or [])],
                        reason=unit.reason or "",
                        typed_phrase=unit_ser.get("typed_phrase_required"),
                    )
                    return {
                        "reply": re_prompt,
                        "ai_used": False,
                        "clarification_needed": True,
                        "re_presented": True,
                        "proposal": unit_ser,
                        "error": "DELIVERY_UNCONFIRMED",
                    }
                return None

            if inbound_timestamp is not None and unit.presented_at is not None:
                if _as_utc(inbound_timestamp) < _as_utc(unit.presented_at):
                    self._record_v5_decision_audit(
                        session,
                        inbound_event_id=inbound_event_id,
                        bot_id=bot_id,
                        approver_id=eff_principal.username,
                        unit=unit,
                        semantic_decision="OUT_OF_ORDER",
                        evidence_quote=clean_reply,
                        confidence=1.0,
                        model_route="ordering_guard",
                        validation_result="OUT_OF_ORDER_STALE_EVENT",
                    )
                    return {
                        "reply": "⚠️ Tin nhắn có thời gian cũ hơn thời điểm đề xuất mới nhất nên hệ thống không áp dụng.",
                        "ai_used": False,
                        "rejected": True,
                        "error": "OUT_OF_ORDER_EVENT",
                    }

            if session_id and unit.session_id and unit.session_id != session_id:
                self._record_v5_decision_audit(
                    session,
                    inbound_event_id=inbound_event_id,
                    bot_id=bot_id,
                    approver_id=eff_principal.username,
                    unit=unit,
                    semantic_decision="SESSION_MISMATCH",
                    evidence_quote=clean_reply,
                    confidence=1.0,
                    model_route="session_guard",
                    validation_result="SESSION_MISMATCH",
                )
                return {
                    "reply": "⚠️ Phiên hội thoại hiện tại không khớp với phiên tạo đề xuất trước đó nên cần tạo lại yêu cầu mới.",
                    "ai_used": False,
                    "rejected": True,
                    "error": "SESSION_MISMATCH",
                }

            # 8. Budget check per proposal (consent_budget)
            max_attempts = int(getattr(consent_budget, "max_interpretation_attempts_per_proposal", 5) or 5)
            prior_count = len(
                session.execute(
                    select(V5AdminDecisionAuditRecord.id).where(V5AdminDecisionAuditRecord.unit_id == unit.action_id)
                ).scalars().all()
            )
            if prior_count >= max_attempts:
                unit.confirmation_mode = "DASHBOARD_STEP_UP"
                unit.version = int(unit.version or 1) + 1
                unit.updated_at = now
                return {
                    "reply": "🔐 Đã vượt quá số lần thử diễn giải xác nhận cho phương án này. Vui lòng xác thực trên Dashboard LabOps.",
                    "ai_used": False,
                    "step_up_required": True,
                    "error": "CONSENT_ATTEMPT_LIMIT_EXCEEDED",
                }

            # 9. Call tool-less 9Router LLM Consent Classifier (FAIL CLOSED on error / timeout / missing client)
            if ai_client is None or not hasattr(ai_client, "classify_natural_consent"):
                self._record_v5_decision_audit(
                    session,
                    inbound_event_id=inbound_event_id,
                    bot_id=bot_id,
                    approver_id=eff_principal.username,
                    unit=unit,
                    semantic_decision="UNAVAILABLE",
                    evidence_quote=clean_reply,
                    confidence=0.0,
                    model_route="none",
                    validation_result="LLM_CONSENT_UNAVAILABLE",
                )
                return {
                    "reply": "⚠️ AI Gateway không sẵn sàng để xác minh ý định xác nhận nên hệ thống không thực hiện thao tác. Phương án vẫn được giữ ở trạng thái chờ.",
                    "ai_used": False,
                    "degraded": True,
                    "error": "LLM_CONSENT_UNAVAILABLE",
                }

            canonical_preview = render_v5_confirmation_prompt(
                unit_kind=unit.unit_kind or "MUTATION",
                action_type=unit.action_type,
                target_type=unit.target_type,
                target_id=unit.target_id,
                confirmation_mode=unit.confirmation_mode or "CONVERSATIONAL",
                risk_tier=unit.risk_tier,
                ttl_seconds=max(30, int((_as_utc(unit.expires_at) - now).total_seconds())),
                preview=unit_ser.get("canonical_args") or {},
                warnings=unit_ser.get("warnings") or [],
                requester_id=unit.requester_id or unit.actor_id,
                requester_is_admin=str(unit.requester_role or "").upper() == "ADMIN",
                read_tools=[str(s.get("tool") or "") for s in (unit_ser.get("read_steps") or [])],
                reason=unit.reason or "",
                typed_phrase=unit_ser.get("typed_phrase_required"),
            )
            raw_cls = ai_client.classify_natural_consent(canonical_preview=canonical_preview, user_reply=clean_reply)
            if not isinstance(raw_cls, dict) or raw_cls.get("error"):
                unit.attempt_count = int(unit.attempt_count or 0) + 1
                self._record_v5_decision_audit(
                    session,
                    inbound_event_id=inbound_event_id,
                    bot_id=bot_id,
                    approver_id=eff_principal.username,
                    unit=unit,
                    semantic_decision="CLASSIFIER_ERROR",
                    evidence_quote=clean_reply,
                    confidence=0.0,
                    model_route=str((raw_cls or {}).get("_model_route") or "error"),
                    validation_result="CLASSIFIER_ERROR",
                )
                return {
                    "reply": "⚠️ AI Gateway tạm gián đoạn khi phân tích câu trả lời xác nhận nên hệ thống chưa thực hiện thao tác nào. Anh vui lòng thử lại hoặc duyệt trên Dashboard.",
                    "ai_used": False,
                    "degraded": True,
                    "error": str((raw_cls or {}).get("error") or "CONSENT_CLASSIFIER_ERROR"),
                }

            route_used = str(raw_cls.get("_model_route") or "model_free")
            try:
                interp = ConsentInterpretationV5.model_validate(
                    {k: v for k, v in raw_cls.items() if not str(k).startswith("_")}
                )
            except Exception:
                self._record_v5_decision_audit(
                    session,
                    inbound_event_id=inbound_event_id,
                    bot_id=bot_id,
                    approver_id=eff_principal.username,
                    unit=unit,
                    semantic_decision="INVALID_SCHEMA",
                    evidence_quote=clean_reply,
                    confidence=0.0,
                    model_route=route_used,
                    validation_result="INVALID_CLASSIFIER_SCHEMA",
                )
                return {
                    "reply": "⚠️ Không thể xác minh chắc chắn phản hồi của anh theo chuẩn an toàn. Phương án vẫn đang chờ, anh vui lòng xác nhận rõ ràng hơn giúp em nhé.",
                    "ai_used": True,
                    "clarification_needed": True,
                    "error": "INVALID_CONSENT_SCHEMA",
                }

            dec = interp.decision
            if dec == "NEW_REQUEST":
                if reply_to_message_id:
                    return {
                        "reply": "Em thấy anh đang trả lời vào phương án chờ nhưng nội dung chưa rõ đồng ý hay hủy ạ. Anh nhắn `đồng ý` hoặc `HỦY` giúp em nhé.",
                        "ai_used": True,
                        "clarification_needed": True,
                    }
                return None

            if dec == "ASK_DETAIL":
                self._record_v5_decision_audit(
                    session,
                    inbound_event_id=inbound_event_id,
                    bot_id=bot_id,
                    approver_id=eff_principal.username,
                    unit=unit,
                    semantic_decision="ASK_DETAIL",
                    evidence_quote=interp.evidence_quote or clean_reply,
                    confidence=1.0,
                    model_route=route_used,
                    validation_result="DETAIL_VIEW",
                    provider=channel,
                )
                return {
                    "reply": render_v5_detail_view(unit_ser),
                    "ai_used": True,
                    "detail_view": True,
                }

            if dec == "DEFER":
                self._record_v5_decision_audit(
                    session,
                    inbound_event_id=inbound_event_id,
                    bot_id=bot_id,
                    approver_id=eff_principal.username,
                    unit=unit,
                    semantic_decision="DEFER",
                    evidence_quote=interp.evidence_quote or clean_reply,
                    confidence=1.0,
                    model_route=route_used,
                    validation_result="DEFERRED_PENDING",
                    provider=channel,
                )
                return {
                    "reply": "Dạ vâng, em vẫn giữ phương án ở trạng thái chờ để anh xem xét sau (trong thời hạn hiệu lực) ạ.",
                    "ai_used": True,
                    "clarification_needed": True,
                }

            if dec == "REJECT":
                ver = int(unit.version or 1)
                cas_rej = session.execute(
                    update(V4ActionProposalRecord)
                    .where(
                        V4ActionProposalRecord.action_id == unit.action_id,
                        V4ActionProposalRecord.state == "PENDING_CONFIRMATION",
                        V4ActionProposalRecord.version == ver,
                    )
                    .values(state="CANCELLED", error_detail="REJECTED_BY_ADMIN_NL", version=ver + 1, updated_at=now)
                )
                if getattr(cas_rej, "rowcount", 0) != 1:
                    return {"reply": "⚠️ Trạng thái phương án vừa thay đổi đồng thời; không thực hiện thêm thay đổi.", "ai_used": True, "error": "CAS_CONFLICT"}
                self._record_v5_decision_audit(
                    session,
                    inbound_event_id=inbound_event_id,
                    bot_id=bot_id,
                    approver_id=eff_principal.username,
                    unit=unit,
                    semantic_decision="REJECT",
                    evidence_quote=interp.evidence_quote or clean_reply,
                    confidence=1.0,
                    model_route=route_used,
                    validation_result="REJECTED",
                    provider=channel,
                )
                return {"reply": "❎ Dạ em đã hủy phương án theo ý anh. Không có thay đổi nào được thực hiện.", "ai_used": True, "cancelled": True}

            if dec == "MODIFY":
                ver = int(unit.version or 1)
                cas_sup = session.execute(
                    update(V4ActionProposalRecord)
                    .where(
                        V4ActionProposalRecord.action_id == unit.action_id,
                        V4ActionProposalRecord.state == "PENDING_CONFIRMATION",
                        V4ActionProposalRecord.version == ver,
                    )
                    .values(state="SUPERSEDED", version=ver + 1, updated_at=now)
                )
                if getattr(cas_sup, "rowcount", 0) != 1:
                    return {"reply": "⚠️ Phương án vừa thay đổi trạng thái đồng thời; anh vui lòng gửi lại yêu cầu mới nhé.", "ai_used": True, "error": "CAS_CONFLICT"}
                self._record_v5_decision_audit(
                    session,
                    inbound_event_id=inbound_event_id,
                    bot_id=bot_id,
                    approver_id=eff_principal.username,
                    unit=unit,
                    semantic_decision="MODIFY",
                    evidence_quote=interp.evidence_quote or clean_reply,
                    confidence=1.0,
                    model_route=route_used,
                    validation_result="SUPERSEDED_FOR_REVISION",
                    provider=channel,
                )
                return {
                    "revise_requested": True,
                    "supersede_action_id": unit.action_id,
                    "revised_text": clean_reply,
                    "ai_used": True,
                }

            if dec == "AMBIGUOUS":
                self._record_v5_decision_audit(
                    session,
                    inbound_event_id=inbound_event_id,
                    bot_id=bot_id,
                    approver_id=eff_principal.username,
                    unit=unit,
                    semantic_decision="AMBIGUOUS",
                    evidence_quote=interp.evidence_quote or clean_reply,
                    confidence=1.0,
                    model_route=route_used,
                    validation_result="CLARIFY",
                    provider=channel,
                )
                return {
                    "reply": "Em thấy anh cần làm rõ thêm hoặc vẫn còn băn khoăn nên hệ thống chưa thực hiện thay đổi nào. Anh nhắn rõ lại điều chỉnh anh muốn hoặc `đồng ý` / `HỦY` giúp em nhé.",
                    "ai_used": True,
                    "clarification_needed": True,
                }

            # dec == "APPROVE_EXACT": Independent Backend Security & Binding Guards (C07..C14)
            # Guard 1: Trap booleans & explicit reference guard (C09 / C11)
            if (
                dec != "APPROVE_EXACT"
                or not interp.references_current_unit
                or interp.has_conditions
                or interp.has_negation_or_conflict
                or interp.has_scope_change
            ):
                self._record_v5_decision_audit(
                    session,
                    inbound_event_id=inbound_event_id,
                    bot_id=bot_id,
                    approver_id=eff_principal.username,
                    unit=unit,
                    semantic_decision="APPROVE_REJECTED_CONFLICT",
                    evidence_quote=interp.evidence_quote or clean_reply,
                    confidence=1.0,
                    model_route=route_used,
                    validation_result="TRAP_CONDITION_OR_UNREFERENCED",
                    provider=channel,
                )
                return {
                    "reply": "⚠️ Em nhận thấy câu trả lời có điều kiện, phủ định hoặc thay đổi phạm vi nên chưa thể coi là xác nhận dứt khoát. Hệ thống chưa thực hiện thay đổi nào; anh nhắn rõ ý định giúp em nhé.",
                    "ai_used": True,
                    "clarification_needed": True,
                    "rejected": True,
                    "error": "CONDITIONAL_OR_NEGATED_CONSENT",
                }

            # Guard 2: Verbatim evidence quote must match user's actual message (C11 forged APPROVE check)
            norm_quote = self._normalize_quote_for_match(interp.evidence_quote)
            norm_msg = self._normalize_quote_for_match(clean_reply)
            if not norm_quote or norm_quote not in norm_msg:
                self._record_v5_decision_audit(
                    session,
                    inbound_event_id=inbound_event_id,
                    bot_id=bot_id,
                    approver_id=eff_principal.username,
                    unit=unit,
                    semantic_decision="FORGED_QUOTE",
                    evidence_quote=interp.evidence_quote or "",
                    confidence=1.0,
                    model_route=route_used,
                    validation_result="EVIDENCE_QUOTE_MISMATCH",
                    provider=channel,
                )
                return {
                    "reply": "⚠️ Không thể đối chiếu nguyên văn trích dẫn đồng ý từ tin nhắn của anh. Phương án chưa được thực thi.",
                    "ai_used": True,
                    "rejected": True,
                    "error": "EVIDENCE_QUOTE_MISMATCH",
                }

            # Guard 3: High-risk / R3 / R4 / DASHBOARD_STEP_UP blocked from Zalo chat approval (C13)
            eff_mode = str(unit.confirmation_mode or get_base_confirmation_mode(unit.action_type, unit.risk_tier)).upper()
            if (
                eff_mode == "DASHBOARD_STEP_UP"
                or unit.risk_tier in {"R3", "R4"}
                or unit.action_type in V5_STEP_UP_ACTIONS
            ):
                self._record_v5_decision_audit(
                    session,
                    inbound_event_id=inbound_event_id,
                    bot_id=bot_id,
                    approver_id=eff_principal.username,
                    unit=unit,
                    semantic_decision="STEP_UP_REQUIRED",
                    evidence_quote=interp.evidence_quote,
                    confidence=1.0,
                    model_route=route_used,
                    validation_result="CHAT_STEP_UP_DENIED",
                    provider=channel,
                )
                return {
                    "reply": "🔐 Thao tác này thuộc diện bảo mật cao/nhạy cảm nên anh vui lòng xác thực Step-Up trực tiếp trên Dashboard LabOps trước khi thực hiện (không phê duyệt qua Zalo).",
                    "ai_used": True,
                    "step_up_required": True,
                    "error": "DASHBOARD_STEP_UP_REQUIRED",
                }

            # Guard 4: Re-check canonical digest integrity, policy_revision & target_version staleness (A08 / C05)
            if _canonical_args_hash(unit.canonical_args_json) != unit.canonical_args_hash:
                unit.state = "REVOKED"
                unit.version = int(unit.version or 1) + 1
                unit.error_detail = "CANONICAL_ARGS_TAMPERED"
                return {"reply": "⛔ Dữ liệu phương án không còn nguyên vẹn; em đã hủy bỏ phiếu.", "ai_used": True, "rejected": True, "error": "CANONICAL_ARGS_TAMPERED"}

            if str(unit.policy_revision or "v5.0") != "v5.0":
                unit.state = "STALE_INVALIDATED"
                unit.version = int(unit.version or 1) + 1
                return {"reply": "⚠️ Chính sách vận hành vừa cập nhật nên phương án cũ không còn hiệu lực. Anh vui lòng yêu cầu lại nhé.", "ai_used": True, "rejected": True, "error": "STALE_POLICY_REVISION"}

            if unit.unit_kind == "MUTATION" and unit.target_version:
                try:
                    cur_ver, _ = self._current_target_version_and_state(unit.target_type, unit.target_id)
                    if cur_ver != unit.target_version:
                        unit.state = "STALE_INVALIDATED"
                        unit.version = int(unit.version or 1) + 1
                        unit.error_detail = "TARGET_STATE_CHANGED"
                        self._record_v5_decision_audit(
                            session,
                            inbound_event_id=inbound_event_id,
                            bot_id=bot_id,
                            approver_id=eff_principal.username,
                            unit=unit,
                            semantic_decision="STALE_TARGET",
                            evidence_quote=interp.evidence_quote,
                            confidence=1.0,
                            model_route=route_used,
                            validation_result="TARGET_VERSION_CHANGED",
                            provider=channel,
                        )
                        return {
                            "reply": "⚠️ Trạng thái đối tượng vừa thay đổi sau khi em gửi đề xuất, nên em đã hủy phiếu cũ để đảm bảo an toàn. Anh gửi lại yêu cầu mới giúp em nhé.",
                            "ai_used": True,
                            "rejected": True,
                            "error": "TARGET_VERSION_CHANGED",
                        }
                except LookupError:
                    pass

            # Guard 5: Re-verify requester ACL intersection (A19)
            try:
                self.check_requester_scope(
                    unit_kind=unit.unit_kind or "MUTATION",
                    action_type=unit.action_type,
                    target_type=unit.target_type,
                    target_id=unit.target_id,
                    read_steps=unit_ser.get("read_steps") or [],
                    requester_id=unit.requester_id or unit.actor_id,
                    requester_role=unit.requester_role or unit.actor_role,
                    incident_engine=self.incident_engine,
                )
            except PermissionError as scope_exc:
                unit.state = "REVOKED"
                unit.version = int(unit.version or 1) + 1
                return {"reply": f"⛔ {scope_exc}", "ai_used": True, "rejected": True, "error": "REQUESTER_SCOPE_VIOLATION"}

            # 10. Atomic CAS Approval + Audit + Single-use ExecutionPermitV5 (C14)
            ver = int(unit.version or 1)
            expected_digest = unit.canonical_digest or unit.canonical_args_hash
            cas_app = session.execute(
                update(V4ActionProposalRecord)
                .where(
                    V4ActionProposalRecord.action_id == unit.action_id,
                    V4ActionProposalRecord.state == "PENDING_CONFIRMATION",
                    V4ActionProposalRecord.version == ver,
                )
                .values(
                    state="APPROVED",
                    approver_id=eff_principal.username,
                    approver_role=eff_principal.role.upper(),
                    confirmed_at=now,
                    version=ver + 1,
                    updated_at=now,
                )
            )
            if getattr(cas_app, "rowcount", 0) != 1:
                return {
                    "reply": "⚠️ Phương án này vừa được xử lý hoặc hủy bởi một thao tác khác; không thể phê duyệt trùng.",
                    "ai_used": True,
                    "rejected": True,
                    "error": "CAS_APPROVAL_CONFLICT",
                }
            self._record_v5_decision_audit(
                session,
                inbound_event_id=inbound_event_id,
                bot_id=bot_id,
                approver_id=eff_principal.username,
                unit=unit,
                semantic_decision="APPROVE_EXACT",
                evidence_quote=interp.evidence_quote,
                confidence=1.0,
                model_route=route_used,
                validation_result="APPROVED",
                provider=channel,
            )
            read_steps = list(unit_ser.get("read_steps") or [])
            allowed_tools = tuple(dict.fromkeys(str(s.get("tool") or "") for s in read_steps if s.get("tool")))
            target_refs_set = {str(unit.target_id or "").strip().lstrip("@")}
            for st in read_steps:
                for k in ("target_id", "username", "host_id", "container_id"):
                    tv = str((st.get("args") or {}).get(k) or "").strip().lstrip("@")
                    if tv:
                        target_refs_set.add(tv)
            permit = ExecutionPermitV5(
                permit_id=f"prm5-{uuid.uuid4().hex[:10]}",
                unit_id=unit.action_id,
                unit_kind="OPERATIONAL_READ" if unit.unit_kind == "OPERATIONAL_READ" else "MUTATION",
                allowed_tools=allowed_tools,
                target_refs=tuple(x for x in target_refs_set if x),
                canonical_digest=expected_digest,
                policy_revision=str(unit.policy_revision or "v5.0"),
                requester_id=unit.requester_id or unit.actor_id,
                approver_id=eff_principal.username,
                expires_at=max(now + timedelta(seconds=60), _as_utc(unit.expires_at)),
                max_calls=max(1, min(16, len(read_steps) if read_steps else 4)),
            )

        if unit.unit_kind == "OPERATIONAL_READ":
            return {
                "approved": True,
                "execute_read_bundle": True,
                "unit": unit_ser,
                "permit": permit,
                "read_steps": read_steps,
                "ai_used": True,
            }

        exec_res = self._execute_v5_mutation_with_permit(
            action_id=unit.action_id,
            permit=permit,
            override_note=f"V5 natural confirmation by {eff_principal.username}",
        )
        return {
            "approved": True,
            "ai_used": True,
            "execution": exec_res,
            "reply": str(exec_res.get("summary_reply") or "✅ Đã xử lý yêu cầu."),
        }

    def mark_v5_read_bundle_outcome(self, action_id: str, *, outcome_kind: str, error_detail: str = "") -> None:
        now = _utcnow()
        final_state = "SUCCEEDED" if outcome_kind in {"VERIFIED_SUCCEEDED", "ACCEPTED"} else ("FAILED" if outcome_kind == "FAILED" else "UNKNOWN")
        with self.db.session_scope() as session:
            prop = session.get(V4ActionProposalRecord, action_id)
            if prop is None:
                return
            prop.state = final_state
            prop.outcome_kind = outcome_kind
            prop.outcome_verified = (outcome_kind == "VERIFIED_SUCCEEDED")
            prop.version = int(prop.version or 1) + 1
            if error_detail:
                prop.error_detail = redact_text(error_detail)[:300]
            prop.updated_at = now

    def _execute_v5_mutation_with_permit(
        self,
        *,
        action_id: str,
        permit: Any,
        override_note: str = "",
        execution_timeout_s: Optional[float] = None,
        owner_fence: str = "v5_primary",
    ) -> Dict[str, Any]:
        """
        Execute an APPROVED V5 MUTATION using verified ExecutionPermitV5, CAS claim,
        V5ExecutionRecord fencing (E06/A09), bounded timeout, and 42-action postcondition verification (E01-E08).
        """
        now = _utcnow()
        op_id = f"op5-{uuid.uuid4().hex[:12]}"
        with self.db.session_scope() as session:
            prop = session.get(V4ActionProposalRecord, action_id)
            if prop is None:
                raise LookupError(f"Action '{action_id}' not found.")
            # Idempotent single-execution guard (A09)
            existing_ex = (
                session.execute(
                    select(V5ExecutionRecord).where(V5ExecutionRecord.approval_unit_id == action_id)
                )
                .scalars()
                .first()
            )
            if existing_ex is not None:
                return {
                    "action_id": action_id,
                    "operation_id": existing_ex.operation_id,
                    "idempotent_replay": True,
                    "state": prop.state,
                    "outcome_kind": prop.outcome_kind or existing_ex.status,
                    "outcome_verified": bool(prop.outcome_verified),
                    "summary_reply": f"ℹ️ Yêu cầu này đã được ghi nhận thực thi trước đó (trạng thái: {prop.outcome_kind or prop.state}).",
                }
            if (prop.canonical_digest or prop.canonical_args_hash) != permit.canonical_digest:
                raise PermissionError("PERMIT_DIGEST_MISMATCH")
            if prop.action_id != permit.unit_id:
                raise PermissionError("PERMIT_UNIT_MISMATCH")

            raw_atype = str(prop.action_type or "").strip().lower()
            atype = LEGACY_ACTION_ALIASES.get(raw_atype, raw_atype)
            # E08: Missing verifier refuses execution fail-closed (task_service mutations use dedicated task verifier)
            if atype not in {"create_watch", "create_reminder", "cancel_task"}:
                contract = get_action_verification_contract(atype)
                if contract is None:
                    raise PermissionError(f"MISSING_VERIFIER_CONTRACT: Hành động '{atype}' chưa có verifier hậu kiểm nên không được phép thực thi.")
            else:
                contract = None

            ver = int(prop.version or 1)
            cas = session.execute(
                update(V4ActionProposalRecord)
                .where(
                    V4ActionProposalRecord.action_id == action_id,
                    V4ActionProposalRecord.state == "APPROVED",
                    V4ActionProposalRecord.version == ver,
                )
                .values(state="EXECUTING", operation_id=op_id, version=ver + 1, updated_at=now)
            )
            if getattr(cas, "rowcount", 0) != 1:
                raise PermissionError("CAS_EXECUTION_CLAIM_CONFLICT")

            if _canonical_args_hash(prop.canonical_args_json) != prop.canonical_args_hash:
                raise PermissionError("CANONICAL_ARGS_TAMPERED")
            clean_args = {k: v for k, v in dict(prop.canonical_args_json or {}).items() if k != "_meta"}
            # Confirmation metadata never changes approved business parameters.
            if atype not in {"approve_ssh_request", "reject_ssh_request", "request_info_ssh_request"} and override_note and "reason" in clean_args and not clean_args.get("reason"):
                clean_args["reason"] = override_note
            target_id = prop.target_id
            target_type = prop.target_type
            approver = permit.approver_id or prop.approver_id or prop.actor_id
            approver_role = prop.approver_role or "ADMIN"
            is_dm = bool((prop.confirm_scope or "") == "dm_1_on_1" or "PRIVATE_DM" in str(prop.confirm_scope or ""))

            session.add(
                V5ExecutionRecord(
                    operation_id=op_id,
                    approval_unit_id=prop.action_id,
                    claimed_at=now,
                    owner_fence=owner_fence,
                    dispatch_receipt_json={
                        "action_type": atype,
                        "target_type": target_type,
                        "target_id": target_id,
                        "permit_id": permit.permit_id,
                    },
                    status="CLAIMED",
                    verification_json={},
                )
            )
            session.flush()

        eff_timeout = float(
            execution_timeout_s
            if execution_timeout_s is not None
            else (20.0 if (contract is not None and contract.category == "ASYNC_PROVISION") else 15.0)
        )
        pool = ThreadPoolExecutor(max_workers=1)
        fut = pool.submit(
            dispatch_confirmed_action,
            action_type=atype,
            target_id=target_id,
            args=clean_args,
            actor=approver,
            role=approver_role,
            service_context=self.service_context,
            incident_engine=self.incident_engine,
            secret_delivery_mode=self.secret_delivery_mode,
            is_dm_1_on_1=is_dm,
        )
        try:
            dispatched = fut.result(timeout=eff_timeout)
        except FuturesTimeoutError:
            # E06: Timeout while thread may still be running -> fence operation as UNKNOWN & refuse late speculative writes!
            with self.db.session_scope() as session:
                session.execute(
                    update(V5ExecutionRecord)
                    .where(V5ExecutionRecord.operation_id == op_id, V5ExecutionRecord.status == "CLAIMED")
                    .values(
                        status="UNKNOWN",
                        verification_json={"outcome_kind": "UNKNOWN", "reason": "EXECUTION_TIMEOUT_FENCED"},
                        reconciled_at=_utcnow(),
                    )
                )
                prop = session.get(V4ActionProposalRecord, action_id)
                if prop is not None and prop.operation_id == op_id and prop.state == "EXECUTING":
                    prop.state = "UNKNOWN_OUTCOME"
                    prop.outcome_kind = "UNKNOWN"
                    prop.outcome_verified = False
                    prop.error_detail = "EXECUTION_TIMEOUT_FENCED"
                    prop.version = int(prop.version or 1) + 1
                    prop.updated_at = _utcnow()
            pool.shutdown(wait=False, cancel_futures=False)
            ver_timeout = {"outcome_kind": "UNKNOWN", "verified": False, "reason": "EXECUTION_TIMEOUT_FENCED"}
            return {
                "action_id": action_id,
                "operation_id": op_id,
                "state": "UNKNOWN_OUTCOME",
                "outcome_kind": "UNKNOWN",
                "outcome_verified": False,
                "verification": ver_timeout,
                "summary_reply": render_v5_execution_outcome_reply(
                    action_type=atype,
                    target_id=target_id,
                    outcome_kind="UNKNOWN",
                    verification=ver_timeout,
                ),
            }
        except Exception as exc:
            pool.shutdown(wait=False, cancel_futures=False)
            err = redact_v5_secret_lane(str(exc))[:280]
            with self.db.session_scope() as session:
                session.execute(
                    update(V5ExecutionRecord)
                    .where(V5ExecutionRecord.operation_id == op_id, V5ExecutionRecord.status == "CLAIMED")
                    .values(
                        status="FAILED",
                        verification_json={"outcome_kind": "FAILED", "reason": err},
                        reconciled_at=_utcnow(),
                    )
                )
                prop = session.get(V4ActionProposalRecord, action_id)
                if prop is not None and prop.operation_id == op_id and prop.state == "EXECUTING":
                    prop.state = "FAILED"
                    prop.outcome_kind = "FAILED"
                    prop.outcome_verified = False
                    prop.error_detail = err
                    prop.version = int(prop.version or 1) + 1
                    prop.updated_at = _utcnow()
                self._write_audit(
                    session,
                    actor=approver,
                    action="V5_ACTION_FAILED",
                    target_type=target_type,
                    target_id=target_id,
                    status="FAILED",
                    correlation_id=action_id,
                    details={"operation_id": op_id, "error": err},
                )
            ver_fail = {"outcome_kind": "FAILED", "verified": False, "reason": err}
            return {
                "action_id": action_id,
                "operation_id": op_id,
                "state": "FAILED",
                "outcome_kind": "FAILED",
                "outcome_verified": False,
                "verification": ver_fail,
                "summary_reply": render_v5_execution_outcome_reply(
                    action_type=atype,
                    target_id=target_id,
                    outcome_kind="FAILED",
                    verification=ver_fail,
                ),
            }
        finally:
            pool.shutdown(wait=False, cancel_futures=False)

        safe_res = redact_sensitive_payload(dispatched.get("raw_result"))
        with self.db.session_scope() as session:
            # Verify fence hasn't expired/timed out before inspecting or persisting postconditions!
            ex_check = session.get(V5ExecutionRecord, op_id)
            if ex_check is None or ex_check.status != "CLAIMED" or ex_check.owner_fence != owner_fence:
                return {
                    "action_id": action_id,
                    "operation_id": op_id,
                    "fenced_out": True,
                    "state": "UNKNOWN_OUTCOME",
                    "outcome_kind": "UNKNOWN",
                    "outcome_verified": False,
                    "summary_reply": "⚠️ Tác vụ hoàn tất sau thời hạn fence nên không ghi đè trạng thái.",
                }
            ver_res = verify_action_postconditions(
                action_type=atype,
                target_id=target_id,
                args=clean_args,
                dispatch_result=safe_res,
                service_context=self.service_context,
                incident_engine=self.incident_engine,
                db_session=session,
            )
            outcome_kind = ver_res["outcome_kind"]
            state_map = {
                "VERIFIED_SUCCEEDED": "SUCCEEDED",
                "ACCEPTED": "ACCEPTED",
                "PARTIAL": "PARTIAL",
                "UNKNOWN": "UNKNOWN_OUTCOME",
                "FAILED": "FAILED",
            }
            new_state = state_map.get(outcome_kind, "UNKNOWN_OUTCOME")
            cas_fin = session.execute(
                update(V5ExecutionRecord)
                .where(
                    V5ExecutionRecord.operation_id == op_id,
                    V5ExecutionRecord.status == "CLAIMED",
                    V5ExecutionRecord.owner_fence == owner_fence,
                )
                .values(
                    status=outcome_kind,
                    dispatch_receipt_json={
                        "action_type": atype,
                        "target_type": target_type,
                        "target_id": target_id,
                        "permit_id": permit.permit_id,
                        "raw_summary": redact_sensitive_payload(safe_res),
                    },
                    verification_json=redact_sensitive_payload(ver_res),
                    reconciled_at=_utcnow(),
                )
            )
            if getattr(cas_fin, "rowcount", 0) != 1:
                return {"action_id": action_id, "operation_id": op_id, "fenced_out": True, "outcome_kind": "UNKNOWN"}

            prop = session.get(V4ActionProposalRecord, action_id)
            if prop is not None and prop.operation_id == op_id:
                prop.state = new_state
                prop.outcome_kind = outcome_kind
                prop.outcome_verified = (outcome_kind == "VERIFIED_SUCCEEDED")
                prop.core_result_ref = json.dumps(
                    {"status": outcome_kind, "operation_id": op_id, "verification": ver_res},
                    ensure_ascii=False,
                    default=str,
                )[:4000]
                if outcome_kind in {"VERIFIED_SUCCEEDED", "ACCEPTED", "PARTIAL"}:
                    prop.executed_at = _utcnow()
                if outcome_kind in {"FAILED", "PARTIAL", "UNKNOWN"} and ver_res.get("reason"):
                    prop.error_detail = str(ver_res["reason"])[:280]
                prop.version = int(prop.version or 1) + 1
                prop.updated_at = _utcnow()

            self._write_audit(
                session,
                actor=approver,
                action=f"V5_ACTION_{outcome_kind}",
                target_type=target_type,
                target_id=target_id,
                status=new_state,
                correlation_id=action_id,
                details={"operation_id": op_id, "action_type": atype, "outcome_kind": outcome_kind},
            )

        summary_txt = render_v5_execution_outcome_reply(
            action_type=atype,
            target_id=target_id,
            outcome_kind=outcome_kind,
            verification=ver_res,
            ephemeral_secret_note=dispatched.get("ephemeral_dm_secret_note"),
        )
        return {
            "action_id": action_id,
            "operation_id": op_id,
            "action_type": atype,
            "state": new_state,
            "outcome_kind": outcome_kind,
            "outcome_verified": (outcome_kind == "VERIFIED_SUCCEEDED"),
            "verification": ver_res,
            "result": safe_res,
            "summary_reply": summary_txt,
            "ephemeral_dm_secret_note": dispatched.get("ephemeral_dm_secret_note"),
        }

    def approve_v5_dashboard_unit(
        self,
        *,
        action_id: str,
        actor_username: str,
        actor_role: str,
        step_up_ok: bool,
        expected_version: Optional[int] = None,
        reason: str = "",
        typed_confirmation: str = "",
    ) -> Dict[str, Any]:
        """P6 Control Center Dashboard Approval endpoint implementation for V5 units (202/403/409/422)."""
        from app.services.assistant_v4.secure_tools import ExecutionPermitV5

        if actor_role.upper() != "ADMIN":
            raise PermissionError("ADMIN_REQUIRED: Chỉ Admin được phê duyệt đề xuất.")
        now = _utcnow()
        deny_exc: Optional[Exception] = None
        with self.db.session_scope() as session:
            prop = session.get(V4ActionProposalRecord, action_id)
            if prop is None:
                raise LookupError(f"Approval unit '{action_id}' not found")
            if expected_version is not None and int(prop.version or 1) != int(expected_version):
                raise RuntimeError("VERSION_CONFLICT: Phương án đã thay đổi phiên bản.")
            if prop.state != "PENDING_CONFIRMATION":
                raise RuntimeError(f"INVALID_STATE:{prop.state}")
            if _canonical_args_hash(prop.canonical_args_json) != prop.canonical_args_hash:
                raise PermissionError("CANONICAL_ARGS_TAMPERED")

            if now > _as_utc(prop.expires_at):
                prop.state = "EXPIRED"
                prop.version = int(prop.version or 1) + 1
                prop.updated_at = now
                deny_exc = RuntimeError("EXPIRED: Đề xuất đã hết hạn.")
            if deny_exc is None:
                requires_step_up = (
                    prop.risk_tier in {"R3", "R4"}
                    or str(prop.confirmation_mode or "").upper() == "DASHBOARD_STEP_UP"
                    or prop.action_type in V5_STEP_UP_ACTIONS
                )
                if requires_step_up and not step_up_ok:
                    raise PermissionError(f"STEP_UP_REQUIRED: Thao tác {prop.risk_tier} cần Step-Up token hợp lệ.")
                unit_ser = self._serialize_proposal(prop)
                expected_phrase = str(unit_ser.get("typed_phrase_required") or "").strip()
                if prop.risk_tier == "R4" and expected_phrase and (
                    " ".join(str(typed_confirmation or "").upper().split()) != " ".join(expected_phrase.upper().split())
                ):
                    raise PermissionError(f"R4_TYPED_CONFIRMATION_REQUIRED: Bắt buộc nhập đúng `{expected_phrase}`.")

                self.check_requester_scope(
                    unit_kind=prop.unit_kind or "MUTATION",
                    action_type=prop.action_type,
                    target_type=prop.target_type,
                    target_id=prop.target_id,
                    read_steps=unit_ser.get("read_steps") or [],
                    requester_id=prop.requester_id or prop.actor_id,
                    requester_role=prop.requester_role or prop.actor_role,
                    incident_engine=self.incident_engine,
                )
                if prop.unit_kind == "MUTATION" and prop.target_version:
                    try:
                        cur_ver, _ = self._current_target_version_and_state(prop.target_type, prop.target_id)
                        if cur_ver != prop.target_version:
                            prop.state = "STALE_INVALIDATED"
                            prop.version = int(prop.version or 1) + 1
                            prop.updated_at = now
                            deny_exc = RuntimeError("TARGET_VERSION_CHANGED")
                    except LookupError:
                        pass

            if deny_exc is None:
                ver = int(prop.version or 1)
                cas = session.execute(
                    update(V4ActionProposalRecord)
                    .where(
                        V4ActionProposalRecord.action_id == action_id,
                        V4ActionProposalRecord.state == "PENDING_CONFIRMATION",
                        V4ActionProposalRecord.version == ver,
                    )
                    .values(
                        state="APPROVED",
                        approver_id=actor_username,
                        approver_role="ADMIN",
                        confirmed_at=now,
                        version=ver + 1,
                        updated_at=now,
                    )
                )
                if getattr(cas, "rowcount", 0) != 1:
                    raise RuntimeError("CAS_APPROVAL_CONFLICT")
                self._record_v5_decision_audit(
                    session,
                    inbound_event_id=f"dash-app-{action_id}-v{ver}",
                    bot_id="dashboard",
                    approver_id=actor_username,
                    unit=prop,
                    semantic_decision="APPROVE_EXACT",
                    evidence_quote=reason or "Dashboard approval",
                    confidence=1.0,
                    model_route="dashboard_step_up" if requires_step_up else "dashboard",
                    validation_result="APPROVED",
                    provider="dashboard",
                )
                read_steps = list(unit_ser.get("read_steps") or [])
                permit = ExecutionPermitV5(
                    permit_id=f"prm5d-{uuid.uuid4().hex[:10]}",
                    unit_id=prop.action_id,
                    unit_kind="OPERATIONAL_READ" if prop.unit_kind == "OPERATIONAL_READ" else "MUTATION",
                    allowed_tools=tuple(dict.fromkeys(str(s.get("tool") or "") for s in read_steps if s.get("tool"))),
                    target_refs=(prop.target_id,),
                    canonical_digest=prop.canonical_digest or prop.canonical_args_hash,
                    policy_revision=str(prop.policy_revision or "v5.0"),
                    requester_id=prop.requester_id or prop.actor_id,
                    approver_id=actor_username,
                    expires_at=max(now + timedelta(seconds=60), _as_utc(prop.expires_at)),
                    max_calls=max(1, len(read_steps) if read_steps else 4),
                )

        if deny_exc is not None:
            raise deny_exc

        if unit_ser.get("unit_kind") == "OPERATIONAL_READ":
            return {"action_id": action_id, "execute_read_bundle": True, "permit": permit, "read_steps": read_steps, "unit": unit_ser}
        return self._execute_v5_mutation_with_permit(action_id=action_id, permit=permit, override_note=reason or "Dashboard V5 approved")

    def list_v5_executions(self, *, limit: int = 50) -> List[Dict[str, Any]]:
        with self.db.session_scope() as session:
            rows = (
                session.execute(select(V5ExecutionRecord).order_by(V5ExecutionRecord.claimed_at.desc()).limit(limit))
                .scalars()
                .all()
            )
            return [
                {
                    "operation_id": r.operation_id,
                    "approval_unit_id": r.approval_unit_id,
                    "status": r.status,
                    "owner_fence": r.owner_fence,
                    "claimed_at": _as_utc(r.claimed_at).isoformat(),
                    "reconciled_at": _as_utc(r.reconciled_at).isoformat() if r.reconciled_at else None,
                    "dispatch_receipt": redact_sensitive_payload(dict(r.dispatch_receipt_json or {})),
                    "verification": redact_sensitive_payload(dict(r.verification_json or {})),
                }
                for r in rows
            ]

    def list_v5_decision_audits(self, *, limit: int = 50) -> List[Dict[str, Any]]:
        with self.db.session_scope() as session:
            rows = (
                session.execute(select(V5AdminDecisionAuditRecord).order_by(V5AdminDecisionAuditRecord.decision_at.desc()).limit(limit))
                .scalars()
                .all()
            )
            return [
                {
                    "id": r.id,
                    "provider": r.provider,
                    "bot_id": r.bot_id,
                    "inbound_event_id": r.inbound_event_id,
                    "requester_id": r.requester_id,
                    "approver_id": r.approver_id,
                    "unit_id": r.unit_id,
                    "unit_version": int(r.unit_version or 1),
                    "canonical_digest": r.canonical_digest,
                    "policy_revision": r.policy_revision,
                    "semantic_decision": r.semantic_decision,
                    "evidence_quote_redacted": redact_v5_secret_lane(r.evidence_quote_redacted),
                    "model_route": r.model_route,
                    "validation_result": r.validation_result,
                    "decision_at": _as_utc(r.decision_at).isoformat(),
                }
                for r in rows
            ]


class WorkflowEngineV5:
    """
    Phase P5: Bounded Governed DAG Workflow Orchestration (max 8 steps).
    - Topological dependency gating: downstream step B NEVER proposes/dispatches until upstream A is VERIFIED_SUCCEEDED (A05).
    - Fail-stop on failure/UNKNOWN: never performs silent rollback or unapproved compensation.
    - Plan revision invalidates prior revision grants & pending steps cleanly (A10).
    - Pending cancel is control-safe; cancelling active watch requires Admin mutation approval (A18).
    """

    MAX_WORKFLOW_STEPS = 8

    def __init__(self, db_manager: DatabaseManager, *, proposal_service: ActionProposalService):
        self.db = db_manager
        self.approvals = proposal_service

    @staticmethod
    def _validate_dag_steps(steps: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        if not steps or len(steps) > WorkflowEngineV5.MAX_WORKFLOW_STEPS:
            raise ValueError(f"Workflow DAG must contain 1..{WorkflowEngineV5.MAX_WORKFLOW_STEPS} steps (got {len(steps)}).")
        by_id: Dict[str, Dict[str, Any]] = {}
        for idx, s in enumerate(steps):
            sid = str(s.get("step_id") or f"s{idx + 1}").strip()
            if not sid or sid in by_id:
                raise ValueError(f"Duplicate or empty workflow step_id: {sid!r}")
            by_id[sid] = {**s, "step_id": sid, "depends_on": [str(d) for d in (s.get("depends_on") or [])]}

        # Topological cycle check via Kahn's algorithm
        indeg = {sid: 0 for sid in by_id}
        adj: Dict[str, List[str]] = {sid: [] for sid in by_id}
        for sid, s in by_id.items():
            for dep in s["depends_on"]:
                if dep not in by_id:
                    raise ValueError(f"Step '{sid}' depends on unknown step '{dep}'.")
                adj[dep].append(sid)
                indeg[sid] += 1
        q = [sid for sid, deg in indeg.items() if deg == 0]
        visited = 0
        while q:
            cur = q.pop(0)
            visited += 1
            for nxt in adj[cur]:
                indeg[nxt] -= 1
                if indeg[nxt] == 0:
                    q.append(nxt)
        if visited != len(by_id):
            raise ValueError("Workflow DAG contains a dependency cycle.")
        return list(by_id.values())

    def create_workflow_dag(
        self,
        *,
        requester_id: str,
        requester_role: str,
        session_id: str,
        scope_key: str,
        sanitized_goal: str,
        steps: List[Dict[str, Any]],
        ingress_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        norm_steps = self._validate_dag_steps(steps)
        now = _utcnow()
        tid = f"wf5-{uuid.uuid4().hex[:10]}"
        ikey = ingress_key or f"wf-{tid}"
        with self.db.session_scope() as session:
            if ingress_key:
                existing = session.execute(select(V5AgentTaskRecord).where(V5AgentTaskRecord.ingress_key == ikey)).scalars().first()
                if existing is not None:
                    return self.get_workflow_status(existing.task_id) or {"task_id": existing.task_id}

            task = V5AgentTaskRecord(
                task_id=tid,
                ingress_key=ikey,
                requester_id=requester_id,
                requester_role=requester_role.upper(),
                scope_key=scope_key,
                session_id=session_id,
                revision=1,
                sanitized_goal=redact_v5_secret_lane(sanitized_goal)[:500],
                semantic_dto_json={"step_count": len(norm_steps)},
                budget_json={"max_steps": self.MAX_WORKFLOW_STEPS},
                status="PENDING_APPROVAL",
                version=1,
                created_at=now,
                updated_at=now,
            )
            session.add(task)
            for s in norm_steps:
                deps = s["depends_on"]
                session.add(
                    V5WorkflowStepRecord(
                        id=f"{tid}:r1:{s['step_id']}",
                        task_id=tid,
                        revision=1,
                        step_id=s["step_id"],
                        depends_on_json=deps,
                        kind="OPERATIONAL_READ" if str(s.get("kind") or "").upper() == "OPERATIONAL_READ" else "MUTATION",
                        candidate_json=redact_sensitive_payload(dict(s.get("candidate") or {})),
                        target_ref_json={"target_type": s.get("target_type", "SYSTEM"), "target_id": s.get("target_id", "default")},
                        status="BLOCKED_DEPENDENCY" if deps else "READY_FOR_PREVIEW",
                        created_at=now,
                        updated_at=now,
                    )
                )
            session.flush()
        return self.get_workflow_status(tid) or {"task_id": tid}

    def propose_next_ready_step(
        self,
        task_id: str,
        *,
        approver_chat_id: str,
        origin_chat_id: str,
    ) -> Optional[Dict[str, Any]]:
        """Commit ONE ApprovalUnit ONLY for the next step whose upstream dependencies are ALL SUCCEEDED (A05)."""
        with self.db.session_scope() as session:
            task = session.get(V5AgentTaskRecord, task_id)
            if task is None or task.status in {"CANCELLED", "COMPLETED", "FAILED_STOPPED"}:
                return None
            steps = (
                session.execute(
                    select(V5WorkflowStepRecord)
                    .where(V5WorkflowStepRecord.task_id == task_id, V5WorkflowStepRecord.revision == task.revision)
                    .order_by(V5WorkflowStepRecord.created_at.asc())
                )
                .scalars()
                .all()
            )
            by_sid = {s.step_id: s for s in steps}
            target_step: Optional[V5WorkflowStepRecord] = None
            for s in steps:
                if s.approval_unit_id and s.status == "AWAITING_APPROVAL":
                    return self.approvals.get_proposal(s.approval_unit_id)
                if s.status in {"READY_FOR_PREVIEW", "BLOCKED_DEPENDENCY"}:
                    deps_ok = all(by_sid.get(d) is not None and by_sid[d].status == "SUCCEEDED" for d in (s.depends_on_json or []))
                    if deps_ok and not s.approval_unit_id:
                        target_step = s
                        break
            if target_step is None:
                return None

            cand = dict(target_step.candidate_json or {})
            tref = dict(target_step.target_ref_json or {})
            req_id, req_role, sess_id = task.requester_id, task.requester_role, task.session_id
            step_kind = target_step.kind
            step_db_id = target_step.id

        prop = self.approvals.commit_v5_approval_unit(
            requester_id=req_id,
            requester_role=req_role,
            approver_chat_id=approver_chat_id,
            origin_chat_id=origin_chat_id,
            session_id=sess_id or f"wf-{task_id}",
            unit_kind="OPERATIONAL_READ" if step_kind == "OPERATIONAL_READ" else "MUTATION",
            action_type=str(cand.get("action_id") or cand.get("action_type") or ("read_metrics" if step_kind == "OPERATIONAL_READ" else "ack_incident")),
            target_type=str(tref.get("target_type") or "SYSTEM"),
            target_id=str(tref.get("target_id") or "default"),
            canonical_args=dict(cand.get("args") or {}),
            read_steps=list(cand.get("read_steps") or []),
            reason=str(cand.get("reason") or f"Workflow step {target_step.step_id}"),
            mark_presented_immediately=(origin_chat_id != "zalo"),
        )
        with self.db.session_scope() as session:
            st = session.get(V5WorkflowStepRecord, step_db_id)
            if st is not None:
                st.approval_unit_id = prop["action_id"]
                st.status = "AWAITING_APPROVAL"
                st.updated_at = _utcnow()
        return prop

    def advance_workflow_after_unit(
        self,
        *,
        task_id: str,
        step_id: str,
        outcome_kind: str,
        operation_id: Optional[str] = None,
        outcome_ref: str = "",
    ) -> Dict[str, Any]:
        """Update step state after verified execution; fail-stop dependents on failure (zero silent rollback)."""
        now = _utcnow()
        with self.db.session_scope() as session:
            task = session.get(V5AgentTaskRecord, task_id)
            if task is None:
                raise LookupError(f"Workflow task '{task_id}' not found")
            steps = (
                session.execute(
                    select(V5WorkflowStepRecord).where(
                        V5WorkflowStepRecord.task_id == task_id,
                        V5WorkflowStepRecord.revision == task.revision,
                    )
                )
                .scalars()
                .all()
            )
            by_sid = {s.step_id: s for s in steps}
            cur = by_sid.get(step_id)
            if cur is None:
                raise LookupError(f"Step '{step_id}' not found in revision {task.revision}")
            cur.operation_id = operation_id
            cur.outcome_ref = outcome_ref[:500]
            cur.updated_at = now

            if outcome_kind == "VERIFIED_SUCCEEDED":
                cur.status = "SUCCEEDED"
                for s in steps:
                    if s.status == "BLOCKED_DEPENDENCY":
                        if all(by_sid.get(d) is not None and by_sid[d].status == "SUCCEEDED" for d in (s.depends_on_json or [])):
                            s.status = "READY_FOR_PREVIEW"
                            s.updated_at = now
                if all(s.status == "SUCCEEDED" for s in steps):
                    task.status = "COMPLETED"
            else:
                cur.status = "FAILED"
                task.status = "FAILED_STOPPED"
                for s in steps:
                    if s.step_id != step_id and s.status in {"BLOCKED_DEPENDENCY", "READY_FOR_PREVIEW", "AWAITING_APPROVAL"}:
                        s.status = "HALTED_DEPENDENCY_FAILED"
                        s.updated_at = now
            task.version = int(task.version or 1) + 1
            task.updated_at = now
        return self.get_workflow_status(task_id) or {"task_id": task_id}

    def revise_workflow_dag(
        self,
        task_id: str,
        *,
        actor_id: str,
        new_steps: List[Dict[str, Any]],
        new_goal: Optional[str] = None,
    ) -> Dict[str, Any]:
        """A10: Bump revision cleanly & invalidate old revision pending proposals so stale grants cannot fire."""
        norm_steps = self._validate_dag_steps(new_steps)
        now = _utcnow()
        with self.db.session_scope() as session:
            task = session.get(V5AgentTaskRecord, task_id)
            if task is None:
                raise LookupError(f"Workflow task '{task_id}' not found")
            if task.status in {"COMPLETED", "CANCELLED"}:
                raise PermissionError(f"Cannot revise workflow in terminal status '{task.status}'")
            old_rev = int(task.revision or 1)
            old_steps = (
                session.execute(
                    select(V5WorkflowStepRecord).where(V5WorkflowStepRecord.task_id == task_id, V5WorkflowStepRecord.revision == old_rev)
                )
                .scalars()
                .all()
            )
            for s in old_steps:
                if s.approval_unit_id:
                    prop = session.get(V4ActionProposalRecord, s.approval_unit_id)
                    if prop is not None and prop.state in {"PENDING_CONFIRMATION", "APPROVED"}:
                        prop.state = "SUPERSEDED"
                        prop.version = int(prop.version or 1) + 1
                        prop.updated_at = now
                if s.status in {"READY_FOR_PREVIEW", "BLOCKED_DEPENDENCY", "AWAITING_APPROVAL"}:
                    s.status = "SUPERSEDED"
                    s.updated_at = now

            new_rev = old_rev + 1
            task.revision = new_rev
            task.version = int(task.version or 1) + 1
            task.status = "PENDING_APPROVAL"
            if new_goal:
                task.sanitized_goal = redact_v5_secret_lane(new_goal)[:500]
            task.updated_at = now
            for s in norm_steps:
                deps = s["depends_on"]
                session.add(
                    V5WorkflowStepRecord(
                        id=f"{task_id}:r{new_rev}:{s['step_id']}",
                        task_id=task_id,
                        revision=new_rev,
                        step_id=s["step_id"],
                        depends_on_json=deps,
                        kind="OPERATIONAL_READ" if str(s.get("kind") or "").upper() == "OPERATIONAL_READ" else "MUTATION",
                        candidate_json=redact_sensitive_payload(dict(s.get("candidate") or {})),
                        target_ref_json={"target_type": s.get("target_type", "SYSTEM"), "target_id": s.get("target_id", "default")},
                        status="BLOCKED_DEPENDENCY" if deps else "READY_FOR_PREVIEW",
                        created_at=now,
                        updated_at=now,
                    )
                )
        return self.get_workflow_status(task_id) or {"task_id": task_id}

    def cancel_workflow_task(self, task_id: str, *, actor_id: str, is_admin: bool = False) -> Dict[str, Any]:
        """A10 / A18: Pending workflow cancellation is control-safe; respects active EXECUTING step CAS."""
        now = _utcnow()
        executing_steps: List[str] = []
        with self.db.session_scope() as session:
            task = session.get(V5AgentTaskRecord, task_id)
            if task is None:
                raise LookupError(f"Workflow task '{task_id}' not found")
            if task.requester_id != actor_id and not is_admin:
                raise PermissionError("ACTOR_MISMATCH: Chỉ người tạo hoặc Admin được hủy tác vụ.")
            steps = (
                session.execute(
                    select(V5WorkflowStepRecord).where(
                        V5WorkflowStepRecord.task_id == task_id,
                        V5WorkflowStepRecord.revision == task.revision,
                    )
                )
                .scalars()
                .all()
            )
            for s in steps:
                if s.approval_unit_id:
                    prop = session.get(V4ActionProposalRecord, s.approval_unit_id)
                    if prop is not None and prop.state == "EXECUTING":
                        executing_steps.append(s.step_id)
                    elif prop is not None and prop.state in {"PENDING_CONFIRMATION", "APPROVED"}:
                        prop.state = "CANCELLED"
                        prop.version = int(prop.version or 1) + 1
                        prop.updated_at = now
                if s.status in {"READY_FOR_PREVIEW", "BLOCKED_DEPENDENCY", "AWAITING_APPROVAL"} and s.step_id not in executing_steps:
                    s.status = "CANCELLED"
                    s.updated_at = now
            task.status = "EXECUTING" if executing_steps else "CANCELLED"
            task.version = int(task.version or 1) + 1
            task.updated_at = now
        return {
            "task_id": task_id,
            "cancelled": len(executing_steps) == 0,
            "executing_steps": executing_steps,
            "status": "EXECUTING" if executing_steps else "CANCELLED",
        }

    def get_workflow_status(self, task_id: str) -> Optional[Dict[str, Any]]:
        with self.db.session_scope() as session:
            task = session.get(V5AgentTaskRecord, task_id)
            if task is None:
                return None
            steps = (
                session.execute(
                    select(V5WorkflowStepRecord)
                    .where(V5WorkflowStepRecord.task_id == task_id, V5WorkflowStepRecord.revision == task.revision)
                    .order_by(V5WorkflowStepRecord.created_at.asc())
                )
                .scalars()
                .all()
            )
            return {
                "task_id": task.task_id,
                "requester_id": task.requester_id,
                "requester_role": task.requester_role,
                "revision": int(task.revision or 1),
                "status": task.status,
                "sanitized_goal": task.sanitized_goal,
                "created_at": _as_utc(task.created_at).isoformat(),
                "steps": [
                    {
                        "step_id": s.step_id,
                        "kind": s.kind,
                        "status": s.status,
                        "depends_on": list(s.depends_on_json or []),
                        "approval_unit_id": s.approval_unit_id,
                        "operation_id": s.operation_id,
                        "target_ref": dict(s.target_ref_json or {}),
                    }
                    for s in steps
                ],
            }


