"""
Persistent WorkingContextV51 backed by V4ChatSessionRecord.summary_text (`§15`).
- Preserves any non-JSON `legacy_summary_text` without breaking V4/V5.0 callers.
- Uses optimistic CAS (`V4ChatSessionRecord.version`) for cross-process atomic updates.
- Separates ephemeral conversational reference TTL from durable unresolved commitments, pending plans, and execution refs.
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError, OperationalError

from app.db.models import V4ChatSessionRecord
from app.db.session import DatabaseManager
from app.services.assistant_v4.event_store import redact_payload, redact_text

VN_OFFSET = timezone(timedelta(hours=7))
_COLD_START_LOCK = threading.RLock()


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(dt: Optional[datetime]) -> datetime:
    if dt is None:
        return _utcnow()
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class PresentedItemRef(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ordinal: int = Field(ge=1)
    entity_type: str = Field(min_length=1, max_length=48)  # SSH_REQUEST | INCIDENT | MEMBER | HOST | GPU | GPU_PROCESS | JOB | TASK | PLAN | REPO
    entity_id: str = Field(min_length=1, max_length=160)
    label: str = Field(default="", max_length=300)
    actor_or_member: Optional[str] = Field(default=None, max_length=128)
    host_id: Optional[str] = Field(default=None, max_length=64)
    pid: Optional[int] = None
    status: Optional[str] = Field(default=None, max_length=64)
    verified_delivered: bool = True
    display_index: int = Field(default=0, ge=0)
    displayed_text: str = Field(default="", max_length=500)
    issue_category: Optional[str] = Field(default=None, max_length=64)
    group_key: Optional[str] = Field(default=None, max_length=48)
    presentation_status: Literal["SHOWN", "TRUNCATED", "HIDDEN", "CHUNKED", "DELIVERY_FAILED"] = "SHOWN"
    response_version: int = Field(default=1, ge=1)
    conversation_scope: str = Field(default="", max_length=256)
    message_ref: Optional[str] = Field(default=None, max_length=128)
    chunk_index: Optional[int] = Field(default=None, ge=1)
    total_chunks: Optional[int] = Field(default=None, ge=1)
    metadata: Dict[str, Any] = Field(default_factory=dict)


class ActiveWarningV51(BaseModel):
    model_config = ConfigDict(extra="forbid")

    warning_id: str = Field(min_length=1, max_length=128)
    canonical_entity_id: str = Field(min_length=1, max_length=160)
    entity_type: str = Field(min_length=1, max_length=48)
    issue_category: str = Field(min_length=1, max_length=64)
    severity: str = Field(default="P1", max_length=16)
    summary: str = Field(default="", max_length=400)
    host_id: Optional[str] = Field(default=None, max_length=64)
    gpu_uuid: Optional[str] = Field(default=None, max_length=128)
    observed_at: Optional[str] = None
    freshness: Literal["FRESH", "STALE", "UNKNOWN"] = "FRESH"
    lifecycle_state: Literal["OPEN", "ACKNOWLEDGED", "RESOLVED", "CLEARED"] = "OPEN"
    measured_value: Optional[Any] = None


class WorkingContextV51(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["v5.1"] = "v5.1"
    principal_id: str
    channel: str = "zalo"
    bot_id: str = "default"
    chat_id: str = ""
    session_id: str = ""
    context_version: int = 1
    current_topic: str = "general"
    current_goal: str = ""
    time_scope: str = "today_vn"  # today_vn | rolling_24h | 7d | custom
    recent_turns: List[Dict[str, str]] = Field(default_factory=list, max_length=10)
    bounded_summary: str = ""
    last_admin_reason: Optional[str] = None
    pending_admin_ssh_text: Optional[str] = None
    legacy_summary_text: Optional[str] = None
    canonical_entity_refs: Dict[str, List[str]] = Field(
        default_factory=lambda: {
            "hosts": [],
            "gpus": [],
            "members": [],
            "requests": [],
            "incidents": [],
            "jobs": [],
            "processes": [],
            "containers": [],
            "repos": [],
            "tasks": [],
        }
    )
    last_presented_items: List[PresentedItemRef] = Field(default_factory=list, max_length=25)
    hidden_presented_items: List[PresentedItemRef] = Field(default_factory=list, max_length=50)
    active_warnings: List[ActiveWarningV51] = Field(default_factory=list, max_length=25)
    response_version: int = 0
    presented_list_superseded: bool = False
    presentation_message_ref: Optional[str] = None
    pending_plan_refs: List[Dict[str, Any]] = Field(default_factory=list, max_length=15)
    unresolved_commitments: List[Dict[str, Any]] = Field(default_factory=list, max_length=20)
    verified_evidence_refs: List[str] = Field(default_factory=list, max_length=30)
    last_execution_ref: Optional[Dict[str, Any]] = None
    focused_entity: Optional[Dict[str, Any]] = None
    active_metric: Optional[str] = None
    last_query_domain: Optional[str] = None
    active_constraints: List[str] = Field(default_factory=list, max_length=15)
    constraint_flags: Dict[str, Any] = Field(default_factory=dict)
    user_preferences: Dict[str, Any] = Field(default_factory=dict)
    created_at: str = Field(default_factory=lambda: _utcnow().isoformat())
    updated_at: str = Field(default_factory=lambda: _utcnow().isoformat())
    conversational_expires_at: str = Field(
        default_factory=lambda: (_utcnow() + timedelta(minutes=60)).isoformat()
    )

    def is_conversational_refs_expired(self, *, now_override: Optional[datetime] = None) -> bool:
        now = _as_utc(now_override)
        try:
            exp = datetime.fromisoformat(str(self.conversational_expires_at).replace("Z", "+00:00"))
            return _as_utc(exp) <= now
        except Exception:
            return False

    def expire_conversational_refs_if_needed(self, *, now_override: Optional[datetime] = None) -> bool:
        """Expire ONLY ephemeral conversational refs while preserving unresolved tasks, plans & execution refs."""
        if not self.is_conversational_refs_expired(now_override=now_override):
            return False
        self.last_presented_items = []
        self.hidden_presented_items = []
        self.active_warnings = []
        self.presentation_message_ref = None
        self.presented_list_superseded = True
        self.focused_entity = None
        self.active_metric = None
        self.last_query_domain = None
        self.response_version = int(self.response_version or 0) + 1
        for k in list(self.canonical_entity_refs.keys()):
            self.canonical_entity_refs[k] = []
        self.recent_turns = []
        self.last_admin_reason = None
        self.pending_admin_ssh_text = None
        return True

    def record_turn(self, *, role: str, text: str) -> None:
        if role == "user":
            from app.services.assistant_v5.runtime.admin_intents import extract_raw_admin_reason, ssh_decision_operation
            reason = extract_raw_admin_reason(text, self.last_admin_reason)
            if reason is not None and reason.strip():
                self.last_admin_reason = reason
            operation = ssh_decision_operation(text)
            if operation in {"reject_ssh_request", "request_info_ssh_request"}:
                self.pending_admin_ssh_text = text if not (reason or "").strip() else None
            elif reason is not None:
                self.pending_admin_ssh_text = None
        safe = redact_text(str(text or "").strip())[:300]
        if not safe:
            return
        self.recent_turns.append({"role": role[:16], "text": safe})
        if len(self.recent_turns) > 10:
            self.recent_turns = self.recent_turns[-10:]

    def add_entity_ref(self, bucket: str, value: str) -> None:
        clean = str(value or "").strip()
        if not clean:
            return
        arr = list(self.canonical_entity_refs.get(bucket) or [])
        arr = [x for x in arr if x != clean]
        arr.append(clean)
        self.canonical_entity_refs[bucket] = arr[-12:]

    def set_presented_items(
        self,
        items: List[PresentedItemRef],
        *,
        hidden_items: Optional[List[PresentedItemRef]] = None,
        message_ref: Optional[str] = None,
        verified_delivered: bool = True,
        conversation_scope: Optional[str] = None,
    ) -> None:
        self.response_version = int(self.response_version or 0) + 1
        eff_scope = conversation_scope or f"{self.channel}:{self.chat_id}"
        normalized: List[PresentedItemRef] = []
        for idx, item in enumerate(items[:25], 1):
            cp = item.model_copy(
                update={
                    "ordinal": idx,
                    "display_index": idx,
                    "verified_delivered": bool(verified_delivered),
                    "response_version": self.response_version,
                    "conversation_scope": item.conversation_scope or eff_scope,
                    "message_ref": item.message_ref or message_ref,
                }
            )
            normalized.append(cp)
        self.last_presented_items = normalized
        norm_hidden: List[PresentedItemRef] = []
        if hidden_items:
            for idx, h_item in enumerate(hidden_items[:50], 1):
                norm_hidden.append(
                    h_item.model_copy(
                        update={
                            "ordinal": max(1, int(h_item.ordinal or idx)),
                            "display_index": 0,
                            "presentation_status": "HIDDEN",
                            "response_version": self.response_version,
                            "conversation_scope": h_item.conversation_scope or eff_scope,
                        }
                    )
                )
        self.hidden_presented_items = norm_hidden
        self.presentation_message_ref = message_ref
        self.presented_list_superseded = False

    def sync_presented_items_with_delivery(
        self,
        *,
        chunks: List[str],
        message_refs: Optional[List[str]] = None,
        expected_response_version: Optional[int] = None,
        delivery_failed: bool = False,
    ) -> bool:
        """Align chunk_index, total_chunks, presentation_status, and provider message_ref with actual chunks."""
        if expected_response_version is not None and int(self.response_version or 0) != int(expected_response_version):
            return False
        has_explicit_refs = message_refs is not None
        refs = [str(r) for r in (message_refs or []) if str(r or "").strip()]
        total = max(1, len(chunks or []))
        updated: List[PresentedItemRef] = []
        any_delivered = False
        for it in self.last_presented_items:
            matched_chunk: Optional[int] = it.chunk_index
            needles = [n for n in (it.displayed_text, it.label, it.actor_or_member, it.entity_id) if n]
            for c_idx, c_txt in enumerate(chunks or [], 1):
                low_c = str(c_txt).lower()
                if any(str(nd).lower()[:48] in low_c for nd in needles):
                    matched_chunk = c_idx
                    break
            eff_chunk = matched_chunk or 1
            chunk_failed = delivery_failed or (has_explicit_refs and eff_chunk > len(refs))
            if chunk_failed:
                updated.append(
                    it.model_copy(
                        update={
                            "verified_delivered": False,
                            "chunk_index": eff_chunk,
                            "total_chunks": total,
                            "message_ref": None,
                            "presentation_status": "DELIVERY_FAILED",
                        }
                    )
                )
            else:
                m_ref = refs[eff_chunk - 1] if (eff_chunk - 1) < len(refs) else it.message_ref
                p_stat = (
                    "CHUNKED"
                    if total > 1
                    else ("SHOWN" if it.presentation_status in {"SHOWN", "CHUNKED", "DELIVERY_FAILED"} else it.presentation_status)
                )
                any_delivered = True
                updated.append(
                    it.model_copy(
                        update={
                            "verified_delivered": True,
                            "chunk_index": eff_chunk,
                            "total_chunks": total,
                            "message_ref": m_ref,
                            "presentation_status": p_stat,
                        }
                    )
                )
        self.last_presented_items = updated
        if any_delivered and refs:
            self.presentation_message_ref = refs[0]
        elif delivery_failed or (has_explicit_refs and not refs):
            self.presentation_message_ref = None
        return True

    def mark_presentation_delivered(self, message_ref: Optional[str]) -> None:
        self.presentation_message_ref = message_ref
        self.last_presented_items = [
            it.model_copy(update={"verified_delivered": True, "message_ref": message_ref or it.message_ref})
            for it in self.last_presented_items
        ]


class WorkingContextStore:
    """Atomic cross-process WorkingContext persistence layered on V4ChatSessionRecord."""

    def __init__(self, db_manager: DatabaseManager, *, conversational_ttl_minutes: int = 60):
        self.db = db_manager
        self.conversational_ttl_minutes = max(5, int(conversational_ttl_minutes))

    @staticmethod
    def _parse_summary_blob(
        raw_text: str,
        *,
        row: V4ChatSessionRecord,
        conversational_ttl_minutes: int,
    ) -> WorkingContextV51:
        raw = str(raw_text or "").strip()
        now = _utcnow()
        default_exp = (now + timedelta(minutes=conversational_ttl_minutes)).isoformat()
        if raw.startswith("{"):
            try:
                loaded = json.loads(raw)
                if isinstance(loaded, dict) and loaded.get("schema_version") == "v5.1":
                    loaded["session_id"] = row.session_id
                    loaded["context_version"] = int(row.version or 1)
                    loaded["principal_id"] = row.principal_id
                    loaded["channel"] = row.channel
                    loaded["bot_id"] = row.bot_id
                    loaded["chat_id"] = row.chat_id
                    ctx = WorkingContextV51.model_validate(loaded)
                    return ctx
            except Exception:
                pass
        return WorkingContextV51(
            principal_id=row.principal_id,
            channel=row.channel,
            bot_id=row.bot_id,
            chat_id=row.chat_id,
            session_id=row.session_id,
            context_version=int(row.version or 1),
            legacy_summary_text=raw if raw else None,
            bounded_summary=raw[:500] if raw else "",
            created_at=_as_utc(row.created_at).isoformat(),
            updated_at=now.isoformat(),
            conversational_expires_at=default_exp,
        )

    @staticmethod
    def _dump_summary_blob(ctx: WorkingContextV51) -> str:
        payload = ctx.model_dump(mode="json")
        # Truncate large nested fields defensively to keep SQLite/PG row compact
        payload["recent_turns"] = payload.get("recent_turns", [])[-10:]
        payload["verified_evidence_refs"] = payload.get("verified_evidence_refs", [])[-25:]
        payload["last_presented_items"] = payload.get("last_presented_items", [])[:25]
        payload["hidden_presented_items"] = payload.get("hidden_presented_items", [])[:25]
        payload["active_warnings"] = payload.get("active_warnings", [])[-20:]
        safe_payload = redact_payload(payload)
        # These server-owned raw input slices are the administrative decision record.
        safe_payload["last_admin_reason"] = ctx.last_admin_reason
        safe_payload["pending_admin_ssh_text"] = ctx.pending_admin_ssh_text
        return json.dumps(safe_payload, ensure_ascii=False, separators=(",", ":"))

    def _find_active_session_row(
        self,
        session: Any,
        *,
        principal_id: str,
        channel: str,
        bot_id: str,
        chat_id: str,
        session_id: Optional[str] = None,
    ) -> Optional[V4ChatSessionRecord]:
        if session_id:
            row = session.get(V4ChatSessionRecord, session_id)
            if row is not None and row.status == "ACTIVE" and row.principal_id == principal_id and row.chat_id == chat_id:
                return row

        scope_prefix = f"aiot-lab:{principal_id}:{channel}:{bot_id}:{chat_id}:"
        return (
            session.execute(
                select(V4ChatSessionRecord)
                .where(
                    V4ChatSessionRecord.scope_key.like(f"{scope_prefix}%"),
                    V4ChatSessionRecord.status == "ACTIVE",
                )
                .order_by(V4ChatSessionRecord.created_at.asc(), V4ChatSessionRecord.session_id.asc())
            )
            .scalars()
            .first()
        )

    def _ensure_active_session_committed(
        self,
        *,
        principal_id: str,
        channel: str,
        bot_id: str,
        chat_id: str,
        session_id: Optional[str] = None,
        now: datetime,
    ) -> str:
        """Guarantee a single canonical ACTIVE session row is committed before CAS reads/writes."""
        scope_prefix = f"aiot-lab:{principal_id}:{channel}:{bot_id}:{chat_id}:"
        with _COLD_START_LOCK:
            with self.db.session_scope() as session:
                existing = self._find_active_session_row(
                    session,
                    principal_id=principal_id,
                    channel=channel,
                    bot_id=bot_id,
                    chat_id=chat_id,
                    session_id=session_id,
                )
                if existing is not None:
                    return existing.session_id

            # Commit cold-start creation separately; deterministic base key stops cross-process duplicates
            cand_base = session_id or f"sess4-{hashlib.sha256(scope_prefix.encode('utf-8')).hexdigest()[:12]}"
            try:
                with self.db.session_scope() as session:
                    existing_pk = session.get(V4ChatSessionRecord, cand_base)
                    sid = f"sess4-{uuid.uuid4().hex[:12]}" if existing_pk is not None else cand_base
                    rec = V4ChatSessionRecord(
                        session_id=sid,
                        scope_key=f"{scope_prefix}{sid}",
                        tenant_id="aiot-lab",
                        principal_id=principal_id,
                        channel=channel,
                        bot_id=bot_id,
                        chat_id=chat_id,
                        status="ACTIVE",
                        sequence_no=0,
                        version=1,
                        summary_text="",
                        last_active_at=now,
                        expires_at=now + timedelta(days=7),
                        created_at=now,
                    )
                    session.add(rec)
                    session.flush()
                    return sid
            except (IntegrityError, OperationalError):
                with self.db.session_scope() as session:
                    existing = self._find_active_session_row(
                        session,
                        principal_id=principal_id,
                        channel=channel,
                        bot_id=bot_id,
                        chat_id=chat_id,
                        session_id=session_id,
                    )
                    if existing is not None:
                        return existing.session_id
                raise

    def load_context(
        self,
        *,
        principal_id: str,
        channel: str = "zalo",
        bot_id: str = "default",
        chat_id: str = "",
        session_id: Optional[str] = None,
        now_override: Optional[datetime] = None,
    ) -> WorkingContextV51:
        now = _as_utc(now_override)
        eff_chat = chat_id or principal_id
        canonical_sid = self._ensure_active_session_committed(
            principal_id=principal_id,
            channel=channel,
            bot_id=bot_id,
            chat_id=eff_chat,
            session_id=session_id,
            now=now,
        )
        with self.db.session_scope() as session:
            row = session.get(V4ChatSessionRecord, canonical_sid) or self._find_active_session_row(
                session,
                principal_id=principal_id,
                channel=channel,
                bot_id=bot_id,
                chat_id=eff_chat,
                session_id=session_id,
            )
            assert row is not None
            ctx = self._parse_summary_blob(
                row.summary_text,
                row=row,
                conversational_ttl_minutes=self.conversational_ttl_minutes,
            )
            # Carry forward any unresolved_commitments / pending_plan_refs from most recent EXPIRED session if this is a brand-new row
            if int(row.sequence_no or 0) == 0 and not ctx.unresolved_commitments and not ctx.pending_plan_refs:
                scope_prefix = f"aiot-lab:{principal_id}:{channel}:{bot_id}:{eff_chat}:"
                prev_row = (
                    session.execute(
                        select(V4ChatSessionRecord)
                        .where(
                            V4ChatSessionRecord.scope_key.like(f"{scope_prefix}%"),
                            V4ChatSessionRecord.session_id != row.session_id,
                            V4ChatSessionRecord.status.in_(["EXPIRED", "CLOSED"]),
                        )
                        .order_by(V4ChatSessionRecord.last_active_at.desc())
                        .limit(1)
                    )
                    .scalars()
                    .first()
                )
                if prev_row is not None and prev_row.summary_text:
                    prev_ctx = self._parse_summary_blob(
                        prev_row.summary_text,
                        row=prev_row,
                        conversational_ttl_minutes=self.conversational_ttl_minutes,
                    )
                    ctx.unresolved_commitments = list(prev_ctx.unresolved_commitments)
                    ctx.pending_plan_refs = list(prev_ctx.pending_plan_refs)
                    ctx.last_execution_ref = prev_ctx.last_execution_ref
            ctx.expire_conversational_refs_if_needed(now_override=now)
            return ctx

    def update_context(
        self,
        *,
        principal_id: str,
        channel: str = "zalo",
        bot_id: str = "default",
        chat_id: str = "",
        session_id: Optional[str] = None,
        mutator: Callable[[WorkingContextV51], None],
        initial_context: Optional[WorkingContextV51] = None,
        refresh_conversational_ttl: bool = True,
        max_cas_retries: int = 12,
        now_override: Optional[datetime] = None,
    ) -> WorkingContextV51:
        """Optimistic CAS read-modify-write so concurrent threads/processes never overwrite each other's updates."""
        now = _as_utc(now_override)
        eff_chat = chat_id or principal_id
        snapshot = initial_context
        if snapshot and (snapshot.principal_id, snapshot.channel, snapshot.bot_id, snapshot.chat_id) != (
            principal_id, channel, bot_id, eff_chat
        ):
            raise ValueError("WORKING_CONTEXT_SCOPE_MISMATCH")
        canonical_sid = None
        for attempt in range(max(1, int(max_cas_retries))):
            try:
                if snapshot is None and canonical_sid is None:
                    canonical_sid = self._ensure_active_session_committed(
                        principal_id=principal_id,
                        channel=channel,
                        bot_id=bot_id,
                        chat_id=eff_chat,
                        session_id=session_id,
                        now=now,
                    )
                with self.db.session_scope() as session:
                    if snapshot is not None:
                        ctx = snapshot.model_copy(deep=True)
                        snapshot = None
                    else:
                        row = session.get(V4ChatSessionRecord, canonical_sid) or self._find_active_session_row(
                            session,
                            principal_id=principal_id,
                            channel=channel,
                            bot_id=bot_id,
                            chat_id=eff_chat,
                            session_id=session_id,
                        )
                        assert row is not None
                        ctx = self._parse_summary_blob(
                            row.summary_text,
                            row=row,
                            conversational_ttl_minutes=self.conversational_ttl_minutes,
                        )
                    expected_ver = ctx.context_version
                    ctx.expire_conversational_refs_if_needed(now_override=now)
                    mutator(ctx)
                    ctx.updated_at = now.isoformat()
                    if refresh_conversational_ttl:
                        ctx.conversational_expires_at = (now + timedelta(minutes=self.conversational_ttl_minutes)).isoformat()
                    ctx.context_version = expected_ver + 1
                    blob = self._dump_summary_blob(ctx)
                    res = session.execute(
                        update(V4ChatSessionRecord)
                        .where(
                            V4ChatSessionRecord.session_id == ctx.session_id,
                            V4ChatSessionRecord.version == expected_ver,
                            V4ChatSessionRecord.status == "ACTIVE",
                        )
                        .values(
                            summary_text=blob,
                            version=expected_ver + 1,
                            last_active_at=now,
                        )
                    )
                    if res.rowcount == 1:
                        return ctx
            except (IntegrityError, OperationalError):
                pass
            time.sleep(min(0.05, 0.005 * (attempt + 1)))
        raise RuntimeError("WORKING_CONTEXT_CAS_CONTENTION")
