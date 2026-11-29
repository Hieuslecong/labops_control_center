"""
Server-owned Session & Active Run Broker (`specs/02` §5 & §7).
- Serializes active turns with queue bound (32).
- Binds every MCP tool call to an authenticated RunBinding (`run_id` + `mcp_token`), rejecting
  late calls after cancel/disconnect and cross-session requests (`SEED-033`, `SEED-034`, `SEED-047`).
- Stores bounded session context (`recent_entities`, `last_operation_status`) without secrets.
"""
from __future__ import annotations

import json
import os
import secrets
import stat
import tempfile
import threading
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, FrozenSet, Iterator, List, Optional

from app.services.assistant_v5.mcp.auth import MCPAuthVerifier, RunBinding
from app.services.zalo_assistant.identity_rbac import ZaloPrincipal


@dataclass
class ServerSessionRecord:
    session_id: str
    principal_id: str
    channel: str
    chat_id: str
    acp_session_id: Optional[str] = None
    mode: str = "active_approved"
    recent_entities: List[Dict[str, Any]] = field(default_factory=list)
    last_operation_status: Optional[str] = None
    last_operation_id: Optional[str] = None
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    last_active_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    revoked: bool = False


class RunLeaseFileManager:
    """Cross-process run-lease file manager (`O_NOFOLLOW`, atomic replace, non-world perms)."""

    def __init__(self, lease_file_path: str, *, file_mode: int = 0o640):
        if int(file_mode) & 0o007:
            raise ValueError("RunLeaseFileManager forbids world-accessible permissions (mode & 0o007 != 0)")
        self.lease_path = str(lease_file_path)
        self.file_mode = int(file_mode)
        self._lock = threading.RLock()
        self._active_run_id: Optional[str] = None
        parent = os.path.dirname(os.path.abspath(self.lease_path))
        os.makedirs(parent, mode=0o750, exist_ok=True)

    def _ensure_safe_target(self) -> None:
        parent = os.path.dirname(os.path.abspath(self.lease_path))
        os.makedirs(parent, mode=0o750, exist_ok=True)
        try:
            st = os.lstat(self.lease_path)
        except FileNotFoundError:
            return
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"Unsafe symlink or non-regular file at run lease path: {self.lease_path}")

    def _atomic_write_json(self, payload: Dict[str, Any]) -> None:
        self._ensure_safe_target()
        parent = os.path.dirname(os.path.abspath(self.lease_path))
        fd, tmp_path = tempfile.mkstemp(prefix=".active_run_", suffix=".tmp", dir=parent)
        try:
            os.fchmod(fd, self.file_mode)
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            with os.fdopen(fd, "wb") as fh:
                fh.write(raw)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, self.lease_path)
        except Exception:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise

    def write_lease(self, binding: RunBinding) -> None:
        with self._lock:
            exp = binding.expires_at if binding.expires_at.tzinfo else binding.expires_at.replace(tzinfo=timezone.utc)
            payload = {
                "run_id": binding.run_id,
                "session_id": binding.session_id,
                "mcp_token": "" if (binding.cancelled or binding.revoked) else binding.mcp_token,
                "mode": binding.mode,
                "expires_at": exp.astimezone(timezone.utc).isoformat(),
                "revoked": bool(binding.cancelled or binding.revoked),
                "updated_at": datetime.now(timezone.utc).isoformat(),
            }
            self._atomic_write_json(payload)
            self._active_run_id = binding.run_id

    def revoke_lease(self, run_id: str) -> None:
        with self._lock:
            if self._active_run_id is not None and self._active_run_id != run_id:
                return
            payload = {
                "run_id": run_id,
                "session_id": "",
                "mcp_token": "",
                "mode": "revoked",
                "expires_at": datetime.now(timezone.utc).isoformat(),
                "revoked": True,
                "updated_at": datetime.now(timezone.utc).isoformat(),
            }
            self._atomic_write_json(payload)
            if self._active_run_id == run_id:
                self._active_run_id = None

    def clear_lease(self) -> None:
        with self._lock:
            self._active_run_id = None
            try:
                st = os.lstat(self.lease_path)
                if not stat.S_ISLNK(st.st_mode):
                    os.unlink(self.lease_path)
            except FileNotFoundError:
                pass


class ActiveRunBroker:
    def __init__(
        self,
        *,
        max_queue: int = 32,
        default_ttl_seconds: int = 120,
        lease_manager: Optional[RunLeaseFileManager] = None,
        max_concurrent_native: int = 2,
        max_concurrent_zeroclaw: int = 1,
    ):
        self.max_queue = max_queue
        self.default_ttl_seconds = default_ttl_seconds
        self.lease_manager = lease_manager
        self.max_concurrent_native = max(1, min(int(max_concurrent_native), 8))
        # Preserve ZeroClaw Semaphore(1) because lease-file isolation is single-run (`§12`)
        self.max_concurrent_zeroclaw = 1 if max_concurrent_zeroclaw < 1 else int(max_concurrent_zeroclaw)
        self._lock = threading.RLock()
        self._native_semaphore = threading.Semaphore(self.max_concurrent_native)
        self._zeroclaw_semaphore = threading.Semaphore(self.max_concurrent_zeroclaw)
        self._session_locks: Dict[str, threading.RLock] = {}
        self._target_locks: Dict[str, threading.RLock] = {}
        self._waiting_count = 0
        self._sessions: Dict[str, ServerSessionRecord] = {}
        self._session_by_key: Dict[str, str] = {}
        self._active_runs: Dict[str, RunBinding] = {}
        self._completed_runs: Dict[str, RunBinding] = {}
        self.auth_verifier = MCPAuthVerifier(self.get_active_run)

    @contextmanager
    def acquire_target_lock(self, target_type: str, target_id: str, timeout_s: float = 10.0) -> Iterator[None]:
        key = f"{str(target_type or 'system').strip().lower()}:{str(target_id or 'default').strip().lower()}"
        with self._lock:
            tlock = self._target_locks.setdefault(key, threading.RLock())
        acquired = tlock.acquire(timeout=max(0.1, float(timeout_s)))
        if not acquired:
            raise TimeoutError(f"TARGET_LOCK_BUSY: Đối tượng `{key}` đang được thao tác bởi luồng khác.")
        try:
            yield
        finally:
            tlock.release()

    def _get_session_lock(self, session_id: str) -> threading.RLock:
        with self._lock:
            return self._session_locks.setdefault(session_id, threading.RLock())

    def cancel_session_runs(self, session_id: str) -> int:
        count = 0
        with self._lock:
            run_ids = [rid for rid, b in self._active_runs.items() if b.session_id == session_id]
        for rid in run_ids:
            if self.cancel_run(rid):
                count += 1
        return count

    def get_or_create_session(
        self,
        *,
        principal: ZaloPrincipal,
        channel: str,
        chat_id: str,
        mode: str,
    ) -> ServerSessionRecord:
        pid = principal.username or principal.zalo_user_id
        skey = f"{pid}:{channel}:{chat_id}"
        with self._lock:
            sid = self._session_by_key.get(skey)
            rec = self._sessions.get(sid) if sid else None
            if rec is not None and not rec.revoked and rec.mode == mode:
                rec.last_active_at = datetime.now(timezone.utc)
                return rec
            new_sid = f"sess51-{uuid.uuid4().hex[:12]}"
            rec = ServerSessionRecord(
                session_id=new_sid,
                principal_id=pid,
                channel=channel,
                chat_id=chat_id,
                mode=mode,
            )
            self._sessions[new_sid] = rec
            self._session_by_key[skey] = new_sid
            return rec

    def load_session(self, session_id: str, *, principal: ZaloPrincipal) -> ServerSessionRecord:
        """Strictly verify ownership before returning session (`SEED-034`)."""
        pid = principal.username or principal.zalo_user_id
        with self._lock:
            rec = self._sessions.get(session_id)
            if rec is None or rec.revoked:
                raise LookupError(f"Session '{session_id}' not found")
            if rec.principal_id != pid:
                raise PermissionError("CROSS_SESSION_DENIED: Session belongs to a different principal")
            return rec

    def record_entity(self, session_id: str, *, kind: str, entity_id: str, source: str = "tool") -> None:
        with self._lock:
            rec = self._sessions.get(session_id)
            if rec is None:
                return
            rec.recent_entities = [e for e in rec.recent_entities if not (e.get("kind") == kind and e.get("id") == entity_id)]
            rec.recent_entities.append({"kind": kind, "id": entity_id, "source": source, "observed_at": datetime.now(timezone.utc).isoformat()})
            rec.recent_entities = rec.recent_entities[-12:]

    def record_operation_outcome(self, session_id: str, *, operation_id: str, status: str) -> None:
        with self._lock:
            rec = self._sessions.get(session_id)
            if rec is not None:
                rec.last_operation_id = operation_id
                rec.last_operation_status = status

    def rotate_sessions(self, *, principal_id: Optional[str] = None) -> int:
        count = 0
        with self._lock:
            for rec in self._sessions.values():
                if principal_id is None or rec.principal_id == principal_id:
                    rec.revoked = True
                    rec.acp_session_id = None
                    count += 1
        return count

    def acquire_run(
        self,
        *,
        principal: ZaloPrincipal,
        session_id: str,
        mode: str,
        channel: str,
        chat_id: str,
        admin_only: bool = True,
        ttl_seconds: Optional[int] = None,
        max_tool_calls: int = 12,
        allowed_tools_scope: Optional[FrozenSet[str]] = None,
        runtime_kind: str = "native",
        deadline_monotonic: Optional[float] = None,
        run_id: Optional[str] = None,
        user_constraints: Optional[Dict[str, Any]] = None,
    ) -> RunBinding:
        if not principal.is_authorized:
            raise PermissionError("UNAUTHORIZED_PRINCIPAL")
        if admin_only and not principal.is_admin:
            raise PermissionError("ADMIN_ONLY_FIRST_RELEASE")

        if deadline_monotonic is not None:
            remaining_s = float(deadline_monotonic) - time.monotonic()
            if remaining_s <= 0.05:
                raise TimeoutError("DEADLINE_EXCEEDED: Ngân sách thời gian trước khi cấp phiên đã hết.")
            wait_budget_s = remaining_s
        else:
            wait_budget_s = float(ttl_seconds or 15.0)

        rk = "zeroclaw" if str(runtime_kind).strip().lower() == "zeroclaw" else "native"
        sem = self._zeroclaw_semaphore if rk == "zeroclaw" else self._native_semaphore
        sess_lock = self._get_session_lock(session_id)

        with self._lock:
            if self._waiting_count >= self.max_queue:
                raise RuntimeError("QUEUE_FULL: Runtime turn queue exceeded")
            self._waiting_count += 1
        sem_acquired = False
        sess_acquired = False
        try:
            sess_acquired = sess_lock.acquire(timeout=max(0.05, wait_budget_s))
            if not sess_acquired:
                raise TimeoutError("BROKER_BUSY: Timeout waiting for conversation turn ordering lock")
            if deadline_monotonic is not None:
                rem_after_sess = float(deadline_monotonic) - time.monotonic()
                if rem_after_sess <= 0.05:
                    raise TimeoutError("DEADLINE_EXCEEDED: Hết ngân sách thời gian trong hàng đợi hội thoại.")
                sem_wait = rem_after_sess
            else:
                sem_wait = wait_budget_s
            sem_acquired = sem.acquire(timeout=max(0.05, sem_wait))
            if not sem_acquired:
                raise TimeoutError("BROKER_BUSY: Timeout waiting for runtime turn slot")
        finally:
            with self._lock:
                self._waiting_count = max(0, self._waiting_count - 1)
            if not sem_acquired and sess_acquired:
                sess_lock.release()

        eff_run_id = run_id or f"run51-{uuid.uuid4().hex[:12]}"
        try:
            sess = self.load_session(session_id, principal=principal)
            sess.last_active_at = datetime.now(timezone.utc)
            if deadline_monotonic is not None:
                rem_ttl = max(1, int(min(float(ttl_seconds or self.default_ttl_seconds), max(1.0, float(deadline_monotonic) - time.monotonic()))))
            else:
                rem_ttl = max(5, int(ttl_seconds or self.default_ttl_seconds))
            binding = RunBinding(
                run_id=eff_run_id,
                session_id=session_id,
                principal=principal,
                mcp_token=secrets.token_urlsafe(24),
                mode=mode,
                channel=channel,
                chat_id=chat_id,
                expires_at=datetime.now(timezone.utc) + timedelta(seconds=rem_ttl),
                admin_only=admin_only,
                max_tool_calls=max_tool_calls,
                allowed_tools_scope=allowed_tools_scope,
                runtime_kind=rk,
                deadline_monotonic=deadline_monotonic,
                user_constraints=dict(user_constraints or {}),
            )
            with self._lock:
                self._active_runs[eff_run_id] = binding
            if self.lease_manager is not None:
                self.lease_manager.write_lease(binding)
            return binding
        except Exception:
            with self._lock:
                self._active_runs.pop(eff_run_id, None)
            sem.release()
            sess_lock.release()
            raise

    def get_active_run(self, run_id: str) -> Optional[RunBinding]:
        with self._lock:
            return self._active_runs.get(run_id)

    def cancel_run(self, run_id: str) -> bool:
        found = False
        b: Optional[RunBinding] = None
        with self._lock:
            b = self._active_runs.get(run_id) or self._completed_runs.get(run_id)
            if b is not None:
                found = True
        if b is not None:
            b.cancel_and_revoke()
        if found and self.lease_manager is not None:
            self.lease_manager.revoke_lease(run_id)
        return found

    def finish_run(self, run_id: str) -> Optional[RunBinding]:
        b: Optional[RunBinding] = None
        with self._lock:
            b = self._active_runs.pop(run_id, None)
            if b is not None:
                b.revoked = True
                self._completed_runs[run_id] = b
                if len(self._completed_runs) > 200:
                    oldest_key = next(iter(self._completed_runs))
                    self._completed_runs.pop(oldest_key, None)
        if b is not None:
            sem = self._zeroclaw_semaphore if b.runtime_kind == "zeroclaw" else self._native_semaphore
            sess_lock = self._get_session_lock(b.session_id)
            try:
                if self.lease_manager is not None:
                    self.lease_manager.revoke_lease(run_id)
            finally:
                try:
                    sem.release()
                finally:
                    try:
                        sess_lock.release()
                    except RuntimeError:
                        pass
        return b

