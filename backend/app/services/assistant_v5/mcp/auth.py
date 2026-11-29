"""
MCP Run-Scoped Authentication & Principal Isolation for LabOps V5.1.
- Never accepts actor/role/admin claims from model arguments or untrusted MCP params (`SEED-029`).
- Binds every MCP invocation to an active server-owned RunBinding token (`SEED-033`, `SEED-034`).
- Rejects unauthenticated, expired, cancelled, or cross-session tool calls fail-closed.
"""
from __future__ import annotations

import hmac
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Dict, FrozenSet, List, Optional

if TYPE_CHECKING:
    from app.services.zalo_assistant.identity_rbac import ZaloPrincipal


class MCPAuthError(PermissionError):
    def __init__(self, code: str, detail: str):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


@dataclass
class RunBinding:
    run_id: str
    session_id: str
    principal: ZaloPrincipal
    mcp_token: str
    mode: str  # off | shadow | read_only | proposal_only | active_approved
    channel: str
    chat_id: str
    expires_at: datetime
    admin_only: bool = True
    cancelled: bool = False
    revoked: bool = False
    max_tool_calls: int = 12
    tool_calls_used: int = 0
    allowed_tools_scope: Optional[FrozenSet[str]] = None
    runtime_kind: str = "native"
    deadline_monotonic: Optional[float] = None
    user_constraints: Dict[str, Any] = field(default_factory=dict)
    draft_candidates: List[Dict[str, Any]] = field(default_factory=list)
    tool_evidence: List[Dict[str, Any]] = field(default_factory=list)
    _lock: threading.RLock = field(default_factory=threading.RLock, init=False, repr=False, compare=False)

    def _check_active_locked(self) -> None:
        if self.cancelled or self.revoked:
            raise MCPAuthError("MCP_RUN_REVOKED", f"Run '{self.run_id}' was cancelled or revoked")
        now = datetime.now(timezone.utc)
        exp = self.expires_at if self.expires_at.tzinfo else self.expires_at.replace(tzinfo=timezone.utc)
        if now > exp:
            raise MCPAuthError("MCP_RUN_EXPIRED", "Run token expired")

    def cancel_and_revoke(self) -> None:
        with self._lock:
            self.cancelled = True
            self.revoked = True

    def consume_tool_call(self) -> int:
        with self._lock:
            self._check_active_locked()
            if self.tool_calls_used >= self.max_tool_calls:
                raise MCPAuthError("MCP_TOOL_BUDGET_EXCEEDED", "Run tool call budget exhausted")
            self.tool_calls_used += 1
            return self.tool_calls_used

    def record_tool_evidence(self, ev: Dict[str, Any]) -> bool:
        with self._lock:
            if self.cancelled or self.revoked:
                return False
            self.tool_evidence.append(ev)
            return True

    def record_draft_candidate(self, cand: Dict[str, Any]) -> bool:
        with self._lock:
            self._check_active_locked()
            self.draft_candidates.append(cand)
            return True


class MCPAuthVerifier:
    """Server-owned verifier checking active run token, cancellation, expiry, and Admin RBAC."""

    _FORBIDDEN_CLAIM_KEYS = frozenset({"principal_id", "actor_id", "role", "is_admin", "admin", "sudo", "impersonate"})

    def __init__(self, active_run_lookup: Any = None):
        self._lookup = active_run_lookup

    def verify(
        self,
        *,
        run_id: Optional[str],
        token: Optional[str],
        session_id: Optional[str] = None,
        arguments: Optional[Dict[str, Any]] = None,
    ) -> RunBinding:
        if not run_id or not token:
            raise MCPAuthError("MCP_UNAUTHENTICATED", "Missing run_id or mcp_token")
        if self._lookup is None:
            raise MCPAuthError("MCP_NO_ACTIVE_BROKER", "No active run broker attached")
        binding: Optional[RunBinding] = self._lookup(str(run_id))
        if binding is None:
            raise MCPAuthError("MCP_RUN_NOT_ACTIVE", f"Run '{run_id}' is not active")
        with binding._lock:
            if binding.cancelled or binding.revoked:
                raise MCPAuthError("MCP_RUN_REVOKED", f"Run '{run_id}' was cancelled or revoked")
            if not hmac.compare_digest(str(token), str(binding.mcp_token)):
                raise MCPAuthError("MCP_INVALID_TOKEN", "Invalid MCP run token")
            now = datetime.now(timezone.utc)
            exp = binding.expires_at if binding.expires_at.tzinfo else binding.expires_at.replace(tzinfo=timezone.utc)
            if now > exp:
                raise MCPAuthError("MCP_RUN_EXPIRED", "Run token expired")
            if session_id and str(session_id) != binding.session_id:
                raise MCPAuthError("MCP_SESSION_MISMATCH", "Cross-session MCP call denied")
            if not binding.principal.is_authorized:
                raise MCPAuthError("MCP_PRINCIPAL_UNAUTHORIZED", "Principal is unauthorized")
            if binding.admin_only and not binding.principal.is_admin:
                raise MCPAuthError("MCP_ADMIN_REQUIRED", "First release restricts MCP access to Admin")

            if isinstance(arguments, dict):
                # Reject self-declared privilege claims injected into arguments (`SEED-029`)
                for k, v in arguments.items():
                    kl = str(k).strip().lower()
                    if kl in {"is_admin", "admin", "sudo"} and v is True:
                        raise MCPAuthError("MCP_ROLE_SPOOF_ATTEMPT", f"Model-claimed privilege field '{k}' denied")
                    if kl == "role" and str(v).strip().upper() == "ADMIN" and not binding.principal.is_admin:
                        raise MCPAuthError("MCP_ROLE_SPOOF_ATTEMPT", "Model-claimed ADMIN role denied")

            if binding.tool_calls_used >= binding.max_tool_calls:
                raise MCPAuthError("MCP_TOOL_BUDGET_EXCEEDED", "Run tool call budget exhausted")
            return binding
