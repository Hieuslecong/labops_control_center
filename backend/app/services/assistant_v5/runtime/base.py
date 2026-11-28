"""
LabOps V5.1 RuntimeAdapter Protocol & Typed Turn/Health Contracts (`specs/02` §4).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Literal, Optional, Protocol

RuntimeState = Literal["DISABLED", "STARTING", "READY_READ_DRAFT", "DEGRADED", "STOPPING"]


@dataclass
class TurnRequest:
    request_id: str
    run_id: str
    principal_id: str
    principal_role: str
    channel: str
    chat_id: str
    session_id: str
    mode: str
    text: str
    deadline_monotonic: float
    capability_manifest_version: str
    scoped_context: Dict[str, Any] = field(default_factory=dict)
    goals: List[Dict[str, Any]] = field(default_factory=list)


@dataclass
class TurnResult:
    request_id: str
    run_id: str
    status: str  # OK | DEGRADED | ERROR | CANCELLED | TIMEOUT
    answer_draft: str
    goal_ledger: List[Dict[str, Any]] = field(default_factory=list)
    plan_candidates: List[Dict[str, Any]] = field(default_factory=list)
    tool_traces: List[Dict[str, Any]] = field(default_factory=list)
    evidence_refs: List[str] = field(default_factory=list)
    usage: Dict[str, Any] = field(default_factory=dict)
    served_model: Optional[str] = None
    paid_fallback_detected: bool = False
    errors: List[str] = field(default_factory=list)
    duration_ms: int = 0


@dataclass
class CancelResult:
    run_id: str
    cancelled: bool
    detail: str = ""


@dataclass
class RuntimeHealth:
    runtime_name: str
    state: RuntimeState
    transport: str
    manifest_sha256: str
    probe_passed: bool
    last_probe_at: Optional[str] = None
    served_model: Optional[str] = None
    free_only_verified: bool = True
    error: Optional[str] = None
    metrics: Dict[str, Any] = field(default_factory=dict)


class RuntimeAdapter(Protocol):
    async def run_turn(self, request: TurnRequest) -> TurnResult:
        ...

    async def cancel(self, run_id: str) -> CancelResult:
        ...

    async def health(self) -> RuntimeHealth:
        ...

