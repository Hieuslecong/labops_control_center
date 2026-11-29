"""
LabOps Personal AI Agent V4 — Secure Schema-Validated Read-Only & Proposal Tool Executor.
- Validates every tool input with strict Pydantic models (`extra='forbid'`).
- Always reloads/verifies principal server-side (ignores username/role claims inside tool args).
- Never uses local Docker CLI, arbitrary shell, SSH, sudo, raw SQL, or prefix container matching.
- Non-admin Docker/workspace access checks exact DB/controller ownership; omitted container returns own only.
- Wraps every result in typed ToolEvidenceResult(status, observed_at, freshness, source_id, data, error_code, evidence_ref).
- Audits every allowed, denied, invalid-arg, and timed-out invocation in AgentToolAuditRecord.
"""
from __future__ import annotations

import json
import os
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Literal, Optional, Sequence, Tuple

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import select

from app.db.models import (
    AgentToolAuditRecord,
    AuditEventRecord,
    IncidentRecord,
    MemberProfileRecord,
    SupervisorAssignmentRecord,
    V4KnowledgeDocumentRecord,
)
from app.db.session import DatabaseManager
from app.services.assistant_v4.admin_action_catalog import (
    ADMIN_ACTION_CATALOG,
    check_disambiguation,
    get_action_spec,
    redact_sensitive_payload,
    redact_v5_secret_lane,
)
from app.services.assistant_v4.event_store import redact_payload, redact_text

if TYPE_CHECKING:
    from app.services.zalo_assistant.identity_rbac import ZaloPrincipal
    from app.services.zalo_assistant.incident_engine import UnifiedIncidentEngine
    from app.services.zalo_assistant.telemetry_collector import UnifiedTelemetryCollector


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def compute_evidence_freshness(observed_at: Optional[str], *, ttl_seconds: int = 120) -> str:
    """Compute backend freshness from source observation timestamp; missing timestamp => UNKNOWN."""
    if not isinstance(observed_at, str) or not observed_at.strip():
        return "UNKNOWN"
    try:
        dt = datetime.fromisoformat(observed_at.strip().replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        age = (datetime.now(timezone.utc) - dt.astimezone(timezone.utc)).total_seconds()
        if age < 0:
            return "FRESH"
        return "STALE" if age > ttl_seconds else "FRESH"
    except Exception:
        return "UNKNOWN"


class ExecutionPermitV5(BaseModel):
    model_config = ConfigDict(extra="forbid")

    permit_id: str = Field(min_length=1, max_length=96)
    unit_id: str = Field(min_length=1, max_length=96)
    unit_kind: Literal["OPERATIONAL_READ", "MUTATION"]
    allowed_tools: Tuple[str, ...] = Field(default_factory=tuple)
    target_refs: Tuple[str, ...] = Field(default_factory=tuple)
    canonical_digest: str = Field(min_length=8, max_length=128)
    policy_revision: str = Field(default="v5.0", min_length=1, max_length=64)
    requester_id: str = Field(min_length=1, max_length=128)
    approver_id: str = Field(min_length=1, max_length=128)
    expires_at: datetime
    max_calls: int = Field(default=8, ge=1, le=32)


class EvidenceDTOV5(BaseModel):
    model_config = ConfigDict(extra="forbid")

    evidence_id: str
    source_type: Literal["LIVE_PROBE", "RELATIONAL_DB", "LOG", "KNOWLEDGE_BASE", "SYSTEM_EVENT", "PROPOSAL_CANDIDATE"]
    source_id: str
    entity_type: str
    entity_id: str
    observed_at: Optional[str] = None
    retrieved_at: str
    freshness: Literal["FRESH", "STALE", "MISSING", "OFFLINE", "UNKNOWN"] = "UNKNOWN"
    status: str
    authority: str = "RUNTIME_OBSERVATION"
    version: Optional[str] = None
    data: Dict[str, Any] = Field(default_factory=dict)
    limitations: List[str] = Field(default_factory=list)
    truncated: bool = False
    next_cursor: Optional[str] = None


class ModelSafeProposalDTO(BaseModel):
    """Strict allowlist DTO returned to LLM tool context; forbids any OTP/confirmation_code/secret field (A13/C01)."""

    model_config = ConfigDict(extra="forbid")

    proposal_kind: Literal["CANDIDATE", "COMMITTED_PREVIEW"] = "CANDIDATE"
    action_id: str
    unit_kind: Literal["OPERATIONAL_READ", "MUTATION"] = "MUTATION"
    target_type: str
    target_id: str
    confirmation_mode: Literal["CONVERSATIONAL", "DASHBOARD_STEP_UP"] = "CONVERSATIONAL"
    requires_confirmation: bool = True
    dashboard_required: bool = False
    summary_vi: str = ""
    warnings: List[str] = Field(default_factory=list)
    safe_args_preview: Dict[str, Any] = Field(default_factory=dict)


def to_model_safe_proposal_dict(
    raw_prop: Dict[str, Any],
    *,
    proposal_kind: Literal["CANDIDATE", "COMMITTED_PREVIEW"] = "CANDIDATE",
) -> Dict[str, Any]:
    """Strip OTP, confirmation_code, action_id/tokens before passing proposal metadata to any LLM."""
    aid = str(raw_prop.get("action_type") or raw_prop.get("action_id") or "").strip().lower()
    spec = get_action_spec(aid)
    args_src = raw_prop.get("canonical_args") or raw_prop.get("args") or {}
    if isinstance(args_src, dict):
        clean_args = redact_sensitive_payload({k: v for k, v in args_src.items() if k != "_meta"})
    else:
        clean_args = {}
    cmode = str(raw_prop.get("confirmation_mode") or "").upper()
    dash_req = bool(raw_prop.get("dashboard_required")) or cmode == "DASHBOARD_STEP_UP"
    if cmode not in {"CONVERSATIONAL", "DASHBOARD_STEP_UP"}:
        cmode = "DASHBOARD_STEP_UP" if dash_req else "CONVERSATIONAL"
    return ModelSafeProposalDTO(
        proposal_kind=proposal_kind,
        action_id=aid or "unknown",
        unit_kind="OPERATIONAL_READ" if str(raw_prop.get("unit_kind") or "").upper() == "OPERATIONAL_READ" else "MUTATION",
        target_type=str(raw_prop.get("target_type") or (spec.target_type if spec else "SYSTEM")),
        target_id=str(raw_prop.get("target_id") or "default"),
        confirmation_mode=cmode,  # type: ignore[arg-type]
        requires_confirmation=True,
        dashboard_required=dash_req,
        summary_vi=redact_v5_secret_lane(str(raw_prop.get("summary_vi") or (spec.title_vi if spec else ""))),
        warnings=[redact_v5_secret_lane(str(w)) for w in (raw_prop.get("warnings") or []) if w],
        safe_args_preview=clean_args,
    ).model_dump()


PLANNING_SAFE_TOOLS = frozenset(
    {
        "search_runbooks",
        "get_runbook_version",
        "search_faq",
        "list_my_tasks",
        "clarify_admin_action",
    }
)


# ---------------- Strict Pydantic Input Models ----------------


class _EmptyArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")


class _PendingRequestsArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    count_only: bool = False


class _HostArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    host_id: Optional[str] = Field(default=None, max_length=64)


class _HistoryArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    host_id: Optional[str] = Field(default=None, max_length=64)
    window_hours: int = Field(default=24, ge=1, le=720)


class _CompareArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    metric: Literal["gpu", "cpu", "ram", "disk"] = "gpu"
    host_id: Optional[str] = Field(default=None, max_length=64)
    window_hours: int = Field(default=24, ge=1, le=168)


class _IncidentListArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Optional[str] = Field(default=None, max_length=32)
    severity: Optional[str] = Field(default=None, max_length=16)
    limit: int = Field(default=20, ge=1, le=100)


class _IdArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    target_id: str = Field(min_length=1, max_length=128)


class _ContainerStatsArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    container_id: Optional[str] = Field(default=None, max_length=128)


class _MemberArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: Optional[str] = Field(default=None, max_length=64)


class _InspectMemberArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: Optional[str] = Field(default=None, max_length=64)
    target_id: Optional[str] = Field(default=None, max_length=128)


class _LimitArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    limit: int = Field(default=20, ge=1, le=50)
    actor: Optional[str] = Field(default=None, max_length=64)


class _LogSearchArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source: Literal["backend", "worker", "proxy"] = "backend"
    keyword: str = Field(min_length=1, max_length=100)
    lines: int = Field(default=30, ge=1, le=50)


class _QueryArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: str = Field(min_length=1, max_length=120)


class _RepoArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    repo_filter: Optional[str] = Field(default=None, max_length=120)


class _WatchProposalArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    target_id: str = Field(min_length=1, max_length=128)
    metric: Literal["gpu_temperature_c", "gpu_util_percent", "storage_percent", "cpu_percent", "ram_percent", "node_status", "job_status"]
    comparator: Literal["lt", "lte", "gt", "gte", "eq"]
    threshold: float = Field(allow_inf_nan=False)
    sustained_seconds: int = Field(default=300, ge=0, le=86400)
    once: bool = True


class _ReminderProposalArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str = Field(min_length=1, max_length=200)
    in_minutes: int = Field(default=60, ge=1, le=43200)


class _ActionReasonArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    target_id: str = Field(min_length=1, max_length=128)
    reason: str = Field(default="", max_length=300)


class _ClarifyArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    raw_text: str = Field(min_length=1, max_length=300)
    target_query: Optional[str] = Field(default=None, max_length=128)
    action_hint: Optional[str] = Field(default=None, max_length=64)


class ToolSpecV4:
    def __init__(
        self,
        *,
        name: str,
        description: str,
        admin_only: bool,
        input_model: type[BaseModel],
        operation: str,
        handler: Callable[[BaseModel, ZaloPrincipal], Dict[str, Any]],
        timeout_s: float = 5.0,
    ):
        self.name = name
        self.description = description
        self.admin_only = admin_only
        self.input_model = input_model
        self.operation = operation
        self.handler = handler
        self.timeout_s = timeout_s


class SecureToolExecutor:
    """Typed schema-validated, RBAC-reverified read-only & proposal tool registry for V4."""

    FORBIDDEN_CAPABILITIES = {
        "execute_arbitrary_shell",
        "sudo_system_commands",
        "remote_ssh_execution",
        "restart_server_or_daemon",
        "delete_user_workspace",
        "docker_privileged_operations",
        "network_routing_modification",
        "raw_sql_execution",
    }

    def __init__(
        self,
        data_dir: str,
        *,
        db_manager: DatabaseManager,
        telemetry_collector: Optional[UnifiedTelemetryCollector] = None,
        incident_engine: Optional[UnifiedIncidentEngine] = None,
        identity_reloader: Optional[Callable[[ZaloPrincipal], ZaloPrincipal]] = None,
        task_service: Optional[Any] = None,
        proposal_service: Optional[Any] = None,
        service_context: Optional[Dict[str, Any]] = None,
        log_paths: Optional[Dict[str, str]] = None,
        kb_service: Optional[Any] = None,
        strict_read_gate: bool = False,
        candidate_only_mode: bool = False,
    ):
        self.data_dir = os.path.abspath(data_dir)
        self.db = db_manager
        if telemetry_collector is None:
            from app.services.zalo_assistant.telemetry_collector import UnifiedTelemetryCollector

            telemetry_collector = UnifiedTelemetryCollector(self.data_dir, db_manager=db_manager)
        if incident_engine is None:
            from app.services.zalo_assistant.incident_engine import UnifiedIncidentEngine

            incident_engine = UnifiedIncidentEngine(self.data_dir, db_manager=db_manager)
        self.telemetry = telemetry_collector
        self.incidents = incident_engine
        self.identity_reloader = identity_reloader
        self.task_service = task_service
        self.proposal_service = proposal_service
        self.kb_service = kb_service
        self.strict_read_gate = bool(strict_read_gate)
        self.candidate_only_mode = bool(candidate_only_mode)
        self.service_context: Dict[str, Any] = dict(service_context or {})
        self._call_ctx = threading.local()
        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", ".."))
        self.log_paths = dict(
            log_paths
            or {
                "backend": os.path.join(self.data_dir, "labops.log"),
                "worker": os.path.join(self.data_dir, "zalo_worker.log"),
                "proxy": os.path.join(repo_root, ".runtime", "proxy.log"),
            }
        )
        self._specs: Dict[str, ToolSpecV4] = {}
        self._register_builtin_tools()

    def _register(self, spec: ToolSpecV4) -> None:
        if spec.name in self.FORBIDDEN_CAPABILITIES:
            raise ValueError(f"Forbidden tool name: {spec.name}")
        self._specs[spec.name] = spec

    def _register_builtin_tools(self) -> None:
        self._register(ToolSpecV4(name="get_node_status", description="Trạng thái realtime các máy chủ (Workstation, Rack, freshness).", admin_only=False, input_model=_HostArgs, operation="telemetry.read", handler=self._t_get_node_status))
        self._register(ToolSpecV4(name="get_gpu_metrics", description="Thông số GPU (utilization, VRAM, nhiệt độ, host online).", admin_only=False, input_model=_HostArgs, operation="gpu.read", handler=self._t_get_gpu_metrics))
        self._register(ToolSpecV4(name="get_service_health", description="Trạng thái dịch vụ hệ thống (Docker, PostgreSQL, WireGuard, gateway).", admin_only=False, input_model=_EmptyArgs, operation="service.read", handler=self._t_get_service_health))
        self._register(ToolSpecV4(name="get_storage_usage", description="Dung lượng ổ đĩa hiện tại và phân bổ storage pool.", admin_only=False, input_model=_HostArgs, operation="storage.read", handler=self._t_get_storage_usage))
        self._register(ToolSpecV4(name="get_metric_history", description="Lịch sử metric theo cửa sổ giờ (CPU, RAM, GPU, disk growth).", admin_only=False, input_model=_HistoryArgs, operation="history.read", handler=self._t_get_metric_history))
        self._register(ToolSpecV4(name="compare_resource_metrics", description="So sánh tải hiện tại với lịch sử trước đó nếu có đủ mẫu.", admin_only=False, input_model=_CompareArgs, operation="history.compare", handler=self._t_compare_metrics))
        self._register(ToolSpecV4(name="list_incident_history", description="Danh sách sự cố hạ tầng và bảo mật theo quyền.", admin_only=False, input_model=_IncidentListArgs, operation="incident.read", handler=self._t_list_incidents))
        self._register(ToolSpecV4(name="list_my_jobs", description="Danh sách tác vụ tính toán (lọc theo quyền sở hữu).", admin_only=False, input_model=_EmptyArgs, operation="job.read", handler=self._t_list_jobs))
        self._register(ToolSpecV4(name="get_job", description="Chi tiết một job theo ID (chủ sở hữu hoặc Admin).", admin_only=False, input_model=_IdArgs, operation="job.read", handler=self._t_get_job))
        self._register(ToolSpecV4(name="get_workspace", description="Thông tin Docker workspace thuộc quyền sở hữu.", admin_only=False, input_model=_ContainerStatsArgs, operation="workspace.read", handler=self._t_get_container_stats))
        self._register(ToolSpecV4(name="get_container_stats", description="Thống kê CPU/RAM/OOM/storage của container theo exact ownership (không match prefix).", admin_only=False, input_model=_ContainerStatsArgs, operation="container.read", handler=self._t_get_container_stats))
        self._register(ToolSpecV4(name="get_gpu_allocations", description="Thống kê phân bổ GPU/VRAM theo thiết bị và tài khoản.", admin_only=False, input_model=_EmptyArgs, operation="gpu.alloc.read", handler=self._t_get_gpu_allocations))
        self._register(ToolSpecV4(name="get_member_info", description="Thông tin hồ sơ thành viên, port SSH và quota (Admin xem tất cả, Researcher chỉ xem của mình).", admin_only=False, input_model=_MemberArgs, operation="member.read", handler=self._t_get_member_info))
        self._register(ToolSpecV4(name="list_pending_requests", description="Danh sách đơn xin cấp SSH đang chờ Admin duyệt.", admin_only=True, input_model=_PendingRequestsArgs, operation="mram.read", handler=self._t_list_pending_requests))
        self._register(ToolSpecV4(name="get_request", description="Chi tiết một đơn SSH theo ID (chủ đơn hoặc Admin).", admin_only=False, input_model=_IdArgs, operation="mram.read", handler=self._t_get_request))
        self._register(ToolSpecV4(name="get_group_usage", description="Thống kê thành viên/sử dụng trong nhóm được phân công hướng dẫn.", admin_only=False, input_model=_EmptyArgs, operation="group.read", handler=self._t_get_group_usage))
        self._register(ToolSpecV4(name="get_audit_trail", description="Nhật ký kiểm toán bảo mật hệ thống (Chỉ Admin).", admin_only=True, input_model=_LimitArgs, operation="audit.read", handler=self._t_get_audit_trail))
        self._register(ToolSpecV4(name="get_vpn_status", description="Trạng thái WireGuard VPN và danh sách thiết bị (Chỉ Admin).", admin_only=True, input_model=_EmptyArgs, operation="vpn.read", handler=self._t_get_vpn_status))
        self._register(ToolSpecV4(name="search_redacted_logs", description="Tìm tối đa 50 dòng trong log được phép (Chỉ Admin, đã lọc secret).", admin_only=True, input_model=_LogSearchArgs, operation="logs.read", handler=self._t_search_redacted_logs))
        self._register(ToolSpecV4(name="get_repository_scan", description="Kết quả quét bảo mật Trivy sau clone (lọc theo quyền).", admin_only=False, input_model=_RepoArgs, operation="repo.read", handler=self._t_get_repository_scan))
        self._register(ToolSpecV4(name="search_runbooks", description="Tìm runbook khắc phục sự cố đã duyệt.", admin_only=False, input_model=_QueryArgs, operation="kb.read", handler=self._t_search_kb))
        self._register(ToolSpecV4(name="get_runbook_version", description="Đọc phiên bản cụ thể của runbook hoặc tài liệu kỹ thuật.", admin_only=False, input_model=_IdArgs, operation="kb.read", handler=self._t_get_kb_doc))
        self._register(ToolSpecV4(name="search_faq", description="Tra cứu hướng dẫn SSH, Docker, Conda và FAQ nội bộ.", admin_only=False, input_model=_QueryArgs, operation="kb.read", handler=self._t_search_kb))
        self._register(ToolSpecV4(name="list_my_tasks", description="Danh sách watch rule và tác vụ nhắc việc của bạn.", admin_only=False, input_model=_EmptyArgs, operation="task.read", handler=self._t_list_my_tasks))
        # Proposal-only tools (model proposes; NEVER executes core writes directly)
        self._register(ToolSpecV4(name="propose_watch_rule", description="Đề xuất tạo watch theo dõi ngưỡng phần cứng (cần xác nhận).", admin_only=False, input_model=_WatchProposalArgs, operation="task.propose", handler=self._t_propose_watch))
        self._register(ToolSpecV4(name="propose_reminder", description="Đề xuất đặt lịch nhắc việc một lần (cần xác nhận).", admin_only=False, input_model=_ReminderProposalArgs, operation="task.propose", handler=self._t_propose_reminder))
        self._register(ToolSpecV4(name="propose_cancel_task", description="Đề xuất hủy một task/watch hiện có.", admin_only=False, input_model=_ActionReasonArgs, operation="task.propose", handler=self._t_propose_cancel))
        self._register(ToolSpecV4(name="propose_ack", description="Đề xuất xác nhận (ack) một sự cố với mã bảo vệ.", admin_only=False, input_model=_ActionReasonArgs, operation="action.propose", handler=lambda a, p: self._t_propose_r2("ack_incident", "INCIDENT", a, p)))
        self._register(ToolSpecV4(name="propose_resolve", description="Đề xuất đóng sự cố (cần Admin xác nhận bằng mã bảo vệ & bằng chứng).", admin_only=True, input_model=_ActionReasonArgs, operation="action.propose", handler=lambda a, p: self._t_propose_r2("resolve_incident", "INCIDENT", a, p)))
        self._register(ToolSpecV4(name="propose_reject", description="Đề xuất từ chối đơn SSH (cần Admin xác nhận bằng mã bảo vệ).", admin_only=True, input_model=_ActionReasonArgs, operation="action.propose", handler=lambda a, p: self._t_propose_r2("reject_request", "SSH_REQUEST", a, p)))
        self._register(ToolSpecV4(name="propose_approval", description="Đề xuất phê duyệt cấp phát SSH/GPU (xác nhận Step-Up hoặc OTP DM 1-1).", admin_only=True, input_model=_ActionReasonArgs, operation="action.propose", handler=lambda a, p: self._t_propose_r3("approve_request", "SSH_REQUEST", a, p)))
        # Additional Read-only Admin Inspect Tools for Disambiguation & Previews
        self._register(ToolSpecV4(name="inspect_member_detail", description="Kiểm tra đầy đủ trạng thái Web, SSH, Vault, VPN, GPU của một hoặc nhiều thành viên khớp từ khóa.", admin_only=False, input_model=_InspectMemberArgs, operation="member.read", handler=self._t_inspect_member_detail))
        self._register(ToolSpecV4(name="list_member_ssh_keys", description="Liệt kê các SSH public keys của thành viên kèm key_id (Chỉ Admin).", admin_only=True, input_model=_InspectMemberArgs, operation="ssh_key.read", handler=self._t_list_member_ssh_keys))
        self._register(ToolSpecV4(name="list_member_vpn_devices", description="Liệt kê các thiết bị WireGuard VPN của thành viên kèm device_id (Chỉ Admin).", admin_only=True, input_model=_InspectMemberArgs, operation="vpn.read", handler=self._t_list_member_vpn_devices))
        self._register(ToolSpecV4(name="list_repository_requests", description="Danh sách yêu cầu kiểm duyệt kho mã Repository Guard (Chỉ Admin).", admin_only=True, input_model=_RepoArgs, operation="repo.read", handler=self._t_get_repository_scan))
        self._register(ToolSpecV4(name="list_security_scans", description="Danh sách bản quét bảo mật Security Scanner (Chỉ Admin).", admin_only=True, input_model=_RepoArgs, operation="security.read", handler=self._t_list_security_scans))
        self._register(ToolSpecV4(name="list_jobs_and_processes", description="Danh sách job và tiến trình đang chạy kèm PID/ref (Chỉ Admin).", admin_only=True, input_model=_HostArgs, operation="process.read", handler=self._t_list_jobs_and_processes))
        # Mandatory Disambiguation & 42 Admin Action Proposal Tools (ZERO silent auto-exec for R1..R4)
        self._register(ToolSpecV4(name="clarify_admin_action", description="Kiểm tra mơ hồ ý định hoặc trùng đối tượng trước khi tạo phiếu xác nhận cho Admin.", admin_only=True, input_model=_ClarifyArgs, operation="action.clarify", handler=self._t_clarify_admin_action))
        for _aid, _spec in sorted(ADMIN_ACTION_CATALOG.items()):
            self._register(
                ToolSpecV4(
                    name=f"propose_{_aid}",
                    description=f"[{_spec.risk_tier}] Đề xuất Phiếu Xác Nhận Hiểu Đúng: {_spec.title_vi} ({_spec.summary_vi}). KHÔNG tự thực thi.",
                    admin_only=(_spec.required_role.upper() == "ADMIN" and _aid != "ack_incident"),
                    input_model=_spec.args_model,
                    operation="action.propose",
                    handler=self._make_catalog_proposal_handler(_aid),
                )
            )

    def list_allowed_tool_schemas(self, principal: ZaloPrincipal, *, allowed_names: Optional[List[str]] = None) -> List[Dict[str, Any]]:
        allowed_set = set(allowed_names) if allowed_names is not None else None
        out: List[Dict[str, Any]] = []
        for name, spec in self._specs.items():
            if allowed_set is not None and name not in allowed_set:
                continue
            if spec.admin_only and not principal.is_admin:
                continue
            out.append(
                {
                    "type": "function",
                    "function": {
                        "name": name,
                        "description": spec.description,
                        "parameters": spec.input_model.model_json_schema(),
                    },
                }
            )
        return out

    def _get_kb_service(self) -> Any:
        if self.kb_service is None:
            from app.services.assistant_v4.skills_and_connectors import KnowledgeBaseService

            self.kb_service = KnowledgeBaseService(self.db)
        return self.kb_service

    def get_derived_capability_view(self, principal: ZaloPrincipal, *, config: Optional[Any] = None) -> List[Dict[str, Any]]:
        """Derived capability view generated dynamically from live registry, RBAC, flags & readiness (SYS-01)."""
        strict_reads = bool(getattr(config, "v5_strict_read_gate", self.strict_read_gate))
        write_ok = bool(getattr(config, "write_actions", True)) if config is not None else True
        ownership = (
            config.enforce_v5_ownership_policy()
            if config is not None and hasattr(config, "enforce_v5_ownership_policy")
            else "LEGACY_ACTIVE"
        )
        caps: List[Dict[str, Any]] = []
        for name, spec in self._specs.items():
            if name in self.FORBIDDEN_CAPABILITIES:
                continue
            is_proposal = name.startswith("propose_")
            is_planning = name in PLANNING_SAFE_TOOLS
            allowed = principal.is_authorized and (not spec.admin_only or principal.is_admin)
            if ownership in {"EMERGENCY_DISABLED", "ROLLBACK_RESTRICTED", "MIGRATION_IN_PROGRESS"} and not is_planning:
                avail = "DISABLED"
                reason = f"OWNERSHIP_RESTRICTED:{ownership}"
            elif not allowed:
                avail = "FORBIDDEN"
                reason = "ROLE_NOT_ALLOWED"
            elif is_proposal and name != "propose_watch_rule" and not write_ok:
                avail = "DISABLED"
                reason = "WRITE_ACTIONS_OFF"
            else:
                avail = "AVAILABLE"
                reason = "OK"
            eff_class = "PLANNING" if is_planning else ("CANDIDATE_PROPOSAL" if is_proposal else "OPERATIONAL_READ")
            caps.append(
                {
                    "capability_id": name,
                    "operation": spec.operation,
                    "class": eff_class,
                    "requires_admin_approval": (not is_planning) and (strict_reads or is_proposal),
                    "availability": avail,
                    "reason": reason,
                    "schema_version": "v5.0",
                }
            )
        return caps

    def _wrap_evidence(
        self,
        *,
        status: str,
        source_id: str,
        freshness: str = "FRESH",
        observed_at: Optional[str] = None,
        data: Any = None,
        error_code: Optional[str] = None,
        evidence_ref: Optional[str] = None,
        source_type: str = "LIVE_PROBE",
        entity_type: str = "SYSTEM",
        entity_id: str = "",
        authority: str = "RUNTIME_OBSERVATION",
        version: Optional[str] = None,
        limitations: Optional[List[str]] = None,
        truncated: bool = False,
        require_explicit_timestamp: bool = False,
    ) -> Dict[str, Any]:
        ev_id = evidence_ref or f"evd-{uuid.uuid4().hex[:8]}"
        ret_at = _utcnow_iso()
        if require_explicit_timestamp and not observed_at:
            eff_freshness = "UNKNOWN"
            eff_obs = None
        else:
            eff_obs = observed_at or ret_at
            eff_freshness = freshness
        return {
            "evidence_id": ev_id,
            "source_type": source_type,
            "status": status,
            "observed_at": eff_obs,
            "retrieved_at": ret_at,
            "freshness": eff_freshness,
            "source_id": source_id,
            "entity_type": entity_type,
            "entity_id": entity_id,
            "authority": authority,
            "version": version,
            "data": redact_sensitive_payload(redact_payload(data)) if data is not None else {},
            "limitations": [redact_v5_secret_lane(str(x)) for x in (limitations or [])],
            "truncated": bool(truncated),
            "next_cursor": None,
            "error_code": error_code,
            "evidence_ref": ev_id,
        }

    def _write_audit(self, *, corr_id: str, principal: ZaloPrincipal, source: str, question: str, tool_name: str, args: Any, allowed: bool, status: str, dur_ms: int, summary: str) -> None:
        try:
            safe_args = redact_sensitive_payload(args) if isinstance(args, dict) else {}
            safe_args = redact_payload(safe_args)
            with self.db.session_scope() as session:
                session.add(
                    AgentToolAuditRecord(
                        id=f"taud4-{uuid.uuid4().hex[:11]}",
                        correlation_id=corr_id,
                        actor_username=principal.username or principal.zalo_user_id or "anonymous",
                        actor_role=principal.role,
                        zalo_user_id=principal.zalo_user_id or None,
                        source=source,
                        question_snippet=redact_text(question)[:250],
                        tool_name=tool_name,
                        tool_args_json=safe_args,
                        rbac_allowed=allowed,
                        status=status,
                        duration_ms=dur_ms,
                        result_summary=redact_text(summary)[:800],
                        created_at=datetime.now(timezone.utc),
                    )
                )
        except Exception:
            pass

    @staticmethod
    def _validate_read_permit(
        permit: Optional[ExecutionPermitV5],
        *,
        tool_name: str,
        validated_args: BaseModel,
        principal: ZaloPrincipal,
    ) -> Optional[str]:
        if permit is None:
            return "READ_APPROVAL_REQUIRED"
        if permit.unit_kind != "OPERATIONAL_READ":
            return "PERMIT_CLASS_MISMATCH"
        now = datetime.now(timezone.utc)
        exp = permit.expires_at if permit.expires_at.tzinfo else permit.expires_at.replace(tzinfo=timezone.utc)
        if now > exp:
            return "PERMIT_EXPIRED"
        if permit.allowed_tools and tool_name not in permit.allowed_tools:
            return "PERMIT_TOOL_OUT_OF_SCOPE"
        if permit.target_refs and "*" not in permit.target_refs:
            arg_d = validated_args.model_dump()
            for k in ("target_id", "username", "host_id", "container_id"):
                val = str(arg_d.get(k) or "").strip().lstrip("@")
                if val and val not in permit.target_refs:
                    return "PERMIT_TARGET_OUT_OF_SCOPE"
        return None

    def execute_tool(
        self,
        tool_name: str,
        raw_args: Optional[Dict[str, Any]],
        principal: ZaloPrincipal,
        *,
        allowed_tool_names: Optional[List[str]] = None,
        correlation_id: str = "",
        source: str = "zalo",
        question: str = "",
        chat_id: str = "",
        execution_permit: Optional[ExecutionPermitV5] = None,
        deadline_monotonic: Optional[float] = None,
        candidate_only_mode: Optional[bool] = None,
        strict_read_gate: Optional[bool] = None,
    ) -> Dict[str, Any]:
        t0 = time.monotonic()
        corr = correlation_id or f"corr-{uuid.uuid4().hex[:8]}"
        eff_candidate_only = self.candidate_only_mode if candidate_only_mode is None else bool(candidate_only_mode)
        eff_strict_reads = self.strict_read_gate if strict_read_gate is None else bool(strict_read_gate)

        # Reload verified principal identity (never trust model-supplied identity)
        eff_principal = self.identity_reloader(principal) if self.identity_reloader else principal
        if not eff_principal.is_authorized or eff_principal.role == "ANONYMOUS":
            res = self._wrap_evidence(status="DENIED", source_id="auth", error_code="UNAUTHORIZED")
            self._write_audit(corr_id=corr, principal=eff_principal, source=source, question=question, tool_name=tool_name, args=raw_args, allowed=False, status="UNAUTHORIZED", dur_ms=0, summary="Unauthorized caller")
            return res

        if tool_name in self.FORBIDDEN_CAPABILITIES or tool_name not in self._specs:
            res = self._wrap_evidence(status="DENIED", source_id="tool_registry", error_code="TOOL_NOT_ALLOWED")
            self._write_audit(corr_id=corr, principal=eff_principal, source=source, question=question, tool_name=tool_name, args=raw_args, allowed=False, status="TOOL_NOT_ALLOWED", dur_ms=0, summary="Blocked unregistered/forbidden tool")
            return res

        if allowed_tool_names is not None and tool_name not in set(allowed_tool_names):
            res = self._wrap_evidence(status="DENIED", source_id="skill_policy", error_code="SKILL_TOOL_DENIED")
            self._write_audit(corr_id=corr, principal=eff_principal, source=source, question=question, tool_name=tool_name, args=raw_args, allowed=False, status="PERMISSION_DENIED", dur_ms=0, summary="Tool excluded from active skill")
            return res

        spec = self._specs[tool_name]
        if spec.admin_only and not eff_principal.is_admin:
            res = self._wrap_evidence(status="DENIED", source_id="rbac", error_code="PERMISSION_DENIED")
            self._write_audit(corr_id=corr, principal=eff_principal, source=source, question=question, tool_name=tool_name, args=raw_args, allowed=False, status="PERMISSION_DENIED", dur_ms=0, summary="Admin role required")
            return res

        try:
            validated_args = spec.input_model.model_validate(raw_args or {})
        except ValidationError as exc:
            res = self._wrap_evidence(status="ERROR", source_id="validator", error_code="INVALID_ARGUMENTS", data={"detail": str(exc)[:250]})
            self._write_audit(corr_id=corr, principal=eff_principal, source=source, question=question, tool_name=tool_name, args=raw_args, allowed=True, status="INVALID_ARGS", dur_ms=0, summary="Schema validation failed")
            return res

        # Pre-approval Retrieval Boundary (ADM-01 / F15 / F18):
        # Planning tools (KB, own task list, clarify) and pure candidate proposers don't need read permit;
        # ALL operational reads require verified OPERATIONAL_READ permit when strict_read_gate or explicit permit is checked!
        is_planning_or_candidate = (tool_name in PLANNING_SAFE_TOOLS) or tool_name.startswith("propose_")
        if not is_planning_or_candidate and (eff_strict_reads or execution_permit is not None):
            permit_err = self._validate_read_permit(
                execution_permit,
                tool_name=tool_name,
                validated_args=validated_args,
                principal=eff_principal,
            )
            if permit_err is not None:
                vargs = redact_sensitive_payload(validated_args.model_dump())
                res = self._wrap_evidence(
                    status=("APPROVAL_REQUIRED_CANDIDATE" if (permit_err == "READ_APPROVAL_REQUIRED" and eff_candidate_only) else ("APPROVAL_REQUIRED" if permit_err == "READ_APPROVAL_REQUIRED" else "DENIED")),
                    source_id="approval_gate",
                    error_code=permit_err,
                    data={
                        "tool": tool_name,
                        "requires_admin_confirmation": True,
                        "note": "Công cụ đọc này cần Admin xác nhận trước; không gọi lại trong lượt này.",
                    },
                )
                if permit_err == "READ_APPROVAL_REQUIRED" and eff_candidate_only:
                    inferred_target = str(
                        vargs.get("username")
                        or vargs.get("target_id")
                        or vargs.get("host_id")
                        or vargs.get("container_id")
                        or ("all" if eff_principal.is_admin else eff_principal.username)
                    ).strip().lstrip("@")
                    inferred_ttype = (
                        "MEMBER"
                        if (vargs.get("username") or "member" in tool_name or tool_name == "get_group_usage")
                        else ("HOST" if vargs.get("host_id") or "node" in tool_name or "storage" in tool_name else "SYSTEM")
                    )
                    res["_candidate"] = {
                        "candidate_id": f"cand-{uuid.uuid4().hex[:10]}",
                        "unit_kind": "OPERATIONAL_READ",
                        "action_id": "read_metrics",
                        "tool_name": tool_name,
                        "target_type": inferred_ttype,
                        "target_id": inferred_target or "all",
                        "args": vargs,
                    }
                self._write_audit(
                    corr_id=corr,
                    principal=eff_principal,
                    source=source,
                    question=question,
                    tool_name=tool_name,
                    args=vargs,
                    allowed=False,
                    status=permit_err,
                    dur_ms=0,
                    summary=f"Blocked by pre-approval read boundary ({permit_err})",
                )
                return res

        eff_timeout = spec.timeout_s
        if deadline_monotonic is not None:
            rem = deadline_monotonic - time.monotonic()
            if rem <= 0.05:
                res = self._wrap_evidence(status="ERROR", source_id=tool_name, error_code="TOOL_DEADLINE_EXCEEDED")
                self._write_audit(corr_id=corr, principal=eff_principal, source=source, question=question, tool_name=tool_name, args=validated_args.model_dump(), allowed=True, status="TIMEOUT", dur_ms=0, summary="Deadline expired before dispatch")
                return res
            eff_timeout = min(spec.timeout_s, rem)

        pool = ThreadPoolExecutor(max_workers=1)
        try:
            def _run_tool_in_worker() -> Dict[str, Any]:
                self._call_ctx.chat_id = chat_id or source
                self._call_ctx.candidate_only_mode = eff_candidate_only
                self._call_ctx.strict_read_gate = eff_strict_reads
                return spec.handler(validated_args, eff_principal)

            fut = pool.submit(_run_tool_in_worker)
            res = fut.result(timeout=eff_timeout)
            status = str(res.get("status") or "OK")
        except PermissionError as exc:
            res = self._wrap_evidence(status="DENIED", source_id=tool_name, error_code="PERMISSION_DENIED", data={"detail": str(exc)[:200]})
            status = "PERMISSION_DENIED"
        except FuturesTimeoutError:
            res = self._wrap_evidence(status="ERROR", source_id=tool_name, error_code="TOOL_TIMEOUT")
            status = "TIMEOUT"
        except Exception as exc:
            res = self._wrap_evidence(status="ERROR", source_id=tool_name, error_code="TOOL_EXECUTION_ERROR", data={"detail": str(exc)[:200]})
            status = "FAILED"
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

        dur_ms = int((time.monotonic() - t0) * 1000)
        safe_summary_obj = redact_sensitive_payload(res)
        self._write_audit(
            corr_id=corr,
            principal=eff_principal,
            source=source,
            question=question,
            tool_name=tool_name,
            args=validated_args.model_dump(),
            allowed=status != "PERMISSION_DENIED",
            status=status,
            dur_ms=dur_ms,
            summary=json.dumps(safe_summary_obj, ensure_ascii=False, default=str)[:400],
        )
        return res

    def execute_approved_read_bundle(
        self,
        *,
        permit: ExecutionPermitV5,
        steps: List[Dict[str, Any]],
        principal: ZaloPrincipal,
        correlation_id: str = "",
        source: str = "zalo",
        question: str = "",
        chat_id: str = "",
        deadline_monotonic: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Execute a bounded fixed OPERATIONAL_READ bundle in parallel under a single verified Admin permit (A03)."""
        if permit.unit_kind != "OPERATIONAL_READ":
            return {"status": "DENIED", "error_code": "PERMIT_CLASS_MISMATCH", "results": []}
        if len(steps) > permit.max_calls:
            return {"status": "DENIED", "error_code": "READ_BUNDLE_LIMIT_EXCEEDED", "results": []}

        t_end = deadline_monotonic or (time.monotonic() + 30.0)
        results: List[Dict[str, Any]] = []
        max_w = min(4, max(1, len(steps)))
        pool = ThreadPoolExecutor(max_workers=max_w)
        try:
            futs = []
            for idx, st in enumerate(steps):
                tname = str(st.get("tool") or "")
                targs = dict(st.get("args") or {})
                sid = str(st.get("step_id") or f"r{idx+1}")
                fut = pool.submit(
                    self.execute_tool,
                    tname,
                    targs,
                    principal,
                    correlation_id=correlation_id or permit.unit_id,
                    source=source,
                    question=question,
                    chat_id=chat_id,
                    execution_permit=permit,
                    deadline_monotonic=t_end,
                )
                futs.append((sid, tname, fut))

            for sid, tname, fut in futs:
                rem = max(0.5, t_end - time.monotonic())
                try:
                    out = fut.result(timeout=rem)
                except FuturesTimeoutError:
                    out = self._wrap_evidence(status="ERROR", source_id=tname, error_code="BUNDLE_TIMEOUT", freshness="UNKNOWN")
                results.append({"step_id": sid, "tool": tname, "evidence": out})
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

        return {
            "status": "OK",
            "unit_id": permit.unit_id,
            "permit_id": permit.permit_id,
            "steps_executed": len(results),
            "results": results,
        }

    # ---------------- Individual Handlers ----------------

    def _t_get_node_status(self, args: _HostArgs, principal: ZaloPrincipal) -> Dict[str, Any]:
        snap = self.telemetry.collect_snapshot()
        hosts = snap.get("hosts") or []
        if args.host_id:
            hid = args.host_id.strip().lower()
            hosts = [h for h in hosts if str(h.get("host_id") or "").lower() == hid or str(h.get("hostname") or "").lower() == hid]
        obs_at = snap.get("collected_at")
        fresh = hosts[0].get("freshness_status") if hosts else compute_evidence_freshness(obs_at)
        return self._wrap_evidence(
            status="OK",
            source_id="telemetry_collector",
            source_type="LIVE_PROBE",
            entity_type="HOST",
            entity_id=args.host_id or "cluster",
            observed_at=obs_at,
            freshness=str(fresh or "UNKNOWN"),
            require_explicit_timestamp=True,
            data={"overall_health": snap.get("overall_health"), "hosts": hosts},
        )

    def _t_get_gpu_metrics(self, args: _HostArgs, principal: ZaloPrincipal) -> Dict[str, Any]:
        snap = self.telemetry.collect_snapshot()
        gpus = snap.get("gpus") or []
        if args.host_id:
            hid = args.host_id.strip().lower()
            gpus = [g for g in gpus if str(g.get("host_id") or "").lower() == hid]
        if not principal.is_admin:
            gpus = [{**g, "allocations": [a for a in (g.get("allocations") or []) if a.get("username") == principal.username]} for g in gpus]
        return self._wrap_evidence(status="OK", source_id="telemetry_collector:gpu", observed_at=snap.get("collected_at"), data={"gpus": gpus})

    def _t_get_service_health(self, args: _EmptyArgs, principal: ZaloPrincipal) -> Dict[str, Any]:
        snap = self.telemetry.collect_snapshot()
        return self._wrap_evidence(status="OK", source_id="telemetry_collector:services", observed_at=snap.get("collected_at"), data={"services": snap.get("services") or {}})

    def _t_get_storage_usage(self, args: _HostArgs, principal: ZaloPrincipal) -> Dict[str, Any]:
        snap = self.telemetry.collect_snapshot()
        hosts = snap.get("hosts") or []
        if args.host_id:
            hid = args.host_id.strip().lower()
            hosts = [h for h in hosts if str(h.get("host_id") or "").lower() == hid]
        storage = [{"host_id": h.get("host_id"), "hostname": h.get("hostname"), "status": h.get("status"), "disk_used_tb": h.get("disk_used_tb"), "disk_total_tb": h.get("disk_total_tb"), "disk_usage_percent": h.get("disk_usage_percent")} for h in hosts]
        return self._wrap_evidence(status="OK", source_id="telemetry_collector:storage", observed_at=snap.get("collected_at"), data={"storage": storage})

    def _t_get_metric_history(self, args: _HistoryArgs, principal: ZaloPrincipal) -> Dict[str, Any]:
        hist = self.telemetry.get_history_kpis(host_id=args.host_id, window_hours=args.window_hours)
        if int(hist.get("sample_count") or 0) == 0:
            return self._wrap_evidence(status="INSUFFICIENT_HISTORY", source_id="telemetry_history", freshness="MISSING", data=hist, error_code="NO_HISTORICAL_SAMPLES")
        return self._wrap_evidence(status="OK", source_id="telemetry_history", data=hist)

    def _t_compare_metrics(self, args: _CompareArgs, principal: ZaloPrincipal) -> Dict[str, Any]:
        snap = self.telemetry.collect_snapshot()
        hist = self.telemetry.get_history_kpis(host_id=args.host_id, window_hours=args.window_hours)
        if int(hist.get("sample_count") or 0) < 2:
            return self._wrap_evidence(
                status="INSUFFICIENT_HISTORY",
                source_id="telemetry_history",
                freshness="MISSING",
                observed_at=snap.get("collected_at"),
                error_code="INSUFFICIENT_HISTORY",
                data={"metric": args.metric, "current_snapshot": {"hosts": snap.get("hosts"), "gpus": snap.get("gpus")}, "message": "Chưa đủ mẫu lịch sử (sample_count < 2) để so sánh trung thực với kỳ trước."},
            )
        return self._wrap_evidence(
            status="OK",
            source_id="telemetry_history",
            observed_at=snap.get("collected_at"),
            data={"metric": args.metric, "history_kpis": hist, "current_hosts": snap.get("hosts"), "current_gpus": snap.get("gpus")},
        )

    def _t_list_incidents(self, args: _IncidentListArgs, principal: ZaloPrincipal) -> Dict[str, Any]:
        owner_f = None if principal.is_admin else principal.username
        items = self.incidents.list_incidents(status=args.status, severity=args.severity, owner_id=owner_f, limit=args.limit)
        return self._wrap_evidence(status="OK", source_id="incident_engine", data={"incidents": items})

    def _t_list_jobs(self, args: _EmptyArgs, principal: ZaloPrincipal) -> Dict[str, Any]:
        snap = self.telemetry.collect_snapshot()
        jobs = snap.get("jobs") or []
        if not principal.is_admin:
            jobs = [j for j in jobs if j.get("owner") == principal.username]
        return self._wrap_evidence(status="OK", source_id="telemetry_collector:jobs", observed_at=snap.get("collected_at"), data={"jobs": jobs[:50]})

    def _t_get_job(self, args: _IdArgs, principal: ZaloPrincipal) -> Dict[str, Any]:
        snap = self.telemetry.collect_snapshot()
        job = next((j for j in (snap.get("jobs") or []) if str(j.get("id") or "") == args.target_id), None)
        if job is None:
            return self._wrap_evidence(status="ERROR", source_id="jobs", error_code="JOB_NOT_FOUND")
        if not principal.is_admin and job.get("owner") != principal.username:
            raise PermissionError("Bạn không có quyền xem job của thành viên khác.")
        return self._wrap_evidence(status="OK", source_id="jobs", observed_at=snap.get("collected_at"), data={"job": job})

    def _t_get_container_stats(self, args: _ContainerStatsArgs, principal: ZaloPrincipal) -> Dict[str, Any]:
        snap = self.telemetry.collect_snapshot()
        workspaces = list(snap.get("workspaces") or [])
        if not principal.is_admin:
            authorized = [w for w in workspaces if str(w.get("owner") or "") == principal.username]
        else:
            authorized = workspaces

        if args.container_id is None:
            return self._wrap_evidence(status="OK", source_id="workspace_controller", observed_at=snap.get("collected_at"), data={"containers": authorized})

        target = args.container_id.strip()
        # Exact DB/controller ID or exact workspace name match ONLY — NEVER prefix match!
        matched = [
            w
            for w in workspaces
            if str(w.get("id") or "") == target or str(w.get("name") or "") == target or str(w.get("container_id") or "") == target
        ]
        if not matched:
            return self._wrap_evidence(status="ERROR", source_id="workspace_controller", error_code="CONTAINER_NOT_FOUND")
        if not principal.is_admin and str(matched[0].get("owner") or "") != principal.username:
            raise PermissionError("Không được phép xem thống kê container thuộc tài khoản khác.")
        return self._wrap_evidence(status="OK", source_id="workspace_controller", observed_at=snap.get("collected_at"), data={"container": matched[0]})

    def _t_get_gpu_allocations(self, args: _EmptyArgs, principal: ZaloPrincipal) -> Dict[str, Any]:
        try:
            lsvc = self._get_runtime_services().get("labops_service")
            if lsvc is None:
                from app.services.labops_service import service as core_svc

                lsvc = core_svc
            groups = lsvc.get_gpu_allocations_by_device()
        except Exception:
            groups = []
        if not principal.is_admin:
            groups = [{**g, "accounts": [a for a in (g.get("accounts") or []) if a.get("username") == principal.username]} for g in groups]
        return self._wrap_evidence(status="OK", source_id="gpu_scheduler", data={"groups": groups})

    def _t_get_member_info(self, args: Any, principal: ZaloPrincipal) -> Dict[str, Any]:
        raw_ident = getattr(args, "username", None) or getattr(args, "target_id", None) or principal.username
        target_user = str(raw_ident).strip().lstrip("@")
        target_lower = target_user.lower()
        if not principal.is_admin and target_lower != principal.username.lower():
            raise PermissionError("Chỉ Admin được phép tra cứu hồ sơ thành viên khác.")
        m: Optional[Dict[str, Any]] = None
        source_id = "labops_service:members"
        try:
            lsvc = self._get_runtime_services().get("labops_service")
            if lsvc is None:
                from app.services.labops_service import service as core_svc

                lsvc = core_svc

            m = next(
                (
                    x
                    for x in getattr(lsvc, "members", []) or []
                    if str(x.get("username") or "").strip().lower() == target_lower
                    or str(x.get("id") or "").strip().lower() == target_lower
                ),
                None,
            )
        except Exception:
            m = None

        profile_meta: Dict[str, Any] = {}
        if hasattr(self, "db") and self.db is not None:
            try:
                with self.db.session_scope() as session:
                    rec = session.execute(
                        select(MemberProfileRecord).where(MemberProfileRecord.username == target_lower)
                    ).scalars().first()
                    if rec is not None:
                        sup_rec = (
                            session.get(MemberProfileRecord, rec.primary_supervisor_id)
                            if rec.primary_supervisor_id
                            else None
                        )
                        profile_meta = {
                            "username": rec.username,
                            "full_name": rec.full_name,
                            "email": rec.email,
                            "member_code": rec.member_code,
                            "member_category": rec.member_category,
                            "department_class": rec.department_class,
                            "supervisor_name": sup_rec.full_name if sup_rec else None,
                            "web_account_status": rec.web_account_status,
                            "ssh_access_state": rec.ssh_access_state,
                        }
                        if m is None:
                            source_id = "db:member_profiles"
                            m = {
                                "username": rec.username,
                                "full_name": rec.full_name,
                                "email": rec.email,
                                "role": rec.member_category or "RESEARCHER",
                                "status": rec.ssh_access_state or rec.web_account_status,
                            }
            except Exception:
                pass

        if m is None and (target_lower == "admin" or (target_lower == principal.username.lower() and principal.is_admin)):
            source_id = "identity_rbac:admin"
            m = {
                "username": target_user,
                "full_name": principal.display_name or "LabOps Administrator",
                "role": "ADMIN",
                "status": "ACTIVE",
                "assigned_server": "workstation",
                "workspace_name": "admin-control-plane",
                "ssh_port": None,
                "storage_quota_gb": None,
                "cpu_limit_cores": None,
                "ram_limit_gb": None,
                "gpu_permissions": ["FULL_ACCESS"],
            }

        recent_reqs: List[Dict[str, Any]] = []
        try:
            from app.services.mram_service import mram_service

            reqs = mram_service.list_requests_for_member(target_lower)
            recent_reqs = reqs[:5]
            if m is None and recent_reqs:
                source_id = "mram_service:requests"
                first_r = recent_reqs[0]
                m = {
                    "username": first_r.get("username") or target_lower,
                    "full_name": first_r.get("full_name") or target_user,
                    "role": first_r.get("member_category") or "STUDENT",
                    "status": first_r.get("status") or "PENDING_APPROVAL",
                }
        except Exception:
            recent_reqs = []

        if m is None:
            return self._wrap_evidence(status="ERROR", source_id="members", error_code="MEMBER_NOT_FOUND")
        safe = {
            "username": m.get("username") or profile_meta.get("username"),
            "full_name": m.get("full_name") or m.get("fullName") or profile_meta.get("full_name"),
            "email": m.get("email") or profile_meta.get("email"),
            "member_code": profile_meta.get("member_code"),
            "member_category": profile_meta.get("member_category"),
            "department_class": profile_meta.get("department_class"),
            "supervisor_name": profile_meta.get("supervisor_name"),
            "web_account_status": profile_meta.get("web_account_status"),
            "ssh_access_state": profile_meta.get("ssh_access_state"),
            "role": m.get("role"),
            "status": m.get("status"),
            "assigned_server": m.get("assigned_server"),
            "workspace_name": m.get("workspace_name"),
            "ssh_port": m.get("ssh_port"),
            "storage_quota_gb": m.get("storage_quota_gb"),
            "cpu_limit_cores": m.get("cpu_limit_cores"),
            "ram_limit_gb": m.get("ram_limit_gb"),
            "gpu_permissions": m.get("gpu_permissions"),
            "recent_ssh_requests": recent_reqs,
        }
        return self._wrap_evidence(status="OK", source_id=source_id, data={"member": safe})

    def _collect_ssh_decision_context(self) -> tuple[Dict[str, Any], List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
        """Bounded shared read (1 telemetry snapshot, 1 incident query, 1 allocation map) — zero N+1 queries."""
        snap: Dict[str, Any] = {}
        try:
            if self.telemetry is not None:
                snap = self.telemetry.collect_snapshot() or {}
        except Exception:
            snap = {}

        incs: List[Dict[str, Any]] = []
        try:
            if self.incidents is not None and hasattr(self.incidents, "list_incidents"):
                incs = list(self.incidents.list_incidents(limit=100) or [])
            elif self.db is not None:
                with self.db.session_scope() as s:
                    rows = s.execute(select(IncidentRecord).limit(100)).scalars().all()
                    incs = [
                        {
                            "incident_id": r.incident_id,
                            "event_type": r.event_type,
                            "severity": r.severity,
                            "status": r.status,
                            "resource_id": r.resource_id,
                            "host_id": r.host_id,
                            "title": r.title,
                            "detected_at": r.detected_at.isoformat() if r.detected_at else None,
                        }
                        for r in rows
                    ]
        except Exception:
            incs = []

        allocs: List[Dict[str, Any]] = []
        pools: List[Dict[str, Any]] = []
        try:
            lsvc = self._get_runtime_services().get("labops_service")
            if lsvc is not None:
                if hasattr(lsvc, "get_gpu_allocations_by_device"):
                    allocs = list(lsvc.get_gpu_allocations_by_device() or [])
                pools = list(getattr(lsvc, "storage_pools", []) or [])
        except Exception:
            pass
        return snap, incs, allocs, pools

    def _resolve_mram_service(self) -> Any:
        mram_svc = self._get_runtime_services().get("mram_service")
        if mram_svc is not None:
            return mram_svc
        from app.services.mram_service import MramService, mram_service as global_mram

        if getattr(global_mram, "db", None) is self.db:
            return global_mram
        return MramService(data_dir=self.data_dir, db_manager=self.db)

    @staticmethod
    def _build_ssh_presented_items(enriched: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for idx, item in enumerate(enriched[:25], 1):
            uname = str(item.get("username") or "")
            fname = str(item.get("full_name") or uname or item.get("id") or "")
            gpu_tag = "kèm GPU" if item.get("gpu_requested") else "CPU/Storage"
            dur = f"{item['requested_duration_days']} ngày" if item.get("requested_duration_days") else ""
            rec = dict(item.get("recommendation") or {})
            out.append(
                {
                    "ordinal": idx,
                    "display_index": idx,
                    "entity_type": "SSH_REQUEST",
                    "entity_id": str(item.get("id") or ""),
                    "label": f"{fname} (@{uname}) — xin SSH ({gpu_tag}{', ' + dur if dur else ''})",
                    "displayed_text": f"{fname} (`@{uname}`)",
                    "actor_or_member": uname or None,
                    "host_id": item.get("recommended_host") or rec.get("recommended_host_id"),
                    "status": str(item.get("status") or "PENDING_APPROVAL"),
                    "issue_category": "ssh_access_request",
                    "group_key": "pending_decisions",
                    "presentation_status": "SHOWN",
                    "metadata": {
                        "full_name": fname,
                        "username": uname,
                        "gpu_requested": bool(item.get("gpu_requested")),
                        "requested_duration_days": item.get("requested_duration_days"),
                        "review_expires_at": item.get("review_expires_at"),
                        "recommended_host": item.get("recommended_host") or rec.get("recommended_host_id"),
                        "recommended_gpu_devices": [rec["gpu_uuid"]] if rec.get("gpu_uuid") else [],
                        "recommended_pool_id": item.get("recommended_pool_id") or rec.get("recommended_pool_id"),
                        "recommended_mount_point": item.get("recommended_mount_point") or rec.get("recommended_mount_point"),
                        "recommended_cpu_cores": rec.get("cpu_cores"),
                        "recommended_ram_gb": rec.get("ram_gb"),
                        "recommended_storage_gb": rec.get("storage_quota_gb"),
                        "recommended_gpu_mode": rec.get("gpu_mode"),
                        "recommended_gpu_vram_gb": rec.get("gpu_vram_gb"),
                    },
                }
            )
        return out

    def _t_list_pending_requests(self, args: _PendingRequestsArgs, principal: ZaloPrincipal) -> Dict[str, Any]:
        from app.services.assistant_v5.response_intelligence import build_ssh_requests_decision_support

        mram_svc = self._resolve_mram_service()
        is_count = bool(getattr(args, "count_only", False))
        try:
            all_pending = list(
                mram_svc.list_requests_for_admin(
                    status_filter="PENDING_APPROVAL,NEED_INFO",
                    include_details=(not is_count),
                )
            )
        except TypeError:
            all_pending = list(mram_svc.list_requests_for_admin(status_filter="PENDING_APPROVAL,NEED_INFO"))
        if is_count:
            lightweight_reqs = [
                {
                    "id": str(r.get("id") or ""),
                    "username": r.get("username"),
                    "full_name": r.get("full_name") or r.get("username"),
                    "gpu_requested": bool(r.get("gpu_requested")),
                    "status": r.get("status"),
                    "submitted_at": r.get("submitted_at"),
                    "review_expires_at": r.get("review_expires_at"),
                    "remaining_review_seconds": r.get("remaining_review_seconds"),
                    "recommendation": dict(r.get("recommendation") or {}),
                }
                for r in all_pending[:15]
            ]
            return self._wrap_evidence(
                status="OK",
                source_id="mram_service",
                observed_at=datetime.now(timezone.utc).isoformat(),
                freshness="FRESH",
                data={
                    "pending_count": len(all_pending),
                    "count_only": True,
                    "requests": lightweight_reqs,
                },
            )
        enriched: List[Dict[str, Any]] = []
        for r in all_pending[:15]:
            item = dict(r)
            rec = item.get("recommendation") or {}
            if not rec.get("recommended_pool_id"):
                try:
                    rec = mram_svc.compute_resource_recommendation(
                        member_category=str(item.get("member_category") or "STUDENT"),
                        requested_duration_days=item.get("requested_duration_days"),
                        gpu_requested=bool(item.get("gpu_requested")),
                    )
                    item["recommendation"] = rec
                except Exception:
                    pass
            rat = rec.get("rationale") or {}
            item["supervisor_name"] = item.get("supervisor_name") or "Chưa khai báo"
            item["registration_reason"] = str(item.get("registration_reason") or "").strip()
            item["ssh_purpose"] = str(item.get("ssh_purpose") or "").strip()
            item["expected_tasks"] = str(item.get("expected_tasks") or "").strip()
            item["gpu_requested"] = bool(item.get("gpu_requested"))
            item["gpu_justification"] = str(item.get("gpu_justification") or "").strip()
            item["requested_duration_days"] = item.get("requested_duration_days")
            item["remaining_sla_hours"] = round(int(item.get("remaining_review_seconds") or 0) / 3600.0, 1)
            item["recommended_host"] = rec.get("recommended_host_id") or "workstation"
            item["recommended_pool_id"] = rec.get("recommended_pool_id")
            item["recommended_mount_point"] = rec.get("recommended_mount_point")
            item["recommended_free_gib"] = rat.get("chosen_pool_net_allocatable_gib")
            item["recommended_member_count"] = rat.get("chosen_pool_assigned_members")
            item["recommended_spec"] = (
                f"{rec.get('cpu_cores', 4)}C/{rec.get('ram_gb', 16)}G/"
                f"{rec.get('storage_quota_gb', 50)}GiB, GPU={rec.get('gpu_mode', 'NONE')}"
            )
            enriched.append(item)

        snap, incs, allocs, pools = self._collect_ssh_decision_context()
        decision_support = build_ssh_requests_decision_support(
            requests=enriched,
            fleet_snapshot=snap,
            active_incidents=incs,
            gpu_allocations=allocs,
            storage_pools=pools,
        )
        return self._wrap_evidence(
            status="OK",
            source_id="mram_service",
            observed_at=snap.get("collected_at"),
            freshness="FRESH",
            data={
                "pending_count": len(all_pending),
                "requests": enriched,
                "decision_support": decision_support.model_dump(mode="json"),
                "presented_items": self._build_ssh_presented_items(enriched),
            },
        )

    def _t_get_request(self, args: _IdArgs, principal: ZaloPrincipal) -> Dict[str, Any]:
        from app.services.assistant_v5.response_intelligence import build_ssh_requests_decision_support

        mram_svc = self._resolve_mram_service()
        detail = mram_svc.get_request_detail(args.target_id, viewer_username=principal.username, is_admin=principal.is_admin)
        snap, incs, allocs, pools = self._collect_ssh_decision_context()
        decision_support = build_ssh_requests_decision_support(
            requests=[detail],
            fleet_snapshot=snap,
            active_incidents=incs,
            gpu_allocations=allocs,
            storage_pools=pools,
        )
        return self._wrap_evidence(
            status="OK",
            source_id="mram_service",
            observed_at=snap.get("collected_at"),
            freshness="FRESH",
            data={
                "request": detail,
                "decision_support": decision_support.model_dump(mode="json"),
                "presented_items": self._build_ssh_presented_items([detail]),
            },
        )

    def _t_get_group_usage(self, args: _EmptyArgs, principal: ZaloPrincipal) -> Dict[str, Any]:
        with self.db.session_scope() as session:
            if principal.is_admin:
                assigns = session.execute(select(SupervisorAssignmentRecord).where(SupervisorAssignmentRecord.is_active.is_(True))).scalars().all()
            else:
                prof = session.execute(select(MemberProfileRecord).where(MemberProfileRecord.username == principal.username)).scalars().first()
                if prof is None:
                    raise PermissionError("Bạn không có quyền xem dữ liệu nhóm hướng dẫn.")
                assigns = session.execute(
                    select(SupervisorAssignmentRecord).where(
                        SupervisorAssignmentRecord.supervisor_member_id == prof.member_id,
                        SupervisorAssignmentRecord.is_active.is_(True),
                    )
                ).scalars().all()
                if not assigns:
                    raise PermissionError("Tài khoản chưa được phân công nhóm sinh viên hướng dẫn hợp lệ.")
            student_ids = [a.student_member_id for a in assigns]
            students = (
                session.execute(select(MemberProfileRecord).where(MemberProfileRecord.member_id.in_(student_ids))).scalars().all()
                if student_ids
                else []
            )
            return self._wrap_evidence(
                status="OK",
                source_id="supervisor_assignments",
                data={"students": [{"username": s.username, "full_name": s.full_name, "ssh_access_state": s.ssh_access_state} for s in students]},
            )

    def _t_get_audit_trail(self, args: _LimitArgs, principal: ZaloPrincipal) -> Dict[str, Any]:
        with self.db.session_scope() as session:
            stmt = select(AuditEventRecord)
            if args.actor:
                stmt = stmt.where(AuditEventRecord.actor == args.actor)
            rows = session.execute(stmt.order_by(AuditEventRecord.timestamp.desc()).limit(args.limit)).scalars().all()
            return self._wrap_evidence(
                status="OK",
                source_id="audit_events",
                data={"events": [{"id": r.id, "timestamp": r.timestamp, "actor": r.actor, "action": r.action, "target_type": r.target_type, "target_id": r.target_id, "result": r.result, "details": redact_text(r.details)} for r in rows]},
            )

    def _t_get_vpn_status(self, args: _EmptyArgs, principal: ZaloPrincipal) -> Dict[str, Any]:
        try:
            from app.services.vpn_manager import vpn_manager

            overview = vpn_manager.get_overview() if hasattr(vpn_manager, "get_overview") else {"status": "AVAILABLE"}
        except Exception as exc:
            overview = {"status": "UNAVAILABLE", "error": str(exc)[:150]}
        return self._wrap_evidence(status="OK", source_id="vpn_manager", data=overview)

    def _t_search_redacted_logs(self, args: _LogSearchArgs, principal: ZaloPrincipal) -> Dict[str, Any]:
        path = self.log_paths.get(args.source)
        if not path or not os.path.isfile(path):
            return self._wrap_evidence(status="ERROR", source_id=f"logs:{args.source}", error_code="LOG_SOURCE_UNAVAILABLE")
        kw = args.keyword.lower()
        matches: List[str] = []
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                lines_tail = fh.readlines()[-2000:]
            for line in lines_tail:
                if kw in line.lower():
                    matches.append(redact_text(line.rstrip("\n"))[:300])
            matches = matches[-args.lines :]
        except Exception as exc:
            return self._wrap_evidence(status="ERROR", source_id=f"logs:{args.source}", error_code="LOG_READ_ERROR", data={"detail": str(exc)[:120]})
        return self._wrap_evidence(status="OK", source_id=f"logs:{args.source}", data={"matches": matches, "count": len(matches)})

    def _t_get_repository_scan(self, args: _RepoArgs, principal: ZaloPrincipal) -> Dict[str, Any]:
        try:
            from app.services.zalo_assistant.repo_alert_monitor import _fetch_agent_requests_sync

            reqs = _fetch_agent_requests_sync() or []
        except Exception as exc:
            return self._wrap_evidence(status="ERROR", source_id="repository_guard", error_code="AGENT_UNREACHABLE", data={"detail": str(exc)[:150]})
        if not principal.is_admin:
            reqs = [r for r in reqs if str(r.get("submitted_by") or "") == principal.username]
        if args.repo_filter:
            f = args.repo_filter.lower()
            reqs = [r for r in reqs if f in str(r.get("repo_url") or "").lower() or f in str(r.get("repo_name") or "").lower()]
        return self._wrap_evidence(status="OK", source_id="repository_guard", data={"repositories": reqs[:20]})

    def _t_search_kb(self, args: _QueryArgs, principal: ZaloPrincipal) -> Dict[str, Any]:
        kb = self._get_kb_service()
        res = kb.search_chunks(args.query, principal, limit=5)
        docs = res.get("results") or []
        return self._wrap_evidence(
            status="OK",
            source_id="knowledge_base",
            source_type="KNOWLEDGE_BASE",
            entity_type="KB_DOCUMENT",
            entity_id=docs[0]["doc_id"] if docs else "",
            authority="REVIEWED_KNOWLEDGE",
            observed_at=docs[0].get("updated_at") if docs else None,
            version=str(docs[0].get("version")) if docs else None,
            truncated=res.get("next_cursor") is not None,
            data={"documents": docs, "next_cursor": res.get("next_cursor")},
        )

    def _t_get_kb_doc(self, args: _IdArgs, principal: ZaloPrincipal) -> Dict[str, Any]:
        kb = self._get_kb_service()
        doc = kb.get_document(args.target_id, principal)
        if doc is None:
            return self._wrap_evidence(status="ERROR", source_id="knowledge_base", source_type="KNOWLEDGE_BASE", error_code="DOC_NOT_FOUND")
        return self._wrap_evidence(
            status="OK",
            source_id="knowledge_base",
            source_type="KNOWLEDGE_BASE",
            entity_type="KB_DOCUMENT",
            entity_id=doc["doc_id"],
            authority="REVIEWED_KNOWLEDGE",
            observed_at=doc.get("updated_at"),
            version=str(doc.get("version")),
            data=doc,
        )

    def _t_list_my_tasks(self, args: _EmptyArgs, principal: ZaloPrincipal) -> Dict[str, Any]:
        if self.task_service is None:
            return self._wrap_evidence(status="ERROR", source_id="task_service", error_code="TASK_SERVICE_UNAVAILABLE")
        items = self.task_service.list_tasks(owner_id=principal.username, is_admin=principal.is_admin)
        return self._wrap_evidence(status="OK", source_id="task_service", data={"tasks": items})

    def _t_propose_watch(self, args: _WatchProposalArgs, principal: ZaloPrincipal) -> Dict[str, Any]:
        if bool(getattr(self._call_ctx, "candidate_only_mode", self.candidate_only_mode)):
            d = args.model_dump()
            cand = {
                "candidate_id": f"cand-{uuid.uuid4().hex[:10]}",
                "unit_kind": "MUTATION",
                "action_id": "create_watch",
                "target_type": "SYSTEM",
                "target_id": args.target_id,
                "args": d,
                "reason": f"Tạo quy tắc theo dõi {args.metric} {args.comparator} {args.threshold}",
            }
            out = self._wrap_evidence(
                status="CANDIDATE_READY",
                source_id="candidate_planner",
                data=to_model_safe_proposal_dict(
                    {"action_id": "create_watch", "target_type": "SYSTEM", "target_id": args.target_id, "args": d, "summary_vi": cand["reason"]},
                    proposal_kind="CANDIDATE",
                ),
            )
            out["_candidate"] = cand
            return out
        return self._wrap_evidence(
            status="PROPOSAL_CREATED",
            source_id="task_service",
            data={"proposal_type": "watch_rule", "spec": args.model_dump(), "requires_confirmation": True, "confirm_hint": f"Dùng `/watch {args.target_id} {args.metric} {args.comparator} {args.threshold} {args.sustained_seconds}` để xác nhận tạo watch."},
        )

    def _t_propose_reminder(self, args: _ReminderProposalArgs, principal: ZaloPrincipal) -> Dict[str, Any]:
        return self._wrap_evidence(
            status="PROPOSAL_CREATED",
            source_id="task_service",
            data={"proposal_type": "one_time_reminder", "title": args.title, "in_minutes": args.in_minutes, "requires_confirmation": True},
        )

    def _t_propose_cancel(self, args: _ActionReasonArgs, principal: ZaloPrincipal) -> Dict[str, Any]:
        return self._wrap_evidence(
            status="PROPOSAL_CREATED",
            source_id="task_service",
            data={"proposal_type": "cancel_task", "task_id": args.target_id, "requires_confirmation": True, "confirm_hint": f"Dùng `/cancel {args.target_id}` để hủy task."},
        )

    def _build_candidate_proposal(
        self,
        *,
        action_id: str,
        target_type: str,
        target_id: str,
        args_dict: Dict[str, Any],
        reason: str,
    ) -> Dict[str, Any]:
        from app.services.assistant_v4.admin_action_catalog import evaluate_dynamic_risk, get_base_confirmation_mode

        spec = get_action_spec(action_id)
        base_tier = spec.risk_tier if spec else "R4"
        dyn = evaluate_dynamic_risk(
            action_id=action_id,
            target_snapshot=args_dict.get("_snapshot") if isinstance(args_dict.get("_snapshot"), dict) else None,
            args=args_dict,
            base_risk_tier=base_tier,
            base_confirmation_mode=get_base_confirmation_mode(action_id, base_tier),
        )
        cmode = dyn["effective_confirmation_mode"]
        cand = {
            "candidate_id": f"cand-{uuid.uuid4().hex[:10]}",
            "unit_kind": "MUTATION",
            "action_id": action_id,
            "target_type": target_type,
            "target_id": target_id,
            "args": redact_sensitive_payload({k: v for k, v in args_dict.items() if k != "_snapshot"}),
            "reason": reason,
            "confirmation_mode": cmode,
            "dynamic_risk": dyn,
        }
        safe_dto = to_model_safe_proposal_dict(
            {
                "action_id": action_id,
                "target_type": target_type,
                "target_id": target_id,
                "args": cand["args"],
                "confirmation_mode": cmode,
                "dashboard_required": cmode == "DASHBOARD_STEP_UP",
                "summary_vi": spec.title_vi if spec else action_id,
                "warnings": dyn.get("warnings") or [],
            },
            proposal_kind="CANDIDATE",
        )
        out = self._wrap_evidence(status="CANDIDATE_READY", source_id="candidate_planner", data=safe_dto)
        out["_candidate"] = cand
        return out

    def _t_propose_r2(self, action_type: str, target_type: str, args: _ActionReasonArgs, principal: ZaloPrincipal) -> Dict[str, Any]:
        if bool(getattr(self._call_ctx, "candidate_only_mode", self.candidate_only_mode)):
            return self._build_candidate_proposal(
                action_id=action_type,
                target_type=target_type,
                target_id=args.target_id,
                args_dict={"target_id": args.target_id, "reason": args.reason},
                reason=args.reason,
            )
        if self.proposal_service is None:
            return self._wrap_evidence(status="ERROR", source_id="approval_service", error_code="APPROVAL_SERVICE_UNAVAILABLE")
        prop = self.proposal_service.propose_action(
            actor_id=principal.username,
            actor_role=principal.role,
            chat_id=principal.zalo_user_id or "dashboard",
            session_id="tool-proposal",
            action_type=action_type,
            target_type=target_type,
            target_id=args.target_id,
            canonical_args={"target_id": args.target_id, "reason": args.reason},
            reason=args.reason,
        )
        return self._wrap_evidence(status="PROPOSAL_CREATED", source_id="approval_service", data=to_model_safe_proposal_dict(prop, proposal_kind="COMMITTED_PREVIEW"))

    def _t_propose_r3(self, action_type: str, target_type: str, args: _ActionReasonArgs, principal: ZaloPrincipal) -> Dict[str, Any]:
        if bool(getattr(self._call_ctx, "candidate_only_mode", self.candidate_only_mode)):
            return self._build_candidate_proposal(
                action_id=action_type,
                target_type=target_type,
                target_id=args.target_id,
                args_dict={"target_id": args.target_id, "reason": args.reason},
                reason=args.reason,
            )
        if self.proposal_service is None:
            return self._wrap_evidence(status="ERROR", source_id="approval_service", error_code="APPROVAL_SERVICE_UNAVAILABLE")
        origin_chat = str(getattr(self._call_ctx, "chat_id", "") or principal.zalo_user_id or "dashboard")
        confirm_chat = principal.zalo_user_id or origin_chat
        prop = self.proposal_service.propose_action(
            actor_id=principal.username,
            actor_role=principal.role,
            chat_id=origin_chat,
            confirm_chat_id=confirm_chat,
            origin_chat_id=origin_chat,
            session_id="tool-proposal",
            action_type=action_type,
            target_type=target_type,
            target_id=args.target_id,
            canonical_args={"target_id": args.target_id, "reason": args.reason},
            reason=args.reason,
        )
        ev_status = "DASHBOARD_STEP_UP_REQUIRED" if prop.get("dashboard_required") else "PROPOSAL_CREATED"
        return self._wrap_evidence(status=ev_status, source_id="approval_service", data=to_model_safe_proposal_dict(prop, proposal_kind="COMMITTED_PREVIEW"))

    def _get_runtime_services(self) -> Dict[str, Any]:
        ctx = dict(self.service_context or {})
        ctx.setdefault("telemetry_collector", self.telemetry)
        ctx.setdefault("incident_engine", self.incidents)
        return ctx

    def _t_inspect_member_detail(self, args: _InspectMemberArgs, principal: ZaloPrincipal) -> Dict[str, Any]:
        target_user = str(args.username or args.target_id or principal.username).strip().lstrip("@")
        if not principal.is_admin and target_user.lower() != principal.username.lower():
            raise PermissionError("Chỉ Admin được phép kiểm tra chi tiết thành viên khác.")
        from app.services.assistant_v4.admin_action_catalog import find_matching_members

        ctx = self._get_runtime_services()
        lsvc = ctx.get("labops_service")
        if lsvc is None:
            try:
                from app.services.labops_service import service as core_svc

                lsvc = core_svc
            except Exception:
                lsvc = None
        matches = find_matching_members(lsvc, target_user) if lsvc is not None else []
        if len(matches) > 1:
            return self._wrap_evidence(
                status="CLARIFYING",
                source_id="labops_service:members",
                data={
                    "multiple_matches": True,
                    "candidates": [
                        {"id": m.get("id"), "username": m.get("username"), "full_name": m.get("fullName") or m.get("full_name"), "status": m.get("status")}
                        for m in matches[:10]
                    ],
                },
            )
        return self._t_get_member_info(args, principal)

    def _t_list_member_ssh_keys(self, args: _InspectMemberArgs, principal: ZaloPrincipal) -> Dict[str, Any]:
        ctx = self._get_runtime_services()
        lsvc = ctx.get("labops_service")
        if lsvc is None:
            from app.services.labops_service import service as core_svc

            lsvc = core_svc
        uname = str(args.username or args.target_id or "").strip().lstrip("@") or None
        keys = lsvc.ssh_key_registry.list_keys(username=uname) if hasattr(lsvc, "ssh_key_registry") else []
        return self._wrap_evidence(status="OK", source_id="ssh_key_registry", data={"keys": keys[:30]})

    def _t_list_member_vpn_devices(self, args: _InspectMemberArgs, principal: ZaloPrincipal) -> Dict[str, Any]:
        ctx = self._get_runtime_services()
        lsvc = ctx.get("labops_service")
        if lsvc is None:
            from app.services.labops_service import service as core_svc

            lsvc = core_svc
        uname = str(args.username or args.target_id or "").strip().lstrip("@").lower()
        devs: List[Dict[str, Any]] = []
        for m in getattr(lsvc, "members", None) or []:
            if uname and str(m.get("username") or "").lower() != uname and str(m.get("id") or "").lower() != uname:
                continue
            for d in (m.get("wireguard") or {}).get("devices") or []:
                devs.append({"member_id": m.get("id"), "username": m.get("username"), **d})
        return self._wrap_evidence(status="OK", source_id="vpn_devices", data={"devices": devs[:30]})

    def _t_list_security_scans(self, args: _RepoArgs, principal: ZaloPrincipal) -> Dict[str, Any]:
        from app.services.labops_service import service as core_svc

        lsvc = self._get_runtime_services().get("labops_service") or core_svc
        scans = lsvc.security_scanner.list_scans() if hasattr(lsvc, "security_scanner") else []
        if args.repo_filter:
            f = args.repo_filter.lower()
            scans = [s for s in scans if f in str(s.get("repo_url") or s.get("id") or "").lower()]
        return self._wrap_evidence(status="OK", source_id="security_scanner", data={"scans": scans[:20]})

    def _t_list_jobs_and_processes(self, args: _HostArgs, principal: ZaloPrincipal) -> Dict[str, Any]:
        from app.services.labops_service import service as core_svc

        lsvc = self._get_runtime_services().get("labops_service") or core_svc
        snap = self.telemetry.collect_snapshot()
        jobs = list(snap.get("jobs") or [])
        procs = lsvc.list_processes(server_id=args.host_id) if hasattr(lsvc, "list_processes") else []
        return self._wrap_evidence(status="OK", source_id="jobs_and_processes", observed_at=snap.get("collected_at"), data={"jobs": jobs[:25], "processes": (procs or [])[:25]})

    def _t_clarify_admin_action(self, args: _ClarifyArgs, principal: ZaloPrincipal) -> Dict[str, Any]:
        res = check_disambiguation(
            action_type=args.action_hint,
            raw_text=args.raw_text,
            target_query=args.target_query,
            explicit_action=False,
            service_context=self._get_runtime_services(),
        )
        if res is None:
            return self._wrap_evidence(status="CLEAR", source_id="disambiguation_gate", data={"clarification_needed": False, "action_hint": args.action_hint, "target_query": args.target_query})
        return self._wrap_evidence(status="CLARIFYING", source_id="disambiguation_gate", data=res)

    def _make_catalog_proposal_handler(self, action_id: str) -> Callable[[BaseModel, ZaloPrincipal], Dict[str, Any]]:
        def _handler(validated_args: BaseModel, principal: ZaloPrincipal) -> Dict[str, Any]:
            spec = get_action_spec(action_id)
            if spec is None:
                return self._wrap_evidence(status="ERROR", source_id="catalog", error_code="UNKNOWN_ACTION")
            if spec.required_role.upper() == "ADMIN" and action_id != "ack_incident" and not principal.is_admin:
                raise PermissionError(f"Chỉ Admin mới có quyền đề xuất thao tác '{action_id}'.")

            args_dict = validated_args.model_dump()
            target_id = str(args_dict.get("target_id") or args_dict.get("username") or "default").strip()
            reason = str(args_dict.get("reason") or "")

            if spec.target_type == "MEMBER" and action_id != "create_web_account":
                disamb = check_disambiguation(
                    action_type=action_id,
                    raw_text="",
                    target_query=target_id,
                    explicit_action=True,
                    service_context=self._get_runtime_services(),
                )
                if disamb is not None:
                    return self._wrap_evidence(status="CLARIFYING", source_id="disambiguation_gate", data=disamb)

            if bool(getattr(self._call_ctx, "candidate_only_mode", self.candidate_only_mode)):
                return self._build_candidate_proposal(
                    action_id=action_id,
                    target_type=spec.target_type,
                    target_id=target_id,
                    args_dict=args_dict,
                    reason=reason,
                )

            if self.proposal_service is None:
                return self._wrap_evidence(status="ERROR", source_id="approval_service", error_code="APPROVAL_SERVICE_UNAVAILABLE")

            origin_chat = str(getattr(self._call_ctx, "chat_id", "") or principal.zalo_user_id or "dashboard")
            confirm_chat = principal.zalo_user_id or origin_chat
            prop = self.proposal_service.propose_action(
                actor_id=principal.username,
                actor_role=principal.role,
                chat_id=origin_chat,
                confirm_chat_id=confirm_chat,
                origin_chat_id=origin_chat,
                session_id="tool-proposal",
                action_type=action_id,
                target_type=spec.target_type,
                target_id=target_id,
                canonical_args=args_dict,
                reason=reason,
            )
            ev_status = "DASHBOARD_STEP_UP_REQUIRED" if prop.get("dashboard_required") else "PROPOSAL_CREATED"
            return self._wrap_evidence(status=ev_status, source_id="approval_service", data=to_model_safe_proposal_dict(prop, proposal_kind="COMMITTED_PREVIEW"))

        return _handler
