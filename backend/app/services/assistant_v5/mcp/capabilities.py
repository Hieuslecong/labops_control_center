"""
LabOps V5.1 Read/Draft-Only MCP Capability Registry.
- Zero mutation, shell, SSH, raw SQL, arbitrary filesystem, or generic HTTP tools (`specs/03` §2, `specs/04`).
- Reuses SecureToolExecutor & LabOps business services directly.
- Every tool returns contract-strict redacted `ToolEvidenceV51`.
- Draft planning writes ONLY to run-scoped ephemeral `binding.draft_candidates` (never prod DB or outbox).
"""
from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Dict, FrozenSet, List, Optional

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from app.services.assistant_v4.admin_action_catalog import (
    ADMIN_ACTION_CATALOG,
    evaluate_dynamic_risk,
    format_action_validation_error,
    get_action_spec,
    validate_action_args,
)
from app.services.assistant_v4.secure_tools import SecureToolExecutor
from app.services.assistant_v5.mcp.auth import RunBinding
from app.services.assistant_v5.mcp.evidence import build_tool_evidence_v51
from app.services.assistant_v5.operations_intel import (
    build_admin_daily_briefing,
    build_system_topology,
    get_admin_pending_decisions,
    get_admin_work_history,
    get_admin_work_summary,
)
from app.services.assistant_v5.sre_monitor import compute_storage_forecast, compute_thermal_early_warning
from app.services.zalo_assistant.identity_rbac import ZaloPrincipal

V51_PROHIBITED_OPERATIONS: FrozenSet[str] = frozenset(
    {
        "reboot_server",
        "shutdown_server",
        "reboot",
        "shutdown",
        "modify_network",
        "modify_ip",
        "modify_route",
        "modify_dns",
        "modify_wireguard_infra",
        "modify_firewall",
        "modify_ssh_daemon",
        "kill_protected_training",
        "execute_arbitrary_shell",
        "sudo",
        "raw_sql",
        "docker_socket_exec",
        "format_disk",
        "self_grant_admin",
    }
)


class _EmptyIn(BaseModel):
    model_config = ConfigDict(extra="forbid")


class _ListAccessRequestsIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    count_only: bool = False


class _HostIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    host_id: Optional[str] = Field(default=None, max_length=64)


class _HistoryIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    host_id: Optional[str] = Field(default=None, max_length=64)
    window_hours: int = Field(default=24, ge=1, le=720)


class _SearchIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: str = Field(min_length=1, max_length=160)


class _IdIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    target_id: str = Field(min_length=1, max_length=128)


class _ContainerIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    container_id: Optional[str] = Field(default=None, max_length=128)


class _IncidentIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Optional[str] = Field(default=None, max_length=32)
    severity: Optional[str] = Field(default=None, max_length=16)
    limit: int = Field(default=20, ge=1, le=100)


class _LogIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source: str = Field(default="backend", max_length=32)
    keyword: str = Field(min_length=1, max_length=100)
    lines: int = Field(default=30, ge=1, le=50)


class _RepoIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    repo_filter: Optional[str] = Field(default=None, max_length=120)


class _TimeScopeIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    time_scope: str = Field(default="today_vn", max_length=32)


class _CandidateStepIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    step_id: Optional[str] = Field(default=None, max_length=64)
    operation: str = Field(min_length=1, max_length=128)
    target_id: str = Field(min_length=1, max_length=128)
    parameters: Dict[str, Any] = Field(default_factory=dict)
    depends_on: List[str] = Field(default_factory=list, max_length=20)
    reason: Optional[str] = Field(default=None, max_length=1000)
    note: Optional[str] = Field(default=None, max_length=1000)


class _DraftCandidateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    operation: Optional[str] = Field(default=None, max_length=128)
    target_id: Optional[str] = Field(default=None, max_length=128)
    parameters: Dict[str, Any] = Field(default_factory=dict)
    reason: str = Field(default="", max_length=1000)
    note: Optional[str] = Field(default=None, max_length=1000)
    steps: Optional[List[_CandidateStepIn]] = Field(default=None, max_length=20)
    bundle_single_approval: bool = False


@dataclass(frozen=True)
class V51ToolDefinition:
    name: str
    group: str
    tool_class: str  # OPERATIONAL_READ | DRAFT_PLAN
    description: str
    input_model: type[BaseModel]
    handler: Callable[[BaseModel, RunBinding], Dict[str, Any]]
    admin_only: bool = True


class MCPCapabilityRegistry:
    """Single source of truth for V5.1 MCP read/draft tools and capability discovery."""

    def __init__(
        self,
        *,
        secure_tools: SecureToolExecutor,
        db_manager: Any,
        telemetry_collector: Any = None,
        incident_engine: Any = None,
        task_service: Any = None,
        approval_service: Any = None,
        investigation_service: Any = None,
        service_context: Optional[Dict[str, Any]] = None,
    ):
        self.secure_tools = secure_tools
        self.db = db_manager
        self.telemetry = telemetry_collector or secure_tools.telemetry
        self.incidents = incident_engine or secure_tools.incidents
        self.tasks = task_service or secure_tools.task_service
        self.approvals = approval_service or secure_tools.proposal_service
        self.investigations = investigation_service
        self.service_context = dict(service_context or secure_tools.service_context or {})
        self._tools: Dict[str, V51ToolDefinition] = {}
        self._register_all()
        self.manifest_sha256 = self._compute_manifest_sha256()

    def _exec_legacy(self, name: str, args: Dict[str, Any], binding: RunBinding) -> Dict[str, Any]:
        res = self.secure_tools.execute_tool(
            name,
            args,
            binding.principal,
            correlation_id=binding.run_id,
            source=f"mcp:{binding.channel}",
            chat_id=binding.chat_id,
            strict_read_gate=False,  # Read path executes without approval in V5.1
            candidate_only_mode=True,
        )
        return build_tool_evidence_v51(tool=name, source=res.get("source_id") or name, raw_result=res).to_contract_dict()

    def _register(self, tool: V51ToolDefinition) -> None:
        self._tools[tool.name] = tool

    def _register_all(self) -> None:
        # Health
        self._register(V51ToolDefinition("get_system_overview", "Health", "OPERATIONAL_READ", "Tổng quan sức khỏe cụm máy chủ LabOps.", _EmptyIn, lambda a, b: self._exec_legacy("get_node_status", {}, b)))
        self._register(V51ToolDefinition("get_node_status", "Health", "OPERATIONAL_READ", "Trạng thái node (workstation/track) và freshness.", _HostIn, lambda a, b: self._exec_legacy("get_node_status", a.model_dump(), b)))
        self._register(V51ToolDefinition("get_service_health", "Health", "OPERATIONAL_READ", "Trạng thái Docker, PostgreSQL/SQLite, WireGuard và gateway.", _EmptyIn, lambda a, b: self._exec_legacy("get_service_health", {}, b)))
        # GPU
        self._register(V51ToolDefinition("get_gpu_metrics", "GPU", "OPERATIONAL_READ", "Thông số GPU: nhiệt độ, utilization, VRAM, nguồn.", _HostIn, lambda a, b: self._exec_legacy("get_gpu_metrics", a.model_dump(), b)))
        self._register(V51ToolDefinition("get_gpu_health", "GPU", "OPERATIONAL_READ", "Cảnh báo sớm nhiệt GPU và XID/ECC thụ động.", _HostIn, self._t_gpu_health))
        self._register(V51ToolDefinition("get_gpu_processes", "GPU", "OPERATIONAL_READ", "Tiến trình GPU kèm topology xác minh PID/start_time.", _HostIn, self._t_gpu_processes))
        self._register(V51ToolDefinition("get_gpu_allocations", "GPU", "OPERATIONAL_READ", "Phân bổ GPU theo thành viên.", _EmptyIn, self._t_gpu_allocations))
        # CPU/RAM
        self._register(V51ToolDefinition("get_resource_metrics", "CPU/RAM", "OPERATIONAL_READ", "Tải CPU, RAM và swap hiện tại.", _HostIn, lambda a, b: self._exec_legacy("get_node_status", a.model_dump(), b)))
        self._register(V51ToolDefinition("get_metric_history", "CPU/RAM", "OPERATIONAL_READ", "Lịch sử metric theo cửa sổ giờ.", _HistoryIn, lambda a, b: self._exec_legacy("get_metric_history", a.model_dump(), b)))
        # Storage
        self._register(V51ToolDefinition("get_storage_usage", "Storage", "OPERATIONAL_READ", "Dung lượng ổ đĩa hiện tại trên từng host.", _HostIn, lambda a, b: self._exec_legacy("get_storage_usage", a.model_dump(), b)))
        self._register(V51ToolDefinition("get_storage_forecast", "Storage", "OPERATIONAL_READ", "Dự báo đầy đĩa thống kê MAD+EWMA.", _HistoryIn, self._t_storage_forecast))
        self._register(V51ToolDefinition("list_storage_pools", "Storage", "OPERATIONAL_READ", "Danh sách storage pool và headroom.", _EmptyIn, self._t_list_storage_pools))
        # Members
        self._register(V51ToolDefinition("search_members", "Members", "OPERATIONAL_READ", "Tìm kiếm thành viên và ID chuẩn hóa.", _SearchIn, self._t_search_members))
        self._register(V51ToolDefinition("get_member_details", "Members", "OPERATIONAL_READ", "Chi tiết hồ sơ, quota, SSH và VPN của thành viên.", _IdIn, lambda a, b: self._exec_legacy("inspect_member_detail", {"target_id": a.target_id}, b)))
        self._register(V51ToolDefinition("list_supervisors", "Members", "OPERATIONAL_READ", "Danh sách giảng viên hướng dẫn và nhóm sinh viên.", _EmptyIn, lambda a, b: self._exec_legacy("get_group_usage", {}, b)))
        # Workspace
        self._register(V51ToolDefinition("list_workspaces", "Workspace", "OPERATIONAL_READ", "Danh sách Docker workspaces.", _EmptyIn, lambda a, b: self._exec_legacy("get_workspace", {}, b)))
        self._register(V51ToolDefinition("get_workspace_details", "Workspace", "OPERATIONAL_READ", "Chi tiết container workspace theo ID chuẩn.", _ContainerIn, lambda a, b: self._exec_legacy("get_container_stats", a.model_dump(), b)))
        # Jobs/Docker
        self._register(V51ToolDefinition("list_jobs", "Jobs/Docker", "OPERATIONAL_READ", "Danh sách compute jobs đang chạy/lịch sử.", _EmptyIn, lambda a, b: self._exec_legacy("list_my_jobs", {}, b)))
        self._register(V51ToolDefinition("get_job_status", "Jobs/Docker", "OPERATIONAL_READ", "Trạng thái chi tiết 1 job.", _IdIn, lambda a, b: self._exec_legacy("get_job", {"target_id": a.target_id}, b)))
        self._register(
            V51ToolDefinition(
                "get_workload_usage_history",
                "Workload/GPU History",
                "OPERATIONAL_READ",
                "Thống kê thời lượng chạy workload & giữ GPU theo từng thành viên trong cửa sổ 24h/7d/today/30d (hợp các khoảng thời gian, khử trùng tiến trình song song, kèm độ phủ telemetry).",
                self._WorkloadUsageHistoryIn,
                self._t_workload_usage_history,
            )
        )
        self._register(V51ToolDefinition("get_container_stats", "Jobs/Docker", "OPERATIONAL_READ", "Thống kê CPU/RAM/OOM container.", _ContainerIn, lambda a, b: self._exec_legacy("get_container_stats", a.model_dump(), b)))
        self._register(V51ToolDefinition("search_scoped_logs", "Jobs/Docker", "OPERATIONAL_READ", "Tìm log được phép (tối đa 50 dòng, đã lọc secret).", _LogIn, lambda a, b: self._exec_legacy("search_redacted_logs", a.model_dump(), b)))
        # SSH/Access
        self._register(
            V51ToolDefinition(
                "list_access_requests",
                "SSH/Access",
                "OPERATIONAL_READ",
                "Danh sách đơn xin cấp SSH chờ duyệt.",
                _ListAccessRequestsIn,
                lambda a, b: self._exec_legacy("list_pending_requests", {"count_only": bool(a.count_only)}, b),
            )
        )
        self._register(V51ToolDefinition("get_access_status", "SSH/Access", "OPERATIONAL_READ", "Chi tiết trạng thái một đơn SSH.", _IdIn, lambda a, b: self._exec_legacy("get_request", {"target_id": a.target_id}, b)))
        # Repository
        self._register(V51ToolDefinition("list_pending_repositories", "Repository", "OPERATIONAL_READ", "Danh sách yêu cầu kiểm duyệt kho mã.", _RepoIn, self._t_list_pending_repos))
        self._register(V51ToolDefinition("get_repo_scan_result", "Repository", "OPERATIONAL_READ", "Kết quả quét bảo mật kho mã & security scans.", _RepoIn, self._t_get_repo_scan))
        # Incidents
        self._register(V51ToolDefinition("list_incidents", "Incidents", "OPERATIONAL_READ", "Danh sách sự cố hạ tầng & bảo mật.", _IncidentIn, lambda a, b: self._exec_legacy("list_incident_history", a.model_dump(), b)))
        self._register(V51ToolDefinition("get_incident_evidence", "Incidents", "OPERATIONAL_READ", "Bằng chứng và timeline của một sự cố.", _IdIn, self._t_get_incident_evidence))
        self._register(V51ToolDefinition("investigate_incident", "Incidents", "OPERATIONAL_READ", "Điều tra sự cố theo runbook (chỉ đọc, không suy diễn nguyên nhân).", _IdIn, self._t_investigate_incident))
        # Tasks / Briefing / Operations Intelligence
        self._register(V51ToolDefinition("get_admin_daily_briefing", "Tasks", "OPERATIONAL_READ", "Tổng hợp đầu việc vận hành hôm nay và việc quá hạn.", _EmptyIn, self._t_daily_briefing))
        self._register(V51ToolDefinition("get_admin_work_summary", "Tasks", "OPERATIONAL_READ", "Tổng hợp 8 nhóm trạng thái vận hành và lịch sử theo time_scope.", _TimeScopeIn, self._t_work_summary))
        self._register(V51ToolDefinition("get_admin_work_history", "Tasks", "OPERATIONAL_READ", "Lịch sử công việc, hành động đã duyệt/cấp và sự cố ACK/RESOLVED.", _TimeScopeIn, self._t_work_history))
        self._register(V51ToolDefinition("get_admin_pending_decisions", "Tasks", "OPERATIONAL_READ", "Danh sách đơn/phương án/sự cố cần Admin quyết định (tách watch thụ động).", _TimeScopeIn, self._t_pending_decisions))
        self._register(V51ToolDefinition("list_tasks", "Tasks", "OPERATIONAL_READ", "Danh sách tác vụ và watch rules.", _EmptyIn, lambda a, b: self._exec_legacy("list_my_tasks", {}, b)))
        self._register(V51ToolDefinition("get_task_status", "Tasks", "OPERATIONAL_READ", "Trạng thái chi tiết 1 task/watch.", _IdIn, self._t_get_task_status))
        # Knowledge / Topology / Capabilities
        self._register(V51ToolDefinition("search_knowledge", "Knowledge", "OPERATIONAL_READ", "Tìm runbook, chính sách và tri thức vận hành LabOps theo ACL (luôn ưu tiên telemetry live khi kiểm tra trạng thái hiện tại).", _SearchIn, self._t_search_knowledge, admin_only=False))
        self._register(V51ToolDefinition("get_system_topology", "Knowledge", "OPERATIONAL_READ", "Đồ thị topology host -> GPU -> PID -> container -> member.", _EmptyIn, self._t_topology))
        self._register(V51ToolDefinition("get_capabilities", "Knowledge", "OPERATIONAL_READ", "Danh sách năng lực hiện có theo role/mode/health.", _EmptyIn, self._t_capabilities, admin_only=False))
        # Planning (Draft-Only — zero production writes)
        self._register(
            V51ToolDefinition(
                "validate_action_candidate",
                "Planning",
                "DRAFT_PLAN",
                (
                    "Kiểm tra hợp lệ tiền kiểm và chính sách cho đề xuất thao tác. "
                    "Operations & parameters chính: update_storage_quota(target_id, parameters={'quota_gb': int}), "
                    "create_web_account(target_id, parameters={'username','email','role'}), "
                    "approve_ssh_request(target_id, parameters={'reason','grant_gpu'}), "
                    "reject_ssh_request(target_id, parameters={'reason'}), "
                    "request_info_ssh_request(target_id, parameters={'reason'}), "
                    "stop_process(target_id, parameters={'host_id','pid','expected_start_ticks','expected_boot_id','expected_uid','expected_container_id','owner','command','terminate_tree':false}), "
                    "kill_process(target_id, parameters={...,'force_confirmed':true,'kill_tree':false}), "
                    "rotate_ssh_key(target_id, parameters={'require_passphrase': true}), "
                    "ack_incident(target_id), create_watch(target_id, parameters={'metric','comparator','threshold'})."
                ),
                _DraftCandidateIn,
                self._t_validate_candidate,
            )
        )
        self._register(
            V51ToolDefinition(
                "draft_action_candidate",
                "Planning",
                "DRAFT_PLAN",
                (
                    "Tạo bản nháp đề xuất tạm chờ Admin duyệt 1 lần (KHÔNG tự thực thi). "
                    "Hỗ trợ approve_ssh_request, reject_ssh_request, request_info_ssh_request (giữ nguyên văn reason của Admin), "
                    "stop_process (SIGTERM đúng 1 PID đã ghim định danh), kill_process (chỉ khi yêu cầu SIGKILL + force_confirmed=true), "
                    "update_storage_quota, rotate_ssh_key."
                ),
                _DraftCandidateIn,
                self._t_draft_candidate,
            )
        )
        # Execution read-only status
        self._register(V51ToolDefinition("get_execution_status", "Execution", "OPERATIONAL_READ", "Xem trạng thái thực thi của phương án đã duyệt.", _IdIn, self._t_get_execution_status))
        self._register(V51ToolDefinition("get_execution_result", "Execution", "OPERATIONAL_READ", "Xem kết quả hậu kiểm thực thi của phương án.", _IdIn, self._t_get_execution_status))

    def _compute_manifest_sha256(self) -> str:
        manifest = [
            {
                "name": name,
                "group": t.group,
                "class": t.tool_class,
                "admin_only": t.admin_only,
                "schema": t.input_model.model_json_schema(),
            }
            for name, t in sorted(self._tools.items())
        ]
        return hashlib.sha256(json.dumps(manifest, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()

    def list_mcp_tools(self) -> List[Dict[str, Any]]:
        return [
            {
                "name": name,
                "description": t.description,
                "inputSchema": t.input_model.model_json_schema(),
            }
            for name, t in sorted(self._tools.items())
        ]

    def get_capabilities_report(
        self,
        principal: ZaloPrincipal,
        *,
        mode: str = "active_approved",
        mcp_healthy: bool = True,
        write_enabled: bool = False,
    ) -> List[Dict[str, Any]]:
        rows: List[Dict[str, Any]] = []
        for name, t in sorted(self._tools.items()):
            if t.admin_only and not principal.is_admin:
                st = "BLOCKED"
                reason = "ADMIN_ONLY"
            elif not mcp_healthy and t.name != "get_capabilities":
                st = "UNAVAILABLE"
                reason = "RUNTIME_DEGRADED"
            elif t.tool_class == "DRAFT_PLAN":
                if mode == "shadow":
                    st = "PREVIEW_ONLY"
                    reason = "SHADOW_MODE"
                elif mode == "read_only":
                    st = "BLOCKED"
                    reason = "READ_ONLY_MODE"
                else:
                    st = "READY"
                    reason = "APPROVAL_REQUIRED_FOR_EXECUTION"
            else:
                st = "READY" if write_enabled or mode != "off" else "READ_ONLY"
                reason = "OK"
            rows.append(
                {
                    "capability_id": name,
                    "group": t.group,
                    "class": t.tool_class,
                    "description": t.description,
                    "status": st,
                    "reason": reason,
                }
            )
        for p_op in sorted(V51_PROHIBITED_OPERATIONS):
            rows.append(
                {
                    "capability_id": p_op,
                    "group": "PolicyBlocked",
                    "class": "PROHIBITED",
                    "description": "Thao tác bị cấm bởi chính sách an toàn hạ tầng LabOps",
                    "status": "BLOCKED",
                    "reason": "POLICY_PROHIBITED",
                }
            )
        return rows

    def call_tool(self, name: str, raw_args: Optional[Dict[str, Any]], binding: RunBinding) -> Dict[str, Any]:
        tdef = self._tools.get(name)
        if tdef is None:
            return build_tool_evidence_v51(
                tool=name,
                source="mcp.registry",
                status="DENIED",
                freshness="NOT_APPLICABLE",
                error_code="UNKNOWN_OR_FORBIDDEN_TOOL",
            ).to_contract_dict()
        if tdef.admin_only and not binding.principal.is_admin:
            return build_tool_evidence_v51(
                tool=name,
                source="mcp.rbac",
                status="DENIED",
                freshness="NOT_APPLICABLE",
                error_code="ADMIN_REQUIRED",
            ).to_contract_dict()
        if binding.mode == "read_only" and tdef.tool_class == "DRAFT_PLAN":
            return build_tool_evidence_v51(
                tool=name,
                source="mcp.mode",
                status="DENIED",
                freshness="NOT_APPLICABLE",
                error_code="READ_ONLY_MODE_BLOCKS_DRAFT",
            ).to_contract_dict()
        if binding.allowed_tools_scope is not None and name not in binding.allowed_tools_scope:
            return build_tool_evidence_v51(
                tool=name,
                source="mcp.scope",
                status="DENIED",
                freshness="NOT_APPLICABLE",
                error_code="TOOL_OUTSIDE_RUN_SCOPE",
            ).to_contract_dict()
        try:
            validated = tdef.input_model.model_validate(raw_args or {})
        except ValidationError as exc:
            return build_tool_evidence_v51(
                tool=name,
                source="mcp.validator",
                status="ERROR",
                freshness="NOT_APPLICABLE",
                error_code="INVALID_TOOL_ARGUMENTS",
                data={"detail": str(exc)[:250]},
            ).to_contract_dict()

        try:
            binding.consume_tool_call()
        except PermissionError as auth_exc:
            return build_tool_evidence_v51(
                tool=name,
                source="mcp.auth",
                status="DENIED",
                freshness="NOT_APPLICABLE",
                error_code=getattr(auth_exc, "code", "MCP_RUN_REVOKED"),
                data={"detail": str(auth_exc)[:180]},
            ).to_contract_dict()
        ev = tdef.handler(validated, binding)
        binding.record_tool_evidence(ev)
        return ev

    # ---------------- Custom V5.1 Tool Handlers ----------------

    def _t_gpu_health(self, args: _HostIn, binding: RunBinding) -> Dict[str, Any]:
        snap = self.telemetry.collect_snapshot()
        gpus = snap.get("gpus") or []
        if args.host_id:
            gpus = [g for g in gpus if str(g.get("host_id") or "").lower() == args.host_id.lower()]
        ew = compute_thermal_early_warning(
            [{"temp_celsius": g.get("temp_celsius"), "utilization_gpu": g.get("utilization_gpu"), "thermal_throttle": g.get("thermal_throttle")} for g in gpus],
            min_samples=1 if gpus else 4,
        )
        return build_tool_evidence_v51(
            tool="get_gpu_health",
            source="telemetry_collector:gpu_health",
            observed_at=snap.get("collected_at"),
            freshness="FRESH" if snap.get("collected_at") else "UNKNOWN",
            status="OK" if gpus else "EMPTY",
            data={"gpus": gpus, "thermal_assessment": ew},
        ).to_contract_dict()

    class _WorkloadUsageHistoryIn(BaseModel):
        window: str = Field("24h", description="Khoảng thời gian: 24h, 7d, today_vn, yesterday_vn, hoặc 30d")
        member: Optional[str] = Field(None, description="Tùy chọn lọc theo username thành viên")
        host_id: Optional[str] = Field(None, description="Tùy chọn lọc theo máy chủ")
        include_processes: bool = Field(True, description="Có kèm danh sách tiến trình chính theo từng người hay không")

    def _t_workload_usage_history(self, args: "_WorkloadUsageHistoryIn", binding: RunBinding) -> Dict[str, Any]:
        from types import SimpleNamespace
        from app.services.workload_intelligence_service import WorkloadIntelligenceService

        lsvc = self.service_context.get("labops_service")
        core_proxy = SimpleNamespace(
            db=self.db,
            members=getattr(lsvc, "members", []) if lsvc is not None else [],
            workspaces=getattr(lsvc, "workspaces", []) if lsvc is not None else [],
            workspace_controller=getattr(lsvc, "workspace_controller", None) if lsvc is not None else None,
            gpus=getattr(lsvc, "gpus", []) if lsvc is not None else [],
            servers=getattr(lsvc, "servers", []) if lsvc is not None else [],
        )
        wis = WorkloadIntelligenceService(core_proxy)
        summary = wis.get_usage_summary(
            window=args.window,
            member=args.member,
            host_id=args.host_id,
            include_processes=args.include_processes,
        )
        cov = float(summary.get("coverage_pct") or 0.0)
        has_data = bool(summary.get("members") or int(summary.get("total_samples_scanned") or 0) > 0)
        freshness = "FRESH" if float(summary.get("monitored_hours") or 0.0) > 0 else ("STALE" if has_data else "UNKNOWN")
        return build_tool_evidence_v51(
            tool="get_workload_usage_history",
            source="telemetry_history_samples",
            observed_at=summary.get("to") or datetime.now(timezone.utc).isoformat(),
            freshness=freshness,
            status="OK" if has_data else "EMPTY",
            data={**summary, "coverage_warning": cov < 95.0},
        ).to_contract_dict()

    def _t_gpu_processes(self, args: _HostIn, binding: RunBinding) -> Dict[str, Any]:
        from app.services.assistant_v5.operations_intel import aggregate_live_gpu_usage

        snap = self.telemetry.collect_snapshot() if self.telemetry else {}
        topo = build_system_topology(telemetry_collector=self.telemetry, service_context=self.service_context)
        lsvc = self.service_context.get("labops_service")
        procs = topo.get("gpu_processes") or []
        gpus = [dict(g) for g in (snap.get("gpus") or []) if isinstance(g, dict)]
        if args.host_id:
            procs = [p for p in procs if str(p.get("host_id") or "").lower() == args.host_id.lower()]
            gpus = [g for g in gpus if str(g.get("host_id") or "").lower() == args.host_id.lower()]
        live_allocs = lsvc.get_gpu_account_allocations() if (lsvc is not None and hasattr(lsvc, "get_gpu_account_allocations")) else []
        raw_jobs = [dict(j) for j in (snap.get("jobs") or []) if isinstance(j, dict)]
        active_jobs = [j for j in raw_jobs if str(j.get("status") or "").upper() in {"RUNNING", "ACTIVE"}]
        snap_raw_procs = list(snap.get("gpu_processes") or [])
        if args.host_id:
            want_host = args.host_id.lower()
            live_allocs = [
                a for a in live_allocs
                if not (a.get("host_id") or a.get("server_id")) or str(a.get("host_id") or a.get("server_id") or "").lower() == want_host
            ]
            active_jobs = [
                j for j in active_jobs
                if not (j.get("host_id") or j.get("server_id")) or str(j.get("host_id") or j.get("server_id") or "").lower() == want_host
            ]
            snap_raw_procs = [
                p for p in snap_raw_procs
                if not (p.get("host_id") or p.get("server_id")) or str(p.get("host_id") or p.get("server_id") or "").lower() == want_host
            ]
        for g_s in gpus:
            snap_raw_procs.extend(list(g_s.get("active_processes") or []))
        usage_summary = aggregate_live_gpu_usage(
            gpus=gpus,
            allocations=live_allocs,
            raw_processes=snap_raw_procs + list(procs),
            active_jobs=active_jobs,
            labops_service=lsvc,
        )
        obs_at = topo.get("observed_at")
        fresh_val = "UNKNOWN"
        if obs_at:
            try:
                obs_dt = datetime.fromisoformat(str(obs_at).replace("Z", "+00:00"))
                if obs_dt.tzinfo is None:
                    obs_dt = obs_dt.replace(tzinfo=timezone.utc)
                age_s = (datetime.now(timezone.utc) - obs_dt).total_seconds()
                fresh_val = "FRESH" if age_s <= 300 else "STALE"
            except Exception:
                fresh_val = "UNKNOWN"
        return build_tool_evidence_v51(
            tool="get_gpu_processes",
            source="topology.gpu_processes",
            observed_at=obs_at,
            freshness=fresh_val,
            status="OK" if (procs or usage_summary.get("members")) else "EMPTY",
            data={"gpu_processes": procs, "usage_summary": usage_summary},
        ).to_contract_dict()

    def _t_gpu_allocations(self, args: _EmptyIn, binding: RunBinding) -> Dict[str, Any]:
        from app.services.assistant_v5.operations_intel import aggregate_live_gpu_usage

        lsvc = self.service_context.get("labops_service")
        groups = lsvc.get_gpu_allocations_by_device() if (lsvc is not None and hasattr(lsvc, "get_gpu_allocations_by_device")) else []
        snap = self.telemetry.collect_snapshot() if self.telemetry else {}
        live_allocs = lsvc.get_gpu_account_allocations() if (lsvc is not None and hasattr(lsvc, "get_gpu_account_allocations")) else []
        usage_summary = aggregate_live_gpu_usage(
            gpus=[dict(g) for g in (snap.get("gpus") or []) if isinstance(g, dict)],
            allocations=live_allocs,
            raw_processes=[dict(p) for p in (snap.get("gpu_processes") or []) if isinstance(p, dict)],
            active_jobs=[dict(j) for j in (snap.get("jobs") or []) if isinstance(j, dict) and str(j.get("status") or "").upper() in {"RUNNING", "ACTIVE"}],
            labops_service=lsvc,
        )
        return build_tool_evidence_v51(
            tool="get_gpu_allocations",
            source="gpu_scheduler",
            observed_at=snap.get("collected_at") or datetime.now(timezone.utc).isoformat(),
            freshness="FRESH",
            status="OK" if (groups or usage_summary.get("members")) else "EMPTY",
            data={"groups": groups, "usage_summary": usage_summary},
        ).to_contract_dict()

    def _t_storage_forecast(self, args: _HistoryIn, binding: RunBinding) -> Dict[str, Any]:
        samples = self.service_context.get("storage_history_samples")
        if samples is None and hasattr(self.telemetry, "get_storage_samples"):
            samples = self.telemetry.get_storage_samples(host_id=args.host_id, window_hours=args.window_hours)
        fc = compute_storage_forecast(list(samples or []))
        return build_tool_evidence_v51(
            tool="get_storage_forecast",
            source="sre_monitor.storage_forecast",
            observed_at=fc.get("observed_at"),
            freshness="FRESH" if fc.get("status") == "OK" else "UNKNOWN",
            status="OK" if fc.get("status") == "OK" else "UNAVAILABLE",
            error_code=fc.get("reason") if fc.get("status") != "OK" else None,
            data=fc,
        ).to_contract_dict()

    def _t_list_storage_pools(self, args: _EmptyIn, binding: RunBinding) -> Dict[str, Any]:
        lsvc = self.service_context.get("labops_service")
        pools = list(getattr(lsvc, "storage_pools", []) or []) if lsvc is not None else []
        return build_tool_evidence_v51(
            tool="list_storage_pools",
            source="storage_inventory",
            observed_at=datetime.now(timezone.utc).isoformat(),
            freshness="FRESH",
            status="OK" if pools else "EMPTY",
            data={"pools": pools},
        ).to_contract_dict()

    def _t_list_pending_repos(self, args: _RepoIn, binding: RunBinding) -> Dict[str, Any]:
        ctx = self.service_context
        try:
            fetcher = ctx.get("repo_fetcher")
            if fetcher is not None:
                reqs = list(fetcher() or [])
            elif "repo_requests" in ctx:
                reqs = list(ctx["repo_requests"] or [])
            else:
                lsvc = ctx.get("labops_service")
                if lsvc is not None and hasattr(lsvc, "list_repository_requests"):
                    reqs = list(lsvc.list_repository_requests() or [])
                else:
                    return self._exec_legacy("list_repository_requests", args.model_dump(), binding)
            if args.repo_filter:
                rf = args.repo_filter.lower()
                reqs = [r for r in reqs if rf in str(r.get("repo_name") or r.get("canonical_repo") or "").lower()]
            return build_tool_evidence_v51(
                tool="list_pending_repositories",
                source="repository_guard",
                observed_at=datetime.now(timezone.utc).isoformat(),
                freshness="FRESH",
                status="OK" if reqs else "EMPTY",
                data={"requests": reqs},
            ).to_contract_dict()
        except Exception as exc:
            return build_tool_evidence_v51(
                tool="list_pending_repositories",
                source="repository_guard",
                observed_at=datetime.now(timezone.utc).isoformat(),
                freshness="UNKNOWN",
                status="UNAVAILABLE",
                error_code="REPO_SOURCE_UNAVAILABLE",
                data={"detail": str(exc)[:180]},
            ).to_contract_dict()

    def _t_get_repo_scan(self, args: _RepoIn, binding: RunBinding) -> Dict[str, Any]:
        try:
            return self._exec_legacy("list_security_scans", args.model_dump(), binding)
        except Exception as exc:
            return build_tool_evidence_v51(
                tool="get_repo_scan_result",
                source="security_scan",
                status="UNAVAILABLE",
                freshness="UNKNOWN",
                error_code="REPO_SCAN_UNAVAILABLE",
                data={"detail": str(exc)[:180]},
            ).to_contract_dict()

    def _t_search_members(self, args: _SearchIn, binding: RunBinding) -> Dict[str, Any]:
        lsvc = self.service_context.get("labops_service")
        q = args.query.strip().lstrip("@").lower()
        members = list(getattr(lsvc, "members", []) or []) if lsvc is not None else []
        matched = [
            {
                "id": m.get("id"),
                "username": m.get("username"),
                "full_name": m.get("full_name") or m.get("fullName"),
                "role": m.get("role"),
                "status": m.get("status"),
                "storage_quota_gb": m.get("storage_quota_gb"),
            }
            for m in members
            if q in str(m.get("username") or "").lower()
            or q in str(m.get("full_name") or m.get("fullName") or "").lower()
            or q == str(m.get("id") or "").lower()
        ]
        return build_tool_evidence_v51(
            tool="search_members",
            source="members_directory",
            observed_at=datetime.now(timezone.utc).isoformat(),
            freshness="FRESH",
            status="OK" if matched else "EMPTY",
            data={"matches": matched[:20]},
        ).to_contract_dict()

    def _t_get_incident_evidence(self, args: _IdIn, binding: RunBinding) -> Dict[str, Any]:
        inc = self.incidents.get_incident(args.target_id)
        if inc is None:
            return build_tool_evidence_v51(tool="get_incident_evidence", source="incident_engine", status="ERROR", freshness="NOT_APPLICABLE", error_code="INCIDENT_NOT_FOUND").to_contract_dict()
        return build_tool_evidence_v51(
            tool="get_incident_evidence",
            source="incident_engine",
            resource_id=args.target_id,
            observed_at=inc.get("last_observed_at") or inc.get("detected_at"),
            freshness="FRESH",
            status="OK",
            data=inc,
        ).to_contract_dict()

    def _t_investigate_incident(self, args: _IdIn, binding: RunBinding) -> Dict[str, Any]:
        if self.investigations is None:
            return build_tool_evidence_v51(tool="investigate_incident", source="investigation_service", status="UNAVAILABLE", freshness="NOT_APPLICABLE", error_code="INVESTIGATION_UNAVAILABLE").to_contract_dict()
        try:
            rep = self.investigations.investigate_incident(
                args.target_id,
                actor_principal=binding.principal,
                snapshot_only=False,
                strict_causal_evidence=True,
            )
            return build_tool_evidence_v51(
                tool="investigate_incident",
                source="investigation_service",
                resource_id=args.target_id,
                observed_at=rep.get("completed_at") or rep.get("started_at"),
                freshness="FRESH",
                status="OK",
                data=rep,
            ).to_contract_dict()
        except LookupError:
            return build_tool_evidence_v51(tool="investigate_incident", source="investigation_service", status="ERROR", freshness="NOT_APPLICABLE", error_code="INCIDENT_NOT_FOUND").to_contract_dict()

    def _t_daily_briefing(self, args: _EmptyIn, binding: RunBinding) -> Dict[str, Any]:
        brief = build_admin_daily_briefing(
            db_manager=self.db,
            telemetry_collector=self.telemetry,
            incident_engine=self.incidents,
            task_service=self.tasks,
            service_context=self.service_context,
        )
        return build_tool_evidence_v51(
            tool="get_admin_daily_briefing",
            source="daily_work_center",
            observed_at=brief["observed_at"],
            freshness="FRESH",
            status="OK",
            data=brief,
        ).to_contract_dict()

    def _t_work_summary(self, args: _TimeScopeIn, binding: RunBinding) -> Dict[str, Any]:
        rep = get_admin_work_summary(
            db_manager=self.db,
            telemetry_collector=self.telemetry,
            incident_engine=self.incidents,
            task_service=self.tasks,
            service_context=self.service_context,
            time_scope=args.time_scope,
        )
        return build_tool_evidence_v51(
            tool="get_admin_work_summary",
            source="operations_intelligence",
            observed_at=rep["observed_at"],
            freshness="FRESH",
            status="OK",
            data=rep,
        ).to_contract_dict()

    def _t_work_history(self, args: _TimeScopeIn, binding: RunBinding) -> Dict[str, Any]:
        rep = get_admin_work_history(
            db_manager=self.db,
            telemetry_collector=self.telemetry,
            incident_engine=self.incidents,
            task_service=self.tasks,
            service_context=self.service_context,
            time_scope=args.time_scope,
        )
        return build_tool_evidence_v51(
            tool="get_admin_work_history",
            source="operations_intelligence",
            observed_at=rep["observed_at"],
            freshness="FRESH",
            status="OK",
            data=rep,
        ).to_contract_dict()

    def _t_pending_decisions(self, args: _TimeScopeIn, binding: RunBinding) -> Dict[str, Any]:
        rep = get_admin_pending_decisions(
            db_manager=self.db,
            telemetry_collector=self.telemetry,
            incident_engine=self.incidents,
            task_service=self.tasks,
            service_context=self.service_context,
            time_scope=args.time_scope,
        )
        return build_tool_evidence_v51(
            tool="get_admin_pending_decisions",
            source="operations_intelligence",
            observed_at=rep["observed_at"],
            freshness="FRESH",
            status="OK",
            data=rep,
        ).to_contract_dict()

    def _t_get_task_status(self, args: _IdIn, binding: RunBinding) -> Dict[str, Any]:
        items = self.tasks.list_tasks(is_admin=binding.principal.is_admin) if self.tasks else []
        hit = next((t for t in items if t.get("task_id") == args.target_id), None)
        if hit is None:
            return build_tool_evidence_v51(tool="get_task_status", source="task_service", status="ERROR", freshness="NOT_APPLICABLE", error_code="TASK_NOT_FOUND").to_contract_dict()
        return build_tool_evidence_v51(
            tool="get_task_status",
            source="task_service",
            resource_id=args.target_id,
            observed_at=datetime.now(timezone.utc).isoformat(),
            freshness="FRESH",
            status="OK",
            data=hit,
        ).to_contract_dict()

    def _t_topology(self, args: _EmptyIn, binding: RunBinding) -> Dict[str, Any]:
        topo = build_system_topology(telemetry_collector=self.telemetry, service_context=self.service_context)
        return build_tool_evidence_v51(
            tool="get_system_topology",
            source="topology_builder",
            observed_at=topo.get("observed_at") or datetime.now(timezone.utc).isoformat(),
            freshness="FRESH" if topo.get("observed_at") else "UNKNOWN",
            status="OK",
            data=topo,
        ).to_contract_dict()

    def _t_capabilities(self, args: _EmptyIn, binding: RunBinding) -> Dict[str, Any]:
        caps = self.get_capabilities_report(binding.principal, mode=binding.mode, mcp_healthy=True)
        return build_tool_evidence_v51(
            tool="get_capabilities",
            source="capability_registry",
            observed_at=datetime.now(timezone.utc).isoformat(),
            freshness="NOT_APPLICABLE",
            status="OK",
            data={"mode": binding.mode, "manifest_sha256": self.manifest_sha256, "capabilities": caps},
        ).to_contract_dict()

    def _validate_candidate_impl(self, args: _DraftCandidateIn, binding: RunBinding) -> Dict[str, Any]:
        u_constr = dict(getattr(binding, "user_constraints", None) or {})
        if u_constr.get("read_only_turn"):
            return {
                "valid": False,
                "error_code": "USER_CONSTRAINT_BLOCKS_MUTATION",
                "message": "Dạ Sếp đã yêu cầu chỉ kiểm tra ở lượt này nên em không lập đề xuất hay tác vụ sửa đổi nào ạ.",
            }
        raw_steps = args.steps or (
            [_CandidateStepIn(step_id="s1", operation=args.operation or "", target_id=args.target_id or "default", parameters=args.parameters)]
            if args.operation
            else []
        )
        if not raw_steps:
            return {"valid": False, "error_code": "MISSING_OPERATION", "message": "Candidate must specify operation or steps"}

        auto_routine_ops = frozenset(
            {"create_reminder", "update_personal_task", "create_watch", "generate_internal_report", "save_investigation_note"}
        )
        validated_steps = []
        for idx, st in enumerate(raw_steps):
            op = st.operation.strip().lower()
            if op in V51_PROHIBITED_OPERATIONS:
                return {"valid": False, "error_code": "POLICY_PROHIBITED", "operation": op, "message": f"Thao tác '{op}' bị cấm bởi chính sách LabOps."}
            if op in {"stop_job", "stop_process", "kill_process"}:
                if u_constr.get("no_training_interruption"):
                    return {
                        "valid": False,
                        "error_code": "USER_CONSTRAINT_BLOCKS_MUTATION",
                        "operation": op,
                        "message": f"Ràng buộc của Sếp đang bật (không được dừng training), nên thao tác `{op}` bị chặn.",
                    }
                if op in {"stop_process", "kill_process"}:
                    if st.parameters.get("terminate_tree") or st.parameters.get("kill_tree"):
                        return {
                            "valid": False,
                            "error_code": "PROCESS_TREE_DENIED",
                            "operation": op,
                            "message": "Chính sách an toàn chỉ cho phép dừng đúng một PID đã xác nhận (không dừng process tree).",
                        }
                    if op == "kill_process" and not st.parameters.get("force_confirmed"):
                        return {
                            "valid": False,
                            "error_code": "FORCE_CONFIRMATION_REQUIRED",
                            "operation": op,
                            "message": "Ưu tiên SIGTERM an toàn; thao tác SIGKILL cần xác nhận force_confirmed=true.",
                        }
                    cmd_low = str(st.parameters.get("command") or "").lower()
                    uid_val = st.parameters.get("expected_uid")
                    if (
                        (uid_val is not None and int(uid_val) < 1000)
                        or bool(st.parameters.get("is_protected") or st.parameters.get("production_training"))
                        or any(k in cmd_low for k in ("sshd", "systemd", "dockerd", "containerd", "postgres", "sqlite", "mysqld", "mongod", "redis-server", "9router", "zalo", "labops-agent", "labops-gateway", "labops_service", "labops server", "app.main", "uvicorn app.main:app", "next-server", "wg-quick", "wireguard", "cloudflared", "bluegreen", "beszel"))
                    ):
                        return {
                            "valid": False,
                            "error_code": "POLICY_PROHIBITED",
                            "operation": op,
                            "message": "Tiến trình thuộc dịch vụ hệ thống hoặc workload được bảo vệ.",
                        }
                job_id = str(st.target_id or st.parameters.get("job_id") or "")
                snap_jobs = []
                try:
                    snap_jobs = list((self.telemetry.collect_snapshot() or {}).get("jobs") or []) if self.telemetry else []
                except Exception:
                    snap_jobs = []
                protected_ids = {str(x) for x in (self.service_context.get("protected_job_ids") or [])}
                for jb in snap_jobs:
                    if str(jb.get("job_id") or jb.get("id") or "") == job_id and (jb.get("protected") or jb.get("production_training")):
                        protected_ids.add(job_id)
                if job_id in protected_ids or bool(st.parameters.get("protected")):
                    return {"valid": False, "error_code": "POLICY_PROHIBITED", "operation": op, "message": f"Không được phép ngắt job training được bảo vệ `{job_id}`."}
            if op in auto_routine_ops:
                t_type = "watch" if op == "create_watch" else ("task" if op in {"create_reminder", "update_personal_task"} else "internal_note")
                validated_steps.append(
                    {
                        "step_id": st.step_id or f"s{idx + 1}",
                        "operation": op,
                        "target_type": t_type,
                        "target_id": st.target_id,
                        "parameters": dict(st.parameters),
                        "depends_on": list(st.depends_on),
                        "autonomy_tier": "AUTO_ROUTINE",
                    }
                )
                continue
            spec = get_action_spec(op)
            if spec is None:
                return {"valid": False, "error_code": "UNKNOWN_OPERATION", "operation": op, "message": f"Không hỗ trợ thao tác '{op}'."}
            args_for_val = dict(st.parameters)
            if "target_id" not in args_for_val and st.target_id:
                args_for_val["target_id"] = st.target_id
            top_reason = str(args.reason or "")
            if op in {"approve_ssh_request", "reject_ssh_request", "request_info_ssh_request"}:
                from app.services.mram_service import MramValidationError, normalize_ssh_reason_payload
                decision = {"approve_ssh_request": "APPROVED", "reject_ssh_request": "REJECTED", "request_info_ssh_request": "NEED_INFO"}[op]
                try:
                    args_for_val["reason"] = normalize_ssh_reason_payload(
                        decision=decision, payload={"reason": top_reason, "note": args.note, "parameters": {"reason": st.reason, "note": st.note, "parameters": args_for_val}}
                    )
                    args_for_val.pop("note", None)
                except (ValueError, MramValidationError) as exc:
                    return {"valid": False, "error_code": "INVALID_PARAMETERS", "operation": op, "message": str(exc)}
            elif (
                top_reason.strip()
                and "reason" in spec.args_model.model_fields
                and not str(args_for_val.get("reason") or "").strip()
                and not str(args_for_val.get("note") or "").strip()
            ):
                args_for_val["reason"] = top_reason
            if op == "delete_member_permanent" and not str(args_for_val.get("confirm_username") or "").strip():
                args_for_val["confirm_username"] = str(st.target_id or "").lstrip("@")
            try:
                clean_params = validate_action_args(op, args_for_val)
            except Exception as exc:
                allowed_fields = list(spec.args_model.model_fields.keys())
                return {
                    "valid": False,
                    "error_code": "INVALID_PARAMETERS",
                    "operation": op,
                    "message": f"Tham số `{op}` chưa hợp lệ: {format_action_validation_error(exc, allowed_fields=allowed_fields)}",
                }
            dyn = evaluate_dynamic_risk(action_id=op, args=clean_params, base_risk_tier=spec.risk_tier, constraints=u_constr)
            if dyn.get("constraint_blocked"):
                return {"valid": False, "error_code": "CONSTRAINT_BLOCKED", "operation": op, "warnings": dyn.get("warnings")}
            tier = "ADMIN_STEP_UP" if dyn.get("requires_step_up") or spec.risk_tier in {"R3", "R4"} else "ADMIN_APPROVAL"
            validated_steps.append(
                {
                    "step_id": st.step_id or f"s{idx + 1}",
                    "operation": op,
                    "target_type": spec.target_type,
                    "target_id": st.target_id,
                    "parameters": clean_params,
                    "depends_on": list(st.depends_on),
                    "autonomy_tier": tier,
                }
            )
        return {
            "valid": True,
            "steps": validated_steps,
            "reason": args.reason or args.note or "",
            "bundle_single_approval": bool(args.bundle_single_approval),
        }

    def _t_validate_candidate(self, args: _DraftCandidateIn, binding: RunBinding) -> Dict[str, Any]:
        check = self._validate_candidate_impl(args, binding)
        st = "OK" if check.get("valid") else ("DENIED" if check.get("error_code") == "POLICY_PROHIBITED" else "ERROR")
        return build_tool_evidence_v51(
            tool="validate_action_candidate",
            source="plan_validator",
            observed_at=datetime.now(timezone.utc).isoformat(),
            freshness="NOT_APPLICABLE",
            status=st,
            error_code=check.get("error_code"),
            data=check,
        ).to_contract_dict()

    def _t_draft_candidate(self, args: _DraftCandidateIn, binding: RunBinding) -> Dict[str, Any]:
        check = self._validate_candidate_impl(args, binding)
        if not check.get("valid"):
            st = "DENIED" if check.get("error_code") == "POLICY_PROHIBITED" else "ERROR"
            return build_tool_evidence_v51(
                tool="draft_action_candidate",
                source="draft_ledger",
                observed_at=datetime.now(timezone.utc).isoformat(),
                freshness="NOT_APPLICABLE",
                status=st,
                error_code=check.get("error_code"),
                data=check,
            ).to_contract_dict()
        draft_id = f"drf-{uuid.uuid4().hex[:10]}"
        draft_entry = {
            "draft_id": draft_id,
            "run_id": binding.run_id,
            "mode": binding.mode,
            "steps": check["steps"],
            "reason": check.get("reason") or "",
            "bundle_single_approval": bool(check.get("bundle_single_approval")),
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        try:
            binding.record_draft_candidate(draft_entry)
        except PermissionError as auth_exc:
            return build_tool_evidence_v51(
                tool="draft_action_candidate",
                source="draft_ledger",
                observed_at=draft_entry["created_at"],
                freshness="NOT_APPLICABLE",
                status="DENIED",
                error_code=getattr(auth_exc, "code", "MCP_RUN_REVOKED"),
                data={"detail": str(auth_exc)[:180]},
            ).to_contract_dict()
        return build_tool_evidence_v51(
            tool="draft_action_candidate",
            source="draft_ledger",
            resource_id=draft_id,
            observed_at=draft_entry["created_at"],
            freshness="NOT_APPLICABLE",
            status="OK",
            data={"draft_id": draft_id, "step_count": len(check["steps"]), "ephemeral_only": True, "note": "Bản nháp chờ backend chuẩn hóa kế hoạch và trình Admin duyệt trên Dashboard."},
        ).to_contract_dict()

    def _t_get_execution_status(self, args: _IdIn, binding: RunBinding) -> Dict[str, Any]:
        if self.approvals is None:
            return build_tool_evidence_v51(tool="get_execution_status", source="execution_store", status="UNAVAILABLE", freshness="NOT_APPLICABLE", error_code="EXECUTION_STORE_UNAVAILABLE").to_contract_dict()
        prop = self.approvals.get_proposal(args.target_id)
        if prop is None:
            execs = self.approvals.list_v5_executions(limit=50)
            hit = next((e for e in execs if e.get("operation_id") == args.target_id or e.get("approval_unit_id") == args.target_id), None)
            if hit is None:
                return build_tool_evidence_v51(tool="get_execution_status", source="execution_store", status="ERROR", freshness="NOT_APPLICABLE", error_code="EXECUTION_NOT_FOUND").to_contract_dict()
            return build_tool_evidence_v51(
                tool="get_execution_status",
                source="execution_store",
                resource_id=args.target_id,
                observed_at=hit.get("reconciled_at") or hit.get("claimed_at"),
                freshness="FRESH",
                status="OK",
                data=hit,
            ).to_contract_dict()
        return build_tool_evidence_v51(
            tool="get_execution_status",
            source="execution_store",
            resource_id=args.target_id,
            observed_at=prop.get("created_at"),
            freshness="FRESH",
            status="OK",
            data=prop,
        ).to_contract_dict()

    def _t_search_knowledge(self, args: _SearchIn, binding: RunBinding) -> Dict[str, Any]:
        from app.services.assistant_v4.skills_and_connectors import KnowledgeBaseService
        from app.services.assistant_v5.knowledge_pipeline import (
            PRECEDENCE_RULE_LABEL,
            TRUST_BOUNDARY_LABEL,
            LabOpsKnowledgePipeline,
        )

        kb = getattr(self.secure_tools, "kb_service", None) or KnowledgeBaseService(self.db)
        pipeline = LabOpsKnowledgePipeline(kb)
        items = pipeline.search(args.query, binding.principal, limit=5)
        return build_tool_evidence_v51(
            tool="search_knowledge",
            source="labops_kb_pipeline",
            observed_at=datetime.now(timezone.utc).isoformat(),
            freshness="FRESH",
            status="OK" if items else "EMPTY",
            data={
                "query": args.query,
                "trust_boundary": TRUST_BOUNDARY_LABEL,
                "precedence_rule": PRECEDENCE_RULE_LABEL,
                "items": items,
            },
        ).to_contract_dict()
