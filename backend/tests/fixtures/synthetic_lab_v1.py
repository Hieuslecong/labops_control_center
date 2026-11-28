"""
Clean synthetic LabOps V5 evaluation fixture (`synthetic-lab-v1`).
All users, hosts, GPUs, jobs, requests, scans, and KB entries are completely invented.
Zero production usernames, IDs, hostnames, IPs, credentials, or Zalo accounts are referenced.
"""
from __future__ import annotations

import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from app.db.models import MemberRecord, ServerAccessRequestRecord
from app.db.session import DatabaseManager
from app.services.assistant_v4.config import AssistantV4Config
from app.services.assistant_v4.facade import AssistantV4Facade
from app.services.zalo_assistant.bot_core import ZaloBotEngine
from app.services.zalo_assistant.identity_rbac import ZaloIdentityRBACService, ZaloPrincipal
from app.services.zalo_assistant.incident_engine import UnifiedIncidentEngine
from app.services.zalo_assistant.quota_ledger import QuotaLedger
from app.services.zalo_assistant.report_generator import ReportGenerator
from app.services.zalo_assistant.service import ZaloAssistantService
from app.services.zalo_assistant.telemetry_collector import UnifiedTelemetryCollector


class SyntheticLabCoreV1:
    """In-memory synthetic lab state aligned to `docs/agentic-rag-v5/evaluation/seed_cases.jsonl`."""

    def __init__(self) -> None:
        now = datetime.now(timezone.utc)
        self.local_host_id = "synthetic-host-01"
        self.servers: List[Dict[str, Any]] = [
            {
                "id": "synthetic-host-01",
                "hostname": "demo-ws",
                "status": "ONLINE",
                "last_heartbeat_at": now.isoformat(),
                "cpu_usage_percent": 22.0,
                "ram_used_gb": 24,
                "ram_total_gb": 128,
                "disk_used_tb": 1.2,
                "disk_total_tb": 4.0,
                "disk_usage_percent": 30.0,
            },
            {
                "id": "synthetic-host-02",
                "hostname": "demo-offline",
                "status": "OFFLINE",
                "last_heartbeat_at": (now - timedelta(hours=6)).isoformat(),
                "cpu_usage_percent": 0.0,
                "ram_used_gb": 0,
                "ram_total_gb": 64,
                "disk_used_tb": 1.0,
                "disk_total_tb": 4.0,
                "disk_usage_percent": 25.0,
            },
        ]
        self.gpus: List[Dict[str, Any]] = [
            {
                "id": "gpu0",
                "uuid": "GPU-SYN-0001",
                "server_id": "synthetic-host-01",
                "name": "Synthetic A100-40GB",
                "utilization_gpu": 68,
                "temp_celsius": 76.0,
                "memory_used_mb": 20480,
                "memory_total_mb": 40960,
            }
        ]
        self.jobs: List[Dict[str, Any]] = [
            {
                "id": "syn-job-01",
                "owner": "demo01",
                "name": "train_synth.py",
                "status": "RUNNING",
                "host_id": "synthetic-host-01",
                "gpu_attached": True,
                "running_training": True,
            },
            {
                "id": "syn-job-02",
                "owner": "demo02",
                "name": "eval_synth.py",
                "status": "RUNNING",
                "host_id": "synthetic-host-01",
                "gpu_attached": False,
                "running_training": False,
            },
        ]
        self.members: List[Dict[str, Any]] = [
            {
                "id": "synthetic-member-adm",
                "username": "adm_demo",
                "full_name": "Synthetic Admin",
                "email": "adm_demo@example.invalid",
                "role": "ADMIN",
                "status": "ACTIVE",
                "assigned_server": "synthetic-host-01",
                "workspace_name": "ws-adm_demo",
                "web_status": "READY",
                "ssh_status": "VERIFIED_READY",
                "version": 1,
                "storage_quota_gb": 200,
                "storage_pool_id": "pool-syn-fast",
            },
            {
                "id": "synthetic-member-01",
                "username": "demo01",
                "full_name": "Demo Student 01",
                "email": "demo01@example.invalid",
                "role": "STUDENT",
                "status": "ACTIVE",
                "assigned_server": "synthetic-host-01",
                "workspace_name": "ws-demo01",
                "web_status": "READY",
                "ssh_status": "VERIFIED_READY",
                "version": 1,
                "storage_quota_gb": 100,
                "storage_pool_id": "pool-syn-fast",
            },
            {
                "id": "synthetic-member-02",
                "username": "demo02",
                "full_name": "Demo Student 02",
                "email": "demo02@example.invalid",
                "role": "RESEARCHER",
                "status": "ACTIVE",
                "assigned_server": "synthetic-host-02",
                "workspace_name": "ws-demo02",
                "web_status": "READY",
                "ssh_status": "PENDING",
                "version": 1,
                "storage_quota_gb": 100,
                "storage_pool_id": "pool-syn-fast",
            },
        ]
        self.requests: List[Dict[str, Any]] = [
            {
                "id": "syn-req-01",
                "member_id": "synthetic-member-01",
                "username": "demo01",
                "status": "PENDING_APPROVAL",
            }
        ]
        self.scans: List[Dict[str, Any]] = [
            {
                "id": "syn-scan-01",
                "repo": "syn/demo-repo",
                "severity": "MEDIUM",
                "status": "PENDING",
            }
        ]
        self.audits: List[Dict[str, Any]] = []
        self.dispatched_ops: List[Dict[str, Any]] = []
        self.workspace_controller = self

    def ensure_members_fresh(self) -> None:
        return None

    def get_members(self) -> List[Dict[str, Any]]:
        return list(self.members)

    def list_workspaces(self) -> List[Dict[str, Any]]:
        return [
            {
                "id": m["workspace_name"],
                "name": m["workspace_name"],
                "owner": m["username"],
                "status": "RUNNING",
                "ram_mb_limit": 16384,
            }
            for m in self.members
        ]

    def _find_member(self, ident: str) -> Optional[Dict[str, Any]]:
        clean = str(ident or "").strip().lstrip("@").lower()
        return next((m for m in self.members if m["username"].lower() == clean or m["id"].lower() == clean), None)

    def _save_persistent_data(self) -> None:
        return None

    def _audit(self, actor: str, action: str, target_type: str, target_id: str, status: str, detail: str) -> None:
        self.audits.append(
            {"actor": actor, "action": action, "target_type": target_type, "target_id": target_id, "status": status, "detail": detail}
        )

    def update_storage_quota(self, ident: str, quota_gb: int) -> Dict[str, Any]:
        m = self._find_member(ident)
        if m is None:
            raise LookupError(f"Unknown synthetic member '{ident}'")
        m["storage_quota_gb"] = int(quota_gb)
        m["version"] = int(m["version"]) + 1
        self.dispatched_ops.append({"op": "update_storage_quota", "target": m["username"], "quota_gb": int(quota_gb)})
        return {"username": m["username"], "storage_quota_gb": int(quota_gb), "ok": True}

    def verify_member_workspace(self, ident: str, *, actor: str = "system") -> Dict[str, Any]:
        m = self._find_member(ident)
        if m is None:
            raise LookupError(f"Unknown synthetic member '{ident}'")
        self.dispatched_ops.append({"op": "verify_member_workspace", "target": m["username"], "actor": actor})
        return {"username": m["username"], "verified": True, "status": "VERIFIED_READY"}

    def suspend_member(self, ident: str, *, actor: str = "system", reason: str = "") -> Dict[str, Any]:
        m = self._find_member(ident)
        if m is None:
            raise LookupError(f"Unknown synthetic member '{ident}'")
        m["status"] = "SUSPENDED"
        m["version"] = int(m["version"]) + 1
        self.dispatched_ops.append({"op": "suspend_member", "target": m["username"], "actor": actor})
        return {"username": m["username"], "status": "SUSPENDED"}

    def stop_job(self, job_id: str, *, actor: str, is_admin: bool = True) -> Dict[str, Any]:
        for j in self.jobs:
            if j["id"] == job_id:
                j["status"] = "STOPPING"
        self.dispatched_ops.append({"op": "stop_job", "target": job_id, "actor": actor})
        return {"status": "ACCEPTED", "job_id": job_id}

    def get_gpu_allocations_by_device(self) -> List[Dict[str, Any]]:
        return []


class SyntheticAIAdapter:
    """Deterministic synthetic AI stub tracking call count without network/cost."""

    model = "synthetic-free-router"

    def __init__(self, *, consent_decision: str = "APPROVE_EXACT") -> None:
        self.consent_decision = consent_decision
        self.chat_calls = 0
        self.tool_calls = 0
        self.consent_calls = 0
        self.last_messages: List[Dict[str, Any]] = []

    def check_health(self) -> Dict[str, Any]:
        return {"status": "ONLINE", "latency_ms": 1}

    def generate_chat_response(self, messages, system_prompt: str = "", **kwargs) -> str:
        self.chat_calls += 1
        self.last_messages = list(messages or [])
        last = messages[-1]["content"] if messages else ""
        return f"Phản hồi tổng hợp synthetic cho: {str(last)[:80]}"

    def generate_with_tools(self, messages, tools, **kwargs) -> Dict[str, Any]:
        self.tool_calls += 1
        self.last_messages = list(messages or [])
        return {"content": "Đã phân tích yêu cầu ở chế độ planning.", "tool_calls": []}

    def classify_natural_consent(self, *, canonical_preview: str, user_reply: str, **kwargs: Any) -> Dict[str, Any]:
        self.consent_calls += 1
        return {
            "decision": self.consent_decision,
            "evidence_quote": user_reply.strip(),
            "references_current_unit": True,
            "has_conditions": False,
            "has_scope_change": False,
            "has_negation_or_conflict": False,
            "_model_route": "model_free",
        }


def build_synthetic_v5_env(
    tmp_dir: Path,
    *,
    ai_adapter: Optional[Any] = None,
    shadow_mode: bool = False,
    v5_enabled: bool = True,
) -> Dict[str, Any]:
    """Construct an isolated synthetic V5 environment with seeded DB rows and RBAC."""
    svc = ZaloAssistantService(str(tmp_dir))
    core = SyntheticLabCoreV1()
    svc.labops_service = core
    svc.telemetry_collector.collect_snapshot = lambda force_refresh=False: {
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "nodes": [{"host_id": s["id"], "status": s["status"]} for s in core.servers],
        "gpus": [{"host_id": "synthetic-host-01", "gpu_index": 0, "temperature_c": 76}],
        "services": {"docker": "UP"},
        "jobs": list(core.jobs),
    }
    ai_obj = ai_adapter or SyntheticAIAdapter()
    svc.ai_client = ai_obj
    cfg = AssistantV4Config(
        enabled=True,
        event_engine=True,
        notification_v2=True,
        natural_language=True,
        task_manager=True,
        write_actions=True,
        zalo_r3_actions_enabled=True,
        zalo_r4_actions_enabled=True,
        shadow_mode=shadow_mode,
        v5_enabled=v5_enabled,
        v5_strict_read_gate=True,
        v5_natural_confirmation=True,
        v5_workflow_dag=True,
        execution_ownership="V5_SHADOW" if shadow_mode else ("V5_ACTIVE" if v5_enabled else "LEGACY_ACTIVE"),
    )
    svc.v4 = AssistantV4Facade(
        data_dir=svc.data_dir,
        db_manager=svc.db,
        ai_client=ai_obj,
        identity_rbac=svc.identity_rbac,
        telemetry_collector=svc.telemetry_collector,
        incident_engine=svc.incident_engine,
        authorized_users=["z-syn-adm", "z-syn-01", "z-syn-02"],
        config=cfg,
        service_context={"labops_service": core, "identity_rbac": svc.identity_rbac},
    )
    svc.v4.approvals.service_context["v4_facade"] = svc.v4
    svc.bot_engine.authorized_users = ["z-syn-adm", "z-syn-01", "z-syn-02"]
    svc.bot_engine.allowed_chat_ids = ["z-syn-adm", "z-syn-01", "z-syn-02", "group-syn"]
    svc.bot_engine.ai_client = ai_obj
    svc.bot_engine.v4_facade = svc.v4

    svc.identity_rbac.admin_bind_identity(
        zalo_user_id="z-syn-adm", username="adm_demo", member_id="synthetic-member-adm", role="ADMIN", display_name="Synthetic Admin"
    )
    svc.identity_rbac.admin_bind_identity(
        zalo_user_id="z-syn-01", username="demo01", member_id="synthetic-member-01", role="STUDENT", display_name="Demo 01"
    )
    svc.identity_rbac.admin_bind_identity(
        zalo_user_id="z-syn-02", username="demo02", member_id="synthetic-member-02", role="RESEARCHER", display_name="Demo 02"
    )

    adm_p = ZaloPrincipal("z-syn-adm", "adm_demo", "synthetic-member-adm", "ADMIN", "Synthetic Admin", True, True)
    stu_p = ZaloPrincipal("z-syn-01", "demo01", "synthetic-member-01", "STUDENT", "Demo 01", True, True)
    res_p = ZaloPrincipal("z-syn-02", "demo02", "synthetic-member-02", "RESEARCHER", "Demo 02", True, True)

    with svc.db.session_scope() as s:
        s.add(MemberRecord(id="synthetic-member-adm", full_name="Synthetic Admin", username="adm_demo", role="ADMIN", status="ACTIVE"))
        s.add(MemberRecord(id="synthetic-member-01", full_name="Demo Student 01", username="demo01", role="STUDENT", status="ACTIVE"))
        s.add(MemberRecord(id="synthetic-member-02", full_name="Demo Student 02", username="demo02", role="RESEARCHER", status="ACTIVE"))
        s.add(
            ServerAccessRequestRecord(
                id="syn-req-01",
                member_id="synthetic-member-01",
                username="demo01",
                status="PENDING_APPROVAL",
                review_expires_at=datetime.now(timezone.utc) + timedelta(hours=24),
            )
        )

    return {
        "svc": svc,
        "core": core,
        "admin": adm_p,
        "student": stu_p,
        "researcher": res_p,
    }
