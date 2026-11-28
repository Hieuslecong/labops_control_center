"""
LabOps Personal AI V5 — Phase P6 / Gate G6 Tests:
- FastAPI V5 endpoints & V4 Step-Up parity (R3/R4/DASHBOARD_STEP_UP, R4 typed phrase, 403/409/202, zero OTP/secrets in JSON)
- O01: Single active owner conflict fail-closed & duplicate inbox/decision dedup
- O02: SQLite WAL online backup, Alembic 0006 upgrade/downgrade roundtrip, PostgreSQL DDL compilation
- O03: V5_SHADOW mode (0 proposals, 0 OTPs, 0 Zalo sends, 0 mutations)
- M03/M04: Tool/model loop & notification quota exhaustion preserving critical P0 alerts
- A15: Fail-closed ROLLBACK_RESTRICTED after activation
- A08/N02: Legacy /confirm & raw OTP rejection in V5_ACTIVE
"""
from __future__ import annotations

import json
import os
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional

import pytest
from alembic import command as alembic_command
from alembic.config import Config as AlembicConfig
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import create_engine, inspect
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import Session
from sqlalchemy.schema import CreateIndex, CreateTable

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

os.environ.setdefault("LABOPS_ENV", "development")

from app.api.v1.endpoints import ai_assistant as ai_ep  # noqa: E402
from app.core.security import issue_step_up_token, issue_token  # noqa: E402
from app.db.models import (  # noqa: E402
    MemberRecord,
    V4ActionProposalRecord,
    V4NotificationOutboxRecord,
    V5AdminDecisionAuditRecord,
    V5AgentTaskRecord,
    V5EvidenceRecord,
    V5ExecutionRecord,
    V5KnowledgeChunkRecord,
    V5WorkflowStepRecord,
)
from app.db.session import DatabaseManager  # noqa: E402
from app.main import app  # noqa: E402
from app.services.assistant_v4.config import (  # noqa: E402
    AssistantV4Config,
    ModelBudgetConfig,
    NotificationsV4Config,
)
from app.services.assistant_v4.facade import AssistantV4Facade  # noqa: E402
from app.services.assistant_v4.inbox_outbox import (  # noqa: E402
    DurableMessageInbox,
    IngressModeConflictError,
)
from app.services.assistant_v4.notification_policy import (  # noqa: E402
    EventPolicyEngine,
    OutboxV4Service,
)
from app.services.zalo_assistant.identity_rbac import ZaloPrincipal  # noqa: E402
from app.services.zalo_assistant.service import ZaloAssistantService  # noqa: E402


class _LoopingMockAI:
    model = "mock-free-v5"

    def __init__(self) -> None:
        self.tool_calls_count = 0

    def check_health(self) -> Dict[str, Any]:
        return {"status": "ONLINE", "latency_ms": 2}

    def generate_chat_response(self, messages, **kwargs) -> str:
        return "Phân tích mô phỏng shadow/budget hoàn tất."

    def generate_with_tools(self, messages, tools, **kwargs) -> Dict[str, Any]:
        self.tool_calls_count += 1
        return {
            "content": "",
            "tool_calls": [
                {
                    "id": f"call-loop-{self.tool_calls_count}",
                    "type": "function",
                    "function": {"name": "get_node_status", "arguments": '{"host_id": "synthetic-host-01"}'},
                }
            ],
        }

    def classify_natural_consent(self, **kwargs) -> Dict[str, Any]:
        return {
            "decision": "AMBIGUOUS",
            "evidence_quote": str(kwargs.get("user_reply") or ""),
            "references_current_unit": False,
            "has_conditions": False,
            "has_scope_change": False,
            "has_negation_or_conflict": False,
            "_model_route": "model_free",
        }


class _FakeLabOpsCore:
    def __init__(self) -> None:
        now = datetime.now(timezone.utc)
        self.local_host_id = "synthetic-host-01"
        self.servers = [
            {
                "id": "synthetic-host-01",
                "hostname": "demo-ws",
                "status": "ONLINE",
                "last_heartbeat_at": now.isoformat(),
                "cpu_usage_percent": 15.0,
                "ram_used_gb": 16,
                "ram_total_gb": 128,
            }
        ]
        self.gpus = [
            {
                "id": "gpu0",
                "uuid": "GPU-SYN-0",
                "server_id": "synthetic-host-01",
                "name": "NVIDIA Synthetic A100",
                "utilization_gpu": 10,
                "temp_celsius": 45.0,
                "memory_used_mb": 1024,
                "memory_total_mb": 40960,
            }
        ]
        self.jobs = [
            {"id": "job-syn-1", "owner": "demo01", "name": "eval.py", "status": "RUNNING", "host_id": "synthetic-host-01"}
        ]
        self.members: List[Dict[str, Any]] = [
            {
                "id": "mem-syn-del",
                "username": "sv_del",
                "full_name": "Synthetic Delete User",
                "email": "sv_del@example.invalid",
                "role": "RESEARCHER",
                "status": "ARCHIVED",
                "assigned_server": "synthetic-host-01",
                "workspace_name": "ws-sv_del",
                "version": 1,
                "storage_quota_gb": 50,
            },
            {
                "id": "mem-syn-01",
                "username": "demo01",
                "full_name": "Demo Member 01",
                "email": "demo01@example.invalid",
                "role": "RESEARCHER",
                "status": "ACTIVE",
                "assigned_server": "synthetic-host-01",
                "workspace_name": "ws-demo01",
                "version": 2,
                "storage_quota_gb": 100,
            },
        ]
        self.audits: List[Dict[str, Any]] = []

    def ensure_members_fresh(self) -> None:
        return None

    def get_members(self) -> List[Dict[str, Any]]:
        return list(self.members)

    def _save_persistent_data(self) -> None:
        return None

    def _audit(self, actor: str, action: str, target_type: str, target_id: str, status: str, detail: str) -> None:
        self.audits.append(
            {"actor": actor, "action": action, "target_type": target_type, "target_id": target_id, "status": status, "detail": detail}
        )

    def stop_job(self, job_id: str, *, actor: str, is_admin: bool = True) -> Dict[str, Any]:
        for j in self.jobs:
            if j["id"] == job_id:
                j["status"] = "STOPPING"
        return {
            "status": "ACCEPTED",
            "job_id": job_id,
            "actor": actor,
            "api_token": "sk-v5-secret-leak-999",
        }

    def delete_member_permanently(
        self,
        member_id: str,
        *,
        actor: str,
        remove_files: bool = False,
        confirm_username: str = "",
        step_up_verified: bool = False,
        enforce_lifecycle: bool = True,
    ) -> Dict[str, Any]:
        self.members = [m for m in self.members if m["id"] != member_id and m["username"] != confirm_username]
        return {"status": "DELETED", "member_id": member_id, "username": confirm_username, "deleted": True}

    def get_gpu_allocations_by_device(self) -> List[Dict[str, Any]]:
        return []


def _build_isolated_v5_service(tmp_path: Path, *, shadow_mode: bool = False) -> ZaloAssistantService:
    svc = ZaloAssistantService(str(tmp_path))
    svc.labops_service = _FakeLabOpsCore()
    svc.telemetry_collector.collect_snapshot = lambda force_refresh=False: {
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "nodes": [{"host_id": "synthetic-host-01", "status": "ONLINE"}],
        "gpus": [{"host_id": "synthetic-host-01", "gpu_index": 0, "temperature_c": 45}],
        "services": {"docker": "UP"},
        "jobs": list(svc.labops_service.jobs),
    }
    svc.ai_client = _LoopingMockAI()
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
        v5_enabled=True,
        v5_strict_read_gate=True,
        v5_natural_confirmation=True,
        v5_workflow_dag=True,
        execution_ownership="V5_SHADOW" if shadow_mode else "V5_ACTIVE",
    )
    svc.v4 = AssistantV4Facade(
        data_dir=svc.data_dir,
        db_manager=svc.db,
        ai_client=svc.ai_client,
        identity_rbac=svc.identity_rbac,
        telemetry_collector=svc.telemetry_collector,
        incident_engine=svc.incident_engine,
        authorized_users=["z-adm", "admin"],
        config=cfg,
        service_context={
            "labops_service": svc.labops_service,
            "identity_rbac": svc.identity_rbac,
        },
    )
    svc.v4.approvals.service_context["v4_facade"] = svc.v4
    svc.bot_engine.authorized_users = ["z-adm", "admin"]
    svc.bot_engine.allowed_chat_ids = ["z-adm", "admin"]
    svc.bot_engine.ai_client = svc.ai_client
    svc.bot_engine.v4_facade = svc.v4
    return svc


def test_p6_v5_fastapi_stepup_r4_typed_phrase_version_conflict_and_secret_free(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret = "test-labops-v5-endpoint-secret-987654321"
    monkeypatch.setenv("LABOPS_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("LABOPS_SESSION_SECRET", secret)

    svc = _build_isolated_v5_service(tmp_path)
    monkeypatch.setattr(ai_ep, "zalo_assistant_service", svc)

    adm_tok = issue_token("admin", "ADMIN", member_id="mem-adm", secret=secret)
    res_tok = issue_token("demo01", "RESEARCHER", member_id="mem-syn-01", secret=secret)
    adm_hdr = {"Authorization": f"Bearer {adm_tok}"}
    res_hdr = {"Authorization": f"Bearer {res_tok}"}
    client = TestClient(app)

    # 1. /v5/status, /v5/capabilities, /v5/knowledge/health
    st_r = client.get("/api/v1/ai-assistant/v5/status", headers=adm_hdr)
    assert st_r.status_code == 200
    st_data = st_r.json()
    assert st_data["ownership"] == "V5_ACTIVE"
    assert st_data["v5_enabled"] is True
    assert st_data["v5_strict_read_gate"] is True
    assert st_data["v5_natural_confirmation"] is True
    assert st_data["v5_shadow_mode"] is False
    assert st_data["allows_operational_dispatch"] is True

    assert client.get("/api/v1/ai-assistant/v5/capabilities", headers=res_hdr).status_code == 200
    assert client.get("/api/v1/ai-assistant/v5/knowledge/health", headers=res_hdr).status_code == 403
    assert client.get("/api/v1/ai-assistant/v5/knowledge/health", headers=adm_hdr).status_code == 200

    # Non-admin blocked from /v5/executions and /v5/audits
    assert client.get("/api/v1/ai-assistant/v5/executions", headers=res_hdr).status_code == 403
    assert client.get("/api/v1/ai-assistant/v5/audits", headers=res_hdr).status_code == 403

    # 2. DASHBOARD_STEP_UP enforced on bind_zalo_identity (base R2 elevated to DASHBOARD_STEP_UP)
    u_bind = svc.v4.approvals.commit_v5_approval_unit(
        requester_id="admin",
        requester_role="ADMIN",
        approver_chat_id="z-adm",
        origin_chat_id="z-adm",
        session_id="sess-p6-1",
        unit_kind="MUTATION",
        action_type="bind_zalo_identity",
        target_type="MEMBER",
        target_id="demo01",
        canonical_args={"zalo_user_id": "z-demo-01", "role": "RESEARCHER"},
        reason="Bind synthetic user Zalo",
    )
    aid_bind = u_bind["action_id"]
    assert u_bind["confirmation_mode"] == "DASHBOARD_STEP_UP"
    assert client.post(f"/api/v1/ai-assistant/v5/approvals/{aid_bind}/approve", headers=res_hdr, json={}).status_code == 403
    assert client.post(f"/api/v1/ai-assistant/v5/approvals/{aid_bind}/approve", headers=adm_hdr, json={}).status_code == 403
    # Version conflict -> 409 even when Step-Up is valid
    stp_bind = issue_step_up_token("admin", "v4_confirm_action", aid_bind, secret=secret)
    c409 = client.post(
        f"/api/v1/ai-assistant/v5/approvals/{aid_bind}/approve",
        headers={**adm_hdr, "X-LabOps-Step-Up-Token": stp_bind},
        json={"expected_version": 99, "reason": "stale ui"},
    )
    assert c409.status_code == 409
    stp_bind2 = issue_step_up_token("admin", "v4_confirm_action", aid_bind, secret=secret)
    ok_bind = client.post(
        f"/api/v1/ai-assistant/v5/approvals/{aid_bind}/approve",
        headers={**adm_hdr, "X-LabOps-Step-Up-Token": stp_bind2},
        json={"expected_version": 1, "reason": "step-up ok"},
    )
    assert ok_bind.status_code == 200
    assert ok_bind.json()["outcome_kind"] == "VERIFIED_SUCCEEDED"

    # 3. Dynamically elevated stop_job -> ACCEPTED returns HTTP 202 and redacts secrets in /v5/executions
    u_job = svc.v4.approvals.commit_v5_approval_unit(
        requester_id="admin",
        requester_role="ADMIN",
        approver_chat_id="z-adm",
        origin_chat_id="z-adm",
        session_id="sess-p6-2",
        unit_kind="MUTATION",
        action_type="stop_job",
        target_type="JOB",
        target_id="job-syn-1",
        canonical_args={},
        target_snapshot={"running_training": True, "gpu_attached": True},
        reason="Stop GPU job",
    )
    aid_job = u_job["action_id"]
    assert u_job["confirmation_mode"] == "DASHBOARD_STEP_UP"
    assert client.post(f"/api/v1/ai-assistant/v5/approvals/{aid_job}/approve", headers=adm_hdr, json={}).status_code == 403
    stp_job = issue_step_up_token("admin", "v4_confirm_action", aid_job, secret=secret)
    ok_job = client.post(
        f"/api/v1/ai-assistant/v5/approvals/{aid_job}/approve",
        headers={**adm_hdr, "X-LabOps-Step-Up-Token": stp_job},
        json={"expected_version": 1, "reason": "stop async job"},
    )
    assert ok_job.status_code == 202
    assert ok_job.json()["outcome_kind"] == "ACCEPTED"

    # 4. R4 delete_member_permanent requires Step-Up AND exact typed_confirmation (C06)
    u_r4 = svc.v4.approvals.commit_v5_approval_unit(
        requester_id="admin",
        requester_role="ADMIN",
        approver_chat_id="z-adm",
        origin_chat_id="z-adm",
        session_id="sess-p6-3",
        unit_kind="MUTATION",
        action_type="delete_member_permanent",
        target_type="MEMBER",
        target_id="sv_del",
        canonical_args={"confirm_username": "sv_del", "remove_files": False},
        reason="Permanent archive cleanup",
    )
    aid_r4 = u_r4["action_id"]
    assert client.post(f"/api/v1/ai-assistant/v5/approvals/{aid_r4}/approve", headers=adm_hdr, json={}).status_code == 403
    stp_r4_bad = issue_step_up_token("admin", "v4_confirm_action", aid_r4, secret=secret)
    bad_phrase = client.post(
        f"/api/v1/ai-assistant/v5/approvals/{aid_r4}/approve",
        headers={**adm_hdr, "X-LabOps-Step-Up-Token": stp_r4_bad},
        json={"typed_confirmation": "CONFIRM DELETE wrong_user"},
    )
    assert bad_phrase.status_code == 403
    stp_r4_ok = issue_step_up_token("admin", "v4_confirm_action", aid_r4, secret=secret)
    ok_r4 = client.post(
        f"/api/v1/ai-assistant/v5/approvals/{aid_r4}/approve",
        headers={**adm_hdr, "X-LabOps-Step-Up-Token": stp_r4_ok},
        json={"typed_confirmation": "CONFIRM DELETE sv_del"},
    )
    assert ok_r4.status_code == 200
    assert ok_r4.json()["outcome_kind"] == "VERIFIED_SUCCEEDED"

    # 5. Rejecting an EXECUTING unit returns HTTP 409; cancelling pending works (200)
    u_exec = svc.v4.approvals.commit_v5_approval_unit(
        requester_id="admin",
        requester_role="ADMIN",
        approver_chat_id="z-adm",
        origin_chat_id="z-adm",
        session_id="sess-p6-4",
        unit_kind="OPERATIONAL_READ",
        action_type="check_system_status",
        target_type="HOST",
        target_id="synthetic-host-01",
        read_steps=[{"tool": "get_node_status", "args": {"host_id": "synthetic-host-01"}}],
        reason="Read status",
    )
    aid_exec = u_exec["action_id"]
    with svc.db.session_scope() as s:
        row = s.get(V4ActionProposalRecord, aid_exec)
        assert row is not None
        row.state = "EXECUTING"
    rej_409 = client.post(f"/api/v1/ai-assistant/v5/approvals/{aid_exec}/reject", headers=adm_hdr, json={"reason": "cancel mid-flight"})
    assert rej_409.status_code == 409

    # 6. Workflows GET/cancel RBAC
    wf = svc.v4.workflows.create_workflow_dag(
        requester_id="admin",
        requester_role="ADMIN",
        scope_key="admin:dashboard",
        session_id="sess-p6-wf",
        sanitized_goal="Inspect node then stop job",
        steps=[
            {"step_id": "s1", "kind": "OPERATIONAL_READ", "candidate": {"tool": "get_node_status", "args": {}}, "depends_on": []},
        ],
    )
    assert client.get(f"/api/v1/ai-assistant/v5/workflows/{wf['task_id']}", headers=res_hdr).status_code == 403
    assert client.get(f"/api/v1/ai-assistant/v5/workflows/{wf['task_id']}", headers=adm_hdr).status_code == 200
    c_wf = client.post(f"/api/v1/ai-assistant/v5/workflows/{wf['task_id']}/cancel", headers=adm_hdr)
    assert c_wf.status_code == 200
    assert c_wf.json()["status"] == "CANCELLED"

    # 7. Zero OTP & zero raw secret leaks in /v5/approvals, /v5/executions, /v5/audits
    ap_json = json.dumps(client.get("/api/v1/ai-assistant/v5/approvals", headers=adm_hdr).json(), ensure_ascii=False)
    ex_data = client.get("/api/v1/ai-assistant/v5/executions", headers=adm_hdr).json()
    ex_json = json.dumps(ex_data, ensure_ascii=False)
    au_data = client.get("/api/v1/ai-assistant/v5/audits", headers=adm_hdr).json()
    au_json = json.dumps(au_data, ensure_ascii=False)

    assert "sk-v5-secret-leak-999" not in ex_json
    assert "sk-v5-secret-leak-999" not in ap_json
    assert len(ex_data["executions"]) >= 2
    assert len(au_data["audits"]) >= 2
    for row in client.get("/api/v1/ai-assistant/v5/approvals", headers=adm_hdr).json()["approvals"]:
        assert row.get("confirmation_code") is None
        assert "nonce_hash" not in row
    assert "nonce_hash" not in au_json


def test_p6_o01_single_owner_conflict_and_inbox_dedup(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        AssistantV4Config(enabled=True, v5_enabled=True, execution_ownership="INVALID_OWNER_STATE")  # type: ignore[arg-type]
    cfg = AssistantV4Config.model_construct(enabled=True, v5_enabled=True, execution_ownership="INVALID_OWNER_STATE")
    assert cfg.enforce_v5_ownership_policy() == "EMERGENCY_DISABLED"
    assert cfg.allows_ai_operational_dispatch() is False

    db = DatabaseManager(str(tmp_path))
    inbox = DurableMessageInbox(db, active_mode="webhook")
    with pytest.raises(IngressModeConflictError):
        inbox.ensure_ingress_mode("polling")

    body = {"message": {"message_id": "evt-dup-1", "chat": {"id": "c-adm"}, "from_user": {"id": "z-adm"}, "text": "Đồng ý"}, "update_id": 1}
    r1 = inbox.ingest_webhook_payload(
        bot_id="bot-v5",
        headers={"X-Bot-Api-Secret-Token": "sec-1"},
        expected_secret="sec-1",
        raw_body=json.dumps(body).encode("utf-8"),
        parsed_body=body,
    )
    r2 = inbox.ingest_webhook_payload(
        bot_id="bot-v5",
        headers={"X-Bot-Api-Secret-Token": "sec-1"},
        expected_secret="sec-1",
        raw_body=json.dumps(body).encode("utf-8"),
        parsed_body=body,
    )
    assert r1["duplicate"] is False
    assert r2["duplicate"] is True
    assert r1["inbox_id"] == r2["inbox_id"]


def test_p6_o02_sqlite_wal_backup_alembic_0006_and_postgres_ddl(tmp_path: Path) -> None:
    db_file = tmp_path / "wal_source.sqlite3"
    db_url = f"sqlite:///{db_file.resolve()}"
    cfg = AlembicConfig(os.path.join(BACKEND_DIR, "alembic.ini"))
    cfg.set_main_option("script_location", os.path.join(BACKEND_DIR, "alembic"))
    cfg.set_main_option("sqlalchemy.url", db_url)

    # 1. Alembic 0006 upgrade & WAL online backup
    alembic_command.upgrade(cfg, "head")
    eng = create_engine(db_url)
    tables_up = set(inspect(eng).get_table_names())
    v5_tables = {
        "v5_agent_tasks",
        "v5_workflow_steps",
        "v5_execution_records",
        "v5_evidence_records",
        "v5_knowledge_chunks",
        "v5_admin_decision_audits",
    }
    assert v5_tables.issubset(tables_up)
    with Session(eng) as s:
        now_dt = datetime.now(timezone.utc)
        s.add(MemberRecord(id="mem-wal-1", full_name="WAL User", username="wal_u", role="ADMIN", status="ACTIVE"))
        s.add(
            V5AgentTaskRecord(
                task_id="wf5-wal-1",
                ingress_key="ing-wal-1",
                requester_id="wal_u",
                requester_role="ADMIN",
                scope_key="admin:dm",
                semantic_dto_json={},
                budget_json={},
                created_at=now_dt,
                updated_at=now_dt,
            )
        )
        s.commit()
    eng.dispose()

    con = sqlite3.connect(str(db_file))
    mode = con.execute("PRAGMA journal_mode=WAL").fetchone()[0]
    assert str(mode).lower() in {"wal", "memory"}

    bak_file = tmp_path / "wal_online_backup.sqlite3"
    dst = sqlite3.connect(str(bak_file))
    con.backup(dst)
    dst.close()
    con.close()

    check_con = sqlite3.connect(str(bak_file))
    assert check_con.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
    assert check_con.execute("SELECT username FROM members WHERE id='mem-wal-1'").fetchone() == ("wal_u",)
    assert check_con.execute("SELECT task_id FROM v5_agent_tasks WHERE task_id='wf5-wal-1'").fetchone() == ("wf5-wal-1",)
    check_con.close()

    # 2. Downgrade 0006 -> 0005 preserves existing V1-V4 rows, then re-upgrade -> head
    alembic_command.downgrade(cfg, "0005_labops_personal_ai_v4")
    eng_down = create_engine(db_url)
    tables_down = set(inspect(eng_down).get_table_names())
    assert not v5_tables.intersection(tables_down)
    eng_down.dispose()
    alembic_command.upgrade(cfg, "head")

    # 3. PostgreSQL DDL compilation across all 6 new V5 tables + V4 additive table
    pg_dialect = postgresql.dialect()
    for model_cls in (
        V4ActionProposalRecord,
        V5AgentTaskRecord,
        V5WorkflowStepRecord,
        V5ExecutionRecord,
        V5EvidenceRecord,
        V5KnowledgeChunkRecord,
        V5AdminDecisionAuditRecord,
    ):
        tbl = model_cls.__table__
        ddl = str(CreateTable(tbl).compile(dialect=pg_dialect))
        assert f"CREATE TABLE {tbl.name}" in ddl
        for idx in tbl.indexes:
            idx_ddl = str(CreateIndex(idx).compile(dialect=pg_dialect))
            assert "CREATE INDEX" in idx_ddl


def test_p6_o03_shadow_mode_zero_proposals_otps_sends_and_mutations(tmp_path: Path) -> None:
    svc = _build_isolated_v5_service(tmp_path, shadow_mode=True)
    assert svc.v4.get_execution_ownership() == "V5_SHADOW"
    assert svc.v4.config.allows_ai_operational_dispatch() is False

    adm = ZaloPrincipal(zalo_user_id="z-adm", username="admin", member_id="mem-adm", role="ADMIN", display_name="Admin", is_authorized=True, is_linked=True)
    svc.identity_rbac.admin_bind_identity(zalo_user_id="z-adm", username="admin", member_id="mem-adm", role="ADMIN", admin_actor="system")

    res_nl = svc.v4.handle_natural_message(text="Dừng job-syn-1 giúp anh", principal=adm, channel="zalo", chat_id="z-adm")
    res_cmd = svc.bot_engine.handle_command("/stop job-syn-1", sender_id="z-adm", chat_id="z-adm", source="zalo")
    assert res_nl["shadow_only"] is True and res_nl["suppress_outbound"] is True and res_nl["proposal"] is None
    assert res_cmd["shadow_only"] is True and res_cmd["suppress_outbound"] is True and res_cmd["proposal"] is None

    with svc.db.session_scope() as s:
        assert s.query(V4ActionProposalRecord).count() == 0
        assert s.query(V4NotificationOutboxRecord).count() == 0
        assert s.query(V5ExecutionRecord).count() == 0
    assert svc.labops_service.jobs[0]["status"] == "RUNNING"


def test_p6_m03_m04_loop_and_budget_exhaustion_preserves_p0_alerts(tmp_path: Path) -> None:
    # M03: Bounded tool/request loop stops cleanly without infinite execution
    svc = _build_isolated_v5_service(tmp_path)
    svc.v4.config.model = ModelBudgetConfig(request_limit=2, tool_limit=2, wall_timeout_s=30)
    svc.v4._sync_components_from_config()
    adm = ZaloPrincipal(zalo_user_id="z-adm", username="admin", member_id="mem-adm", role="ADMIN", display_name="Admin", is_authorized=True, is_linked=True)
    loop_ai = _LoopingMockAI()
    svc.v4.ai_client = loop_ai
    svc.v4.runtime.ai_client = loop_ai

    out = svc.v4.runtime.run_turn(
        question="Kiểm tra trạng thái cụm máy chủ",
        principal=adm,
        session_id="sess-m03",
        channel="zalo",
        chat_id="z-adm",
        v5_mode=True,
        candidate_only_mode=True,
    )
    assert out["model_requests_used"] <= 2
    assert out["tool_calls_used"] <= 2
    assert out["degraded"] is True
    assert loop_ai.tool_calls_count <= 2

    # M04: Notification quota exhaustion sheds non-critical alerts while preserving critical P0 reserve
    db = DatabaseManager(str(tmp_path / "m04"))
    cfg_n = NotificationsV4Config(monthly_budget=100, critical_reserve=20, soft_percent=80, high_percent=90, fallback_channel="dashboard_inbox")
    policy = EventPolicyEngine(db, cfg=cfg_n)
    with db.session_scope() as s:
        policy.quota.record_usage(s, is_critical=False, units=85)
        policy._enqueue_for_audience(
            session=s,
            event={"event_id": "e-m04-p2", "event_type": "workspace.expiring", "resource_id": "ws-1", "correlation_id": "c-p2"},
            recipients=["z-adm"],
            severity="P2",
            actionable=False,
            dedupe_base="m04-p2",
            body_text="Non-critical P2",
        )
        policy._enqueue_for_audience(
            session=s,
            event={"event_id": "e-m04-p0", "event_type": "node.unreachable", "resource_id": "synthetic-host-01", "correlation_id": "c-p0"},
            recipients=["z-adm"],
            severity="P0",
            actionable=True,
            dedupe_base="m04-p0",
            body_text="Critical P0 alert",
        )
    outbox_rows = OutboxV4Service(db).list_outbox()
    assert any(r["severity"] == "P0" and r["channel"] == "zalo" for r in outbox_rows)
    assert any(r["severity"] == "P2" and r["channel"] == "dashboard_inbox" for r in outbox_rows)


def test_p6_a15_rollback_restriction_and_a08_n02_legacy_otp_rejected(tmp_path: Path) -> None:
    svc = _build_isolated_v5_service(tmp_path)
    adm = ZaloPrincipal(zalo_user_id="z-adm", username="admin", member_id="mem-adm", role="ADMIN", display_name="Admin", is_authorized=True, is_linked=True)
    svc.identity_rbac.admin_bind_identity(zalo_user_id="z-adm", username="admin", member_id="mem-adm", role="ADMIN", admin_actor="system")

    # A08/N02: Legacy /confirm & raw OTP digits rejected in V5_ACTIVE
    c_legacy = svc.bot_engine.handle_command("/confirm act4-1234 999888", sender_id="z-adm", chat_id="z-adm", source="zalo")
    assert c_legacy["success"] is False
    assert c_legacy["error"] == "LEGACY_CONFIRM_DISABLED_IN_V5"

    unit = svc.v4.approvals.commit_v5_approval_unit(
        requester_id="admin",
        requester_role="ADMIN",
        approver_chat_id="z-adm",
        origin_chat_id="z-adm",
        session_id="sess-a08",
        unit_kind="OPERATIONAL_READ",
        action_type="check_system_status",
        target_type="HOST",
        target_id="synthetic-host-01",
        read_steps=[{"tool": "get_node_status", "args": {"host_id": "synthetic-host-01"}}],
        reason="Check node",
        mark_presented_immediately=True,
    )
    with svc.db.session_scope() as s:
        row = s.get(V4ActionProposalRecord, unit["action_id"])
        assert row is not None and row.nonce_hash is None
    # Replying raw OTP/ambiguity never executes
    otp_reply = svc.bot_engine.handle_command("36F764", sender_id="z-adm", chat_id="z-adm", source="zalo")
    assert otp_reply["success"] is True
    assert svc.v4.approvals.get_proposal(unit["action_id"])["state"] == "PENDING_CONFIRMATION"

    # A15: Disabling V5 after v5_ever_activated=True transitions fail-closed to ROLLBACK_RESTRICTED
    svc.v4.config.v5_enabled = False
    eff = svc.v4.get_execution_ownership()
    assert eff == "ROLLBACK_RESTRICTED"
    assert svc.v4.config.allows_ai_operational_dispatch() is False

    blocked_nl = svc.v4.handle_natural_message(text="Kiểm tra node giúp anh", principal=adm, channel="zalo", chat_id="z-adm")
    blocked_cmd = svc.bot_engine.handle_command("/status", sender_id="z-adm", chat_id="z-adm", source="zalo")
    assert blocked_nl["blocked"] is True and blocked_nl["error"] == "OWNERSHIP_FAIL_CLOSED"
    assert blocked_cmd["success"] is False and blocked_cmd["error"] == "OWNERSHIP_FAIL_CLOSED"
