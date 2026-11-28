"""
Phase P2 / G2 Tests for LabOps Personal AI V5 (Revision 3.0):
- Dual-dialect Alembic 0006 additive migration & V5 ORM schema
- Canonical Chunked Knowledge Base (Vietnamese normalization, ACL-before-ranking, bottom-chunk retrieval, revocation)
- Pre-approval Retrieval Boundary & Bounded Parallel OPERATIONAL_READ Bundle Permit (A03, A04, A11, R01-R05)
- Derived Capability Registry & Scoped Memory Isolation (O04)
"""
from __future__ import annotations

import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone

import pytest

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

os.environ.setdefault("LABOPS_ENV", "development")

from app.db.session import DatabaseManager  # noqa: E402
from app.services.assistant_v4.config import AssistantV4Config  # noqa: E402
from app.services.assistant_v4.memory_service import ScopedSessionMemory  # noqa: E402
from app.services.assistant_v4.secure_tools import (  # noqa: E402
    ExecutionPermitV5,
    SecureToolExecutor,
    compute_evidence_freshness,
)
from app.services.assistant_v4.skills_and_connectors import KnowledgeBaseService  # noqa: E402
from app.services.zalo_assistant.identity_rbac import ZaloPrincipal  # noqa: E402


class _MockTel:
    def __init__(self, collected_at: str | None = None, host_fresh: str = "FRESH") -> None:
        self.calls = 0
        self.collected_at = collected_at
        self.host_fresh = host_fresh

    def collect_snapshot(self):
        self.calls += 1
        return {
            "overall_health": "ONLINE",
            "collected_at": self.collected_at,
            "hosts": [{"host_id": "workstation", "hostname": "ws-01", "status": "ONLINE", "freshness_status": self.host_fresh}],
            "gpus": [{"host_id": "workstation", "model": "A30", "temp_celsius": 55}],
        }

    def get_history_kpis(self, **kw):
        return {"sample_count": 0}


def test_r02_r03_canonical_kb_chunking_acl_vi_normalization_and_revocation():
    with tempfile.TemporaryDirectory() as tmp:
        db = DatabaseManager(tmp)
        kb = KnowledgeBaseService(db)
        kb.bootstrap_defaults()

        # Long document where critical troubleshooting step is near the END (past 500 chars)
        padding = "\n\n".join([f"Mục nền tảng {i}: Kiểm tra cấu hình cơ bản của lab." for i in range(12)])
        long_md = (
            "# Giới thiệu tổng quan\n"
            f"{padding}\n\n"
            "# Xử lý lỗi cụ thể\n"
            "Mã lỗi CUDA_ERROR_OUT_OF_MEMORY_99: giảm batch_size và chạy lệnh reset cache CUDA."
        )
        kb.upsert_document(
            doc_id="kb-long-cuda",
            title="Tài liệu xử lý VRAM nâng cao",
            content_markdown=long_md,
            scope="shared",
        )
        kb.upsert_document(
            doc_id="kb-admin-secret-sop",
            title="Sổ tay Admin Vault Secrets nội bộ",
            content_markdown="Quy trình xoay khóa vault token root-vault-admin-only.",
            scope="admin",
        )
        kb.upsert_document(
            doc_id="kb-private-bob",
            title="Ghi chú riêng của bob",
            content_markdown="Dữ liệu riêng tư CUDA_ERROR_OUT_OF_MEMORY_99 của bob.",
            scope="private",
            owner_id="bob",
        )

        student = ZaloPrincipal("z-stu", "alice", "mem-alice", "STUDENT", "Alice", True, True)
        admin = ZaloPrincipal("z-adm", "admin", "mem-adm", "ADMIN", "Admin", True, True)

        # R02: Query without accents + exact identifier must retrieve bottom chunk cleanly
        res_stu = kb.search_chunks("xu ly CUDA_ERROR_OUT_OF_MEMORY_99 batch_size", student, limit=5)
        docs_stu = res_stu["results"]
        assert len(docs_stu) >= 1
        assert "CUDA_ERROR_OUT_OF_MEMORY_99" in docs_stu[0]["snippet"]

        # R03: Student MUST NOT see admin or bob's private doc snippets/titles/counts
        all_stu = kb.search_chunks("vault token CUDA_ERROR_OUT_OF_MEMORY_99", student, limit=20)
        returned_ids = {d["doc_id"] for d in all_stu["results"]}
        assert "kb-admin-secret-sop" not in returned_ids
        assert "kb-private-bob" not in returned_ids
        with pytest.raises(PermissionError):
            kb.get_document("kb-admin-secret-sop", student)

        # Admin sees admin doc, does NOT see bob private doc
        res_adm = kb.search_chunks("vault token root-vault-admin-only", admin, limit=10)
        assert any(d["doc_id"] == "kb-admin-secret-sop" for d in res_adm["results"])
        assert all(d["doc_id"] != "kb-private-bob" for d in res_adm["results"])

        # Revocation invalidates chunks immediately
        assert kb.revoke_document("kb-long-cuda") is True
        after_rev = kb.search_chunks("CUDA_ERROR_OUT_OF_MEMORY_99", student, limit=10)
        assert all(d["doc_id"] != "kb-long-cuda" for d in after_rev["results"])


def test_a03_a04_a11_pre_approval_read_gate_and_parallel_bundle():
    with tempfile.TemporaryDirectory() as tmp:
        db = DatabaseManager(tmp)
        tel = _MockTel(collected_at=datetime.now(timezone.utc).isoformat())
        executor = SecureToolExecutor(tmp, db_manager=db, telemetry_collector=tel, strict_read_gate=True)
        kb = executor._get_kb_service()
        kb.bootstrap_defaults()

        admin = ZaloPrincipal("z-adm", "admin", "mem-adm", "ADMIN", "Admin", True, True)

        # 1. Planning KB search works BEFORE operational approval
        kb_res = executor.execute_tool("search_runbooks", {"query": "WireGuard VPN"}, admin)
        assert kb_res["status"] == "OK"
        assert kb_res["source_type"] == "KNOWLEDGE_BASE"

        # 2. Operational live read WITHOUT permit is blocked at gateway (ADM-01 / F15)
        blocked = executor.execute_tool("get_node_status", {"host_id": "workstation"}, admin)
        assert blocked["status"] == "APPROVAL_REQUIRED"
        assert blocked["error_code"] == "READ_APPROVAL_REQUIRED"
        assert tel.calls == 0

        # 3. Single fixed OPERATIONAL_READ bundle permit executes two steps cleanly in parallel (A03)
        read_permit = ExecutionPermitV5(
            permit_id="prm-read-1",
            unit_id="unit-read-1",
            unit_kind="OPERATIONAL_READ",
            allowed_tools=("get_node_status", "get_gpu_metrics"),
            target_refs=("workstation",),
            canonical_digest="abcd1234abcd1234",
            requester_id="admin",
            approver_id="admin",
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
            max_calls=4,
        )
        bundle = executor.execute_approved_read_bundle(
            permit=read_permit,
            steps=[
                {"step_id": "r1", "tool": "get_node_status", "args": {"host_id": "workstation"}},
                {"step_id": "r2", "tool": "get_gpu_metrics", "args": {"host_id": "workstation"}},
            ],
            principal=admin,
        )
        assert bundle["status"] == "OK"
        assert bundle["steps_executed"] == 2
        assert tel.calls == 2

        # 4. A04/A11: Reusing read permit for out-of-scope target/tool OR mutation permit fails closed
        wrong_target = executor.execute_tool("get_node_status", {"host_id": "track"}, admin, execution_permit=read_permit)
        assert wrong_target["status"] == "DENIED"
        assert wrong_target["error_code"] == "PERMIT_TARGET_OUT_OF_SCOPE"

        wrong_tool = executor.execute_tool("search_redacted_logs", {"source": "backend", "keyword": "err"}, admin, execution_permit=read_permit)
        assert wrong_tool["status"] == "DENIED"
        assert wrong_tool["error_code"] == "PERMIT_TOOL_OUT_OF_SCOPE"

        mut_permit = ExecutionPermitV5(
            permit_id="prm-mut-1",
            unit_id="unit-mut-1",
            unit_kind="MUTATION",
            allowed_tools=("get_node_status",),
            target_refs=("workstation",),
            canonical_digest="deadbeefdeadbeef",
            requester_id="admin",
            approver_id="admin",
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
        )
        cross_use = executor.execute_tool("get_node_status", {"host_id": "workstation"}, admin, execution_permit=mut_permit)
        assert cross_use["status"] == "DENIED"
        assert cross_use["error_code"] == "PERMIT_CLASS_MISMATCH"


def test_r01_missing_timestamp_yields_unknown_freshness_and_derived_capability_view():
    with tempfile.TemporaryDirectory() as tmp:
        db = DatabaseManager(tmp)
        tel_missing = _MockTel(collected_at=None, host_fresh="")
        executor = SecureToolExecutor(tmp, db_manager=db, telemetry_collector=tel_missing, strict_read_gate=False)
        admin = ZaloPrincipal("z-adm", "admin", "mem-adm", "ADMIN", "Admin", True, True)
        student = ZaloPrincipal("z-stu", "alice", "mem-alu", "STUDENT", "Alice", True, True)

        out = executor.execute_tool("get_node_status", {"host_id": "workstation"}, admin)
        assert out["freshness"] == "UNKNOWN"
        assert out["observed_at"] is None
        assert compute_evidence_freshness(None) == "UNKNOWN"

        cfg = AssistantV4Config(enabled=True, v5_enabled=True, v5_strict_read_gate=True, write_actions=False)
        caps_adm = {c["capability_id"]: c for c in executor.get_derived_capability_view(admin, config=cfg)}
        caps_stu = {c["capability_id"]: c for c in executor.get_derived_capability_view(student, config=cfg)}
        assert caps_adm["search_runbooks"]["requires_admin_approval"] is False
        assert caps_adm["get_node_status"]["requires_admin_approval"] is True
        assert caps_adm["propose_update_storage_quota"]["availability"] == "DISABLED"
        assert caps_stu["get_audit_trail"]["availability"] == "FORBIDDEN"


def test_o04_memory_revocation_and_tool_history_exclusion():
    with tempfile.TemporaryDirectory() as tmp:
        db = DatabaseManager(tmp)
        mem = ScopedSessionMemory(db)
        sess = mem.get_or_create_session(principal_id="admin", channel="zalo", chat_id="z-adm")
        mem.append_turn_messages(
            session_id=sess["session_id"],
            expected_version=1,
            entries=[
                {"role": "user", "content": "Hello"},
                {"role": "tool_result", "tool_call_id": "tc1", "tool_name": "get_node_status", "content": "internal-metric"},
                {"role": "assistant", "content": "Reply"},
            ],
        )
        gen_hist = mem.get_bounded_context(session_id=sess["session_id"], principal_id="admin", channel="zalo", chat_id="z-adm", exclude_tool_history=True)
        assert all("internal-metric" not in str(x) for x in gen_hist)

        assert mem.revoke_principal_sessions(["admin"]) == 1
        with pytest.raises(PermissionError):
            mem.get_bounded_context(session_id=sess["session_id"], principal_id="admin", channel="zalo", chat_id="z-adm")


def test_alembic_0006_upgrade_and_v5_tables(tmp_path):
    from alembic import command as alembic_command
    from alembic.config import Config as AlembicConfig
    from sqlalchemy import create_engine, inspect as sa_inspect
    from app.db.session import upgrade_database_schema

    db_file = tmp_path / "v5_mig.sqlite3"
    db_url = f"sqlite:///{db_file}"
    cfg = AlembicConfig(os.path.join(BACKEND_DIR, "alembic.ini"))
    cfg.set_main_option("script_location", os.path.join(BACKEND_DIR, "alembic"))
    cfg.set_main_option("sqlalchemy.url", db_url)

    res = upgrade_database_schema(db_url)
    assert res["current_revision"] == "0006_labops_personal_ai_v5"

    eng = create_engine(db_url)
    insp = sa_inspect(eng)
    tables = set(insp.get_table_names())
    assert {
        "v5_agent_tasks",
        "v5_workflow_steps",
        "v5_execution_records",
        "v5_evidence_records",
        "v5_knowledge_chunks",
        "v5_admin_decision_audits",
    }.issubset(tables)
    prop_cols = {c["name"] for c in insp.get_columns("v4_action_proposals")}
    assert {"unit_kind", "canonical_digest", "confirmation_mode", "presented_message_ref", "delivery_status", "outcome_kind"}.issubset(prop_cols)
    eng.dispose()

    alembic_command.downgrade(cfg, "0005_labops_personal_ai_v4")
    eng2 = create_engine(db_url)
    tables_down = set(sa_inspect(eng2).get_table_names())
    eng2.dispose()
    assert "v5_agent_tasks" not in tables_down
    assert "v4_action_proposals" in tables_down

    alembic_command.upgrade(cfg, "head")
