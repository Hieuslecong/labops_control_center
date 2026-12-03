"""
Focused regression tests covering Wave 1–4 QA remediation fixes:
- P0-1: ASSISTANT_V4_SHADOW_MODE=true does not hijack explicit V5_ACTIVE ownership.
- P0-2: Read Bundle confirmation ("đồng ý") unwraps step evidence, keeps original question,
        returns tool_traces + outcome_verified=True, and does not misparse "đồng" as cmd.
- P1-1: Admin RBAC enforced on /v5/status, /v5/approvals, /v4/approvals, /v5/knowledge/reindex, /v5/approvals/{id}/reject.
- P1-2: /gpus/allocations and /gpus/allocations/by-gpu scoped strictly to caller for non-admin.
- P1-3 / P2-4: GPU NVML UUID permission deduplicates cleanly into workstation-gpu-01 with zero phantom group.
- P1-4: get_process_tree resolves numeric UID/user 54516 -> @vinhnv and masks unmapped numeric ID -> "Chưa ánh xạ".
- P1-6: list_audit_logs unifies AuditEventRecord + redacted V5AdminDecisionAuditRecord + in-memory audit_logs
        with Clerk actor sanitization; failed web login records AUTH_LOGIN_FAILED (DENIED).
- P2-6 / P3: pre_validate_ssh_request warns on FALLBACK_RESTRICTED; _normalize_supervisor_name preserves (QA).
"""
from __future__ import annotations

import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

os.environ.setdefault("LABOPS_ENV", "development")

from app.api.v1.endpoints import ai_assistant as ai_ep  # noqa: E402
from app.core.security import issue_token  # noqa: E402
from app.db.models import AuditEventRecord, V5AdminDecisionAuditRecord  # noqa: E402
from app.main import app  # noqa: E402
from app.services.assistant_v4.config import (  # noqa: E402
    AssistantV4Config,
    load_assistant_v4_config,
)
from app.services.labops_service import LabOpsDataService  # noqa: E402
from app.services.mram_service import _normalize_supervisor_name, mram_service  # noqa: E402
from app.services.storage_inventory_service import storage_service  # noqa: E402
from app.services.zalo_assistant.identity_rbac import ZaloPrincipal  # noqa: E402
from tests.test_assistant_v5_p6_migration_and_ops import _build_isolated_v5_service  # noqa: E402


def test_p0_1_v5_active_not_hijacked_by_legacy_v4_shadow_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = AssistantV4Config(
        enabled=True,
        v5_enabled=True,
        shadow_mode=True,
        execution_ownership="V5_ACTIVE",
    )
    assert cfg.enforce_v5_ownership_policy() == "V5_ACTIVE"
    assert cfg.is_v5_runtime_active() is True
    assert cfg.allows_ai_operational_dispatch() is True

    monkeypatch.setenv("ASSISTANT_V4_ENABLED", "true")
    monkeypatch.setenv("ASSISTANT_V4_SHADOW_MODE", "true")
    monkeypatch.setenv("ASSISTANT_V5_ENABLED", "true")
    monkeypatch.setenv("ASSISTANT_V5_EXECUTION_OWNERSHIP", "V5_ACTIVE")
    monkeypatch.delenv("ASSISTANT_V5_SHADOW_MODE", raising=False)
    monkeypatch.delenv("ASSISTANT_V4_CONFIG_PATH", raising=False)

    loaded = load_assistant_v4_config()
    assert loaded.enforce_v5_ownership_policy() == "V5_ACTIVE"
    assert loaded.is_v5_runtime_active() is True
    assert loaded.allows_ai_operational_dispatch() is True

    cfg_shadow = AssistantV4Config(
        enabled=True,
        v5_enabled=True,
        shadow_mode=False,
        execution_ownership="V5_SHADOW",
    )
    assert cfg_shadow.enforce_v5_ownership_policy() == "V5_SHADOW"
    assert cfg_shadow.is_v5_runtime_active() is False


def test_p0_2_read_bundle_confirmation_unwraps_evidence_and_preserves_question(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    svc = _build_isolated_v5_service(tmp_path, shadow_mode=False)

    monkeypatch.setattr(
        svc.ai_client,
        "classify_natural_consent",
        lambda **kwargs: {
            "decision": "APPROVE_EXACT",
            "evidence_quote": str(kwargs.get("user_reply") or ""),
            "references_current_unit": True,
            "has_conditions": False,
            "has_scope_change": False,
            "has_negation_or_conflict": False,
            "_model_route": "test_approve",
        },
    )

    captured_questions: List[str] = []
    original_exec = svc.v4.tools.execute_approved_read_bundle

    def _spy_exec(*args: Any, **kwargs: Any) -> Dict[str, Any]:
        captured_questions.append(str(kwargs.get("question") or ""))
        return original_exec(*args, **kwargs)

    monkeypatch.setattr(svc.v4.tools, "execute_approved_read_bundle", _spy_exec)

    first = svc.bot_engine.handle_command(
        "/status",
        sender_id="admin",
        chat_id="dashboard",
        source="dashboard",
        principal_role="ADMIN",
    )
    assert first["success"] is True
    assert first["status"] == "PENDING_CONFIRMATION"
    action_id = first["proposal"]["action_id"]

    second = svc.bot_engine.handle_command(
        "đồng ý",
        sender_id="admin",
        chat_id="dashboard",
        source="dashboard",
        principal_role="ADMIN",
    )
    assert second["success"] is True
    assert second["command"] == "/ask"
    assert second["intent"] == "OPERATIONAL_READ_EXECUTED"
    assert second["outcome_kind"] == "VERIFIED_SUCCEEDED"
    assert second["outcome_verified"] is True
    assert second["read_bundle_executed"] is True
    assert isinstance(second["tool_traces"], list) and len(second["tool_traces"]) >= 1
    assert all(t.get("status") in {"OK", "CLEAR", "PARTIAL"} for t in second["tool_traces"])
    assert captured_questions and captured_questions[-1] != "đồng ý"
    assert second["proposal"]["action_id"] == action_id
    assert second["proposal"]["state"] in {"EXECUTED", "SUCCEEDED", "VERIFIED_SUCCEEDED"}

    # Ensure _synthesize_read_bundle_reply unwraps evidence for LLM prompt AND offline fallback
    seen_prompts: List[str] = []
    monkeypatch.setattr(
        svc.v4.ai_client,
        "generate_chat_response",
        lambda msgs, **_kw: (seen_prompts.append(msgs[-1]["content"]), "Tóm tắt: workstation ONLINE")[1],
    )
    sample_ev = [
        {
            "step_id": "s1",
            "tool": "get_node_status",
            "evidence": {
                "status": "OK",
                "source_id": "node_status",
                "observed_at": "2026-11-27T12:00:00Z",
                "data": {"workstation": "ONLINE"},
            },
        }
    ]
    llm_reply = svc.v4._synthesize_read_bundle_reply(question="Kiểm tra máy chủ", evidence_results=sample_ev)
    assert "workstation ONLINE" in llm_reply
    assert seen_prompts and "node_status" in seen_prompts[-1] and "ONLINE" in seen_prompts[-1]

    monkeypatch.setattr(svc.v4, "ai_client", None)
    fallback_reply = svc.v4._synthesize_read_bundle_reply(question="Kiểm tra máy chủ", evidence_results=sample_ev)
    assert "node_status" in fallback_reply
    assert "ONLINE" in fallback_reply


def test_p1_1_admin_rbac_and_kb_reindex(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    secret = "test-qa-remediation-secret-0123456789"
    monkeypatch.setenv("LABOPS_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("LABOPS_SESSION_SECRET", secret)

    svc = _build_isolated_v5_service(tmp_path)
    monkeypatch.setattr(ai_ep, "zalo_assistant_service", svc)

    adm_hdr = {"Authorization": f"Bearer {issue_token('admin', 'ADMIN', member_id='mem-adm', secret=secret)}"}
    stu_hdr = {"Authorization": f"Bearer {issue_token('qa_student', 'RESEARCHER', member_id='mem-stu', secret=secret)}"}
    client = TestClient(app)

    for path in (
        "/api/v1/ai-assistant/v5/status",
        "/api/v1/ai-assistant/v5/approvals",
        "/api/v1/ai-assistant/v4/approvals",
    ):
        assert client.get(path, headers=stu_hdr).status_code == 403

    assert client.post("/api/v1/ai-assistant/v5/knowledge/reindex", headers=stu_hdr).status_code == 403
    assert client.post(
        "/api/v1/ai-assistant/v5/approvals/act5-nonexistent/reject",
        headers=stu_hdr,
        json={"reason": "test"},
    ).status_code == 403

    st = client.get("/api/v1/ai-assistant/v5/status", headers=adm_hdr)
    assert st.status_code == 200
    assert st.json()["ownership"] == "V5_ACTIVE"

    reidx = client.post("/api/v1/ai-assistant/v5/knowledge/reindex", headers=adm_hdr)
    assert reidx.status_code == 200
    body = reidx.json()
    assert body["reindexed"] is True
    assert body["active_chunks"] >= 3
    assert body["total_chunks"] == body["active_chunks"]


def test_p1_2_gpu_allocations_scoped_for_non_admin_and_p1_3_uuid_dedup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.api.v1.endpoints import gpus as gpus_ep

    secret = "test-qa-gpu-scope-secret-0123456789"
    monkeypatch.setenv("LABOPS_SESSION_SECRET", secret)
    monkeypatch.setenv("LABOPS_DATA_DIR", str(tmp_path))

    iso = LabOpsDataService(demo_mode=False, data_dir=str(tmp_path))
    gpu_snapshot = [
        {
            "id": "workstation-gpu-01",
            "server_id": "workstation",
            "server_name": "Workstation",
            "model": "NVIDIA A30",
            "uuid": "GPU-1f6ba03b-45e9-8d99-1d7d-7c76412f3cfc",
            "status": "ONLINE",
            "freshness": "FRESH",
            "vram_total_mb": 24576,
            "vram_used_mb": 1024,
            "active_processes": [],
        }
    ]
    # Production-mode `gpus` reads the telemetry adapter; its setter only sets
    # demo data. Supply the fake observation at the actual adapter boundary.
    monkeypatch.setattr(iso.nvml_adapter, "get_live_gpu_telemetry_sync", lambda: gpu_snapshot)
    iso.members = [
        {
            "id": "mem-1",
            "username": "chuongbv",
            "full_name": "Chuong Bui",
            "role": "RESEARCHER",
            "status": "ACTIVE",
            "assigned_server": "workstation",
            "gpu_permissions": ["GPU-1f6ba03b-45e9-8d99-1d7d-7c76412f3cfc"],
        },
        {
            "id": "mem-2",
            "username": "qa_student",
            "full_name": "QA Student",
            "role": "RESEARCHER",
            "status": "ACTIVE",
            "assigned_server": "workstation",
            "gpu_permissions": ["workstation-gpu-01"],
        },
    ]

    monkeypatch.setattr(gpus_ep, "service", iso)
    by_gpu = iso.get_gpu_allocations_by_device()
    gpu_ids = {g["gpu_id"] for g in by_gpu}
    assert len(by_gpu) == 4
    assert "GPU-1f6ba03b-45e9-8d99-1d7d-7c76412f3cfc" not in gpu_ids
    ws_group = next(g for g in by_gpu if g["gpu_id"] == "workstation-gpu-01")
    usernames_in_group = {a["username"] for a in ws_group["accounts"]}
    assert usernames_in_group == {"chuongbv", "qa_student"}

    client = TestClient(app)
    stu_hdr = {"Authorization": f"Bearer {issue_token('qa_student', 'RESEARCHER', member_id='mem-2', secret=secret)}"}
    adm_hdr = {"Authorization": f"Bearer {issue_token('admin', 'ADMIN', member_id='mem-adm', secret=secret)}"}

    r_stu = client.get("/api/v1/gpus/allocations", headers=stu_hdr)
    assert r_stu.status_code == 200
    assert [x["username"] for x in r_stu.json()] == ["qa_student"]

    r_stu_by = client.get("/api/v1/gpus/allocations/by-gpu", headers=stu_hdr)
    assert r_stu_by.status_code == 200
    ws_stu = next(g for g in r_stu_by.json() if g["gpu_id"] == "workstation-gpu-01")
    assert [a["username"] for a in ws_stu["accounts"]] == ["qa_student"]

    r_adm = client.get("/api/v1/gpus/allocations", headers=adm_hdr)
    assert r_adm.status_code == 200
    assert {x["username"] for x in r_adm.json()} == {"chuongbv", "qa_student"}


def test_p1_4_process_tree_resolves_numeric_uid_and_masks_unmapped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    iso = LabOpsDataService(demo_mode=False, data_dir=str(tmp_path))
    iso.members = [
        {"id": "mem-vinh", "username": "vinhnv", "uid": 54516, "status": "ACTIVE"},
    ]
    fake_tree = {
        "ref": "workstation:host:2566078:1",
        "root": {"pid": 2566078, "uid": 54516, "user": "54516", "username": "54516", "name": "ollama"},
        "children": [
            {"pid": 2566598, "uid": 54516, "user": "54516", "name": "runner"},
            {"pid": 2566999, "uid": 99999, "user": "99999", "username": "99999", "name": "orphan"},
        ],
    }
    monkeypatch.setattr(iso.process_monitor, "get_process_tree", lambda _ref: fake_tree)
    resolved_tree = iso.get_process_tree("workstation:host:2566078:1")

    assert resolved_tree["root"]["user"] == "vinhnv"
    assert resolved_tree["root"]["username"] == "vinhnv"
    assert resolved_tree["children"][0]["user"] == "vinhnv"
    assert resolved_tree["children"][1]["user"] == "Chưa ánh xạ"
    assert resolved_tree["children"][1]["username"] == "Chưa ánh xạ"


def test_p1_6_unified_audit_logs_and_clerk_actor_sanitization(tmp_path: Path) -> None:
    iso = LabOpsDataService(demo_mode=False, data_dir=str(tmp_path))
    now_iso = datetime.now(timezone.utc).isoformat()
    with iso.db.session_scope() as session:
        session.add(
            AuditEventRecord(
                id="aud-v5-test-1",
                timestamp=now_iso,
                actor="admin",
                action="V5_KB_REINDEX",
                target_type="KNOWLEDGE_BASE",
                target_id="v5_knowledge_chunks",
                result="SUCCESS",
                correlation_id="corr-kb-1",
                details="Reindexed 3 docs",
            )
        )
        session.add(
            V5AdminDecisionAuditRecord(
                id="v5dec-test-1",
                provider="dashboard",
                bot_id="v5",
                inbound_event_id="ev-1",
                requester_id="admin",
                approver_id="admin",
                unit_id="act5-999",
                unit_version=2,
                canonical_digest="abc",
                policy_revision="v5",
                semantic_decision="FORBIDDEN_ATTEMPT",
                evidence_quote_redacted="ok",
                model_route="direct",
                validation_result="NON_ADMIN_OR_REVOKED_DENIED",
                decision_at=datetime.now(timezone.utc),
            )
        )
    iso.audit_logs.insert(
        0,
        {
            "id": "aud-clerk-legacy",
            "actor": "user_3LfPSgPfD8RnVTsNHx3QSv8gKWO",
            "action": "MEMBER_DELETED",
            "target_type": "MEMBER",
            "target_id": "mem-4",
            "timestamp": "Hôm nay 11:15",
            "result": "SUCCESS",
            "correlation_id": "corr-old",
            "details": "Admin 'user_3LfPSgPfD8RnVTsNHx3QSv8gKWO' đã xóa tài khoản",
        },
    )

    logs = iso.list_audit_logs()
    by_id = {x["id"]: x for x in logs}
    assert "aud-v5-test-1" in by_id
    assert "v5dec-v5dec-test-1" in by_id
    assert by_id["v5dec-v5dec-test-1"]["result"] == "DENIED"
    assert by_id["aud-clerk-legacy"]["actor"] == "admin (legacy)"
    assert "user_3LfPSgPfD8RnVTsNHx3QSv8gKWO" not in by_id["aud-clerk-legacy"]["details"]


def test_p1_6_non_admin_failed_login_audits_denied(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.api.v1.endpoints import auth as auth_ep

    iso = LabOpsDataService(demo_mode=False, data_dir=str(tmp_path))
    iso.members = []
    monkeypatch.setattr(auth_ep, "service", iso)
    monkeypatch.setattr(auth_ep.mram_service, "verify_member_web_password", lambda **_kw: (_ for _ in ()).throw(LookupError("not found")))
    client = TestClient(app)
    res = client.post("/api/v1/auth/login", json={"username": "unknown_student", "password": "wrong-password-123"})
    assert res.status_code == 401
    logs = iso.list_audit_logs()
    assert any(
        l["action"] == "AUTH_LOGIN_FAILED" and l["result"] == "DENIED" and l["target_id"] == "unknown_student"
        for l in logs
    )


def test_p2_6_fallback_warning_and_p3_supervisor_acronym(monkeypatch: pytest.MonkeyPatch) -> None:
    from contextlib import contextmanager
    from types import SimpleNamespace

    assert _normalize_supervisor_name("TS. Nguyen Van Nghien Cuu (QA)") == "Nguyen Van Nghien Cuu (QA)"

    fake_pool = {
        "storage_id": "d5111439-d134-4ba6-93ef-6268d738f035",
        "host_id": "workstation",
        "mount_point": "/mnt/HDD3",
        "device": "/dev/sdc1",
        "eligible": True,
        "read_only": False,
        "mounted": True,
        "filesystem_uuid": "d5111439-d134-4ba6-93ef-6268d738f035",
        "allocatable_gib": 500.0,
    }

    class _FakeDb:
        @contextmanager
        def session_scope(self):
            yield SimpleNamespace(get=lambda _cls, _rid: SimpleNamespace(member_category="STUDENT"))

    monkeypatch.setattr(mram_service, "db", _FakeDb())
    monkeypatch.setattr("app.services.mram_service.labops_service.get_v2_hosts", lambda: [{"id": "workstation", "status": "ONLINE"}])
    monkeypatch.setattr(storage_service, "get_storage_pool_by_id", lambda h, p: fake_pool)
    monkeypatch.setattr(mram_service, "_get_active_db_reservations", lambda h, p: 0)

    res = mram_service.validate_request_config(
        "req-test-fallback",
        {
            "host_id": "workstation",
            "pool_id": "d5111439-d134-4ba6-93ef-6268d738f035",
            "cpu_cores": 4,
            "ram_gb": 8,
            "storage_quota_gb": 50,
            "gpu_mode": "NONE",
            "duration_days": 30,
        },
    )
    assert res["valid"] is True
    assert res["resolved"]["pool_priority_tier"] == "FALLBACK_RESTRICTED"
    assert any("FALLBACK_RESTRICTED" in w for w in res["warnings"])


def test_post_e2e_v5_read_bundle_truncation_fallback_and_outcome_verified(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    svc = _build_isolated_v5_service(tmp_path)

    sample_ev = [
        {
            "step_id": "r1",
            "tool": "get_node_status",
            "evidence": {
                "status": "OK",
                "source_id": "telemetry_collector",
                "observed_at": "2026-11-27T21:36:00Z",
                "data": {
                    "hosts": [
                        {
                            "hostname": "AIoT-Workstation",
                            "status": "ONLINE",
                            "cpu_usage_percent": 12.5,
                            "ram_used_gb": 32.0,
                            "ram_total_gb": 128.0,
                        }
                    ]
                },
            },
        },
        {
            "step_id": "r2",
            "tool": "get_service_health",
            "evidence": {
                "status": "OK",
                "source_id": "telemetry_collector:services",
                "observed_at": "2026-11-27T21:36:00Z",
                "data": {"services": {"gateway": {"status": "ONLINE"}, "db": {"status": "ONLINE"}}},
            },
        },
        {
            "step_id": "r3",
            "tool": "list_incident_history",
            "evidence": {
                "status": "OK",
                "source_id": "incident_store",
                "observed_at": "2026-11-27T21:36:00Z",
                "data": {"incidents": []},
            },
        },
    ]

    # Mid-word truncated LLM output (matching the exact observed E2E truncation bug) must trigger deterministic fallback.
    monkeypatch.setattr(
        svc.v4.ai_client,
        "generate_chat_response",
        lambda _msgs, **_kw: "Thời điểm quan sát: 04:36 ngày 28/11/2026 (giờ VN).\n\nTình trạng ch",
    )
    reply = svc.v4._synthesize_read_bundle_reply(question="Kiểm tra hệ thống", evidence_results=sample_ev)
    assert "Tình trạng ch" not in reply
    assert "AIoT-Workstation" in reply
    assert "gateway=ONLINE" in reply
    assert "0 sự cố đang mở" in reply

    # Verify mark_v5_read_bundle_outcome sets outcome_verified=True on the stored proposal record.
    sess_id = svc.v4.memory.get_or_create_session(principal_id="admin", channel="dashboard", chat_id="dash:admin")["session_id"]
    unit = svc.v4.approvals.commit_v5_approval_unit(
        requester_id="admin",
        requester_role="ADMIN",
        approver_chat_id="dash:admin",
        origin_chat_id="dash:admin",
        session_id=sess_id,
        unit_kind="OPERATIONAL_READ",
        action_type="read_metrics",
        target_type="SYSTEM",
        target_id="cluster",
        canonical_args={"steps": [{"step_id": "r1", "tool": "get_node_status", "args": {}}]},
        mark_presented_immediately=True,
    )
    svc.v4.approvals.mark_v5_read_bundle_outcome(unit["action_id"], outcome_kind="VERIFIED_SUCCEEDED")
    updated = svc.v4.approvals.get_proposal(unit["action_id"])
    assert updated is not None
    assert updated["outcome_kind"] == "VERIFIED_SUCCEEDED"
    assert updated["outcome_verified"] is True

