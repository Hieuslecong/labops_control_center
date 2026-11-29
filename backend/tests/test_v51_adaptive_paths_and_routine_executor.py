"""
Phase P5 Verification — MCP Read-and-Draft-Only Boundary, BackendRoutineExecutor,
Autonomy Tiers, Adaptive Paths A/B/C/D, Domain-Selective Schemas, and Bounded Natural Confirmation.
"""
from __future__ import annotations

import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List

import pytest

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

os.environ.setdefault("LABOPS_ENV", "development")

from app.db.models import (  # noqa: E402
    AgentToolAuditRecord,
    V4ActionProposalRecord,
    V4AssistantTaskRecord,
    V5ExecutionRecord,
)
from app.services.assistant_v4.config import AssistantV4Config  # noqa: E402
from app.services.assistant_v4.facade import AssistantV4Facade  # noqa: E402
from app.services.assistant_v5.plan_and_execution import (  # noqa: E402
    BackendRoutineExecutor,
    classify_autonomy_tier,
    try_bound_natural_confirmation,
)
from app.services.zalo_assistant.identity_rbac import ZaloPrincipal  # noqa: E402
from app.services.zalo_assistant.service import ZaloAssistantService  # noqa: E402


@pytest.fixture(autouse=True)
def _isolate_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LABOPS_DATA_DIR", str(tmp_path / "iso_data"))
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'iso_test.sqlite3'}")


class _P5LabOpsCore:
    def __init__(self) -> None:
        self.members = [
            {
                "id": "mem-tungtt",
                "username": "tungtt",
                "full_name": "Tùng TT",
                "role": "RESEARCHER",
                "storage_quota_gb": 100,
                "used_gb": 40,
                "version": 1,
            }
        ]
        self.quota_updates: List[tuple[str, int]] = []
        self.rotated_keys: List[str] = []

    def list_members(self) -> List[Dict[str, Any]]:
        return [dict(m) for m in self.members]

    def update_storage_quota(self, member_id: str, quota_gb: int) -> Dict[str, Any]:
        for m in self.members:
            if m["id"] == member_id or m["username"] == member_id:
                m["storage_quota_gb"] = int(quota_gb)
                m["version"] = int(m["version"]) + 1
                self.quota_updates.append((m["username"], int(quota_gb)))
                return dict(m)
        raise LookupError(member_id)

    def rotate_member_ssh_keypair(self, target_id: str, **kwargs: Any) -> Dict[str, Any]:
        self.rotated_keys.append(target_id)
        return {"username": target_id, "rotated": True}


def _build_p5_env(tmp_path: Path, *, ownership: str = "V51_ACTIVE", zeroclaw_mode: str = "active_approved"):
    svc = ZaloAssistantService(str(tmp_path))
    core = _P5LabOpsCore()
    svc.labops_service = core
    cfg = AssistantV4Config(
        enabled=True,
        event_engine=True,
        notification_v2=True,
        natural_language=True,
        task_manager=True,
        write_actions=True,
        v5_enabled=True,
        v5_1_enabled=True,
        execution_ownership=ownership,  # type: ignore[arg-type]
        agent_runtime="native",
        zeroclaw_mode=zeroclaw_mode,  # type: ignore[arg-type]
        agent_write_enabled=True,
        agent_admin_only=True,
    )
    facade = AssistantV4Facade(
        data_dir=svc.data_dir,
        db_manager=svc.db,
        ai_client=None,
        identity_rbac=svc.identity_rbac,
        telemetry_collector=svc.telemetry_collector,
        incident_engine=svc.incident_engine,
        config=cfg,
        service_context={"labops_service": core, "telemetry_collector": svc.telemetry_collector},
    )
    svc.v4 = facade
    adm = ZaloPrincipal("z-adm", "admin", "mem-adm", "ADMIN", "Admin", True, True)
    return svc, facade, core, adm


def test_p5_mcp_strict_read_and_draft_only_no_direct_write_tool(tmp_path: Path) -> None:
    _, facade, _, _ = _build_p5_env(tmp_path / "mcp_boundary")
    tools = {t["name"]: t for t in facade.v51_router.registry.list_mcp_tools()}
    assert "execute_routine_operation" not in tools
    assert {"get_admin_work_summary", "get_admin_work_history", "get_admin_pending_decisions"}.issubset(tools.keys())
    for name, tdef in facade.v51_router.registry._tools.items():
        assert tdef.tool_class in {"OPERATIONAL_READ", "DRAFT_PLAN"}, f"Unexpected tool class on {name}"

    assert classify_autonomy_tier("get_gpu_metrics") == "AUTO_READ"
    assert classify_autonomy_tier("create_reminder") == "AUTO_ROUTINE"
    assert classify_autonomy_tier("create_watch") == "AUTO_ROUTINE"
    assert classify_autonomy_tier("update_storage_quota") == "ADMIN_APPROVAL"
    assert classify_autonomy_tier("rotate_ssh_key") == "ADMIN_STEP_UP"
    assert classify_autonomy_tier("reboot_server") == "FORBIDDEN"


def test_p5_backend_routine_executor_gates_quota_idempotency_and_path_b(tmp_path: Path) -> None:
    svc, facade, _, adm = _build_p5_env(tmp_path / "routine")

    # 1. Mode shadow blocks AUTO_ROUTINE execution fail-closed
    _, f_sh, _, _ = _build_p5_env(tmp_path / "routine_sh", ownership="V51_SHADOW")
    blk_sh = f_sh.v51_router.routine_executor.execute_validated_routine_candidate(
        principal=adm,
        request_id="req-sh",
        steps=[{"operation": "create_reminder", "target_id": "admin", "parameters": {"title": "Check GPU"}}],
        reason="reminder in shadow",
        mode="shadow",
    )
    assert blk_sh["status"] == "BLOCKED"
    assert blk_sh["error_code"] == "MODE_BLOCKS_AUTO_ROUTINE"

    # 2. read_only_turn constraint blocks AUTO_ROUTINE execution fail-closed
    blk_ro = facade.v51_router.routine_executor.execute_validated_routine_candidate(
        principal=adm,
        request_id="req-ro",
        steps=[{"operation": "create_reminder", "target_id": "admin", "parameters": {"title": "Check GPU"}}],
        reason="reminder blocked by constraint",
        mode="active",
        user_constraints={"read_only_turn": True},
    )
    assert blk_ro["status"] == "BLOCKED"
    assert blk_ro["error_code"] == "USER_CONSTRAINT_BLOCKS_MUTATION"

    # 3. Path B full flow: LLM drafts create_reminder -> BackendRoutineExecutor executes + audits + persists
    class _PathBReminderAI:
        paid_fallback = False
        last_call_telemetry: Dict[str, Any] = {}

        def __init__(self) -> None:
            self._n = 0

        def generate_with_tools(self, messages, *, tools, temperature=0.1, max_tokens=900, deadline_monotonic=None):
            self._n += 1
            if self._n == 1:
                return {
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "tc-rtn-1",
                            "function": {
                                "name": "draft_action_candidate",
                                "arguments": {
                                    "operation": "create_reminder",
                                    "target_id": "admin",
                                    "parameters": {"title": "Kiểm tra nhiệt độ GPU sau 30 phút", "in_minutes": 30},
                                    "reason": "Nhắc kiểm tra nhiệt GPU",
                                },
                            },
                        }
                    ],
                }
            return {"content": "Dạ Sếp, em đã lên lịch nhắc kiểm tra GPU sau 30 phút ạ.", "tool_calls": []}

    facade.v51_router.native_adapter.ai_client = _PathBReminderAI()
    r_b = facade.handle_natural_message(
        text="Kiểm tra GPU trên workstation và tạo nhắc việc kiểm tra lại sau 30 phút",
        principal=adm,
        channel="zalo",
        chat_id="c-pathb",
    )
    assert r_b["intent"] == "OPERATIONS_TURN"
    assert r_b["task_result"]["status"] == "SUCCEEDED"
    assert r_b.get("routine_executions") and len(r_b["routine_executions"]) == 1
    assert r_b["routine_executions"][0]["status"] == "EXECUTED"

    # 4. Idempotency replay returns cached without duplicating tasks & quota enforcement
    exec_obj = facade.v51_router.routine_executor
    idem1 = exec_obj.execute_validated_routine_candidate(
        principal=adm,
        request_id="req-idem",
        steps=[{"operation": "create_watch", "target_id": "workstation", "parameters": {"metric": "gpu_temperature_c", "comparator": "gt", "threshold": 82}}],
        reason="Watch GPU",
        mode="active",
        idempotency_key="fixed-idem-key",
    )
    assert idem1["status"] == "EXECUTED" and idem1["already_processed"] is False
    idem2 = exec_obj.execute_validated_routine_candidate(
        principal=adm,
        request_id="req-idem",
        steps=[{"operation": "create_watch", "target_id": "workstation", "parameters": {"metric": "gpu_temperature_c", "comparator": "gt", "threshold": 82}}],
        reason="Watch GPU",
        mode="active",
        idempotency_key="fixed-idem-key",
    )
    assert idem2["already_processed"] is True

    # Enforce quota cap
    tight_exec = BackendRoutineExecutor(
        db_manager=svc.db,
        config=facade.config,
        task_service=facade.tasks,
        max_active_per_owner=2,
    )
    over_q = tight_exec.execute_validated_routine_candidate(
        principal=adm,
        request_id="req-overq",
        steps=[{"operation": "create_reminder", "target_id": "admin", "parameters": {"title": "Exceed"}}],
        reason="over quota",
        mode="active",
    )
    assert over_q["status"] == "BLOCKED"
    assert over_q["error_code"] == "ROUTINE_QUOTA_EXCEEDED"


def test_p5_compound_intent_guard_and_domain_selective_schemas(tmp_path: Path) -> None:
    svc, facade, _, adm = _build_p5_env(tmp_path / "schemas")
    # Compound query must NOT be hijacked by greeting/briefing zero-LLM shortcut
    det_comp = facade.v51_router._detect_intent_public("hom nay toi co viec gi khong va tao nhac viec kiem tra gpu") if hasattr(facade.v51_router, "_detect_intent_public") else None
    assert det_comp is None

    # Work history deterministic Path A
    r_hist = facade.handle_natural_message(text="hãy kiểm tra lại lịch sử công việc hôm nay", principal=adm, channel="zalo", chat_id="c-hist")
    assert r_hist["intent"] == "WORK_HISTORY"
    assert "Dạ Sếp" in r_hist["reply"]

    # Domain-selective tool schemas trim irrelevant tools while read_only_turn strips draft tools
    gpu_tools = {t["function"]["name"] for t in facade.v51_router.native_adapter._build_openai_tools("active_approved", query_text="Kiểm tra nhiệt độ GPU trên workstation")}
    assert "get_gpu_metrics" in gpu_tools and "get_gpu_health" in gpu_tools
    assert len(gpu_tools) < len(facade.v51_router.native_adapter._build_openai_tools("active_approved"))

    ro_tools = {t["function"]["name"] for t in facade.v51_router.native_adapter._build_openai_tools("active_approved", query_text="chỉ kiểm tra quota tungtt, đừng sửa", scoped_context={"user_constraints": {"read_only_turn": True}})}
    assert "draft_action_candidate" not in ro_tools


def test_p5_bounded_natural_confirmation_hesitation_modification_and_stepup_block(tmp_path: Path) -> None:
    svc, facade, core, adm = _build_p5_env(tmp_path / "nat_confirm")

    # 1. Create an R2 plan and mark presentation_revision=1 (delivered to Admin)
    p_r2 = facade.v51_router.plan_validator.create_immutable_plan(
        principal=adm,
        request_id="req-nat-1",
        raw_steps=[{"operation": "update_storage_quota", "target_id": "tungtt", "parameters": {"quota_gb": 150}}],
        impact_summary="quota 150",
        chat_id="c-nat",
    )
    with svc.db.session_scope() as s:
        rec = s.get(V4ActionProposalRecord, p_r2["plan_id"])
        assert rec is not None
        rec.presentation_revision = 1
        rec.delivery_status = "SENT"

    # Hesitation phrase ("Khoan, chưa làm nhé") MUST NOT execute!
    r_hes = facade.handle_natural_message(text="Khoan, chưa làm nhé", principal=adm, channel="zalo", chat_id="c-nat")
    assert r_hes["intent"] == "CONFIRMATION_DEFERRED"
    assert core.quota_updates == []

    # Parameter modification phrase ("Đổi thành 200 GiB") MUST NOT execute stale 150 GiB plan!
    r_mod = facade.handle_natural_message(text="Đổi thành 200 GiB", principal=adm, channel="zalo", chat_id="c-nat")
    assert r_mod["intent"] == "PLAN_MODIFICATION_REQUESTED"
    assert core.quota_updates == []

    # Bound explicit natural confirmation on R2 with inbound_event_id SUCCEEDS once, then anti-replay blocks 2nd try!
    res_ok = facade.v51_router.handle_message(
        text=f"Duyệt phương án {p_r2['plan_id']}",
        principal=adm,
        channel="zalo",
        chat_id="c-nat",
        bot_id="bot-1",
        inbound_event_id="evt-zalo-1001",
    )
    assert res_ok["intent"] == "NATURAL_CONFIRMATION_EXECUTED"
    assert res_ok["task_result"]["status"] == "SUCCEEDED"
    assert core.quota_updates == [("tungtt", 150)]

    # Replay same inbound_event_id on a new plan -> BLOCKED
    p_r2_b = facade.v51_router.plan_validator.create_immutable_plan(
        principal=adm,
        request_id="req-nat-2",
        raw_steps=[{"operation": "update_storage_quota", "target_id": "tungtt", "parameters": {"quota_gb": 175}}],
        impact_summary="quota 175",
        chat_id="c-nat",
    )
    with svc.db.session_scope() as s:
        rec2 = s.get(V4ActionProposalRecord, p_r2_b["plan_id"])
        assert rec2 is not None
        rec2.presentation_revision = 1
        rec2.delivery_status = "SENT"
    res_rep = facade.v51_router.handle_message(
        text=f"Duyệt phương án {p_r2_b['plan_id']}",
        principal=adm,
        channel="zalo",
        chat_id="c-nat",
        bot_id="bot-1",
        inbound_event_id="evt-zalo-1001",
    )
    assert res_rep["task_result"]["status"] == "BLOCKED"
    assert core.quota_updates == [("tungtt", 150)]

    # R3 plan (`rotate_ssh_key`) NEVER confirms via natural chat (requires Dashboard Step-Up!)
    p_r3 = facade.v51_router.plan_validator.create_immutable_plan(
        principal=adm,
        request_id="req-nat-r3",
        raw_steps=[{"operation": "rotate_ssh_key", "target_id": "tungtt", "parameters": {"require_passphrase": True}}],
        impact_summary="rotate ssh",
        chat_id="c-nat",
    )
    with svc.db.session_scope() as s:
        rec3 = s.get(V4ActionProposalRecord, p_r3["plan_id"])
        assert rec3 is not None
        rec3.presentation_revision = 1
        rec3.delivery_status = "SENT"
    res_r3 = facade.v51_router.handle_message(
        text=f"Duyệt phương án {p_r3['plan_id']}",
        principal=adm,
        channel="zalo",
        chat_id="c-nat",
        bot_id="bot-1",
        inbound_event_id="evt-zalo-1002",
    )
    assert res_r3["intent"] == "CONFIRMATION_REQUIRES_DASHBOARD_STEP_UP"
    assert core.rotated_keys == []


def test_p5_briefing_typo_fastpath_and_truncated_llm_fallback(tmp_path: Path) -> None:
    from app.db.models import IncidentRecord, ServerAccessRequestRecord

    svc, facade, _, adm = _build_p5_env(tmp_path / "brief_trunc")
    now = datetime.now(timezone.utc)
    exp = now + timedelta(days=7)
    with svc.db.session_scope() as s:
        s.add(
            IncidentRecord(
                incident_id="inc-trunc-1",
                event_type="REPO_SCAN",
                severity="P1",
                source="repositories",
                resource_id="buivanchuong9/dermahealth",
                host_id="workstation",
                fingerprint="fp-trunc-1",
                title="Repo buivanchuong9/dermahealth (@chuongbv) cần kiểm duyệt sau clone",
                status="OPEN",
                detected_at=now - timedelta(hours=2),
            )
        )
        s.add(
            ServerAccessRequestRecord(
                id="sshreq-trunc-1",
                member_id="mem-tungtt",
                username="tungtt",
                status="PENDING_APPROVAL",
                submitted_at=now - timedelta(hours=1),
                review_expires_at=exp,
                created_at=now - timedelta(hours=1),
                updated_at=now - timedelta(hours=1),
            )
        )

    # (a) Leading-character typo phrasing still routes via Path A ADMIN_BRIEFING cleanly
    r_typo = facade.handle_natural_message(
        text="ổng hợp việc hôm nay không",
        principal=adm,
        channel="zalo",
        chat_id="c-typo-brief",
    )
    assert r_typo["intent"] == "ADMIN_BRIEFING"
    assert r_typo["ai_used"] is False
    assert "Dạ Sếp" in r_typo["reply"]
    assert "dermahealth" in r_typo["reply"]
    assert "tungtt" in r_typo["reply"]
    assert {"inc-trunc-1", "sshreq-trunc-1"}.issubset({it["entity_id"] for it in r_typo["briefing"]["presented_items"]})

    # (b) If an LLM loop invokes get_admin_work_summary and gets cut off mid-sentence, synthesize full answer
    class _TruncatingSummaryAI:
        paid_fallback = False
        last_call_telemetry: Dict[str, Any] = {}

        def __init__(self) -> None:
            self._n = 0

        def generate_with_tools(self, messages, *, tools, temperature=0.1, max_tokens=2500, deadline_monotonic=None):
            self._n += 1
            if self._n == 1:
                return {
                    "content": "",
                    "finish_reason": "tool_calls",
                    "tool_calls": [
                        {
                            "id": "tc-wsum-1",
                            "function": {
                                "name": "get_admin_work_summary",
                                "arguments": {"time_scope": "today_vn"},
                            },
                        }
                    ],
                }
            return {
                "content": (
                    "Dạ Sếp, em tổng hợp đầu việc:\n"
                    "| Mức | Việc | ID |\n"
                    "|---|---|---|\n"
                    "| P1 | Repo `buivanchuong9/dermahealth` (@chuongbv) cần kiểm duyệt sau"
                ),
                "finish_reason": "length",
                "tool_calls": [],
            }

    trunc_ai = _TruncatingSummaryAI()
    facade.v51_router.native_adapter.ai_client = trunc_ai
    r_trunc = facade.handle_natural_message(
        text="Phân tích chi tiết toàn bộ mục đang mở và tiến độ xử lý trên hệ thống",
        principal=adm,
        channel="zalo",
        chat_id="c-trunc-ai",
    )
    assert trunc_ai._n == 2
    assert r_trunc["intent"] == "OPERATIONS_TURN"
    assert r_trunc["ai_used"] is True
    assert "Dạ Sếp" in r_trunc["reply"]
    assert "inc-trunc-1" in r_trunc["reply"]
    assert "sshreq-trunc-1" in r_trunc["reply"]
    assert not r_trunc["reply"].endswith("cần kiểm duyệt sau")
