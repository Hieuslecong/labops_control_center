import sys
import time
from pathlib import Path
from types import SimpleNamespace
import pytest
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.services.assistant_v5.runtime.base import TurnRequest
from app.services.assistant_v5.runtime.native_v51_adapter import NativeV51Adapter
from app.services.assistant_v5.working_context import WorkingContextV51

class Registry:
    def __init__(self, requests, process_service):
        self.calls = []
        self.requests = requests or []
        self.service_context = {"labops_service": process_service}
    def call_tool(self, name, args, binding):
        self.calls.append((name, args))
        if name == "draft_action_candidate":
            binding.draft_candidates.append(args)
        ev = {"tool": name, "status": "OK", "data": {"requests": self.requests}, "evidence_id": str(len(self.calls))}
        binding.tool_evidence.append(ev)
        return ev

def run(text, requests=None, scoped=None, process_service=None, ai_error="503"):
    class BrokenAI:
        def generate_with_tools(self, *a, **kw):
            raise RuntimeError(ai_error)
    registry = Registry(requests, process_service)
    adapter = NativeV51Adapter(broker=None, registry=registry, ai_client=BrokenAI())
    request = TurnRequest("r", "run", "admin", "ADMIN", "zalo", "admin", "s", "proposal_only", text, time.monotonic() + 20, "v", scoped_context=scoped or {})
    binding = SimpleNamespace(run_id="run", draft_candidates=[], tool_evidence=[], user_constraints={})
    return adapter._execute_with_binding(request, SimpleNamespace(is_admin=True), binding, time.monotonic()), registry

REQUEST = {"id": "req-giang", "username": "giang", "full_name": "Trường Giang", "version": 4}

@pytest.mark.parametrize("ai_error", ["timeout", "HTTP 429", "HTTP 503"])
def test_reject_raw_reason_drafts_without_gateway(ai_error):
    reason = "Sinh viên có thể sử dụng Google Colab.\n\nGVHD: bổ sung sau; ✓"
    result, registry = run("Từ chối đơn SSH của Trường Giang vì " + reason, [REQUEST], ai_error=ai_error)
    step = result.plan_candidates[0]["steps"][0]
    assert step["operation"] == "reject_ssh_request"
    assert step["target_id"] == "req-giang"
    assert step["parameters"]["reason"] == reason
    assert step["parameters"]["expected_version"] == 4
    assert [c[0] for c in registry.calls] == ["list_access_requests", "draft_action_candidate"]

def test_reject_without_reason_asks_only_reason():
    result, _ = run("Từ chối đơn SSH của Trường Giang", [REQUEST])
    assert not result.plan_candidates
    assert "lý do" in result.answer_draft.lower()
    assert "mã đơn" not in result.answer_draft.lower()

def test_request_info_uses_admin_instruction_verbatim():
    result, _ = run("Yêu cầu sinh viên bổ sung xác nhận của GVHD.", [REQUEST], {"resolved_target": {"kind": "SSH_REQUEST", "target_id": "req-giang"}})
    step = result.plan_candidates[0]["steps"][0]
    assert step["operation"] == "request_info_ssh_request"
    assert step["parameters"]["reason"] == "bổ sung xác nhận của GVHD."

def test_context_reason_and_no_gpu():
    scoped = {"resolved_target": {"kind": "SSH_REQUEST", "target_id": "req-giang"}, "last_admin_reason": "Colab.\nGiữ nguyên!"}
    result, _ = run("Từ chối đơn này với lý do tôi vừa cung cấp.", [REQUEST], scoped)
    assert result.plan_candidates[0]["steps"][0]["parameters"]["reason"] == scoped["last_admin_reason"]
    result, _ = run("Chỉ cấp SSH, không cấp GPU.", [REQUEST], scoped)
    params = result.plan_candidates[0]["steps"][0]["parameters"]
    assert params["grant_gpu"] is False and params["gpu_mode"] == "NONE"
    assert params["reason"] == ""

def test_ambiguous_member_never_guesses_request():
    result, _ = run("Từ chối đơn SSH của Trường Giang vì Colab.", [REQUEST, {**REQUEST, "id": "req-other"}])
    assert not result.plan_candidates

def test_kill_pid_builds_only_sigterm_snapshot_plan():
    identity = {"target_id": "proc-ws-444", "host_id": "ws", "pid": 444, "expected_start_ticks": 55, "expected_boot_id": "boot", "expected_uid": 1002, "expected_container_id": "", "owner": "giang", "command": "sleep 90"}
    class ProcessService:
        def resolve_process_action_identity(self, **kwargs):
            assert kwargs["pid"] == 444
            return identity
    result, registry = run("Kill PID 444", process_service=ProcessService())
    step = result.plan_candidates[0]["steps"][0]
    assert step["operation"] == "stop_process"
    assert step["target_id"] == identity["target_id"]
    assert step["parameters"]["expected_start_ticks"] == 55
    assert step["parameters"]["terminate_tree"] is False
    assert [c[0] for c in registry.calls] == ["draft_action_candidate"]

def test_context_preserves_long_raw_reason_separately_from_summary():
    ctx = WorkingContextV51(principal_id="admin")
    reason = "Đây là lý do nguyên văn.\n" * 30
    ctx.record_turn(role="user", text="Lý do: " + reason)
    assert ctx.last_admin_reason == reason


def test_raw_original_survives_router_sanitization_in_scoped_context():
    raw_reason = "Giữ nguyên token=abcdef0123456789.\n\n"
    result, _ = run("Từ chối đơn SSH req-giang vì REDACTED", [REQUEST], {"raw_admin_input": "Từ chối đơn SSH req-giang vì " + raw_reason})
    assert result.plan_candidates[0]["steps"][0]["parameters"]["reason"] == raw_reason


def test_model_draft_reason_is_replaced_with_raw_input():
    from app.services.assistant_v5.runtime.admin_intents import bind_trusted_ssh_reasons
    args = {"operation": "reject_ssh_request", "target_id": "req-giang", "parameters": {"reason": "LLM paraphrase", "note": "invented"}}
    got = bind_trusted_ssh_reasons(args, "Từ chối đơn SSH req-giang vì Nguyên văn.\n", {})
    assert got["parameters"]["reason"] == "Nguyên văn.\n"
    assert "note" not in got["parameters"]


def test_model_draft_cannot_invent_required_reason():
    from app.services.assistant_v5.runtime.admin_intents import bind_trusted_ssh_reasons
    with pytest.raises(ValueError):
        bind_trusted_ssh_reasons({"operation": "reject_ssh_request", "target_id": "req-giang", "parameters": {"reason": "invented"}}, "Xử lý đơn req-giang", {})


def test_reason_only_reply_completes_pending_exact_target():
    result, _ = run("Lý do: Dùng Colab.", [REQUEST], {"pending_admin_ssh_text": "Từ chối đơn SSH của Trường Giang"})
    assert result.plan_candidates[0]["steps"][0]["parameters"]["reason"] == "Dùng Colab."


def test_single_presented_process_this_uses_exact_ref():
    identity = {"target_id": "ws:host:444:55", "host_id": "ws", "pid": 444, "expected_start_ticks": 55, "expected_boot_id": "boot", "expected_uid": 1002, "owner": "giang", "command": "sleep 90"}
    class Service:
        def resolve_process_action_identity(self, **kw):
            assert kw["ref"] == identity["target_id"]
            return identity
    scoped = {"last_presented_items": [{"entity_type": "GPU_PROCESS", "entity_id": identity["target_id"], "host_id": "ws", "pid": 444, "verified_delivered": True}]}
    result, _ = run("Kill tiến trình này.", scoped=scoped, process_service=Service())
    assert result.plan_candidates[0]["steps"][0]["target_id"] == identity["target_id"]


def test_owner_ollama_resolves_one_member_process_only():
    identity = {"target_id": "ws:host:444:55", "host_id": "ws", "pid": 444, "expected_start_ticks": 55, "expected_boot_id": "boot", "expected_uid": 1002, "owner": "vinhnv", "command": "ollama run llama"}
    class Service:
        def list_processes(self, **kw):
            return [{"username": "vinhnv", "name": "ollama", "cmdline": "ollama run llama", "pid": 444, "host_id": "ws", "ref": identity["target_id"]}]
        def resolve_process_action_identity(self, **kw):
            return identity
    result, _ = run("Dừng Ollama của vinhnv.", process_service=Service())
    assert result.plan_candidates[0]["steps"][0]["parameters"]["owner"] == "vinhnv"


def test_model_envelope_aliases_cannot_conflict_with_trusted_reason():
    from app.services.assistant_v5.runtime.admin_intents import bind_trusted_ssh_reasons
    args = {"steps": [{"operation": "reject_ssh_request", "target_id": "req-giang", "reason": "invented", "note": "invented", "parameters": {"reason": "invented"}}], "reason": "invented", "note": "invented"}
    got = bind_trusted_ssh_reasons(args, "Từ chối đơn SSH req-giang vì Colab.", {})
    assert "note" not in got and "note" not in got["steps"][0] and "reason" not in got["steps"][0]
    assert got["reason"] == got["steps"][0]["parameters"]["reason"] == "Colab."


def test_ordinal_reference_stops_exactly_second_process():
    from app.services.assistant_v5.operations_intel import resolve_followup_reference
    from app.services.assistant_v5.working_context import PresentedItemRef
    ctx = WorkingContextV51(principal_id="admin")
    ctx.set_presented_items([PresentedItemRef(ordinal=i, entity_type="GPU_PROCESS", entity_id=f"ws:host:{pid}:55", pid=pid, host_id="ws") for i, pid in enumerate([443, 444], 1)])
    target = resolve_followup_reference(text="Dừng tiến trình thứ hai vừa liệt kê", recent_entities=[], working_context=ctx)
    assert target["pid"] == 444
    class Service:
        def resolve_process_action_identity(self, **kw):
            assert kw["pid"] == 444 and kw["ref"] == "ws:host:444:55"
            return {"target_id": kw["ref"], "host_id": "ws", "pid": 444, "expected_start_ticks": 55, "expected_boot_id": "boot", "expected_uid": 1002, "owner": "giang", "command": "sleep 90"}
    result, _ = run("Dừng tiến trình thứ hai vừa liệt kê", scoped={"resolved_target": target}, process_service=Service())
    assert len(result.plan_candidates[0]["steps"]) == 1
    assert result.plan_candidates[0]["steps"][0]["target_id"] == "ws:host:444:55"


@pytest.mark.parametrize("error", ["PROCESS_NOT_FOUND", "PID_REUSED", "AMBIGUOUS_HOST", "PROTECTED_PROCESS_DENIED", "TRAINING_PROTECTED"])
def test_identity_lookup_refusal_never_creates_plan(error):
    class Service:
        def resolve_process_action_identity(self, **kw):
            raise ValueError(error)
    result, registry = run("Kill PID 444", process_service=Service())
    assert not result.plan_candidates and not registry.calls


def test_no_raw_reason_in_assistant_turn_can_replace_admin_reason():
    ctx = WorkingContextV51(principal_id="admin")
    ctx.record_turn(role="user", text="Lý do: Colab.")
    ctx.record_turn(role="assistant", text="Lý do: fabricated")
    assert ctx.last_admin_reason == "Colab."


def test_raw_reason_is_preserved_in_persisted_context():
    import json
    from app.services.assistant_v5.working_context import WorkingContextStore
    ctx = WorkingContextV51(principal_id="admin")
    ctx.record_turn(role="user", text="Lý do: token=0123456789abcdef\n\n")
    assert json.loads(WorkingContextStore._dump_summary_blob(ctx))["last_admin_reason"] == "token=0123456789abcdef\n\n"


@pytest.mark.parametrize("length", [250, 300, 1000])
def test_real_candidate_validation_keeps_full_raw_reason(length):
    from app.services.assistant_v5.mcp.capabilities import MCPCapabilityRegistry, _DraftCandidateIn
    registry = object.__new__(MCPCapabilityRegistry)
    registry.service_context = {}
    reason = "ữ" * length
    args = _DraftCandidateIn(operation="reject_ssh_request", target_id="req-giang", reason=reason, parameters={"note": reason})
    result = registry._validate_candidate_impl(args, SimpleNamespace(user_constraints={}))
    assert result["valid"]
    assert result["steps"][0]["parameters"]["reason"] == reason


def test_real_candidate_validation_rejects_conflicting_envelope_reason():
    from app.services.assistant_v5.mcp.capabilities import MCPCapabilityRegistry, _DraftCandidateIn
    registry = object.__new__(MCPCapabilityRegistry)
    registry.service_context = {}
    args = _DraftCandidateIn(operation="reject_ssh_request", target_id="req-giang", reason="A", parameters={"reason": "B"})
    result = registry._validate_candidate_impl(args, SimpleNamespace(user_constraints={}))
    assert not result["valid"]
    assert result["error_code"] == "INVALID_PARAMETERS"


@pytest.mark.parametrize("text", ["Không duyệt đơn SSH req-giang.", "Đừng cấp SSH req-giang.", "Chưa cấp SSH req-giang.", "Có nên duyệt đơn SSH req-giang?", "Không từ chối đơn SSH req-giang vì thiếu hồ sơ."])
def test_negated_or_question_decision_never_creates_draft(text):
    result, registry = run(text, [REQUEST])
    assert not result.plan_candidates
    assert not registry.calls


def test_reason_negative_words_do_not_change_explicit_reject_decision():
    result, _ = run("Từ chối đơn SSH req-giang vì Không duyệt tài nguyên ngoài lab.", [REQUEST])
    assert result.plan_candidates[0]["steps"][0]["operation"] == "reject_ssh_request"


def test_exact_request_id_fetches_detail_when_outside_list(monkeypatch):
    original = Registry.call_tool
    def call(registry, name, args, binding):
        ev = original(registry, name, args, binding)
        if name == "get_access_status":
            ev["data"] = {"request": REQUEST}
        return ev
    monkeypatch.setattr(Registry, "call_tool", call)
    result, registry = run("Từ chối đơn SSH req-giang vì Dùng Colab.")
    assert result.plan_candidates[0]["steps"][0]["target_id"] == "req-giang"
    assert [c[0] for c in registry.calls] == ["list_access_requests", "get_access_status", "draft_action_candidate"]


def test_named_request_after_first_fifteen_resolves_from_full_backend_list(monkeypatch):
    class Mram:
        def list_requests_for_admin(self, **kwargs):
            return [{**REQUEST, "id": f"req-{i}", "username": f"member{i}", "full_name": f"Member {i}"} for i in range(20)] + [REQUEST]
    original = Registry.__init__
    def init(registry, requests, process_service):
        original(registry, requests, process_service)
        registry.service_context["mram_service"] = Mram()
    monkeypatch.setattr(Registry, "__init__", init)
    result, _ = run("Từ chối đơn SSH của Trường Giang vì Dùng Colab.")
    assert result.plan_candidates[0]["steps"][0]["target_id"] == "req-giang"


@pytest.mark.parametrize("text", ["Có nên kill PID 444 không?", "Không kill PID 444", "Đừng dừng tiến trình này"])
def test_negated_or_question_process_kill_never_creates_draft(text):
    class ProcessService:
        def resolve_process_action_identity(self, **kwargs):
            raise AssertionError("Must not resolve/draft negated or question process commands")
    result, registry = run(text, process_service=ProcessService())
    assert not result.plan_candidates and not registry.calls


def test_explicit_sigkill_and_non_admin_kill_behavior():
    identity = {"target_id": "ws:host:444:55", "host_id": "ws", "pid": 444, "expected_start_ticks": 55, "expected_boot_id": "boot", "expected_uid": 1002, "expected_container_id": "host", "owner": "vinhnv", "command": "python infer.py"}
    class ProcessService:
        def resolve_process_action_identity(self, **kwargs):
            return identity
    res_kill, _ = run("SIGKILL PID 444", process_service=ProcessService())
    step = res_kill.plan_candidates[0]["steps"][0]
    assert step["operation"] == "kill_process"
    assert step["parameters"]["force_confirmed"] is True
    assert step["parameters"]["kill_tree"] is False

    # Non-admin must be denied immediately with zero tool calls
    registry = Registry([REQUEST], ProcessService())
    adapter = NativeV51Adapter(broker=None, registry=registry, ai_client=None)
    req = TurnRequest("r2", "run2", "student", "RESEARCHER", "zalo", "student", "s", "proposal_only", "Kill PID 444", time.monotonic() + 20, "v", scoped_context={})
    binding = SimpleNamespace(run_id="run2", draft_candidates=[], tool_evidence=[], user_constraints={})
    res_denied = adapter._execute_with_binding(req, SimpleNamespace(is_admin=False), binding, time.monotonic())
    assert not res_denied.plan_candidates and not registry.calls
    assert "Admin" in res_denied.answer_draft


def test_end_to_end_zalo_reject_and_dashboard_confirm_verbatim_sync(tmp_path, monkeypatch):
    from datetime import datetime, timedelta, timezone
    from app.core.security import issue_step_up_token
    from app.db.models import ServerAccessRequestRecord
    from app.services.assistant_v5.plan_and_execution import approve_and_execute_v51_plan
    from app.services.mram_service import MramService, labops_service
    from test_zalo_admin_parity_and_disambiguation import _build_parity_service

    svc, _, _ = _build_parity_service(tmp_path)
    now = datetime.now(timezone.utc)
    with svc.db.session_scope() as session:
        session.add(
            ServerAccessRequestRecord(
                id="sshreq-e2e-1",
                request_type="INITIAL",
                member_id="mem-giang",
                username="giang",
                member_category="STUDENT",
                project_title="Fake Audio Detection",
                status="PENDING_APPROVAL",
                version=1,
                submitted_at=now,
                review_expires_at=now + timedelta(hours=24),
                created_at=now,
                updated_at=now,
            )
        )
    mram = MramService(str(tmp_path), db_manager=svc.db)
    svc.v4.service_context["mram_service"] = mram
    svc.v4.v51_router.registry.service_context["mram_service"] = mram
    svc.v4.v51_router.registry.secure_tools.service_context["mram_service"] = mram
    svc.v4.v51_router.plan_validator.service_context["mram_service"] = mram
    svc.v4.approvals.service_context["mram_service"] = mram
    monkeypatch.setattr(labops_service, "_save_persistent_data", lambda: None)
    notified = []
    monkeypatch.setattr(mram, "_notify_applicant_decision", lambda **kw: notified.append(kw["reason"]) or {"delivery_status": "CAPTURED"})

    from app.services.zalo_assistant.identity_rbac import ZaloPrincipal
    adm = ZaloPrincipal("z-adm", "admin", "mem-adm", "ADMIN", "Hiếu Lê", True, True)
    verbatim_reason = "Sinh viên có thể sử dụng Google Colab.\n\nCần xác nhận lại từ GVHD #2!"
    svc.v4.v51_router.config.enabled = True
    svc.v4.v51_router.config.shadow_mode = False
    svc.v4.v51_router.config.write_actions = True
    svc.v4.v51_router.config.agent_write_enabled = True
    resp = svc.v4.v51_router.handle_message(
        text=f"Từ chối đơn SSH sshreq-e2e-1 vì {verbatim_reason}",
        principal=adm,
        channel="zalo",
        chat_id="zalo-adm",
    )
    assert resp.get("plan") is not None, resp
    assert resp["plan"]["status"] == "PENDING_CONFIRMATION"
    assert resp["plan"]["plan"]["steps"][0]["parameters"]["reason"] == verbatim_reason
    from app.services.assistant_v5.plan_and_execution import get_v51_plan
    assert get_v51_plan(svc.db, resp["plan"]["plan_id"])["reason"] == verbatim_reason
    # Zero side effect before Dashboard confirmation!
    assert mram.get_request_detail("sshreq-e2e-1", viewer_username="admin", is_admin=True)["status"] == "PENDING_APPROVAL"
    assert notified == []

    su = issue_step_up_token("admin", "v51_approve_plan", f"{resp['plan']['plan_id']}:{resp['plan']['plan_sha256'][:16]}:v1", ttl=120, secret=None)
    exec_res = approve_and_execute_v51_plan(
        svc.db,
        plan_id=resp["plan"]["plan_id"],
        approver_principal=adm,
        expected_plan_sha256=resp["plan"]["plan_sha256"],
        step_up_token=su,
        service_context=svc.v4.service_context,
        incident_engine=svc.incident_engine,
    )
    assert exec_res["status"] == "EXECUTED" and exec_res["outcome_kind"] == "VERIFIED_SUCCEEDED"
    det = mram.get_request_detail("sshreq-e2e-1", viewer_username="admin", is_admin=True)
    assert det["status"] == "REJECTED"
    assert det["decision_reason"] == verbatim_reason
    assert notified == [verbatim_reason]


def test_reason_clause_pronoun_and_negation_do_not_hijack_admin_intent():
    identity = {"target_id": "ws:host:444:55", "host_id": "ws", "pid": 444, "expected_start_ticks": 55, "expected_boot_id": "boot", "expected_uid": 1002, "expected_container_id": "host", "owner": "vinhnv", "command": "python infer.py"}
    class ProcessService:
        def resolve_process_action_identity(self, **kwargs):
            return identity
    res_kill, _ = run("Kill PID 444 vì không dùng GPU", process_service=ProcessService())
    assert res_kill.plan_candidates[0]["steps"][0]["operation"] == "stop_process"

    # Explicit member name in SSH reject overrides stale focused_entity
    res_ssh, _ = run(
        "Từ chối đơn SSH của Trường Giang vì bạn đó chưa ghi GVHD",
        [REQUEST, {"id": "req-other", "username": "other", "full_name": "Other User", "version": 1}],
        {"focused_entity": {"kind": "SSH_REQUEST", "entity_id": "req-other"}, "resolved_target": {"kind": "SSH_REQUEST", "target_id": "req-other"}},
    )
    assert res_ssh.plan_candidates[0]["steps"][0]["target_id"] == "req-giang"
    assert res_ssh.plan_candidates[0]["steps"][0]["parameters"]["reason"] == "bạn đó chưa ghi GVHD"


def test_general_software_and_multi_process_and_sigkill_and_ssh_resource_intents():
    class MultiProcSvc:
        def list_members(self):
            return [{"id": "m-vinh", "username": "vinhnv", "full_name": "Nguyễn Văn Vinh"}]

        def list_processes(self, server_id=None, username=None, search=None):
            return [
                {"ref": "track:host:101:11", "pid": 101, "host_id": "track", "username": "vinhnv", "command": "python3 train_sft.py", "gpu_index": 0, "gpu_vram_mb": 4096},
                {"ref": "track:host:102:12", "pid": 102, "host_id": "track", "username": "vinhnv", "command": "bash loop.sh", "gpu_index": None, "gpu_vram_mb": 0},
                {"ref": "track:host:103:13", "pid": 103, "host_id": "track", "username": "vinhnv", "command": "ollama serve", "gpu_index": 1, "gpu_vram_mb": 2048},
            ]

        def resolve_process_action_identity(self, ref="", host_id=None, pid=None):
            tbl = {
                101: {"target_id": "track:host:101:11", "host_id": "track", "pid": 101, "expected_start_ticks": 11, "expected_boot_id": "boot", "expected_uid": 1001, "expected_container_id": "host", "owner": "vinhnv", "command": "python3 train_sft.py"},
                102: {"target_id": "track:host:102:12", "host_id": "track", "pid": 102, "expected_start_ticks": 12, "expected_boot_id": "boot", "expected_uid": 1001, "expected_container_id": "host", "owner": "vinhnv", "command": "bash loop.sh"},
                103: {"target_id": "track:host:103:13", "host_id": "track", "pid": 103, "expected_start_ticks": 13, "expected_boot_id": "boot", "expected_uid": 1001, "expected_container_id": "host", "owner": "vinhnv", "command": "ollama serve"},
            }
            if pid is None and ref:
                pid = int(ref.split(":")[2])
            return tbl[int(pid)]

    svc = MultiProcSvc()
    # 1. Python process of vinhnv
    r_py, _ = run("Dừng tiến trình Python của vinhnv", process_service=svc)
    assert r_py.plan_candidates[0]["steps"][0]["operation"] == "stop_process"
    assert r_py.plan_candidates[0]["steps"][0]["parameters"]["pid"] == 101

    # 2. Bash process of vinhnv
    r_sh, _ = run("Dừng tiến trình bash của vinhnv", process_service=svc)
    assert r_sh.plan_candidates[0]["steps"][0]["parameters"]["pid"] == 102

    # 3. Ollama serve of vinhnv
    r_ol, _ = run("Dừng Ollama của vinhnv", process_service=svc)
    assert r_ol.plan_candidates[0]["steps"][0]["parameters"]["pid"] == 103

    # 4. All GPU processes of vinhnv -> bundles 101 & 103, never 102!
    r_gpu, _ = run("Dừng các tiến trình GPU của vinhnv", process_service=svc)
    assert {s["parameters"]["pid"] for s in r_gpu.plan_candidates[0]["steps"]} == {101, 103}
    assert r_gpu.plan_candidates[0]["bundle_single_approval"] is True

    # 5. Pair demonstrative ("hai tiến trình này") via resolved_target.group_targets
    r_pair, _ = run(
        "Dừng hai tiến trình này",
        scoped={
            "resolved_target": {
                "status": "RESOLVED",
                "resolution_type": "GROUP",
                "group_targets": [
                    {"entity_id": "track:host:101:11", "target_id": "track:host:101:11", "kind": "GPU_PROCESS", "pid": 101, "host_id": "track"},
                    {"entity_id": "track:host:103:13", "target_id": "track:host:103:13", "kind": "GPU_PROCESS", "pid": 103, "host_id": "track"},
                ],
            }
        },
        process_service=svc,
    )
    assert {s["parameters"]["pid"] for s in r_pair.plan_candidates[0]["steps"]} == {101, 103}

    # 6. Explicit SIGKILL uses kill_process with force_confirmed=True
    r_k9, _ = run("Kill -9 PID 102", process_service=svc)
    assert r_k9.plan_candidates[0]["steps"][0]["operation"] == "kill_process"
    assert r_k9.plan_candidates[0]["steps"][0]["parameters"]["force_confirmed"] is True

    # 7. SSH accept with resource adjustment & no GPU
    r_no_gpu, _ = run("Chấp nhận đơn SSH req-giang nhưng không cấp GPU", [REQUEST])
    st_ng = r_no_gpu.plan_candidates[0]["steps"][0]
    assert st_ng["operation"] == "approve_ssh_request" and st_ng["parameters"]["gpu_mode"] == "NONE"

    r_cfg, _ = run("Chấp nhận đơn SSH của Trường Giang: 8 core, RAM 32GB, disk 120GB, SHARED GPU VRAM 12GB, 14 ngày vì đủ điều kiện Lab", [REQUEST])
    st_cfg = r_cfg.plan_candidates[0]["steps"][0]
    assert st_cfg["operation"] == "approve_ssh_request"
    assert st_cfg["target_id"] == "req-giang"
    assert st_cfg["parameters"]["cpu_cores"] == 8
    assert st_cfg["parameters"]["ram_gb"] == 32
    assert st_cfg["parameters"]["storage_quota_gb"] == 120
    assert st_cfg["parameters"]["gpu_mode"] == "SHARED"
    assert st_cfg["parameters"]["gpu_vram_gb"] == 12
    assert st_cfg["parameters"]["duration_days"] == 14
    assert st_cfg["parameters"]["reason"] == "đủ điều kiện Lab"

    # 8. Batch multi-request SSH reject & multi-member accept with resource config
    reqs = [
        {"id": "sshreq-1", "username": "giang", "full_name": "Trường Giang", "version": 1},
        {"id": "sshreq-2", "username": "huy", "full_name": "Quốc Huy", "version": 1},
    ]
    r_batch, _ = run("Từ chối đơn sshreq-1 và sshreq-2 vì Thiếu xác nhận GVHD #1", reqs)
    assert r_batch.plan_candidates[0]["bundle_single_approval"] is True
    assert [s["target_id"] for s in r_batch.plan_candidates[0]["steps"]] == ["sshreq-1", "sshreq-2"]
    assert all(s["parameters"]["reason"] == "Thiếu xác nhận GVHD #1" for s in r_batch.plan_candidates[0]["steps"])

    r_two_members, _ = run("Chấp nhận 2 đơn của Trường Giang và Quốc Huy với RAM 16GB", reqs)
    assert r_two_members.plan_candidates[0]["bundle_single_approval"] is True
    assert [s["target_id"] for s in r_two_members.plan_candidates[0]["steps"]] == ["sshreq-1", "sshreq-2"]
    assert all(s["parameters"]["ram_gb"] == 16 for s in r_two_members.plan_candidates[0]["steps"])

    # 9. Followup reference resolution ("Dừng hai tiến trình này" + "Dừng tiến trình thứ hai vừa liệt kê")
    from app.services.assistant_v5.operations_intel import resolve_followup_reference
    from app.services.assistant_v5.working_context import PresentedItemRef
    wctx = WorkingContextV51(
        principal_id="admin",
        channel="zalo",
        chat_id="adm",
        last_presented_items=[
            PresentedItemRef(ordinal=1, entity_type="GPU_PROCESS", entity_id="track:host:101:11", host_id="track", pid=101, actor_or_member="vinhnv", label="PID 101 python3"),
            PresentedItemRef(ordinal=2, entity_type="GPU_PROCESS", entity_id="track:host:103:13", host_id="track", pid=103, actor_or_member="vinhnv", label="PID 103 ollama"),
        ],
    )
    f_pair = resolve_followup_reference(text="Dừng hai tiến trình này", recent_entities=[], working_context=wctx)
    assert f_pair["status"] == "RESOLVED" and f_pair["resolution_type"] == "GROUP"
    r_fpair, _ = run("Dừng hai tiến trình này", scoped={"resolved_target": f_pair}, process_service=svc)
    assert {s["parameters"]["pid"] for s in r_fpair.plan_candidates[0]["steps"]} == {101, 103}

    f_ord2 = resolve_followup_reference(text="Dừng tiến trình thứ hai vừa liệt kê", recent_entities=[], working_context=wctx)
    assert f_ord2["status"] == "RESOLVED" and f_ord2["pid"] == 103
    r_ford2, _ = run("Dừng tiến trình thứ hai vừa liệt kê", scoped={"resolved_target": f_ord2}, process_service=svc)
    assert [s["parameters"]["pid"] for s in r_ford2.plan_candidates[0]["steps"]] == [103]


def test_e2e_ssh_resource_adjustment_batch_reject_and_9router_resilience(tmp_path, monkeypatch):
    from datetime import datetime, timedelta, timezone
    from app.core.security import issue_step_up_token
    from app.db.models import ServerAccessRequestRecord
    from app.services.assistant_v5.plan_and_execution import approve_and_execute_v51_plan
    from app.services.mram_service import MramService, labops_service, storage_service
    from app.services.zalo_assistant.identity_rbac import ZaloPrincipal
    from test_zalo_admin_parity_and_disambiguation import _build_parity_service

    svc, _, _ = _build_parity_service(tmp_path)
    now = datetime.now(timezone.utc)
    with svc.db.session_scope() as session:
        for rid, uname in (("sshreq-e2e-cfg", "sv1"), ("sshreq-e2e-b1", "sv2"), ("sshreq-e2e-b2", "sv3")):
            session.add(
                ServerAccessRequestRecord(
                    id=rid,
                    request_type="INITIAL",
                    member_id=f"mem-{uname}",
                    username=uname,
                    member_category="STUDENT",
                    project_title="AI Lab Research",
                    status="PENDING_APPROVAL",
                    version=1,
                    submitted_at=now,
                    review_expires_at=now + timedelta(hours=24),
                    created_at=now,
                    updated_at=now,
                )
            )
    mram = MramService(str(tmp_path), db_manager=svc.db)
    for target_ctx in (
        svc.v4.service_context,
        svc.v4.v51_router.registry.service_context,
        svc.v4.v51_router.registry.secure_tools.service_context,
        svc.v4.v51_router.plan_validator.service_context,
        svc.v4.approvals.service_context,
    ):
        target_ctx["mram_service"] = mram
    pool_stub = {
        "id": "pool-nvme",
        "pool_id": "pool-nvme",
        "host_id": "workstation",
        "eligible": True,
        "mounted": True,
        "read_only": False,
        "allocatable_gib": 500,
        "filesystem_uuid": "fs-e2e-01",
        "mount_point": "/mnt/nvme",
        "priority_tier": "PREFERRED",
    }
    monkeypatch.setattr(storage_service, "get_storage_pools", lambda *a, **kw: [dict(pool_stub)], raising=False)
    monkeypatch.setattr(storage_service, "get_storage_pool_by_id", lambda h, p: dict(pool_stub) if h == "workstation" and p == "pool-nvme" else None, raising=False)
    monkeypatch.setattr(labops_service, "gpus", [{"uuid": "GPU-workstation-a30-01", "id": "GPU-workstation-a30-01", "server_id": "workstation", "host_id": "workstation", "name": "NVIDIA A30"}], raising=False)
    monkeypatch.setattr(labops_service, "_save_persistent_data", lambda: None)
    monkeypatch.setattr(mram, "provision_approved_request", lambda **kw: {"status": "VERIFIED_READY", "verification": {"ssh_ip": "10.0.0.2", "ssh_port": 1911, "workspace_dir": "/workspaces/sv1"}})
    notified = []
    monkeypatch.setattr(mram, "_notify_applicant_decision", lambda **kw: notified.append((kw["request_id"], kw["decision"], kw["reason"])) or {"delivery_status": "CAPTURED"})

    # Simulate 9Router failures (TimeoutError, 429, 503): admin execution intents still route deterministically
    svc.v4.v51_router.config.enabled = True
    svc.v4.v51_router.config.shadow_mode = False
    svc.v4.v51_router.config.write_actions = True
    svc.v4.v51_router.config.agent_write_enabled = True
    adm = ZaloPrincipal("z-adm", "admin", "mem-adm", "ADMIN", "Hiếu Lê", True, True)

    class Dead9Router:
        def generate_with_tools(self, *a, **kw):
            raise RuntimeError("HTTP 503 Service Unavailable (or 429 / Timeout)")
        def chat_completions(self, *a, **kw):
            raise RuntimeError("HTTP 503 Service Unavailable (or 429 / Timeout)")
    svc.v4.v51_router.native_adapter.ai_client = Dead9Router()

    # 1. Approve with resource adjustments while 9Router raises 503/429/Timeout
    servers = labops_service.list_servers() if hasattr(labops_service, "list_servers") else []
    target_host = str((servers[0] or {}).get("id") or "workstation") if servers else "workstation"
    resp_cfg = svc.v4.v51_router.handle_message(
        text=f"Chấp nhận đơn SSH sshreq-e2e-cfg trên {target_host}: 6 core, RAM 16GB, disk 90GB, SHARED GPU VRAM 8GB, 21 ngày vì Đủ tiêu chuẩn",
        principal=adm, channel="zalo", chat_id="zalo-adm",
    )
    assert resp_cfg.get("plan") is not None, resp_cfg
    st_cfg = resp_cfg["plan"]["plan"]["steps"][0]
    assert st_cfg["parameters"]["cpu_cores"] == 6 and st_cfg["parameters"]["ram_gb"] == 16
    assert st_cfg["parameters"]["storage_quota_gb"] == 90 and st_cfg["parameters"]["gpu_mode"] == "SHARED"
    assert st_cfg["parameters"]["duration_days"] == 21
    su1 = issue_step_up_token("admin", "v51_approve_plan", f"{resp_cfg['plan']['plan_id']}:{resp_cfg['plan']['plan_sha256'][:16]}:v1", ttl=120, secret=None)
    ex1 = approve_and_execute_v51_plan(svc.db, plan_id=resp_cfg["plan"]["plan_id"], approver_principal=adm, expected_plan_sha256=resp_cfg["plan"]["plan_sha256"], step_up_token=su1, service_context=svc.v4.service_context, incident_engine=svc.incident_engine)
    assert ex1["status"] == "EXECUTED" and ex1["outcome_kind"] == "VERIFIED_SUCCEEDED", ex1
    det1 = mram.get_request_detail("sshreq-e2e-cfg", viewer_username="admin", is_admin=True)
    assert det1["status"] == "APPROVED" and det1["decision_reason"] == "Đủ tiêu chuẩn"
    with svc.db.session_scope() as session:
        from app.db.models import CapacityReservationRecord
        resv = session.query(CapacityReservationRecord).filter(CapacityReservationRecord.request_id == "sshreq-e2e-cfg").first()
        assert resv is not None
        assert resv.cpu_cores == 6 and resv.ram_gb == 16 and resv.storage_quota_gb == 90 and resv.gpu_mode == "SHARED"

    # 2. Batch reject two specified requests in ONE Dashboard approval with verbatim multiline reason
    verbatim = "Hồ sơ thiếu xác nhận của GVHD.\n\nVui lòng bổ sung lại sau."
    resp_batch = svc.v4.v51_router.handle_message(
        text=f"Từ chối đơn sshreq-e2e-b1 và sshreq-e2e-b2 vì {verbatim}",
        principal=adm, channel="zalo", chat_id="zalo-adm",
    )
    assert resp_batch.get("plan") is not None, resp_batch
    assert [st["target_id"] for st in resp_batch["plan"]["plan"]["steps"]] == ["sshreq-e2e-b1", "sshreq-e2e-b2"]
    su2 = issue_step_up_token("admin", "v51_approve_plan", f"{resp_batch['plan']['plan_id']}:{resp_batch['plan']['plan_sha256'][:16]}:v1", ttl=120, secret=None)
    ex2 = approve_and_execute_v51_plan(svc.db, plan_id=resp_batch["plan"]["plan_id"], approver_principal=adm, expected_plan_sha256=resp_batch['plan']['plan_sha256'], step_up_token=su2, service_context=svc.v4.service_context, incident_engine=svc.incident_engine)
    assert ex2["status"] == "EXECUTED" and ex2["outcome_kind"] == "VERIFIED_SUCCEEDED"
    for rid in ("sshreq-e2e-b1", "sshreq-e2e-b2"):
        d = mram.get_request_detail(rid, viewer_username="admin", is_admin=True)
        assert d["status"] == "REJECTED" and d["decision_reason"] == verbatim
    assert ("sshreq-e2e-b1", "REJECTED", verbatim) in notified
    assert ("sshreq-e2e-b2", "REJECTED", verbatim) in notified


def test_zalo_service_wires_labops_and_mram_into_v4_service_context(tmp_path):
    from app.services.zalo_assistant.service import ZaloAssistantService

    svc = ZaloAssistantService(data_dir=str(tmp_path))
    assert svc.v4.service_context.get("labops_service") is not None
    assert hasattr(svc.v4.service_context["labops_service"], "resolve_process_action_identity")
    assert svc.v4.service_context.get("mram_service") is not None


def test_short_kill_username_single_process_drafts_plan():
    identity = {
        "target_id": "workstation:boot:3072552:99",
        "host_id": "workstation",
        "pid": 3072552,
        "expected_start_ticks": 99,
        "expected_boot_id": "boot",
        "expected_uid": 1005,
        "owner": "vinhnv",
        "command": "python train.py",
    }

    class Service:
        def list_members(self):
            return [{"username": "vinhnv", "full_name": "Vinh NV"}]

        def list_processes(self, **kw):
            assert kw.get("username") == "vinhnv"
            return [
                {"username": "vinhnv", "pid": 1159644, "host_id": "workstation", "gpu_vram_mb": 0, "command": "sshd: vinhnv@pts/0"},
                {"username": "vinhnv", "pid": 1159662, "host_id": "workstation", "gpu_vram_mb": 0, "command": "bash"},
                {"username": "vinhnv", "pid": 3072552, "host_id": "workstation", "gpu_index": 0, "gpu_vram_mb": 6700, "ref": identity["target_id"], "command": "python train.py"},
            ]

        def resolve_process_action_identity(self, **kw):
            assert kw.get("pid") == 3072552
            return identity

    result, _ = run("Kill vinhnv", process_service=Service())
    assert result.plan_candidates
    assert result.goal_ledger[0]["status"] == "PENDING_APPROVAL"
    assert result.plan_candidates[0]["steps"][0]["operation"] == "stop_process"
    assert result.plan_candidates[0]["steps"][0]["target_id"] == identity["target_id"]


def test_short_kill_username_multiple_processes_asks_disambiguation():
    class Service:
        def list_members(self):
            return [{"username": "vinhnv", "full_name": "Vinh NV"}]

        def list_processes(self, **kw):
            return [
                {"username": "vinhnv", "pid": 1001, "host_id": "workstation", "gpu_index": 0, "gpu_vram_mb": 4300, "command": "python render_a.py"},
                {"username": "vinhnv", "pid": 1002, "host_id": "workstation", "gpu_index": 0, "gpu_vram_mb": 2048, "command": "python render_b.py"},
                {"username": "vinhnv", "pid": 1003, "host_id": "workstation", "gpu_vram_mb": 0, "command": "bash"},
            ]

        def resolve_process_action_identity(self, **kw):
            raise AssertionError("Should not resolve single identity when multiple processes match")

    result, _ = run("Kill vinhnv", process_service=Service())
    assert not result.plan_candidates
    assert result.goal_ledger[0]["blocker"] == "AMBIGUOUS_PROCESS"
    assert "GPU" in result.answer_draft
    assert "1001" in result.answer_draft and "1002" in result.answer_draft
    assert "1003" not in result.answer_draft
    assert "GiB" in result.answer_draft


def test_short_kill_username_no_gpu_process_returns_not_found():
    class Service:
        def list_members(self):
            return [{"username": "vinhnv", "full_name": "Vinh NV"}]

        def list_processes(self, **kw):
            return [
                {"username": "vinhnv", "pid": 2001, "host_id": "workstation", "gpu_vram_mb": 0, "command": "sshd"},
                {"username": "vinhnv", "pid": 2002, "host_id": "workstation", "gpu_vram_mb": 0, "command": "bash"},
            ]

        def resolve_process_action_identity(self, **kw):
            raise AssertionError("Should not resolve identity when no GPU process exists")

    result, _ = run("Kill vinhnv", process_service=Service())
    assert not result.plan_candidates
    assert result.goal_ledger[0]["blocker"] == "PROCESS_NOT_FOUND"
    assert "GPU" in result.answer_draft


def test_capability_question_about_kill_is_not_misclassified():
    from app.services.assistant_v5.runtime.admin_intents import resolve_admin_turn

    registry = Registry([], None)
    adapter = NativeV51Adapter(broker=None, registry=registry, ai_client=None)
    request = TurnRequest(
        "r", "run", "admin", "ADMIN", "zalo", "admin", "s", "proposal_only",
        "kiểm tra xem đã có thể cấp ssh , và kill tiến trình chưa",
        time.monotonic() + 20, "v", scoped_context={},
    )
    binding = SimpleNamespace(run_id="run", draft_candidates=[], tool_evidence=[], user_constraints={})
    got = resolve_admin_turn(adapter, request, SimpleNamespace(is_admin=True), binding, time.monotonic())
    assert got is None


def test_partial_member_name_filters_active_gpu_and_displays_identity():
    identity = {
        "target_id": "workstation:085b8ad8216f:3072552:183383004",
        "host_id": "workstation",
        "pid": 3072552,
        "expected_start_ticks": 183383004,
        "expected_boot_id": "boot",
        "expected_uid": 54516,
        "expected_container_id": "085b8ad8216f",
        "owner": "54516",
        "command": "python -m uvicorn app:app --port 8000",
    }

    class Service:
        def list_members(self):
            return [
                {"username": "vinhnv", "full_name": "Nguyễn Văn Vinh"},
                {"username": "vinh_test", "full_name": "Vinh Test"},
            ]

        def list_processes(self, **kw):
            return [
                {"username": "vinh_test", "pid": 1111, "host_id": "workstation", "gpu_vram_mb": 0, "command": "bash"},
                {
                    "username": "vinhnv",
                    "pid": 3072552,
                    "host_id": "workstation",
                    "gpu_index": 0,
                    "gpu_vram_mb": 6696,
                    "ref": identity["target_id"],
                    "command": "python -m uvicorn app:app --port 8000",
                },
            ]

        def resolve_process_action_identity(self, **kw):
            assert kw.get("pid") == 3072552
            return identity

    result, _ = run("kill tiến trình của vinh", process_service=Service())
    assert result.plan_candidates
    assert result.goal_ledger[0]["status"] == "PENDING_APPROVAL"
    assert "@vinhnv" in result.answer_draft
    assert "Nguyễn Văn Vinh" in result.answer_draft
    assert "6.5 GiB" in result.answer_draft
    assert "XÁC NHẬN" in result.answer_draft


def test_followup_username_after_process_clarify_continues_kill():
    identity = {
        "target_id": "workstation:boot:3072552:99",
        "host_id": "workstation",
        "pid": 3072552,
        "expected_start_ticks": 99,
        "expected_boot_id": "boot",
        "expected_uid": 54516,
        "owner": "54516",
        "command": "python train.py",
    }

    class Service:
        def list_members(self):
            return [{"username": "vinhnv", "full_name": "Nguyễn Văn Vinh"}]

        def list_processes(self, **kw):
            return [
                {"username": "vinhnv", "pid": 3072552, "host_id": "workstation", "gpu_index": 0, "gpu_vram_mb": 6700, "ref": identity["target_id"], "command": "python train.py"},
            ]

        def resolve_process_action_identity(self, **kw):
            return identity

    scoped = {
        "recent_turns": [
            {"role": "user", "text": "kill tiến trình của vinh"},
            {"role": "assistant", "text": "Có 2 thành viên khớp `vinh` đang chạy tiến trình phù hợp (@vinhnv, @vinh_test). Sếp nêu rõ `@username` cụ thể giúp em ạ."},
        ]
    }
    result, _ = run("vinhnv", scoped=scoped, process_service=Service())
    assert result.plan_candidates
    assert result.goal_ledger[0]["status"] == "PENDING_APPROVAL"
    assert result.plan_candidates[0]["steps"][0]["operation"] == "stop_process"


def test_zalo_dm_natural_confirmation_executes_stop_process(tmp_path):
    from unittest.mock import Mock
    from app.db.models import V4ActionProposalRecord
    from app.db.session import DatabaseManager
    from app.services.assistant_v5.plan_and_execution import PlanValidatorV51, try_bound_natural_confirmation
    from app.services.zalo_assistant.identity_rbac import ZaloPrincipal

    db = DatabaseManager(str(tmp_path))
    identity = {
        "target_id": "workstation:085b8ad8216f:3072552:183383004",
        "host_id": "workstation",
        "pid": 3072552,
        "expected_start_ticks": 183383004,
        "expected_boot_id": "boot",
        "expected_uid": 54516,
        "expected_container_id": "085b8ad8216f",
        "owner": "54516",
        "command": "python -m uvicorn app:app --port 8000",
    }

    class FakeLabOpsService:
        def __init__(self):
            self.terminated = False

        def resolve_process_action_identity(self, **kw):
            if self.terminated:
                raise LookupError("PROCESS_NOT_FOUND_OR_AMBIGUOUS")
            return identity

        def execute_approved_process(self, ref="", identity=None, **kw):
            self.terminated = True
            return {"status": "TERMINATED", "pid": 3072552, "signal": "SIGTERM", "verification": "VERIFIED", "verified_exit": True, "still_alive": False}

    mock_svc = FakeLabOpsService()
    mock_svc.process_monitor = Mock()
    adm = ZaloPrincipal("z-adm", "admin", "mem-adm", "ADMIN", "Hiếu Lê", True, True)
    validator = PlanValidatorV51(db_manager=db, service_context={"labops_service": mock_svc})
    plan = validator.create_immutable_plan(
        principal=adm,
        request_id="req-stop-zalo",
        raw_steps=[{
            "operation": "stop_process",
            "target_id": identity["target_id"],
            "parameters": {k: v for k, v in identity.items() if k != "target_id"} | {"terminate_tree": False, "reason": "kill vinhnv"},
        }],
        impact_summary="Dừng PID 3072552",
        chat_id="zalo-dm-1",
    )
    with db.session_scope() as s:
        rec = s.get(V4ActionProposalRecord, plan["plan_id"])
        assert rec is not None
        rec.presentation_revision = 1
        rec.delivery_status = "SENT"

    res = try_bound_natural_confirmation(
        db_manager=db,
        principal=adm,
        channel="zalo",
        bot_id="bot-1",
        chat_id="zalo-dm-1",
        inbound_event_id="evt-confirm-stop-1",
        quote_text="XÁC NHẬN",
        allow_single_pending_in_chat=True,
        service_context={"labops_service": mock_svc},
    )
    assert res["status"] == "EXECUTED", res


def test_zalo_dm_supersedes_old_stop_process_and_plain_dong_y_executes_latest(tmp_path):
    from datetime import datetime, timedelta, timezone
    from unittest.mock import Mock
    from app.db.models import V4ActionProposalRecord
    from app.services.zalo_assistant.identity_rbac import ZaloPrincipal
    from test_zalo_admin_parity_and_disambiguation import _build_parity_service

    svc, _, _ = _build_parity_service(tmp_path)
    identity = {
        "target_id": "workstation:085b8ad8216f:3072552:183383004",
        "host_id": "workstation",
        "pid": 3072552,
        "expected_start_ticks": 183383004,
        "expected_boot_id": "boot",
        "expected_uid": 54516,
        "expected_container_id": "085b8ad8216f",
        "owner": "54516",
        "command": "python -m uvicorn app:app --port 8000",
    }

    class FakeLabOpsService:
        def __init__(self):
            self.terminated = False

        def resolve_process_action_identity(self, **kw):
            if self.terminated:
                raise LookupError("PROCESS_NOT_FOUND_OR_AMBIGUOUS")
            return identity

        def execute_approved_process(self, ref="", identity=None, **kw):
            self.terminated = True
            return {
                "status": "TERMINATED",
                "pid": 3072552,
                "signal": "SIGTERM",
                "verification": "VERIFIED",
                "verified_exit": True,
                "still_alive": False,
            }

    mock_svc = FakeLabOpsService()
    mock_svc.process_monitor = Mock()
    for target_ctx in (
        svc.v4.service_context,
        svc.v4.v51_router.registry.service_context,
        svc.v4.v51_router.registry.secure_tools.service_context,
        svc.v4.v51_router.plan_validator.service_context,
    ):
        target_ctx["labops_service"] = mock_svc

    svc.v4.v51_router.config.enabled = True
    svc.v4.v51_router.config.shadow_mode = False
    svc.v4.v51_router.config.write_actions = True
    svc.v4.v51_router.config.agent_write_enabled = True
    adm = ZaloPrincipal("z-adm", "admin", "mem-adm", "ADMIN", "Hiếu Lê", True, True)

    raw_steps = [{
        "operation": "stop_process",
        "target_id": identity["target_id"],
        "parameters": {k: v for k, v in identity.items() if k != "target_id"} | {"terminate_tree": False, "reason": "kill vinhnv"},
    }]
    p_old = svc.v4.v51_router.plan_validator.create_immutable_plan(
        principal=adm, request_id="req-old", raw_steps=raw_steps, impact_summary="old", chat_id="zalo-dm-x",
    )
    p_new = svc.v4.v51_router.plan_validator.create_immutable_plan(
        principal=adm, request_id="req-new", raw_steps=raw_steps, impact_summary="new", chat_id="zalo-dm-x",
    )
    with svc.db.session_scope() as s:
        rec_old = s.get(V4ActionProposalRecord, p_old["plan_id"])
        rec_new = s.get(V4ActionProposalRecord, p_new["plan_id"])
        assert rec_old is not None and rec_old.state == "CANCELLED"
        assert rec_new is not None and rec_new.state == "PENDING_CONFIRMATION"
        rec_new.presentation_revision = 1
        rec_new.delivery_status = "SENT"

    # Also test plain "đồng ý" routing through handle_message when an expired pending plan exists
    p_exp = svc.v4.v51_router.plan_validator.create_immutable_plan(
        principal=adm, request_id="req-exp", raw_steps=raw_steps, impact_summary="exp", chat_id="zalo-dm-x",
    )
    p_cur = svc.v4.v51_router.plan_validator.create_immutable_plan(
        principal=adm, request_id="req-cur", raw_steps=raw_steps, impact_summary="cur", chat_id="zalo-dm-x",
    )
    with svc.db.session_scope() as s:
        rec_exp = s.get(V4ActionProposalRecord, p_exp["plan_id"])
        rec_cur = s.get(V4ActionProposalRecord, p_cur["plan_id"])
        assert rec_exp is not None and rec_cur is not None
        rec_exp.state = "PENDING_CONFIRMATION"
        rec_exp.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        rec_cur.presentation_revision = 1
        rec_cur.delivery_status = "SENT"

    res = svc.v4.v51_router.handle_message(
        text="đồng ý",
        principal=adm,
        channel="zalo",
        chat_id="zalo-dm-x",
        bot_id="bot-1",
        inbound_event_id="evt-dong-y-1",
    )
    assert res["intent"] == "NATURAL_CONFIRMATION_EXECUTED", res
    assert res["proposal_id"] == p_cur["plan_id"]
    assert res["execution"]["status"] == "EXECUTED"
