import asyncio
import os
import pwd
import shutil
import signal
import subprocess
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List

import pytest

from app.core.security import issue_step_up_token
from app.db.models import ServerAccessRequestRecord, V4ActionProposalRecord
from app.services.assistant_v5.operations_intel import _is_verified_training_job, aggregate_live_gpu_usage
from app.services.assistant_v5.plan_and_execution import approve_and_execute_v51_plan
from app.services.labops_service import LabOpsDataService
from app.services.mram_service import MramService, labops_service
from app.services.zalo_assistant.identity_rbac import ZaloPrincipal
from app.services.zalo_assistant.service import ZaloAssistantService
from app.services.zalo_assistant.worker import ZaloPollingWorker


class _CapturingBot:
    def __init__(self) -> None:
        self.sent: List[Dict[str, str]] = []
        self._n = 0

    async def send_message(self, *, chat_id: str, text: str, **kwargs: Any) -> SimpleNamespace:
        self._n += 1
        msg_id = f"z-out-{self._n}"
        self.sent.append({"chat_id": str(chat_id), "text": str(text), "message_id": msg_id})
        return SimpleNamespace(message_id=msg_id)


class _RecordingTelemetry:
    def __init__(self, snapshot: Dict[str, Any]) -> None:
        self.snapshot = snapshot
        self.calls: int = 0

    def collect_snapshot(self, **kwargs: Any) -> Dict[str, Any]:
        self.calls += 1
        return dict(self.snapshot)

    def get_usage_history_summary(self, *, window: str = "24h", labops_service: Any = None, **kwargs: Any) -> Dict[str, Any]:
        return {
            "window": window,
            "window_hours": 24.0 if window in {"24h", "rolling_24h"} else 168.0,
            "monitored_hours": 24.0 if window in {"24h", "rolling_24h"} else 168.0,
            "coverage_pct": 100.0,
            "missing_gaps_count": 0,
            "members": [
                {
                    "rank": 1,
                    "username": "vinhnv",
                    "wall_clock_hours": 10.5,
                    "gpu_vram_hold_hours": 10.5,
                    "peak_vram_gib": 5.76,
                    "process_hours": 10.5,
                    "process_count": 1,
                    "top_processes": [{"name": "/workspace/work/VINAI/python"}],
                },
                {
                    "rank": 2,
                    "username": "anhlt",
                    "wall_clock_hours": 4.25,
                    "gpu_vram_hold_hours": 4.25,
                    "peak_vram_gib": 5.07,
                    "process_hours": 8.5,
                    "process_count": 2,
                    "top_processes": [{"name": "python"}, {"name": "bash"}],
                },
            ],
        }


def _build_full_e2e_harness(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    ai_client: Any = None,
    proc_rows: List[Dict[str, Any]] | None = None,
    exec_real: Any = None,
    boot_id: str = "boot-e2e-1",
    member_usernames: List[str] | None = None,
):
    svc = ZaloAssistantService(str(tmp_path))
    mram = MramService(str(tmp_path), db_manager=svc.db)

    core = object.__new__(LabOpsDataService)
    unames = list(member_usernames or ["vinhnv", "anhlt", "khmt1601-truonggiang", "quochuy"])
    core.members = [{"id": f"mem-{u}", "username": u, "full_name": u} for u in unames]
    core.servers = [{"id": "workstation", "name": "workstation", "status": "ONLINE"}]
    core.gpus = [{"uuid": "GPU-workstation-a30-01", "id": "GPU-workstation-a30-01", "server_id": "workstation", "host_id": "workstation", "name": "NVIDIA A30", "memory_total_mb": 24576, "memory_used_mb": 11090}]
    core.list_members = lambda: list(core.members)
    core.list_servers = lambda: list(core.servers)
    core.list_jobs = lambda: []
    core.list_repository_requests = lambda: []
    core.get_gpu_account_allocations = lambda: [
        {"host_id": "workstation", "gpu_uuid": "GPU-workstation-a30-01", "username": "vinhnv", "status": "IN_USE", "vram_used_mb": 5900, "vram_quota_gb": 12},
        {"host_id": "workstation", "gpu_uuid": "GPU-workstation-a30-01", "username": "anhlt", "status": "IN_USE", "vram_used_mb": 5190, "vram_quota_gb": 12},
    ]
    core.get_gpu_allocations_by_device = lambda: [{"gpu_uuid": "GPU-workstation-a30-01", "host_id": "workstation", "allocations": core.get_gpu_account_allocations()}]
    core._audit = lambda *a, **kw: None
    core.nvml_adapter = SimpleNamespace(get_live_gpu_telemetry_sync=lambda: [{"gpu_id": "0", "gpu_uuid": "GPU-workstation-a30-01", "vram_used_mb": 11090, "vram_total_mb": 24576}])
    core.resolve_process_owner = lambda **kw: str(kw.get("fallback_user") or "")

    rows_list = list(proc_rows or [])
    core.list_processes = lambda **kw: [
        r for r in rows_list
        if (not kw.get("username") or str(r.get("username") or r.get("owner") or "") == kw["username"])
        and (not kw.get("server_id") or str(r.get("host_id") or r.get("server_id") or "") == kw["server_id"])
    ]
    core.process_monitor = SimpleNamespace(
        server_id="workstation",
        _query_go_agent=lambda *a, **kw: {"server_id": "workstation", "boot_id": boot_id, "processes": list(rows_list)},
        execute_approved_process=exec_real or (lambda ref, live, force=False, timeout_seconds=10: {"status": "TERMINATED", "verification": "VERIFIED", "pids_signaled": [live["pid"]]}),
    )

    now_iso = datetime.now(timezone.utc).isoformat()
    snap = {
        "collected_at": now_iso,
        "overall_health": "ONLINE",
        "hosts": [
            {
                "host_id": "workstation",
                "hostname": "aiot-ws1",
                "status": "ONLINE",
                "cpu_percent": 18.0,
                "ram_percent": 32.0,
                "disk_usage_percent": 25.0,
                "gpu_processes": rows_list,
            }
        ],
        "gpus": [
            {
                "host_id": "workstation",
                "gpu_uuid": "GPU-workstation-a30-01",
                "name": "NVIDIA A30",
                "memory_used_mb": 11090,
                "memory_total_mb": 24576,
                "utilization_gpu": 45,
                "temperature_c": 52,
                "active_processes": rows_list,
            }
        ],
        "gpu_processes": rows_list,
        "workspaces": [],
        "jobs": [],
        "services": {},
    }
    telem = _RecordingTelemetry(snap)
    svc.telemetry_collector = telem
    svc.labops_service = core
    svc.v4.config = svc.v4.config.model_copy(
        update={
            "enabled": True,
            "event_engine": True,
            "natural_language": True,
            "task_manager": True,
            "write_actions": True,
            "v5_enabled": True,
            "v5_1_enabled": True,
            "v5_strict_read_gate": False,
            "v5_natural_confirmation": True,
            "execution_ownership": "V51_ACTIVE",
            "agent_runtime": "native",
            "zeroclaw_mode": "active_approved",
            "agent_write_enabled": True,
            "agent_admin_only": True,
        }
    )
    svc.bot_engine.authorized_users = ["adm-zalo-1"]
    svc.identity_rbac.admin_bind_identity(
        zalo_user_id="adm-zalo-1",
        username="admin",
        member_id="mem-admin",
        role="ADMIN",
        display_name="Lê Công Hiếu",
    )

    router = svc.v4.v51_router
    for target_ctx in (
        svc.v4.service_context,
        router.service_context,
        router.registry.service_context,
        router.registry.secure_tools.service_context,
        router.plan_validator.service_context,
        svc.v4.approvals.service_context,
    ):
        target_ctx["labops_service"] = core
        target_ctx["mram_service"] = mram
        target_ctx["telemetry_collector"] = telem
        target_ctx["process_monitor"] = core.process_monitor
    router.telemetry = telem
    router.registry.telemetry = telem
    router.registry.secure_tools.telemetry = telem
    router.plan_validator.service_context["telemetry_collector"] = telem
    if ai_client is not None:
        svc.ai_client = ai_client
        router.native_adapter.ai_client = ai_client

    monkeypatch.setattr(labops_service, "_save_persistent_data", lambda: None)
    worker = ZaloPollingWorker(service_instance=svc)
    bot = _CapturingBot()
    adm = ZaloPrincipal("adm-zalo-1", "admin", "mem-admin", "ADMIN", "Lê Công Hiếu", True, True)
    return svc, worker, bot, mram, telem, adm


def test_group_a_ssh_conversation_and_verbatim_reject_through_worker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Group A1: Hôm nay có SSH nào không? -> Cho tôi xem chi tiết -> Bạn này có cấp GPU được không? -> Từ chối đơn này vì ..."""
    class _AdvisoryAiClient:
        paid_fallback = False
        last_call_telemetry: Dict[str, Any] = {}

        def __init__(self) -> None:
            self.calls = 0
            self.seen_tool_names: List[List[str]] = []

        def check_health(self) -> Dict[str, Any]:
            return {"status": "HEALTHY", "model": "model_free"}

        def generate_with_tools(self, messages: List[Dict[str, Any]], *, tools: List[Dict[str, Any]], **kw: Any) -> Dict[str, Any]:
            self.calls += 1
            self.seen_tool_names.append([t["function"]["name"] for t in tools])
            # Assert unrelated job/repo tools are NOT offered during SSH GPU advisory turn
            assert "list_jobs" not in self.seen_tool_names[-1]
            assert "draft_action_candidate" not in self.seen_tool_names[-1]
            if self.calls == 1:
                return {
                    "content": "",
                    "tool_calls": [
                        {"id": "tc-1", "type": "function", "function": {"name": "get_access_status", "arguments": '{"target_id": "sshreq-b6be3651be"}'}},
                        {"id": "tc-2", "type": "function", "function": {"name": "get_gpu_metrics", "arguments": "{}"}},
                    ],
                    "finish_reason": "tool_calls",
                    "model": "model_free",
                    "usage": {},
                }
            return {
                "content": "Đơn `sshreq-b6be3651be` (@khmt1601-truonggiang) có thể cân nhắc GPU dùng chung (workstation còn VRAM trống), tuy nhiên GVHD tự khai chưa xác nhận chính thức.",
                "tool_calls": [],
                "finish_reason": "stop",
                "model": "model_free",
                "usage": {},
            }

    ai = _AdvisoryAiClient()
    svc, worker, bot, mram, telem, adm = _build_full_e2e_harness(tmp_path, monkeypatch, ai_client=ai)
    notified: List[tuple[str, str, str]] = []
    monkeypatch.setattr(mram, "_notify_applicant_decision", lambda **kw: notified.append((kw["request_id"], kw["decision"], kw["reason"])) or {"delivery_status": "CAPTURED"})

    now = datetime.now(timezone.utc)
    with svc.db.session_scope() as s:
        s.add(
            ServerAccessRequestRecord(
                id="sshreq-b6be3651be",
                request_type="INITIAL",
                member_id="mem-khmt1601-truonggiang",
                username="khmt1601-truonggiang",
                member_category="STUDENT",
                project_title="Phát hiện giả mạo giọng nói ECAPA-TDNN",
                ssh_purpose="Huấn luyện mô hình nhận diện giả mạo giọng nói",
                registration_reason="Em đăng ký máy chủ và GPU để nghiên cứu chuyên ngành AIoT Lab",
                gpu_requested=True,
                gpu_justification="Huấn luyện ECAPA-TDNN / AASIST",
                requested_duration_days=60,
                status="PENDING_APPROVAL",
                version=1,
                submitted_at=now - timedelta(hours=12),
                review_expires_at=now + timedelta(hours=12),
                created_at=now - timedelta(hours=12),
                updated_at=now - timedelta(hours=12),
            )
        )

    async def _send(i: int, text: str) -> str:
        t0 = time.monotonic()
        res = await worker.process_incoming_message(
            bot, raw_text=text, chat_id="adm-zalo-1", sender_id="adm-zalo-1", sender_name="Hiếu", message_id=f"msg-a1-{i}"
        )
        assert res.get("success") is True, res
        return bot.sent[-1]["text"], (time.monotonic() - t0)

    # Turn 1: Direct Path SSH Overview (< 0.5s, 0 LLM calls)
    rep1, dt1 = asyncio.run(_send(1, "Hôm nay có SSH nào không?"))
    assert "khmt1601-truonggiang" in rep1 and dt1 < 0.5 and ai.calls == 0

    # Turn 2: Direct Path "Cho tôi xem chi tiết." (< 0.5s, 0 LLM calls, preserves SSH focus!)
    rep2, dt2 = asyncio.run(_send(2, "Cho tôi xem chi tiết."))
    assert "khmt1601-truonggiang" in rep2 and "Huấn luyện mô hình nhận diện giả mạo giọng nói" in rep2
    assert dt2 < 0.5 and ai.calls == 0
    wctx2 = svc.v4.v51_router.working_context_store.load_context(principal_id="admin", channel="zalo", chat_id="adm-zalo-1")
    assert wctx2.last_query_domain == "ssh_requests"
    assert wctx2.focused_entity and wctx2.focused_entity["kind"] == "SSH_REQUEST"
    assert wctx2.focused_entity["entity_id"] == "sshreq-b6be3651be"

    # Turn 3: Advisory GPU question must NOT lose SSH_REQUEST focus or wipe SSH_REQUEST list!
    rep3, _ = asyncio.run(_send(3, "Bạn này có cấp GPU được không?"))
    assert "sshreq-b6be3651be" in rep3 or "SHARED" in rep3 or "GPU" in rep3
    assert ai.calls == 2
    assert len(ai.seen_tool_names[0]) <= 12
    assert not ({"list_jobs", "list_tasks", "list_pending_repositories", "draft_action_candidate"} & set(ai.seen_tool_names[0]))
    wctx3 = svc.v4.v51_router.working_context_store.load_context(principal_id="admin", channel="zalo", chat_id="adm-zalo-1")
    assert wctx3.last_query_domain == "ssh_requests"
    assert wctx3.focused_entity and wctx3.focused_entity["kind"] == "SSH_REQUEST"
    assert wctx3.focused_entity["entity_id"] == "sshreq-b6be3651be"

    # Turn 4: Reject with verbatim reason -> 1 Dashboard confirmation plan -> Execute verbatim
    calls_before_t4 = ai.calls
    verbatim_reason = "sinh viên có thể sử dụng Google Colab."
    rep4, _ = asyncio.run(_send(4, f"Từ chối đơn này vì {verbatim_reason}"))
    assert ai.calls == calls_before_t4  # deterministic admin decision, 0 LLM calls!
    assert verbatim_reason in rep4
    with svc.db.session_scope() as s:
        props = s.query(V4ActionProposalRecord).filter(V4ActionProposalRecord.state == "PENDING_CONFIRMATION").all()
        assert len(props) == 1
        p_id, p_sha = props[0].action_id, props[0].canonical_digest
        assert props[0].target_id == "sshreq-b6be3651be"
        assert props[0].reason == verbatim_reason

    su = issue_step_up_token("admin", "v51_approve_plan", f"{p_id}:{p_sha[:16]}:v1", ttl=120, secret=None)
    ex = approve_and_execute_v51_plan(svc.db, plan_id=p_id, approver_principal=adm, expected_plan_sha256=p_sha, step_up_token=su, service_context=svc.v4.service_context, incident_engine=svc.incident_engine)
    assert ex["status"] == "EXECUTED" and ex["outcome_kind"] == "VERIFIED_SUCCEEDED"
    det = mram.get_request_detail("sshreq-b6be3651be", viewer_username="admin", is_admin=True)
    assert det["status"] == "REJECTED" and det["decision_reason"] == verbatim_reason
    assert notified == [("sshreq-b6be3651be", "REJECTED", verbatim_reason)]


def test_group_a_and_b_gpu_process_ordinal_filter_and_isolated_stop_e2e(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Group A2 & B2: Top GPU user -> member running -> 24h -> stop 2nd process cleanly & safely."""
    uid = os.getuid()
    if uid < 1000:
        pytest.skip("requires unprivileged UID >= 1000")
    uname = pwd.getpwuid(uid).pw_name
    sleep_bin = shutil.which("sleep") or "/bin/sleep"
    p1 = subprocess.Popen([sleep_bin, "60"])
    p2 = subprocess.Popen([sleep_bin, "60"])
    try:
        boot_id = open("/proc/sys/kernel/random/boot_id").read().strip()

        def _ticks(pid: int) -> int:
            s = open(f"/proc/{pid}/stat").read()
            return int(s[s.rfind(")") + 2:].split()[19])

        t1, t2 = _ticks(p1.pid), _ticks(p2.pid)
        rows = [
            {"ref": f"workstation:host:{p1.pid}:{t1}", "pid": p1.pid, "host_id": "workstation", "server_id": "workstation", "start_time_ticks": t1, "uid": uid, "user": uname, "username": uname, "name": "python3", "command_line": f"{sleep_bin} 60", "command": f"{sleep_bin} 60", "memory_used_mb": 4096},
            {"ref": f"workstation:host:{p2.pid}:{t2}", "pid": p2.pid, "host_id": "workstation", "server_id": "workstation", "start_time_ticks": t2, "uid": uid, "user": uname, "username": uname, "name": "ollama", "command_line": f"{sleep_bin} 60", "command": f"{sleep_bin} 60", "memory_used_mb": 2048},
        ]

        def _exec_real(ref: str, live: Dict[str, Any], force: bool = False, timeout_seconds: int = 10) -> Dict[str, Any]:
            os.kill(int(live["pid"]), signal.SIGKILL if force else signal.SIGTERM)
            if int(live["pid"]) == p2.pid:
                p2.wait(timeout=3)
            return {"status": "TERMINATED", "verification": "VERIFIED", "action": "SIGKILL" if force else "SIGTERM", "pids_signaled": [live["pid"]]}

        class _GpuFollowupAI:
            paid_fallback = False
            last_call_telemetry: Dict[str, Any] = {}

            def check_health(self) -> Dict[str, Any]:
                return {"status": "HEALTHY", "model": "model_free"}

            def generate_with_tools(self, messages: List[Dict[str, Any]], *, tools: List[Dict[str, Any]], **kw: Any) -> Dict[str, Any]:
                return {"content": "", "tool_calls": [], "finish_reason": "stop", "model": "model_free", "usage": {}}

        svc, worker, bot, _, _, adm = _build_full_e2e_harness(
            tmp_path,
            monkeypatch,
            ai_client=_GpuFollowupAI(),
            proc_rows=rows,
            exec_real=_exec_real,
            boot_id=boot_id,
            member_usernames=[uname, "anhlt"],
        )
        # Align live allocation member to uname so get_gpu_processes matches
        svc.v4.service_context["labops_service"].get_gpu_account_allocations = lambda: [
            {"host_id": "workstation", "gpu_uuid": "GPU-workstation-a30-01", "username": uname, "status": "IN_USE", "vram_used_mb": 6144, "vram_quota_gb": 12},
            {"host_id": "workstation", "gpu_uuid": "GPU-workstation-a30-01", "username": "anhlt", "status": "IN_USE", "vram_used_mb": 2048, "vram_quota_gb": 12},
        ]

        async def _send(i: int, text: str) -> str:
            await worker.process_incoming_message(bot, raw_text=text, chat_id="adm-zalo-1", sender_id="adm-zalo-1", sender_name="Hiếu", message_id=f"msg-a2-{i}")
            return bot.sent[-1]["text"]

        # 1. "Ai đang chạy GPU nhiều nhất?" (Direct Path)
        rep1 = asyncio.run(_send(1, "Ai đang chạy GPU nhiều nhất?"))
        assert uname in rep1

        # 2. "Bạn đó đang chạy gì?" -> stores GPU_PROCESS items in WorkingContext!
        rep2 = asyncio.run(_send(2, "Bạn đó đang chạy gì?"))
        assert uname in rep2
        wctx2 = svc.v4.v51_router.working_context_store.load_context(principal_id="admin", channel="zalo", chat_id="adm-zalo-1")
        assert any(it.entity_type == "GPU_PROCESS" for it in wctx2.last_presented_items), wctx2.last_presented_items

        # 3. "Dừng tiến trình thứ hai." -> resolves ordinal #2 to p2 (ollama), NEVER p1 or wrong MEMBER!
        rep3 = asyncio.run(_send(3, "Dừng tiến trình thứ hai."))
        assert str(p2.pid) in rep3 and p1.poll() is None and p2.poll() is None
        with svc.db.session_scope() as s:
            props = s.query(V4ActionProposalRecord).filter(V4ActionProposalRecord.state == "PENDING_CONFIRMATION").all()
            assert len(props) == 1
            p_id, p_sha = props[0].action_id, props[0].canonical_digest
            assert props[0].target_id == f"workstation:host:{p2.pid}:{t2}"

        su = issue_step_up_token("admin", "v51_approve_plan", f"{p_id}:{p_sha[:16]}:v1", ttl=120, secret=None)
        ex = approve_and_execute_v51_plan(svc.db, plan_id=p_id, approver_principal=adm, expected_plan_sha256=p_sha, step_up_token=su, service_context=svc.v4.service_context)
        assert ex["status"] == "EXECUTED" and ex["outcome_kind"] == "VERIFIED_SUCCEEDED"
        assert p2.poll() is not None and p1.poll() is None

        # 4. Seed 24h telemetry history so Turn 4 renders real 24h member ranking, then Turn 5 must clarify ("ORDINAL_TYPE_MISMATCH")
        from app.db.models import TelemetryHistorySampleRecord
        now_h = datetime.now(timezone.utc)
        sample_gpus = [
            {
                "gpu_uuid": "GPU-workstation-a30-01",
                "memory_used_mb": 6144,
                "memory_total_mb": 24576,
                "active_processes": [
                    {"pid": p1.pid, "host_id": "workstation", "gpu_uuid": "GPU-workstation-a30-01", "username": uname, "name": "python3", "memory_used_mb": 4096},
                    {"pid": 99001, "host_id": "workstation", "gpu_uuid": "GPU-workstation-a30-01", "username": "anhlt", "name": "bash", "memory_used_mb": 2048},
                ],
            }
        ]
        with svc.db.session_scope() as s:
            for idx_s, mins in enumerate((120, 60), 1):
                s.add(
                    TelemetryHistorySampleRecord(
                        id=f"ts-e2e-{idx_s}",
                        host_id="workstation",
                        collected_at=now_h - timedelta(minutes=mins),
                        freshness_status="ONLINE",
                        source="telemetry",
                        cpu_percent=20.0,
                        ram_used_gb=16.0,
                        ram_total_gb=64.0,
                        disk_used_tb=1.0,
                        disk_total_tb=4.0,
                        gpus_json=sample_gpus,
                        services_json={},
                        workspaces_json=[],
                    )
                )

        rep4 = asyncio.run(_send(4, "Trong 24 giờ qua thì sao?"))
        assert uname in rep4 and "anhlt" in rep4
        wctx4 = svc.v4.v51_router.working_context_store.load_context(principal_id="admin", channel="zalo", chat_id="adm-zalo-1")
        assert [it.entity_type for it in wctx4.last_presented_items] == ["MEMBER", "MEMBER"]

        rep5 = asyncio.run(_send(5, "Dừng tiến trình thứ hai."))
        assert "chưa có tiến trình" in rep5.lower() or "số thứ tự" in rep5.lower()
        with svc.db.session_scope() as s:
            assert s.query(V4ActionProposalRecord).filter(V4ActionProposalRecord.state == "PENDING_CONFIRMATION").count() == 0
    finally:
        for p in (p1, p2):
            if p.poll() is None:
                p.kill()
                p.wait(timeout=3)


def test_group_b_and_c_paraphrases_negation_data_integrity_and_provider_failover(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Group B & C: Paraphrases, read-only negation ('Đừng chạy lệnh' vs 'Dừng chạy'), 9Router timeout/503, and data integrity."""
    class _Dead9Router:
        paid_fallback = False
        last_call_telemetry: Dict[str, Any] = {}

        def check_health(self) -> Dict[str, Any]:
            return {"status": "UNAVAILABLE"}

        def generate_with_tools(self, *a: Any, **kw: Any) -> Dict[str, Any]:
            raise RuntimeError("HTTP 503 [429] / Timeout")

    uid = os.getuid() if os.getuid() >= 1000 else 1005
    uname = pwd.getpwuid(os.getuid()).pw_name if os.getuid() >= 1000 else "vinhnv"
    rows = [
        {"ref": "workstation:host:55511:9001", "pid": 55511, "host_id": "workstation", "server_id": "workstation", "start_time_ticks": 9001, "uid": uid, "user": uname, "username": uname, "name": "python3", "command_line": "python3 infer_eval.py", "memory_used_mb": 2048}
    ]
    svc, worker, bot, mram, telem, _ = _build_full_e2e_harness(
        tmp_path, monkeypatch, ai_client=_Dead9Router(), proc_rows=rows, member_usernames=[uname, "khmt1601-truonggiang"]
    )
    now = datetime.now(timezone.utc)
    with svc.db.session_scope() as s:
        s.add(
            ServerAccessRequestRecord(
                id="sshreq-b1",
                request_type="INITIAL",
                member_id="mem-khmt1601-truonggiang",
                username="khmt1601-truonggiang",
                member_category="STUDENT",
                project_title="Vision Lab",
                ssh_purpose="Huấn luyện thị giác máy tính Vision Lab",
                status="PENDING_APPROVAL",
                version=1,
                submitted_at=now,
                review_expires_at=now + timedelta(hours=10),
                created_at=now,
                updated_at=now,
            )
        )

    async def _send(i: int, text: str) -> str:
        await worker.process_incoming_message(bot, raw_text=text, chat_id="adm-zalo-1", sender_id="adm-zalo-1", sender_name="Hiếu", message_id=f"msg-c-{i}")
        return bot.sent[-1]["text"]

    # 1. Paraphrased SSH overview -> Mở chi tiết -> Chấp nhận nhưng không cấp GPU
    rep1 = asyncio.run(_send(1, "Có hồ sơ SSH nào đang chờ không?"))
    assert "khmt1601-truonggiang" in rep1 and telem.calls <= 2
    rep2 = asyncio.run(_send(2, "Mở chi tiết"))
    assert "Vision Lab" in rep2
    rep3 = asyncio.run(_send(3, "Chấp nhận đơn này nhưng không cấp GPU, 4 core RAM 16GB vì Đạt yêu cầu"))
    assert "NONE" in rep3 or "DASHBOARD" in rep3.upper() or "xác nhận" in rep3.lower()
    with svc.db.session_scope() as s:
        p = s.query(V4ActionProposalRecord).filter(V4ActionProposalRecord.target_id == "sshreq-b1").first()
        assert p is not None and p.reason == "Đạt yêu cầu"
        step_p = (p.canonical_args_json or {}).get("steps", [{}])[0].get("parameters", {})
        assert step_p.get("gpu_mode") == "NONE" and step_p.get("cpu_cores") == 4 and step_p.get("ram_gb") == 16

    # 2. Negation vs Stop running ("Đừng chạy..." = read_only, "Dừng..." = stop plan even when 9Router is dead)
    rep_ro = asyncio.run(_send(4, f"Đừng chạy lệnh dừng PID 55511 của {uname}, chỉ kiểm tra thôi"))
    assert "chưa lập phương án" in rep_ro.lower() or "chỉ kiểm tra" in rep_ro.lower() or "không" in rep_ro.lower()
    rep_stop = asyncio.run(_send(5, f"Dừng tiến trình python của {uname}"))
    assert "55511" in rep_stop
    with svc.db.session_scope() as s:
        assert s.query(V4ActionProposalRecord).filter(V4ActionProposalRecord.target_id == "workstation:host:55511:9001").count() == 1

    # 3. Data Integrity checks: inference binary + multi-GPU same PID + cross-host isolation
    assert _is_verified_training_job({"status": "RUNNING", "name": "ollama", "command": "ollama run llama3-train"}) is False
    assert _is_verified_training_job({"status": "RUNNING", "name": "llama-server", "command": "llama-server -m model.gguf"}) is False
    agg = aggregate_live_gpu_usage(
        gpus=[
            {"host_id": "workstation", "gpu_uuid": "GPU-0", "memory_used_mb": 4096, "memory_total_mb": 24576},
            {"host_id": "workstation", "gpu_uuid": "GPU-1", "memory_used_mb": 4096, "memory_total_mb": 24576},
        ],
        raw_processes=[
            {"pid": 777, "host_id": "workstation", "gpu_uuid": "GPU-0", "username": uname, "name": "python3", "memory_used_mb": 4096},
            {"pid": 777, "host_id": "workstation", "gpu_uuid": "GPU-1", "username": uname, "name": "python3", "memory_used_mb": 4096},
        ],
    )
    assert agg["members"][0]["actual_vram_mb"] == 8192.0
