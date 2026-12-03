from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from app.services.labops_service import LabOpsDataService


def service(processes=None):
    svc = object.__new__(LabOpsDataService)
    svc.members = [{"username": "student"}]
    svc.resolve_process_owner = Mock(return_value="student")
    svc._audit = Mock()
    proc = dict(ref="track:host:42:123", pid=42, start_time_ticks=123,
                uid=1001, user="student", command_line="sleep 60", name="sleep")
    svc.process_monitor = SimpleNamespace(server_id="track", _query_go_agent=Mock(return_value={
        "server_id": "track", "boot_id": "boot-a", "processes": processes if processes is not None else [proc]}),
        execute_approved_process=Mock(return_value={"verification": "VERIFIED", "status": "TERMINATED"}))
    svc.nvml_adapter = SimpleNamespace(get_live_gpu_telemetry_sync=Mock(return_value=[]))
    return svc


def test_identity_is_frozen_and_only_one_pid_dispatched():
    svc = service()
    identity = svc.resolve_process_action_identity(pid=42)
    assert identity["target_id"] == "track:host:42:123"
    result = svc.execute_approved_process(identity["target_id"], identity, actor="admin", is_admin=True)
    assert result["verification"] == "VERIFIED"
    svc.process_monitor.execute_approved_process.assert_called_once()


@pytest.mark.parametrize("change", [{"expected_boot_id": "changed"}, {"command": "other"}, {"expected_uid": 1002}])
def test_changed_identity_never_dispatches(change):
    svc = service()
    identity = svc.resolve_process_action_identity(pid=42)
    identity.update(change)
    with pytest.raises(ValueError, match="IDENTITY_CHANGED"):
        svc.execute_approved_process(identity["target_id"], identity, actor="admin", is_admin=True)
    svc.process_monitor.execute_approved_process.assert_not_called()


@pytest.mark.parametrize("cmd", ["sshd -D", "python zalo_worker.py", "9router", "postgres", "systemd --user"])
def test_protected_process_never_generates_plan(cmd):
    svc = service()
    svc.process_monitor._query_go_agent.return_value["processes"][0]["command_line"] = cmd
    with pytest.raises(PermissionError):
        svc.resolve_process_action_identity(pid=42)


@pytest.mark.parametrize("flag", ["is_protected", "protected", "production_training"])
def test_real_protection_flags_and_system_uid_deny_stop(flag):
    svc = service()
    svc.process_monitor._query_go_agent.return_value["processes"][0][flag] = True
    with pytest.raises(PermissionError):
        svc.resolve_process_action_identity(pid=42)

    svc_sys = service()
    svc_sys.process_monitor._query_go_agent.return_value["processes"][0].update(
        {"uid": 115, "user": "ollama", "command_line": "ollama serve"}
    )
    svc_sys.members = [{"username": "ollama"}]
    svc_sys.resolve_process_owner = Mock(return_value="ollama")
    with pytest.raises(PermissionError):
        svc_sys.resolve_process_action_identity(pid=42)


def test_non_admin_and_missing_process_are_denied():
    svc = service()
    with pytest.raises(PermissionError):
        svc.execute_approved_process("track:host:42:123", {}, actor="student", is_admin=False)
    svc.process_monitor.execute_approved_process.assert_not_called()
    svc = service([])
    with pytest.raises(LookupError):
        svc.resolve_process_action_identity(pid=42)


@pytest.mark.parametrize("cmd", ["wg-quick up wg0", "cloudflared tunnel run", "sqlite3 lab.db", "uvicorn app.main:app", "dockerd"])
def test_infra_and_db_services_are_protected(cmd):
    svc = service()
    svc.process_monitor._query_go_agent.return_value["processes"][0]["command_line"] = cmd
    with pytest.raises(PermissionError):
        svc.resolve_process_action_identity(pid=42)


@pytest.mark.parametrize("cmd", ["python train.py --epochs 5", "ollama serve", "ollama run qwen2.5:7b", "bash worker.sh", "node server.js", "/workspace/work/VINAI/BuildPhase/P-065/mvp/venv/bin/python -m uvicorn app:app --host 127.0.0.1 --port 8000"])
def test_member_workloads_allowed_across_software_names(cmd):
    svc_ok = service()
    svc_ok.members = [{"username": "vinhnv"}]
    svc_ok.resolve_process_owner = Mock(return_value="vinhnv")
    svc_ok.process_monitor._query_go_agent.return_value["processes"][0].update(
        {"uid": 1005, "user": "vinhnv", "name": cmd.split()[0], "command_line": cmd}
    )
    ident = svc_ok.resolve_process_action_identity(pid=42)
    assert ident["owner"] == "vinhnv"
    assert ident["command"] == cmd


def test_multihost_collision_and_host_mismatch():
    svc_mh = service()
    svc_mh.process_monitor._query_go_agent.return_value["processes"] = [
        {"ref": "track:host:42:100", "pid": 42, "start_time_ticks": 100, "uid": 1001, "user": "student", "command_line": "sleep 60"},
        {"ref": "track:host:42:200", "pid": 42, "start_time_ticks": 200, "uid": 1001, "user": "student", "command_line": "sleep 60"},
    ]
    with pytest.raises(LookupError):
        svc_mh.resolve_process_action_identity(pid=42)
    with pytest.raises(ValueError, match="HOST_MISMATCH"):
        svc_mh.resolve_process_action_identity(host_id="workstation", pid=42)


def test_isolated_harmless_subprocess_stop_and_safety_gates(tmp_path):
    import os
    import pwd
    import shutil
    import signal
    import subprocess
    from datetime import datetime, timedelta, timezone
    from app.core.security import issue_step_up_token
    from app.db.models import V4ActionProposalRecord
    from app.db.session import DatabaseManager
    from app.services.assistant_v5.plan_and_execution import PlanValidatorV51, approve_and_execute_v51_plan
    from app.services.zalo_assistant.identity_rbac import ZaloPrincipal

    if os.getuid() < 1000 or not shutil.which("sleep"):
        pytest.skip("Requires non-root UID and /bin/sleep")

    proc_target = subprocess.Popen([shutil.which("sleep") or "/bin/sleep", "60"])
    proc_sibling = subprocess.Popen([shutil.which("sleep") or "/bin/sleep", "60"])
    try:
        with open("/proc/sys/kernel/random/boot_id", "r", encoding="utf-8") as bf:
            boot_id = bf.read().strip()

        def _read_proc(p: int):
            with open(f"/proc/{p}/stat", "r", encoding="utf-8") as sf:
                raw = sf.read()
            rp = raw.rfind(")")
            ticks = int(raw[rp + 2:].split()[19])
            with open(f"/proc/{p}/cmdline", "rb") as cf:
                cmd = cf.read().replace(b"\x00", b" ").decode("utf-8").strip()
            return ticks, cmd

        t_ticks, t_cmd = _read_proc(proc_target.pid)
        s_ticks, s_cmd = _read_proc(proc_sibling.pid)
        uname = pwd.getpwuid(os.getuid()).pw_name
        uid_val = os.getuid()

        def _query_go(path: str):
            procs = []
            for p, ticks, cmd in ((proc_target, t_ticks, t_cmd), (proc_sibling, s_ticks, s_cmd)):
                if p.poll() is None and os.path.exists(f"/proc/{p.pid}/stat"):
                    procs.append(
                        {
                            "ref": f"workstation:host:{p.pid}:{ticks}",
                            "pid": p.pid,
                            "start_time_ticks": ticks,
                            "uid": uid_val,
                            "user": uname,
                            "command_line": cmd,
                            "name": "sleep",
                        }
                    )
            return {"server_id": "workstation", "boot_id": boot_id, "processes": procs}

        exec_calls = []

        def _exec_real(ref: str, identity: dict, *, force: bool = False, timeout_seconds: int = 10):
            exec_calls.append(ref)
            os.kill(int(identity["pid"]), signal.SIGKILL if force else signal.SIGTERM)
            proc_target.wait(timeout=3)
            return {"verification": "VERIFIED", "status": "KILLED" if force else "TERMINATED", "pid": identity["pid"], "verified_exit": True}

        core = object.__new__(LabOpsDataService)
        core.members = [{"username": uname}]
        core.resolve_process_owner = Mock(return_value=uname)
        core._audit = Mock()
        core.nvml_adapter = SimpleNamespace(get_live_gpu_telemetry_sync=Mock(return_value=[{"gpu_id": "0", "vram_used_mb": 100}]))
        core.process_monitor = SimpleNamespace(server_id="workstation", _query_go_agent=_query_go, execute_approved_process=_exec_real)

        db = DatabaseManager(str(tmp_path))
        adm = ZaloPrincipal("z-adm", "admin", "mem-adm", "ADMIN", "Admin", True, True)
        validator = PlanValidatorV51(db, service_context={"labops_service": core})

        # 1. Tree / forced-without-flag plans are strictly blocked before persistence
        blk_tree = validator.create_immutable_plan(
            principal=adm, request_id="r-tree",
            raw_steps=[{"operation": "stop_process", "target_id": f"workstation:host:{proc_target.pid}:{t_ticks}", "parameters": {"pid": proc_target.pid, "terminate_tree": True}}],
            impact_summary="Stop tree",
        )
        assert blk_tree["status"] == "BLOCKED" and blk_tree["error_code"] == "PROCESS_TREE_DENIED"

        # 2. Valid single-PID plan pins identity and leaves subprocess untouched before confirmation
        p_ok = validator.create_immutable_plan(
            principal=adm, request_id="r-ok",
            raw_steps=[{"operation": "stop_process", "target_id": f"workstation:host:{proc_target.pid}:{t_ticks}", "parameters": {"pid": proc_target.pid, "host_id": "workstation", "terminate_tree": False}}],
            impact_summary="Dừng PID vô hại",
        )
        assert p_ok["status"] == "PENDING_CONFIRMATION", p_ok
        assert proc_target.poll() is None and proc_sibling.poll() is None

        # 3. PID reuse detection aborts if live ticks differ from pinned ticks
        old_ticks = t_ticks
        t_ticks = old_ticks + 999
        su = issue_step_up_token("admin", "v51_approve_plan", f"{p_ok['plan_id']}:{p_ok['plan_sha256'][:16]}:v1", ttl=120, secret=None)
        res_reused = approve_and_execute_v51_plan(db, plan_id=p_ok["plan_id"], approver_principal=adm, expected_plan_sha256=p_ok["plan_sha256"], step_up_token=su, service_context={"labops_service": core})
        assert res_reused["status"] in {"FAILED", "UNKNOWN"} and not res_reused["outcome_verified"]
        assert exec_calls == [] and proc_target.poll() is None

        # 4. Fresh plan executes ONLY proc_target, sibling survives, replay is blocked
        t_ticks = old_ticks
        p_ok2 = validator.create_immutable_plan(
            principal=adm, request_id="r-ok2",
            raw_steps=[{"operation": "stop_process", "target_id": f"workstation:host:{proc_target.pid}:{t_ticks}", "parameters": {"pid": proc_target.pid, "host_id": "workstation", "terminate_tree": False}}],
            impact_summary="Dừng PID vô hại lần 2",
        )
        su2 = issue_step_up_token("admin", "v51_approve_plan", f"{p_ok2['plan_id']}:{p_ok2['plan_sha256'][:16]}:v1", ttl=120, secret=None)
        res_exec = approve_and_execute_v51_plan(db, plan_id=p_ok2["plan_id"], approver_principal=adm, expected_plan_sha256=p_ok2["plan_sha256"], step_up_token=su2, service_context={"labops_service": core})
        assert res_exec["status"] == "EXECUTED" and res_exec["outcome_kind"] == "VERIFIED_SUCCEEDED"
        assert proc_target.poll() is not None
        assert proc_sibling.poll() is None

        replay = approve_and_execute_v51_plan(db, plan_id=p_ok2["plan_id"], approver_principal=adm, expected_plan_sha256=p_ok2["plan_sha256"], step_up_token=su2, service_context={"labops_service": core})
        assert replay["already_processed"] is True

        # 5. Expired plan cannot execute
        p_exp = validator.create_immutable_plan(
            principal=adm, request_id="r-exp",
            raw_steps=[{"operation": "stop_process", "target_id": f"workstation:host:{proc_sibling.pid}:{s_ticks}", "parameters": {"pid": proc_sibling.pid, "host_id": "workstation", "terminate_tree": False}}],
            impact_summary="Expired",
        )
        with db.session_scope() as s:
            row = s.get(V4ActionProposalRecord, p_exp["plan_id"])
            row.expires_at = datetime.now(timezone.utc) - timedelta(seconds=5)
        su_exp = issue_step_up_token("admin", "v51_approve_plan", f"{p_exp['plan_id']}:{p_exp['plan_sha256'][:16]}:v1", ttl=120, secret=None)
        res_exp = approve_and_execute_v51_plan(db, plan_id=p_exp["plan_id"], approver_principal=adm, expected_plan_sha256=p_exp["plan_sha256"], step_up_token=su_exp, service_context={"labops_service": core})
        assert res_exp["status"] == "EXPIRED" and proc_sibling.poll() is None
    finally:
        for p in (proc_target, proc_sibling):
            if p.poll() is None:
                p.kill()
                p.wait(timeout=3)


def test_multi_process_isolated_batch_stop_executes_only_listed_targets(tmp_path):
    import os
    import pwd
    import shutil
    import signal
    import subprocess
    from app.core.security import issue_step_up_token
    from app.services.assistant_v5.plan_and_execution import approve_and_execute_v51_plan
    from app.services.zalo_assistant.identity_rbac import ZaloPrincipal
    from test_zalo_admin_parity_and_disambiguation import _build_parity_service

    uid = os.getuid()
    if uid < 1000:
        pytest.skip("requires unprivileged member UID")
    username = pwd.getpwuid(uid).pw_name
    sleep_bin = shutil.which("sleep") or "/bin/sleep"
    p_gpu1 = subprocess.Popen([sleep_bin, "60"])
    p_gpu2 = subprocess.Popen([sleep_bin, "60"])
    p_keep = subprocess.Popen([sleep_bin, "60"])
    try:
        boot = open("/proc/sys/kernel/random/boot_id").read().strip()

        def _ticks(pid: int) -> int:
            s = open(f"/proc/{pid}/stat").read()
            return int(s[s.rfind(")") + 2:].split()[19])

        t1, t2, tk = _ticks(p_gpu1.pid), _ticks(p_gpu2.pid), _ticks(p_keep.pid)
        proc_rows = [
            {"ref": f"workstation:host:{p_gpu1.pid}:{t1}", "pid": p_gpu1.pid, "host_id": "workstation", "server_id": "workstation", "start_time_ticks": t1, "uid": uid, "user": username, "username": username, "name": "python3", "command_line": f"{sleep_bin} 60", "gpu_index": 0, "gpu_vram_mb": 4096},
            {"ref": f"workstation:host:{p_gpu2.pid}:{t2}", "pid": p_gpu2.pid, "host_id": "workstation", "server_id": "workstation", "start_time_ticks": t2, "uid": uid, "user": username, "username": username, "name": "ollama", "command_line": f"{sleep_bin} 60", "gpu_index": 1, "gpu_vram_mb": 2048},
            {"ref": f"workstation:host:{p_keep.pid}:{tk}", "pid": p_keep.pid, "host_id": "workstation", "server_id": "workstation", "start_time_ticks": tk, "uid": uid, "user": username, "username": username, "name": "bash", "command_line": f"{sleep_bin} 60", "gpu_index": None, "gpu_vram_mb": 0},
        ]

        core = object.__new__(LabOpsDataService)
        core.members = [{"id": "m-1", "username": username, "full_name": username}]
        core.list_members = lambda: list(core.members)
        core.telemetry_collector = SimpleNamespace(collect_snapshot=lambda: {"gpus": [{"gpu_id": "0", "vram_used_mb": 6144}], "jobs": []})
        core.nvml_adapter = SimpleNamespace(get_live_gpu_telemetry_sync=lambda: [{"gpu_id": "0", "vram_used_mb": 128}])
        core._audit = lambda *a, **kw: None
        core.resolve_process_owner = lambda **kw: username
        core.list_processes = lambda **kw: list(proc_rows)

        def _exec_real(ref, live, force=False, timeout_seconds=10):
            os.kill(int(live["pid"]), signal.SIGKILL if force else signal.SIGTERM)
            for p in (p_gpu1, p_gpu2):
                if p.pid == int(live["pid"]):
                    p.wait(timeout=3)
            return {"status": "TERMINATED", "verification": "VERIFIED", "action": "SIGKILL" if force else "SIGTERM", "pids_signaled": [live["pid"]]}

        core.process_monitor = SimpleNamespace(
            server_id="workstation",
            _query_go_agent=lambda *a, **kw: {"server_id": "workstation", "boot_id": boot, "processes": list(proc_rows)},
            execute_approved_process=_exec_real,
        )

        svc, _, _ = _build_parity_service(tmp_path)
        for target_ctx in (
            svc.v4.service_context,
            svc.v4.v51_router.registry.service_context,
            svc.v4.v51_router.registry.secure_tools.service_context,
            svc.v4.v51_router.plan_validator.service_context,
            svc.v4.approvals.service_context,
        ):
            target_ctx["labops_service"] = core
            target_ctx["telemetry_collector"] = core.telemetry_collector
            target_ctx["process_monitor"] = core.process_monitor
        svc.v4.v51_router.config.enabled = True
        svc.v4.v51_router.config.shadow_mode = False
        svc.v4.v51_router.config.write_actions = True
        adm = ZaloPrincipal("z-adm", "admin", "mem-adm", "ADMIN", "Admin", True, True)

        out = svc.v4.v51_router.handle_message(text=f"Dừng các tiến trình GPU của {username}", principal=adm, channel="zalo", chat_id="adm-c")
        assert out.get("plan") is not None, out
        steps = out["plan"]["plan"]["steps"]
        assert {s["parameters"]["pid"] for s in steps} == {p_gpu1.pid, p_gpu2.pid}
        assert str(p_gpu1.pid) in out["reply"] and str(p_gpu2.pid) in out["reply"]
        assert p_gpu1.poll() is None and p_gpu2.poll() is None and p_keep.poll() is None

        su = issue_step_up_token("admin", "v51_approve_plan", f"{out['plan']['plan_id']}:{out['plan']['plan_sha256'][:16]}:v1", ttl=120, secret=None)
        res = approve_and_execute_v51_plan(svc.db, plan_id=out["plan"]["plan_id"], approver_principal=adm, expected_plan_sha256=out["plan"]["plan_sha256"], step_up_token=su, service_context=svc.v4.service_context)
        assert res["status"] == "EXECUTED" and res["outcome_kind"] == "VERIFIED_SUCCEEDED"
        assert p_gpu1.poll() is not None and p_gpu2.poll() is not None
        assert p_keep.poll() is None
    finally:
        for p in (p_gpu1, p_gpu2, p_keep):
            if p.poll() is None:
                p.kill()
                p.wait(timeout=3)
