"""Boot identity must belong to the collector that observed the process."""

from unittest.mock import Mock

import pytest

from app.adapters import process_monitor_adapter as module


@pytest.mark.parametrize(
    ("process_boot", "report_boot", "expected"),
    [(None, None, None), (None, "node-boot", "node-boot"),
     ("process-boot", "node-boot", "process-boot")],
)
def test_agent_boot_identity_is_never_synthesized_from_backend(
    monkeypatch, process_boot, report_boot, expected
):
    adapter = module.ProcessMonitorAdapter(server_id=module.settings.LOCAL_HOST_ID)
    backend_boot_reader = Mock(return_value="backend-boot")
    monkeypatch.setattr(module, "_read_local_boot_id", backend_boot_reader)
    monkeypatch.setattr(adapter, "_resolve_host_username", lambda *args: "student")
    monkeypatch.setattr(adapter, "_query_go_agent", lambda *args: {
        "boot_id": report_boot,
        "processes": [{"pid": 42, "name": "sleep", "command_line": "sleep 60",
                       "user": "student", "uid": 1001, "boot_id": process_boot}],
    })

    report = adapter._collect_real_processes(filter_type="all")

    assert report["actual_observations"][0]["boot_id"] == expected
    backend_boot_reader.assert_not_called()


def test_local_proc_fallback_reads_local_boot_identity(monkeypatch):
    adapter = module.ProcessMonitorAdapter(server_id=module.settings.LOCAL_HOST_ID)
    backend_boot_reader = Mock(return_value="backend-boot")
    monkeypatch.setattr(module, "_read_local_boot_id", backend_boot_reader)
    monkeypatch.setattr(adapter, "_query_go_agent", lambda *args: None)
    monkeypatch.setattr(adapter, "_get_gpu_compute_pids", lambda: {})
    monkeypatch.setattr(module.psutil, "process_iter", lambda *args: [])

    adapter._collect_real_processes(filter_type="all")

    backend_boot_reader.assert_called_once_with()
