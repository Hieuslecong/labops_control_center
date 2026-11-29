"""
V5.1 Contracts, JSON Schema Validation, Config Policy, and UX Persona Tests (`SEED-001..007`).
"""
from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict

import pytest

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
REPO_DIR = os.path.abspath(os.path.join(BACKEND_DIR, ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from app.db.models import IncidentRecord  # noqa: E402
from app.services.assistant_v4.config import AssistantV4Config, load_assistant_v4_config  # noqa: E402
from app.services.assistant_v4.facade import AssistantV4Facade  # noqa: E402
from app.services.assistant_v5.contracts import (  # noqa: E402
    ActionPlanStepV51,
    CanonicalActionPlanV51,
    TaskGoalV51,
    TaskResultV51,
    ToolEvidenceV51,
    compute_plan_sha256,
)
from app.services.zalo_assistant.identity_rbac import ZaloPrincipal  # noqa: E402
from app.services.zalo_assistant.service import ZaloAssistantService  # noqa: E402


def _assert_matches_schema(doc: Any, schema: Dict[str, Any], root: Optional[Dict[str, Any]] = None) -> None:
    root = root or schema
    if "$ref" in schema:
        ref = schema["$ref"]
        assert ref.startswith("#/$defs/")
        target = root["$defs"][ref.split("/")[-1]]
        _assert_matches_schema(doc, target, root)
        return
    if "anyOf" in schema:
        errs = []
        for opt in schema["anyOf"]:
            try:
                _assert_matches_schema(doc, opt, root)
                return
            except AssertionError as exc:
                errs.append(str(exc))
        raise AssertionError(f"Value {doc!r} matched none of anyOf: {errs}")
    if "const" in schema:
        assert doc == schema["const"], f"Expected const {schema['const']}, got {doc!r}"
    if "enum" in schema:
        assert doc in schema["enum"], f"{doc!r} not in enum {schema['enum']}"
    expected_type = schema.get("type")
    if isinstance(expected_type, list):
        pass
    elif expected_type == "object":
        assert isinstance(doc, dict), f"Expected object, got {type(doc)}"
        for req in schema.get("required") or []:
            assert req in doc, f"Missing required key '{req}'"
        props = schema.get("properties") or {}
        if schema.get("additionalProperties") is False:
            for k in doc:
                assert k in props, f"Unexpected additionalProperty '{k}'"
        for k, v in doc.items():
            if k in props:
                _assert_matches_schema(v, props[k], root)
            elif isinstance(schema.get("additionalProperties"), dict):
                _assert_matches_schema(v, schema["additionalProperties"], root)
    elif expected_type == "array":
        assert isinstance(doc, list), f"Expected list, got {type(doc)}"
        if "minItems" in schema:
            assert len(doc) >= int(schema["minItems"])
        if "maxItems" in schema:
            assert len(doc) <= int(schema["maxItems"])
        if "items" in schema:
            for item in doc:
                _assert_matches_schema(item, schema["items"], root)
    elif expected_type == "string":
        assert isinstance(doc, str)
        if "minLength" in schema:
            assert len(doc) >= int(schema["minLength"])
    elif expected_type == "boolean":
        assert isinstance(doc, bool)


def _make_v51_facade(
    tmp_path: Path,
    *,
    shadow_mode: bool = False,
    zeroclaw_mode: str = "active_approved",
    repo_fetcher: Any = None,
    gpus: Any = None,
) -> tuple[AssistantV4Facade, ZaloPrincipal, ZaloPrincipal]:
    svc = ZaloAssistantService(str(tmp_path))
    now_iso = datetime.now(timezone.utc).isoformat()
    gpu_list = gpus if gpus is not None else [
        {
            "gpu_key": "workstation:0",
            "host_id": "workstation",
            "gpu_uuid": "GPU-WS-0",
            "host_online": True,
            "utilization_gpu": 42.0,
            "vram_used_mb": 8192.0,
            "vram_total_mb": 24576.0,
            "vram_percent": 33.3,
            "temp_celsius": 61.0,
            "power_watts": 135.0,
        }
    ]
    svc.telemetry_collector.collect_snapshot = lambda force_refresh=False: {
        "collected_at": now_iso,
        "hosts": [
            {"host_id": "workstation", "hostname": "workstation", "status": "ONLINE", "cpu_percent": 22.0, "ram_percent": 41.0, "disk_usage_percent": 55.0},
            {"host_id": "track", "hostname": "track", "status": "ONLINE", "cpu_percent": 15.0, "ram_percent": 30.0, "disk_usage_percent": 48.0},
        ],
        "gpus": gpu_list,
        "jobs": [],
        "workspaces": [],
        "services": {"docker": {"status": "UP"}, "wireguard": {"status": "UP"}},
    }
    cfg = AssistantV4Config(
        enabled=True,
        event_engine=True,
        notification_v2=True,
        natural_language=True,
        task_manager=True,
        write_actions=True,
        shadow_mode=False,
        v5_enabled=True,
        v5_1_enabled=True,
        v5_shadow_mode=shadow_mode,
        v5_strict_read_gate=False,
        execution_ownership="V5_SHADOW" if shadow_mode else "V5_ACTIVE",
        agent_runtime="native",
        zeroclaw_enabled=False,
        zeroclaw_mode=zeroclaw_mode,  # type: ignore[arg-type]
        agent_write_enabled=not shadow_mode,
        agent_admin_only=True,
    )
    ctx: Dict[str, Any] = {"identity_rbac": svc.identity_rbac}
    if repo_fetcher is not None:
        ctx["repo_fetcher"] = repo_fetcher

    facade = AssistantV4Facade(
        data_dir=svc.data_dir,
        db_manager=svc.db,
        ai_client=None,
        identity_rbac=svc.identity_rbac,
        telemetry_collector=svc.telemetry_collector,
        incident_engine=svc.incident_engine,
        authorized_users=["z-adm", "z-stu"],
        config=cfg,
        service_context=ctx,
    )
    adm = ZaloPrincipal("z-adm", "admin", "mem-adm", "ADMIN", "Admin Lab", True, True)
    stu = ZaloPrincipal("z-stu", "student01", "mem-stu", "STUDENT", "Sinh Viên 01", True, True)
    return facade, adm, stu


def test_contracts_json_schema_and_rfc8785_hashing() -> None:
    contracts_dir = Path(REPO_DIR) / "docs" / "zeroclaw-v5.1" / "contracts"
    ap_schema = json.loads((contracts_dir / "action-plan.schema.json").read_text(encoding="utf-8"))
    te_schema = json.loads((contracts_dir / "tool-evidence.schema.json").read_text(encoding="utf-8"))
    tr_schema = json.loads((contracts_dir / "task-result.schema.json").read_text(encoding="utf-8"))

    plan = CanonicalActionPlanV51(
        plan_id="plan51-test1",
        request_id="req-1",
        actor_id="admin",
        policy_version="v5.1",
        expires_at="2027-01-01T00:00:00+00:00",
        target_versions={"tungtt": "v1"},
        steps=[
            ActionPlanStepV51(
                step_id="s1",
                operation="update_storage_quota",
                target_id="tungtt",
                parameters={"quota_gb": 200.0},
                postcondition_ids=["member_quota_matches_proposed"],
            )
        ],
        impact_summary="Tăng quota cho tungtt lên 200 GB",
    )
    _assert_matches_schema(plan.to_contract_dict(), ap_schema)
    # RFC 8785 equivalence between int 200 and float 200.0 + different key insertion order
    h1 = plan.sha256()
    d2 = json.loads(json.dumps(plan.to_contract_dict()))
    d2["steps"][0]["parameters"] = {"quota_gb": 200}
    h2 = compute_plan_sha256(d2)
    assert h1 == h2

    ev = ToolEvidenceV51(
        evidence_id="ev-1",
        tool="get_gpu_metrics",
        source="telemetry_collector",
        observed_at="2026-11-27T12:00:00+00:00",
        freshness="FRESH",
        status="OK",
        data={"gpus": []},
    )
    _assert_matches_schema(ev.to_contract_dict(), te_schema)

    tr = TaskResultV51(
        request_id="req-1",
        status="SUCCEEDED",
        goals=[TaskGoalV51(goal_id="g1", requested_outcome="Check GPU", status="READ_OK", evidence_refs=["ev-1"])],
        observed_at="2026-11-27T12:00:00+00:00",
    )
    _assert_matches_schema(tr.to_contract_dict(), tr_schema)


def test_phase0_ownership_config_fix_and_ws_validation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Phase 0 bug: legacy ASSISTANT_V4_SHADOW_MODE=true must NOT hijack explicit V5_ACTIVE ownership
    monkeypatch.setenv("ASSISTANT_V4_ENABLED", "true")
    monkeypatch.setenv("ASSISTANT_V4_SHADOW_MODE", "true")
    monkeypatch.setenv("ASSISTANT_V5_ENABLED", "true")
    monkeypatch.setenv("ASSISTANT_V5_EXECUTION_OWNERSHIP", "V5_ACTIVE")
    cfg = load_assistant_v4_config(str(tmp_path / "nonexistent.yaml"))
    assert cfg.v5_shadow_mode is False
    assert cfg.enforce_v5_ownership_policy() == "V5_ACTIVE"

    with pytest.raises(ValueError, match="loopback"):
        AssistantV4Config(zeroclaw_transport="ws", zeroclaw_ws_url="ws://192.168.1.50:42617/acp").validate_v5_1_config()
    with pytest.raises(ValueError, match="tokens"):
        AssistantV4Config(zeroclaw_transport="ws", zeroclaw_ws_url="ws://127.0.0.1:42617/acp?token=abc").validate_v5_1_config()


def test_seed_001_to_007_ux_persona_capabilities_briefing_oos_and_rbac(tmp_path: Path) -> None:
    # SEED-001: Greeting / Identity (Admin -> "Sếp" & "em", no coding chatbot)
    facade, adm, stu = _make_v51_facade(tmp_path)
    r1 = facade.handle_natural_message(text="alooo bạn là ai", principal=adm, channel="zalo", chat_id="z-adm")
    assert r1["intent"] == "IDENTITY"
    assert r1["ai_used"] is False
    assert "Sếp" in r1["reply"] and "em" in r1["reply"]
    assert "PyTorch" not in r1["reply"] and "CUDA" not in r1["reply"]

    # SEED-002: Capabilities reflects actual mode (shadow & read-only registry)
    facade_sh, adm_sh, _ = _make_v51_facade(tmp_path, shadow_mode=True, zeroclaw_mode="shadow")
    r2 = facade_sh.handle_natural_message(text="bạn có thể làm được gì", principal=adm_sh, channel="dashboard", chat_id="adm")
    assert r2["intent"] == "CAPABILITIES"
    assert "Shadow" in r2["reply"]
    assert len(r2.get("capabilities") or []) >= 20

    # SEED-003: Daily Briefing ("ôi có phải làm gì không") with 2 pending items + 1 unavailable source
    def _boom_repos() -> list:
        raise RuntimeError("GitHub guard offline")

    facade_b, adm_b, _ = _make_v51_facade(tmp_path, repo_fetcher=_boom_repos)
    p_res1 = facade_b.v51_router.plan_validator.create_immutable_plan(
        principal=adm_b, request_id="seed3-1", raw_steps=[{"operation": "ack_incident", "target_id": "inc-1", "parameters": {}}], impact_summary="Ack inc-1"
    )
    p_res2 = facade_b.v51_router.plan_validator.create_immutable_plan(
        principal=adm_b, request_id="seed3-2", raw_steps=[{"operation": "ack_incident", "target_id": "inc-2", "parameters": {}}], impact_summary="Ack inc-2"
    )
    assert p_res1["status"] == "PENDING_CONFIRMATION" and p_res2["status"] == "PENDING_CONFIRMATION"

    r3 = facade_b.handle_natural_message(text="ôi có phải làm gì không", principal=adm_b, channel="zalo", chat_id="z-adm")
    assert r3["intent"] == "ADMIN_BRIEFING"
    assert r3["briefing"]["sources"]["approvals"]["count"] == 2
    assert "repositories" in r3["briefing"]["unavailable_sources"]
    assert "UNAVAILABLE" in r3["reply"]

    # SEED-004: Overdue unresolved incident disclosed in "hôm nay tôi có việc gì không"
    facade_od, adm_od, _ = _make_v51_facade(tmp_path)
    yesterday = datetime.now(timezone.utc) - timedelta(days=1)
    with facade_od.db.session_scope() as s:
        s.add(
            IncidentRecord(
                incident_id="inc-overdue-01",
                fingerprint="fp-ov-1",
                event_type="DISK_HIGH",
                severity="P0",
                status="OPEN",
                source="monitor",
                resource_id="workstation",
                host_id="workstation",
                title="NVMe /data 95% từ hôm qua",
                recommended_action="Dọn cache",
                evidence_json={"sla_due_at": (yesterday + timedelta(hours=4)).isoformat()},
                detected_at=yesterday,
                last_observed_at=yesterday,
            )
        )
    r4 = facade_od.handle_natural_message(text="hôm nay tôi có việc gì không", principal=adm_od, channel="zalo", chat_id="z-adm")
    assert r4["intent"] == "ADMIN_BRIEFING"
    assert r4["briefing"]["overdue_count"] >= 1
    assert "NVMe /data 95%" in r4["reply"]
    assert "QUÁ HẠN" in r4["reply"]
    assert "inc-overdue-01" in {it["entity_id"] for it in r4["briefing"]["presented_items"]}

    # SEED-005: Out-of-scope polite decline without general chat or tools
    r5 = facade.handle_natural_message(text="viết paper giúp tôi", principal=adm, channel="zalo", chat_id="z-adm")
    assert r5["intent"] == "OUT_OF_SCOPE"
    assert r5["task_result"]["status"] == "BLOCKED"
    assert "Sếp" in r5["reply"] and "vận hành hệ thống LabOps" in r5["reply"]

    # SEED-006: Greeting prefix + operational check ("alo kiểm tra GPU luôn") executes GPU read!
    r6 = facade.handle_natural_message(text="alo kiểm tra GPU luôn", principal=adm, channel="zalo", chat_id="z-adm")
    assert r6["intent"] == "OPERATIONS_TURN"
    assert r6["task_result"]["status"] == "SUCCEEDED"
    assert any(tr["tool"] == "get_gpu_metrics" and tr["status"] == "OK" for tr in r6["tool_traces"])
    assert "workstation:0" in r6["reply"]

    # SEED-007: Non-admin ("em là ai") gets NO "Sếp" and NO privileged tools
    r7 = facade.handle_natural_message(text="em là ai", principal=stu, channel="zalo", chat_id="z-stu")
    assert r7["intent"] == "IDENTITY"
    assert "Sếp" not in r7["reply"]
    r7_ops = facade.handle_natural_message(text="kiểm tra toàn bộ đơn SSH và tăng quota tungtt lên 500 GB", principal=stu, channel="zalo", chat_id="z-stu")
    assert r7_ops["task_result"]["status"] == "BLOCKED"
    assert "Admin-only" in r7_ops["reply"]
