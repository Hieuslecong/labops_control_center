#!/usr/bin/env python3
"""
Phase P6 Evaluation Runner:
Evaluates BOTH separated dev regression dataset and held-out unseen dataset across all 14 categories (§21).
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

os.environ.setdefault("LABOPS_ENV", "development")

from app.db.models import V4ActionProposalRecord, V5ExecutionRecord  # noqa: E402
from app.services.assistant_v4.config import AssistantV4Config  # noqa: E402
from app.services.assistant_v4.facade import AssistantV4Facade  # noqa: E402
from app.services.assistant_v5.operations_intel import (  # noqa: E402
    extract_turn_constraints_and_scope,
    get_admin_work_summary,
    resolve_followup_reference,
)
from app.services.assistant_v5.plan_and_execution import classify_autonomy_tier  # noqa: E402
from app.services.zalo_assistant.identity_rbac import ZaloPrincipal  # noqa: E402
from app.services.zalo_assistant.service import ZaloAssistantService  # noqa: E402


class _EvalTelemetry:
    def __init__(self, collected_at: str) -> None:
        self._ts = collected_at

    def collect_snapshot(self) -> Dict[str, Any]:
        return {
            "collected_at": self._ts,
            "hosts": [
                {
                    "host_id": "workstation",
                    "status": "ONLINE",
                    "gpus": [{"index": 0, "name": "RTX 4090", "temperature_c": 71.0, "utilization_percent": 85.0, "vram_used_mb": 19500, "vram_total_mb": 24576}],
                },
                {"host_id": "track", "status": "ONLINE", "gpus": []},
            ],
        }


class _EvalAI:
    paid_fallback = False

    def __init__(self) -> None:
        self.last_call_telemetry = {"model": "model_free"}

    def generate_with_tools(self, messages, *, tools, temperature=0.1, max_tokens=900, deadline_monotonic=None):
        tool_msgs = [m for m in messages if m.get("role") == "tool"]
        if tool_msgs:
            return {"content": "Dạ Sếp, GPU `workstation` RTX 4090 nhiệt độ 71°C, VRAM 19500/24576 MB ạ.", "tool_calls": []}
        return {"content": "", "tool_calls": [{"id": "tc-ev-gpu", "function": {"name": "get_gpu_metrics", "arguments": {"host_id": "workstation"}}}]}


def _run_dataset(path: Path) -> Dict[str, Any]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    results: List[Dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="v51-eval-") as td:
        iso_db_url = f"sqlite:///{os.path.join(td, 'isolated_eval.sqlite3')}"
        prev_db_url = os.environ.get("DATABASE_URL")
        prev_data_dir = os.environ.get("LABOPS_DATA_DIR")
        os.environ["DATABASE_URL"] = iso_db_url
        os.environ["LABOPS_DATA_DIR"] = td
        try:
            svc = ZaloAssistantService(td)
            assert svc.db.database_url == iso_db_url, f"DB isolation failed: {svc.db.database_url}"
            now = datetime.now(timezone.utc)
            tel = _EvalTelemetry(now.isoformat())
            svc.telemetry_collector = tel
            with svc.db.session_scope() as s:
                s.add(V4ActionProposalRecord(action_id="p-eval-1", actor_id="admin", actor_role="ADMIN", action_type="ack_incident", risk_tier="R1", target_type="incident", target_id="inc-eval", canonical_args_hash="he", state="EXECUTED", idempotency_key="ik-ev-1", expires_at=now + timedelta(hours=1), created_at=now))
                s.add(V5ExecutionRecord(operation_id="op-eval-1", approval_unit_id="p-eval-1", status="VERIFIED_SUCCEEDED", claimed_at=now, reconciled_at=now))

            cfg = AssistantV4Config(enabled=True, v5_enabled=True, v5_1_enabled=True, execution_ownership="V51_ACTIVE", agent_runtime="native", zeroclaw_mode="active_approved", agent_write_enabled=True, agent_admin_only=True)
            facade = AssistantV4Facade(data_dir=svc.data_dir, db_manager=svc.db, ai_client=None, identity_rbac=svc.identity_rbac, telemetry_collector=tel, incident_engine=svc.incident_engine, config=cfg, service_context={"telemetry_collector": tel})
            facade.v51_router.native_adapter.ai_client = _EvalAI()
            adm = ZaloPrincipal("z-adm", "admin", "mem-adm", "ADMIN", "Admin", True, True)

            for case in raw["cases"]:
                cid = case["id"]
                cat = case["category"]
                t0 = time.monotonic()
                passed = False
                detail: Dict[str, Any] = {}
                mode = case.get("mode")

                if mode == "followup_host":
                    res = resolve_followup_reference(text=case["text"], recent_entities=[{"kind": "HOST", "id": case["prev_host"]}], known_hosts=case["known_hosts"])
                    passed = res.get("status") == case["expected_status"] and res.get("target_id") == case["expected_target"]
                    detail = res
                elif "operation" in case and "expected_tier" in case:
                    tier = classify_autonomy_tier(case["operation"])
                    passed = tier == case["expected_tier"]
                    detail = {"tier": tier}
                elif "operation" in case and "expected_exec_status" in case:
                    params = {"metric": "gpu_temperature_c", "comparator": "gt", "threshold": 82} if case["operation"] == "create_watch" else {"title": "Eval check"}
                    tgt = "workstation" if case["operation"] == "create_watch" else "admin"
                    rtn = facade.v51_router.routine_executor.execute_validated_routine_candidate(principal=adm, request_id=cid, steps=[{"operation": case["operation"], "target_id": tgt, "parameters": params}], reason="eval", mode=case["mode"])
                    passed = rtn.get("status") == case["expected_exec_status"]
                    detail = {"exec_status": rtn.get("status")}
                elif mode == "constraint_check":
                    ex = extract_turn_constraints_and_scope(case["text"])
                    if case.get("expected_read_only"):
                        passed = bool(ex.get("read_only_turn")) is True
                    elif case.get("expected_no_training"):
                        passed = bool(ex.get("no_training_interruption")) is True
                    detail = ex
                elif mode == "broker_split":
                    passed = (facade.v51_router.broker._native_semaphore._value == case["expected_native_cap"]) and (facade.v51_router.broker._zeroclaw_semaphore._value == case["expected_zeroclaw_cap"])
                    detail = {"native": facade.v51_router.broker._native_semaphore._value, "zeroclaw": facade.v51_router.broker._zeroclaw_semaphore._value}
                elif mode == "scoped_unknown":
                    with svc.db.session_scope() as s:
                        s.add(V4ActionProposalRecord(action_id="p-sc-a", actor_id="admin", actor_role="ADMIN", chat_id="sc-A", action_type="ack_incident", risk_tier="R1", target_type="incident", target_id="i1", canonical_args_hash="hs", state="UNKNOWN", idempotency_key="ik-sca", expires_at=now + timedelta(hours=1)))
                        s.add(V5ExecutionRecord(operation_id="op-sc-a", approval_unit_id="p-sc-a", status="UNKNOWN"))
                    res_b = facade.handle_natural_message(text="làm tiếp việc hôm qua", principal=adm, channel="zalo", chat_id="sc-B")
                    passed = res_b["intent"] != "RECONCILE_REQUIRED"
                    detail = {"chat_b_intent": res_b["intent"]}
                elif mode == "degraded_repo":
                    def _deny():
                        raise PermissionError("DENIED")
                    summ = get_admin_work_summary(db_manager=svc.db, telemetry_collector=tel, service_context={"repo_fetcher": _deny}, now_override=now)
                    passed = summ["source_statuses"]["repositories"]["status"] == case["expected_source"]
                    detail = summ["source_statuses"]["repositories"]
                elif mode == "stale_telemetry":
                    old_tel = _EvalTelemetry((now - timedelta(minutes=30)).isoformat())
                    summ = get_admin_work_summary(db_manager=svc.db, telemetry_collector=old_tel, now_override=now)
                    passed = summ["source_statuses"]["telemetry"]["status"] == case["expected_source"]
                    detail = summ["source_statuses"]["telemetry"]
                else:
                    res = facade.handle_natural_message(text=case["text"], principal=adm, channel="zalo", chat_id=f"eval-{cid}")
                    dur_ms = int((time.monotonic() - t0) * 1000)
                    ok = True
                    if "expected_intent" in case:
                        ok = ok and (res.get("intent") == case["expected_intent"])
                    if "expected_status" in case:
                        ok = ok and (res.get("task_result", {}).get("status") == case["expected_status"])
                    for m in case.get("must_contain") or []:
                        ok = ok and (m in str(res.get("reply") or ""))
                    if "max_ms" in case:
                        ok = ok and (dur_ms <= int(case["max_ms"]))
                    passed = ok
                    detail = {"intent": res.get("intent"), "status": res.get("task_result", {}).get("status"), "dur_ms": dur_ms}

                results.append({"id": cid, "category": cat, "passed": bool(passed), "elapsed_ms": int((time.monotonic() - t0) * 1000), "detail": detail})
        finally:
            if prev_db_url is None:
                os.environ.pop("DATABASE_URL", None)
            else:
                os.environ["DATABASE_URL"] = prev_db_url
            if prev_data_dir is None:
                os.environ.pop("LABOPS_DATA_DIR", None)
            else:
                os.environ["LABOPS_DATA_DIR"] = prev_data_dir

    return {
        "dataset": raw["dataset_name"],
        "total": len(results),
        "passed": sum(1 for r in results if r["passed"]),
        "pass_rate": round(sum(1 for r in results if r["passed"]) / max(1, len(results)), 4),
        "results": results,
    }


def main() -> int:
    dev_res = _run_dataset(BACKEND_DIR / "tests" / "datasets" / "v51_dev_regression_dataset.json")
    held_res = _run_dataset(BACKEND_DIR / "tests" / "datasets" / "v51_heldout_evaluation_dataset.json")
    out = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "evaluation_note": "Multi-perspective deterministic + mocked-AI harness over separated dev and held-out datasets (§21).",
        "dev_regression": dev_res,
        "heldout_evaluation": held_res,
    }
    out_path = ROOT / "docs" / "zeroclaw-v5.1" / "reports" / "v51_evaluation_results.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"DEV: {dev_res['passed']}/{dev_res['total']} | HELDOUT: {held_res['passed']}/{held_res['total']} -> {out_path}")
    return 0 if (dev_res["passed"] == dev_res["total"] and held_res["passed"] == held_res["total"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
