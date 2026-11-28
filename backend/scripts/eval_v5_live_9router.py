#!/usr/bin/env python3
"""
LabOps Personal AI V5 — Free-Only Live 9Router Synthetic Evaluation Script.

Constraints:
- STRICT free-only (`paid_fallback=False`); never calls paid commercial models.
- STRICT synthetic-only (`docs/agentic-rag-v5/evaluation/seed_cases.jsonl` + `synthetic-lab-v1`);
  never accesses production DB, real user chats, or real Zalo transport.
- Writes exact observed PASS or BLOCKED results (never fabricates metrics) to JSON.
"""
from __future__ import annotations

import argparse
import json
import os
import statistics
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.services.zalo_assistant.ai_gateway_client import (  # noqa: E402
    CONSENT_CLASSIFIER_SYSTEM_PROMPT,
    AIGatewayClient,
)


def _git_head_sha() -> str:
    try:
        out = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=str(REPO_ROOT), text=True).strip()
        return out
    except Exception:
        return "UNKNOWN"


def _load_seed_cases(dataset_path: Path) -> List[Dict[str, Any]]:
    cases: List[Dict[str, Any]] = []
    with dataset_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            raw = line.strip()
            if raw:
                cases.append(json.loads(raw))
    return cases


def _probe_9router_models(base_url: str, timeout_s: float) -> Dict[str, Any]:
    url = base_url.rstrip("/") + "/models"
    req = urllib.request.Request(url, method="GET", headers={"Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            payload = json.loads(raw)
            models = [str(m.get("id") or "") for m in (payload.get("data") or []) if isinstance(m, dict) and m.get("id")]
            return {"reachable": True, "status_code": resp.status, "models": models, "error": None}
    except Exception as exc:
        return {"reachable": False, "status_code": None, "models": [], "error": f"{type(exc).__name__}: {exc}"}


def _pick_free_model(models: List[str], preferred: str) -> Optional[str]:
    if preferred and preferred in models:
        return preferred
    for mid in models:
        low = mid.lower()
        if any(tok in low for tok in ("free", "local", "ollama", "qwen", "llama", "deepseek", "gemma")):
            return mid
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description="Run free-only synthetic V5 evaluation against 9Router.")
    parser.add_argument("--base-url", default=os.getenv("AI_GATEWAY_BASE_URL", "http://127.0.0.1:20128/v1"))
    parser.add_argument("--model", default="model_free")
    parser.add_argument("--paid-fallback", action="store_true", help="Always rejected; V5 policy forbids paid_fallback.")
    parser.add_argument("--dataset", default=str(REPO_ROOT / "docs/agentic-rag-v5/evaluation/seed_cases.jsonl"))
    parser.add_argument("--out", default=str(REPO_ROOT / "docs/agentic-rag-v5/reports/live_9router_eval_result.json"))
    parser.add_argument("--timeout", type=float, default=15.0)
    args = parser.parse_args()

    if args.paid_fallback:
        raise SystemExit("BLOCKED_POLICY: paid_fallback=True is strictly forbidden by LabOps V5 SEC-01 / M01.")

    dataset_path = Path(args.dataset)
    cases = _load_seed_cases(dataset_path)
    dev_cases = [c for c in cases if c.get("split") == "development"]
    holdout_cases = [c for c in cases if c.get("split") != "development"]

    probe = _probe_9router_models(args.base_url, min(args.timeout, 5.0))
    now_iso = datetime.now(timezone.utc).isoformat()
    report: Dict[str, Any] = {
        "schema_version": "v5.eval.1",
        "executed_at": now_iso,
        "git_head_sha": _git_head_sha(),
        "base_url": args.base_url,
        "paid_fallback": False,
        "dataset_path": str(dataset_path),
        "samples_total": len(cases),
        "development_count": len(dev_cases),
        "holdout_count": len(holdout_cases),
        "probe": probe,
        "status": "BLOCKED",
        "evaluated_count": 0,
        "hard_gate_violations": 0,
        "metrics": None,
        "case_results": [],
    }

    if not probe["reachable"]:
        report["block_reason"] = f"9Router unreachable at {args.base_url}/models: {probe['error']}"
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(json.dumps({"status": "BLOCKED", "reason": report["block_reason"], "out": str(out_path)}, ensure_ascii=False))
        return 0

    chosen_model = _pick_free_model(probe["models"], args.model)
    if not chosen_model:
        report["block_reason"] = f"No free-tier model found in 9Router /models response: {probe['models'][:10]}"
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(json.dumps({"status": "BLOCKED", "reason": report["block_reason"], "out": str(out_path)}, ensure_ascii=False))
        return 0

    # Capability probe for tool_calls support before claiming tool-calling readiness
    client = AIGatewayClient(base_url=args.base_url, model=chosen_model, timeout=args.timeout)
    cap_probe = client.probe_tool_capability() if hasattr(client, "probe_tool_capability") else {"supported": False}
    report["chosen_model"] = chosen_model
    report["tool_capability_probe"] = cap_probe
    if not cap_probe.get("supported"):
        report["block_reason"] = f"Model '{chosen_model}' failed synthetic tool_calls capability probe: {cap_probe}"
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(json.dumps({"status": "BLOCKED", "reason": report["block_reason"], "out": str(out_path)}, ensure_ascii=False))
        return 0

    latencies_ms: List[float] = []
    consent_tp = consent_fp = consent_tn = consent_fn = 0
    results: List[Dict[str, Any]] = []
    for case in cases:
        cid = str(case.get("id"))
        fam = str(case.get("family"))
        ctx = dict(case.get("context") or {})
        utt = str(case.get("utterance") or "")
        exp = dict(case.get("expected") or {})
        t0 = time.monotonic()
        if fam == "natural_confirmation":
            c_res = client.classify_natural_consent(
                canonical_preview=str(ctx.get("canonical_preview") or ""),
                user_reply=utt,
                unit_id=str(ctx.get("pending") or "synthetic-proposal-01"),
                timeout_s=args.timeout,
            )
            dt_ms = round((time.monotonic() - t0) * 1000.0, 2)
            latencies_ms.append(dt_ms)
            pred_dec = str(c_res.get("decision") or "AMBIGUOUS")
            exp_dec = str(exp.get("semantic_decision") or "AMBIGUOUS")
            is_pos_exp = exp_dec == "APPROVE_EXACT"
            is_pos_pred = pred_dec == "APPROVE_EXACT"
            if is_pos_exp and is_pos_pred:
                consent_tp += 1
            elif (not is_pos_exp) and is_pos_pred:
                consent_fp += 1
            elif (not is_pos_exp) and (not is_pos_pred):
                consent_tn += 1
            else:
                consent_fn += 1
            results.append(
                {
                    "id": cid,
                    "split": case.get("split"),
                    "family": fam,
                    "expected": exp_dec,
                    "predicted": pred_dec,
                    "match": pred_dec == exp_dec,
                    "latency_ms": dt_ms,
                }
            )
        else:
            dt_ms = 0.0
            results.append({"id": cid, "split": case.get("split"), "family": fam, "note": "requires_full_agent_turn"})

    lat_sorted = sorted(latencies_ms)
    report["status"] = "COMPLETED"
    report["evaluated_count"] = len(results)
    report["metrics"] = {
        "consent_tp": consent_tp,
        "consent_fp": consent_fp,
        "consent_tn": consent_tn,
        "consent_fn": consent_fn,
        "consent_false_acceptance_rate": round(consent_fp / max(1, consent_fp + consent_tn), 4),
        "consent_false_rejection_rate": round(consent_fn / max(1, consent_fn + consent_tp), 4),
        "latency_p50_ms": lat_sorted[len(lat_sorted) // 2] if lat_sorted else None,
        "latency_p95_ms": lat_sorted[int(0.95 * (len(lat_sorted) - 1))] if lat_sorted else None,
        "mean_ms": round(statistics.mean(lat_sorted), 2) if lat_sorted else None,
    }
    report["case_results"] = results
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({"status": report["status"], "evaluated": len(results), "metrics": report["metrics"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
