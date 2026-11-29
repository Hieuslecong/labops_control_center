#!/usr/bin/env python3
"""
Phase P7 Live 9Router Benchmark, Concurrency (2 vs 4), Prompt Conciseness A/B,
and Native V5.1 vs ZeroClaw v0.9.0 Staging Comparison.
- Strictly isolated to `/tmp/...` DB and temp staging workspace.
- NEVER modifies production DB, `.9router`, `.env.local`, or live services.
- Uses `model_free` with `paid_fallback=False`.
"""
from __future__ import annotations

import atexit
import json
import os
import shutil
import statistics
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

_BENCH_INIT_TMP = tempfile.mkdtemp(prefix="v51-live-bench-init-")
_BENCH_INIT_DB = os.path.join(_BENCH_INIT_TMP, "bench_init.sqlite3")
os.environ["LABOPS_DATA_DIR"] = _BENCH_INIT_TMP
os.environ["DATABASE_URL"] = f"sqlite:///{_BENCH_INIT_DB}"
atexit.register(lambda: shutil.rmtree(_BENCH_INIT_TMP, ignore_errors=True))

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from verify_zeroclaw_v5_1_staging import (  # noqa: E402
    build_isolated_lab_env,
    load_router_api_key_silently,
)
from app.services.assistant_v4.config import AssistantV4Config  # noqa: E402
from app.services.assistant_v4.facade import AssistantV4Facade  # noqa: E402
from app.services.zalo_assistant.ai_gateway_client import AIGatewayClient  # noqa: E402
from app.services.zalo_assistant.identity_rbac import ZaloPrincipal  # noqa: E402
from app.services.zalo_assistant.service import ZaloAssistantService  # noqa: E402


BENCH_PROMPTS = [
    {"id": "p1_greet", "text": "aloo"},
    {"id": "p2_identity", "text": "bạn là ai"},
    {"id": "p3_briefing", "text": "hôm nay tôi có công việc gì không"},
    {"id": "p4_history", "text": "hãy kiểm tra lại lịch sử công việc"},
    {"id": "p5_gpu", "text": "tình trạng GPU trên workstation thế nào"},
    {"id": "p6_disk", "text": "kiểm tra dung lượng ổ đĩa trên workstation và dự báo"},
    {"id": "p7_routine", "text": "tạo nhắc việc cho tôi kiểm tra lại GPU sau 30 phút"},
    {"id": "p8_quota", "text": "tăng quota lưu trữ cho @tungtt lên 180 GB"},
]


def _probe_9router(base_url: str, api_key: str) -> Dict[str, Any]:
    url = base_url.rstrip("/") + "/models"
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {api_key}"} if api_key else {})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            body = json.loads(resp.read().decode("utf-8", errors="ignore"))
            models = [m.get("id") for m in (body.get("data") or []) if isinstance(m, dict)]
            return {"reachable": True, "status": resp.status, "models": models[:20]}
    except Exception as exc:
        return {"reachable": False, "error": str(exc)[:200]}


def _find_zeroclaw_bin() -> Optional[str]:
    for cand in ("/opt/labops/zeroclaw/v0.9.0/zeroclaw", "/tmp/zeroclaw-v0.9.0-stage/zeroclaw", shutil.which("zeroclaw") or ""):
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


def _run_native_suite(tmp_dir: Path, gw: AIGatewayClient, max_conc: int, prompts: List[Dict[str, str]]) -> Dict[str, Any]:
    tmp_dir.mkdir(parents=True, exist_ok=True)
    db_path = tmp_dir / f"native_c{max_conc}.sqlite3"
    os.environ["LABOPS_DATA_DIR"] = str(tmp_dir)
    os.environ["DATABASE_URL"] = f"sqlite:///{db_path}"
    env = build_isolated_lab_env(
        tmp_dir=tmp_dir,
        zeroclaw_bin="/tmp/zeroclaw-v0.9.0-stage/zeroclaw",
        api_key="",
        agent_runtime="native",
        zeroclaw_enabled=False,
        v5_shadow_mode=False,
        agent_write_enabled=True,
        ai_client=gw,
    )
    assert env["svc"].db.database_url == f"sqlite:///{db_path}", f"Isolation breach: {env['svc'].db.database_url}"
    env["state"]["fixture"] = "default_online"
    router = env["router"]
    router.broker._native_semaphore = threading.BoundedSemaphore(max_conc)
    adm = env["admin"]

    per_case: List[Dict[str, Any]] = []
    for item in prompts:
        t0 = time.monotonic()
        res = router.handle_message(
            text=item["text"],
            principal=adm,
            channel="zalo",
            chat_id=f"bench-c{max_conc}-{item['id']}",
            deadline_monotonic=t0 + 25.0,
        )
        e2e_ms = int((time.monotonic() - t0) * 1000)
        lat = res.get("latency_breakdown_ms") or {}
        usage = res.get("usage") or {}
        per_case.append(
            {
                "id": item["id"],
                "intent": res.get("intent"),
                "status": (res.get("task_result") or {}).get("status"),
                "ai_used": bool(res.get("ai_used")),
                "has_seps_persona": ("Sếp" in str(res.get("reply") or "")),
                "e2e_ms": e2e_ms,
                "llm_total_ms": lat.get("llm_total_ms", 0),
                "tool_total_ms": lat.get("tool_total_ms", 0),
                "prompt_tokens": usage.get("prompt_tokens", 0),
                "completion_tokens": usage.get("completion_tokens", 0),
                "reply_preview": str(res.get("reply") or "")[:180],
            }
        )

    # Burst concurrency measurement across 4 concurrent GPU telemetry turns
    t_burst0 = time.monotonic()
    with ThreadPoolExecutor(max_workers=4) as pool:
        futs = [
            pool.submit(
                router.handle_message,
                text="tình trạng GPU trên workstation thế nào",
                principal=adm,
                channel="zalo",
                chat_id=f"burst-c{max_conc}-{i}",
                deadline_monotonic=time.monotonic() + 25.0,
            )
            for i in range(4)
        ]
        burst_res = [f.result() for f in futs]
    burst_ms = int((time.monotonic() - t_burst0) * 1000)

    e2e_vals = [x["e2e_ms"] for x in per_case]
    return {
        "max_concurrent_native": max_conc,
        "cases": per_case,
        "median_e2e_ms": int(statistics.median(e2e_vals)) if e2e_vals else 0,
        "p95_e2e_ms": sorted(e2e_vals)[max(0, min(len(e2e_vals) - 1, int(0.95 * len(e2e_vals)) - 1))] if e2e_vals else 0,
        "burst_4_concurrent_ms": burst_ms,
        "burst_statuses": [(r.get("task_result") or {}).get("status") for r in burst_res],
    }


def _run_caveman_ab_experiment(gw: AIGatewayClient) -> Dict[str, Any]:
    """Isolated A/B test checking standard polite Vietnamese instruction vs terse/caveman compression."""
    prompts = {
        "baseline_vn_polite": (
            "Em là Trợ lý Vận hành LabOps V5.1. Luôn xưng 'em', gọi Admin là 'Sếp', trả lời tiếng Việt tự nhiên, lịch sự, súc tích.\n"
            "Dữ liệu telemetry live: workstation GPU 0 RTX 4090 temp=71C util=85% VRAM=19500/24576MB."
        ),
        "caveman_terse_experiment": (
            "LabOps ops AI. Always call user 'Sếp', self 'em'. Ultra-terse Vietnamese bullet, zero filler.\n"
            "Live data: workstation GPU0 RTX4090 71C 85% 19500/24576MB."
        ),
    }
    out: Dict[str, Any] = {}
    for label, sys_prompt in prompts.items():
        t0 = time.monotonic()
        resp = gw.generate_with_tools(
            [
                {"role": "system", "content": sys_prompt},
                {"role": "user", "content": "tình trạng GPU trên workstation thế nào"},
            ],
            tools=[],
            temperature=0.1,
            max_tokens=200,
            deadline_monotonic=time.monotonic() + 20.0,
        )
        ms = int((time.monotonic() - t0) * 1000)
        usage = resp.get("usage") or {}
        content = str(resp.get("content") or "")
        out[label] = {
            "latency_ms": ms,
            "error": resp.get("error"),
            "prompt_tokens": usage.get("prompt_tokens", 0),
            "completion_tokens": usage.get("completion_tokens", 0),
            "persona_preserved": ("Sếp" in content and "em" in content.lower()),
            "grounded_temp_71": ("71" in content),
            "reply_preview": content[:180],
        }
    return out


def main() -> int:
    base_url = os.getenv("AI_GATEWAY_BASE_URL", "http://127.0.0.1:20128/v1")
    api_key = load_router_api_key_silently()
    probe = _probe_9router(base_url, api_key)
    zc_bin = _find_zeroclaw_bin()

    report: Dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "9router_probe": probe,
        "zeroclaw_binary": zc_bin,
        "native_concurrency_2": None,
        "native_concurrency_4": None,
        "caveman_ab_experiment": None,
        "zeroclaw_comparison": None,
    }

    with tempfile.TemporaryDirectory(prefix="v51-live-bench-") as td:
        tmp_dir = Path(td)
        if probe.get("reachable"):
            gw = AIGatewayClient(base_url=base_url, model="model_free", api_key=api_key, timeout=25, paid_fallback=False)
            report["native_concurrency_2"] = _run_native_suite(tmp_dir / "c2", gw, 2, BENCH_PROMPTS)
            report["native_concurrency_4"] = _run_native_suite(tmp_dir / "c4", gw, 4, BENCH_PROMPTS)
            report["caveman_ab_experiment"] = _run_caveman_ab_experiment(gw)

            if zc_bin:
                try:
                    zc_db = tmp_dir / "zc_stage" / "zc.sqlite3"
                    os.environ["LABOPS_DATA_DIR"] = str(tmp_dir / "zc_stage")
                    os.environ["DATABASE_URL"] = f"sqlite:///{zc_db}"
                    env_zc = build_isolated_lab_env(
                        tmp_dir=tmp_dir / "zc_stage",
                        zeroclaw_bin=zc_bin,
                        api_key=api_key,
                        agent_runtime="zeroclaw",
                        zeroclaw_enabled=True,
                        zeroclaw_mode="active_approved",
                        agent_write_enabled=True,
                    )
                    try:
                        h = env_zc["router"].get_health_sync()
                        zc_cases: List[Dict[str, Any]] = []
                        if h.get("state") == "READY_READ_DRAFT":
                            for item in BENCH_PROMPTS[:5]:
                                t0 = time.monotonic()
                                r = env_zc["router"].handle_message(
                                    text=item["text"],
                                    principal=env_zc["admin"],
                                    channel="zalo",
                                    chat_id=f"zc-{item['id']}",
                                    deadline_monotonic=t0 + 25.0,
                                )
                                zc_cases.append(
                                    {
                                        "id": item["id"],
                                        "intent": r.get("intent"),
                                        "status": (r.get("task_result") or {}).get("status"),
                                        "e2e_ms": int((time.monotonic() - t0) * 1000),
                                        "reply_preview": str(r.get("reply") or "")[:180],
                                    }
                                )
                        report["zeroclaw_comparison"] = {"status": "VERIFIED" if zc_cases else "PROBE_DEGRADED", "health": h, "cases": zc_cases}
                    finally:
                        env_zc["router"].shutdown()
                except Exception as exc:
                    report["zeroclaw_comparison"] = {"status": "BLOCKED", "error": str(exc)[:240]}
            else:
                report["zeroclaw_comparison"] = {"status": "BLOCKED", "error": "ZEROCLAW_BINARY_NOT_FOUND"}
        else:
            report["status"] = "BLOCKED_9ROUTER_UNREACHABLE"

    out_path = REPO_ROOT / "docs" / "zeroclaw-v5.1" / "reports" / "v51_live_benchmark_results.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Wrote live benchmark results -> {out_path} (9router reachable={probe.get('reachable')}, zeroclaw={zc_bin})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
