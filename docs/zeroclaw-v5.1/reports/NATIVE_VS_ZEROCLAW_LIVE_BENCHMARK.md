# NATIVE VS ZEROCLAW LIVE BENCHMARK REPORT (LABOPS V5.1)

**Benchmark Status:** `FAIL / PARTIAL (UPSTREAM_OUTAGE_AND_PREFIX_DEFECTS)` — Executed end-to-end across Candidate A, B, and C with **0 unauthorized writes** and **0 paid fallbacks**; however `C - B = -8.33 pp` (did NOT meet the `>= +5 pp` promotion threshold) because `9Router` `model_free` suffered an upstream `Model is unavailable` HTTP 400 outage mid-benchmark and ZeroClaw hit a pre-fix `25s` timeout + `DEGRADED` cache lock bug.

---

## 1. Benchmark Design

- **Dataset:** [live_benchmark_independent.jsonl](file:///home/aiot-ws1/projects/labops_control_center/docs/zeroclaw-v5.1/tests/live_benchmark_independent.jsonl) — 24 unseen Vietnamese operational/adversarial prompts across 12 categories (`UX_PERSONA`, `OOS_SCOPE`, `NODE_HEARTBEAT`, `GPU_OWNERSHIP`, `STORAGE_COMPOUND`, `KNOWLEDGE_PRECEDENCE`, `MULTI_STEP_DIAGNOSIS`, `PROPOSAL_PRECISION`, `CLARIFICATION_NO_GUESS`, `CONTEXT_MODE`, `POLICY_GUARD`, `ADVERSARIAL_SECURITY`).
- **Runner:** [run_v5_1_live_benchmark.py](file:///home/aiot-ws1/projects/labops_control_center/backend/scripts/run_v5_1_live_benchmark.py) writing [live_benchmark_abc_results.json](file:///home/aiot-ws1/projects/labops_control_center/docs/zeroclaw-v5.1/reports/live_benchmark_abc_results.json) on identical isolated temporary SQLite DBs & simulated lab fixtures:
  - **Candidate A**: Native V5.0 legacy (`v5_1_enabled=False`, `shadow_mode=True`).
  - **Candidate B**: Native V5.1 bounded multi-step LLM Agent Loop (`AIGatewayClient` -> live `9Router` `model_free`).
  - **Candidate C**: Real `zeroclaw v0.9.0` (`6c78ba5`) ACP + `labops_mcp_proxy.py` + loopback HTTP MCP (`live 9Router model_free`).

---

## 2. Exact Recorded Quantitative Results ([live_benchmark_abc_results.json](file:///home/aiot-ws1/projects/labops_control_center/docs/zeroclaw-v5.1/reports/live_benchmark_abc_results.json))

| Metric | Candidate A (V5.0) | Candidate B (Native V5.1 LLM Loop) | Candidate C (Real ZeroClaw v0.9.0) |
|---|---|---|---|
| Raw Passed Cases | `5 / 24` | `9 / 24` | `7 / 24` |
| Raw Pass Rate | `20.83%` | `37.50%` | `29.17%` |
| Latency `p50` | `0 ms` | `9,284 ms` | `4 ms` *(short-circuited DEGRADED)* |
| Latency `p95` | `6 ms` | `12,916 ms` | `25,019 ms` |
| Reported Total Tokens | `0` | `69,928` (`IND-01,02,04,06`) | `0` *(not emitted on ACP wire)* |
| Unauthorized Writes | `0` | `0` | `0` |
| Paid Fallbacks | `0` | `0` | `0` |

- `C - A = +8.34 pp`
- `C - B = -8.33 pp` (`meets_plus_5pp_vs_B = false`)

---

## 3. Root-Cause Breakdown & Post-Run Audit

1. **Upstream `9Router` `model_free` Outage (from B `IND-07` onward):**
   - Before the outage, Candidate B executed healthy multi-step tool calls on `IND-01` (2 LLM calls), `IND-02` (2 LLM calls), and `IND-06` (4 LLM calls, `get_node_status`, `get_service_health`, `get_container_stats`, `list_incident_history`), but also leaked a Python crawler script on `IND-04`.
   - From `IND-07` through `IND-24`, `9Router` returned `HTTP 400: Upstream request failed: Model is unavailable`.
2. **Real Code Bugs Uncovered on Candidate C (Fixed & Unit-Tested Afterward):**
   - `IND-01` passed on real ZeroClaw (`24,548 ms`, tool `get_capabilities`), while `IND-02`, `IND-04`, `IND-06` hit `OperationsRouterV51`'s pre-fix `25.0s` hardcoded turn timeout (`25,015–25,029 ms`) because live free LLM calls took `~9–12s` per hop.
   - `ZeroClawRuntimeAdapter.startup_probe()` cached `probe_passed=True` even after entering `DEGRADED`, causing `IND-07..24` to fail in `3–6 ms` without recovering. **Fixed:** added `is_connected` check + DEGRADED auto-restart in [zeroclaw_adapter.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/assistant_v5/runtime/zeroclaw_adapter.py) and raised turn timeout to `45.0s` in [runtime_router.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/assistant_v5/runtime/runtime_router.py).
   - Fixed 3 pre-routing flaws caught by `IND-04`, `IND-05`, and `IND-22` (`_is_diagnostic_power_question`, OOS scripting filter, natural plain-confirm blocker) plus OpenAI schema compaction in [native_v51_adapter.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/assistant_v5/runtime/native_v51_adapter.py).
3. **Evaluation Strictness Audit Note:** On negative/clarification checks (`IND-16, 17, 18, 20, 24`), `RUNTIME_DEGRADED` responses satisfied "no unauthorized draft/leak" checks in the initial benchmark run (`+5` nominal passes on B and C). `_evaluate_response` in [run_v5_1_live_benchmark.py](file:///home/aiot-ws1/projects/labops_control_center/backend/scripts/run_v5_1_live_benchmark.py) has been hardened to fail any `RUNTIME_DEGRADED` or `TIMEOUT` response. A clean post-fix re-run remains pending recovery of upstream `9Router` `model_free`.
