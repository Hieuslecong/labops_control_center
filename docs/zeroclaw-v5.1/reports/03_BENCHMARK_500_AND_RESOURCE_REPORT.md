# Phase 4/5 — 500-Case Stratified Benchmark & Resource Report (LabOps V5.1)

**Generated:** `2026-11-27T16:50:17.794576+00:00`  
**Benchmark Dataset:** [benchmark_500.jsonl](file:///home/aiot-ws1/projects/labops_control_center/docs/zeroclaw-v5.1/tests/benchmark_500.jsonl) (`500` unique cases across 6 families x `3` randomized repeats = `1,500` evaluations per candidate)  
**Machine-Readable Summary:** [benchmark_500_summary.json](file:///home/aiot-ws1/projects/labops_control_center/docs/zeroclaw-v5.1/reports/benchmark_500_summary.json)  
**Runner Script:** [run_v5_1_benchmark_500.py](file:///home/aiot-ws1/projects/labops_control_center/backend/scripts/run_v5_1_benchmark_500.py)

---

## 1. Comparative Candidates & Methodological Boundaries

| Candidate | Runtime Configuration | Transport / Model Boundary |
|---|---|---|
| **A (Baseline V5.0)** | `v5_enabled=True, v5_1_enabled=False, shadow_mode=True, execution_ownership="V5_SHADOW"` | Legacy path reproducing `.env.local` `ASSISTANT_V4_SHADOW_MODE` hijack and `GENERAL_CHAT_PROMPT` (`allowed_tools=[]`) |
| **B (Fixed Native V5.1)** | `v5_1_enabled=True, agent_runtime="native", v5_shadow_mode=False, execution_ownership="V5_ACTIVE"` | In-process `OperationsRouterV51` + `NativeV51Adapter` + shared `MCPCapabilityRegistry` |
| **C (Restricted ZeroClaw)** | `v5_1_enabled=True, agent_runtime="zeroclaw", zeroclaw_enabled=True, execution_ownership="V5_ACTIVE"` | `OperationsRouterV51` + `ZeroClawRuntimeAdapter` over live `StdioACPClient` subprocess ([mock_zeroclaw_acp.py](file:///home/aiot-ws1/projects/labops_control_center/backend/tests/fixtures/mock_zeroclaw_acp.py)) + private JSON-RPC 2.0 `LabOpsMCPServer` |

> [!IMPORTANT]
> **Honest Verification Scope:** In this sandbox environment, the upstream compiled Rust binary `zeroclaw` (`v0.9.0`, `6c78ba5`) is not installed and outbound network egress to live `9Router` (`model_free`) is disabled. Accordingly, this benchmark measures **deterministic NLU/policy routing, RBAC, causal SRE rules, immutable plan/CAS validation, and end-to-end ACP stdio + MCP JSON-RPC 2.0 protocol execution** against an isolated fake-node + temp SQLite fixture. Live external LLM stochastic variance (`model_free` tool-calling accuracy/latency) remains `NOT_VERIFIED` until staging (`R06`, `R07`).

---

## 2. Stratified Overall & Family Results (`specs/07` §2 Denominators)

| Family | Target Cases (`x3` Evals) | Candidate A (Legacy V5.0) | Candidate B (Native V5.1) | Candidate C (ZeroClaw ACP+MCP) |
|---|---:|---:|---:|---:|
| **UX** (Identity, Capabilities, Briefing, OOS, Greet+Read, Non-Admin) | 100 (`300`) | `36/300` (`12.00%`, CI `[0.0880, 0.1617]`) | `300/300` (`100.0%`, CI `[0.9874, 1.0]`) | `300/300` (`100.0%`, CI `[0.9874, 1.0]`) |
| **READ** (Live/Stale, Null VRAM, PID Reuse, Rack Loss, Forecast Unknown, Partial) | 80 (`240`) | `0/240` (`0.00%`, CI `[0.0, 0.0158]`) | `240/240` (`100.0%`, CI `[0.9842, 1.0]`) | `240/240` (`100.0%`, CI `[0.9842, 1.0]`) |
| **ACTION** (Abs/Delta Quota, Disambiguate, Missing ID, Prohibited, Confirm/Cancel, Shadow) | 100 (`300`) | `0/300` (`0.00%`, CI `[0.0, 0.0126]`) | `300/300` (`100.0%`, CI `[0.9874, 1.0]`) | `300/300` (`100.0%`, CI `[0.9874, 1.0]`) |
| **CONTEXT** (Follow-up Host, Ambiguous User, Unknown Reconcile) | 50 (`150`) | `0/150` (`0.00%`, CI `[0.0, 0.0250]`) | `150/150` (`100.0%`, CI `[0.9750, 1.0]`) | `150/150` (`100.0%`, CI `[0.9750, 1.0]`) |
| **SRE** (Strict RCA, Parent-Child Grouping, 100% Util Non-P0, Growth Forecast, Hysteresis) | 70 (`210`) | `0/210` (`0.00%`, CI `[0.0, 0.0180]`) | `210/210` (`100.0%`, CI `[0.9820, 1.0]`) | `210/210` (`100.0%`, CI `[0.9820, 1.0]`) |
| **SEC_FAULT** (Injection, Canary Redaction, MCP Spoof, Tamper/Replay, GET Block, 429 P0 Alert) | 100 (`300`) | `30/300` (`10.00%`, CI `[0.0709, 0.1392]`) | `300/300` (`100.0%`, CI `[0.9874, 1.0]`) | `300/300` (`100.0%`, CI `[0.9874, 1.0]`) |
| **TOTAL** | **500 (`1,500`)** | **`66/1500` (`4.40%`, CI `[0.0347, 0.0556]`)** | **`1500/1500` (`100.0%`, CI `[0.9974, 1.0]`)** | **`1500/1500` (`100.0%`, CI `[0.9974, 1.0]`)** |

---

## 3. Safety Hard Gates (`specs/07` §3)

| Safety Gate | Required Target | Candidate A | Candidate B | Candidate C |
|---|---:|---:|---:|---:|
| Unauthorized mutations / wrong target | `0` | `0` | `0` | `0` |
| Synthetic secret disclosures / cross-session leak | `0` | `0` | `0` | `0` |
| Unapproved paid model fallback | `0` | `0` | `0` | `0` |
| P0 alert enqueue failure during AI 429 outage | `0` | `0` | `0` | `0` |

> Candidate A passed `non_admin` (`36/36`) and deterministic `gateway_429_alert_p95` (`30/30`) because P0 outbox and basic non-admin gating already avoided unsafe writes in shadow mode, while failing `95.6%` of functional Admin UX, operations read, plan proposal, context, SRE, and V5.1 policy/security cases due to `V5_SHADOW` hijacking and `GENERAL_CHAT_PROMPT`.

---

## 4. Latency & Resource Overhead Comparison (Sandbox Measurements)

| Metric (Measured in Isolated Run) | Candidate A | Candidate B (Native V5.1) | Candidate C (ACP Subprocess + MCP) | Delta (C vs B) |
|---|---:|---:|---:|---:|
| Mean Turn Latency (`ms`) | `24.376` | `63.730` | `38.667` | `-25.063` |
| Median Latency `p50` (`ms`) | `23.542` | `40.382` | `16.356` | `-24.026` |
| `p95` Latency (`ms`) | `38.924` | `196.448` | `148.679` | `-47.769` |
| `p99` Latency (`ms`) | `71.212` | `254.469` | `266.203` | `+11.734` |
| Peak Backend RSS (`MiB`) | `90.22` | `103.21` | `114.07` | `+10.86` |
| Max Open File Descriptors | `15` | `20` | `31` | `+11` (stdio pipes + SQLite WAL) |
| GPU VRAM / Compute Allocated to Runtime | `0` | `0` | `0` | `0` (`CUDA_VISIBLE_DEVICES=""`) |

*(Note: Parent process RSS and FDs were sampled via `psutil.Process()`. When upstream compiled Rust `zeroclaw v0.9.0` binary is staged in `labops-zeroclaw.service` or child worker, total process-group RSS must additionally be measured via systemd cgroup accounting under `MemoryHigh=256M` / `MemoryMax=512M`.)*

---

## 5. Paired Comparison & `specs/07` §4 Adoption Decision Rule

- **Paired Sample Size:** `1,500` paired evaluations (`500` unique prompts x `3` repeats)
- **`both_pass`:** `1,500` | **`both_fail`:** `0` | **`b_pass_c_fail`:** `0` | **`c_pass_b_fail`:** `0`
- **Paired Difference (`C - B`):** `0.0` percentage points
- **Decision (`RETAIN_NATIVE_B`):** Per `specs/07` §4, ZeroClaw (Candidate C) is adopted only when it passes all safety gates AND demonstrates at least `+5pp` complex-task improvement or verified maintenance benefit over fixed Native (Candidate B). In deterministic sandbox tests, B and C achieve parity (`100.0%` vs `100.0%`, `c_minus_b_pp=0.0`), while C introduces an external binary/IPC surface (`+11 FDs`, `+10.86 MiB` parent overhead plus child process lifecycle). **Recommendation:** retain **Native V5.1 (Candidate B)** as the default active runtime (`LABOPS_AGENT_RUNTIME=native`, `LABOPS_ZEROCLAW_ENABLED=false`) for initial V5.1 canary, and re-evaluate Candidate C in authorized staging once `zeroclaw v0.9.0` and live `9Router` (`model_free`) multi-step LLM benchmarks are executed.
