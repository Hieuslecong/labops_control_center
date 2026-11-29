# Phase P0 Supplement — Revalidated Runtime Audit, Redacted Baseline Traces, Risk Register & ADR Update

- **Date**: `2026-11-28T20:45+07:00`
- **Repository**: `https://github.com/Hieuslecong/labops_control_center`
- **Branch**: `feature/labops-ai-sre-agent-v2`
- **Verified `HEAD`**: `37220383f0082cbdfa03507f89bf8ca6d1a6da7c` (clean working tree)
- **Audit Mode**: Strictly Read-Only (`?mode=ro` SQLite inspection, zero changes to production DB, `.env.local`, or `9Router` DB).

---

## 1. Distinction of Audit Findings (5-Category Classification)

| Item | Classification | Evidence Source & Verification |
|---|---|---|
| Production routed messages via **V5.0** (`handle_natural_message_v5`) instead of **V5.1** (`OperationsRouterV51`) | **Runtime-Confirmed Defect & Current Effective Configuration** | `load_assistant_v4_config().v5_1_enabled == False`, `bot_core.py:818,865`, `facade.py:254,763`; observed `v4_action_proposals` rows `act5-*` (V5.0) rather than `plan51-*` (V5.1). |
| `17:41–17:45` conversation had `strict_read_gate=True` blocking `list_my_jobs` & `get_service_health` | **Historical Configuration & Runtime-Confirmed Defect** | `agent_tool_audit` rows `taud4-75c0a988eb4` (`READ_APPROVAL_REQUIRED`) & `taud4-1762de2711a`; `v4_action_proposals` `act5-20b8955e13` & `act5-440ac76714` (`unit_kind='OPERATIONAL_READ'`). |
| `ASSISTANT_V5_STRICT_READ_GATE=false`, `ASSISTANT_V5_1_ENABLED=false`, `agent_runtime='native'`, `zeroclaw_enabled=false`, `paid_fallback=false` | **Current Effective Configuration** | Verified from `.env.local` effective flags at `3722038`. |
| `9Router` `cavemanEnabled=true` during `17:41–17:45` (`"Allo."`) | **Historical Configuration & Hypothesis Requiring Reproduction** | `cavemanEnabled` is currently `false` (changed in `3722038` work). Contribution of caveman mode vs 80-tool (`53.6 KB`) prefill latency on exact 12s turnaround requires controlled A/B benchmark in staging (Phase P7) because internal 9Router provider hop timings were not logged at `17:41`. |
| Missing `ssh_requests` / `incidents` / `proposals` in `"hôm nay tôi có công việc gì không"` | **Runtime-Confirmed Defect** | DB has `pending_ssh_requests=2`, `open_incidents=4`, `pending_proposals=1`, yet `agent_tool_audit` (`run5-21b53edfcc`) shows only `list_my_tasks` ran (`status=OK`, `duration_ms=7`) because `v5_strict_read_gate=True` restricted `PLANNING_SAFE_TOOLS`. |
| Double-call LLM bug & deadline bypass in `NativeV51Adapter._call_ai_with_tools` | **Source-Confirmed Defect** | `native_v51_adapter.py:149-166`: `try: ... except Exception: pass` catches any error (including `TimeoutError`) and re-invokes `fn` without `deadline_monotonic`. |
| Head-of-Line blocking in `ZaloPollingWorker.run_loop` | **Source-Confirmed Defect & Hypothesis Requiring Load Reproduction** | `worker.py:519-605`: synchronous `await self.process_incoming_message(...)` inside polling loop executes before telemetry, incidents, MRAM SLA, and outbox flush. |
| `POST /v5.1/plans/{plan_id}/approve` missing mandatory `expected_plan_sha256` & Step-Up token verification | **Source-Confirmed Defect** | `ai_assistant.py:1252-1276`, `plan_and_execution.py:616-624`. |
| Global un-scoped `UNKNOWN` execution lookup in `OperationsRouterV51` | **Source-Confirmed Defect** | `runtime_router.py:862-872` queries `V5ExecutionRecord.status == "UNKNOWN"` without scoping by actor/chat/session. |
| Silent pick of `norm_hosts[0]` when `len(norm_hosts) > 1` in `resolve_followup_reference` | **Source-Confirmed Defect** | `operations_intel.py:497-500`. |
| Passive watch rules conflated with actionable tasks & missing `repositories` reported as `EMPTY` | **Source-Confirmed Defect** | `operations_intel.py:227-277`. |
| Dependent workflow step proceeds after `ACCEPTED` (unverified async) | **Source-Confirmed Defect** | `plan_and_execution.py:735-789`. |
| Auto-merging all `draft_candidates` into one approval plan | **Source-Confirmed Defect** | `runtime_router.py:999-1016`. |

---

## 2. Redacted Baseline Traces (`backend/data/labops_v2.sqlite3`, Session `sess4-2fa4ba7d9c0f`, 2026-11-28)

All secrets and PII omitted/redacted; timestamps in UTC (VN = UTC+7):

1. **Turn 1 — `"aloo"`** (`inb-cca1b558afe6`)
   - Inbox ingested: `10:41:11.347 UTC` (`17:41:11.347 +07`)
   - Chat persisted: `10:41:23.487 UTC` (`+12.14s` backend + LLM inference; `0` tool calls)
   - Inbox `PROCESSED`: `10:41:23.658 UTC` (`+0.17s` outbound/DB) — **End-to-End**: `12.31s`
   - Observed reply: `"Allo."`
2. **Turn 2 — `"bạn là ai"`** (`inb-c4948a7ab22f`)
   - Inbox ingested: `10:41:32.777 UTC`
   - Chat persisted: `10:41:45.585 UTC` (`+12.81s`; `0` tool calls)
   - Inbox `PROCESSED`: `10:41:45.830 UTC` (`+0.25s`) — **End-to-End**: `13.05s`
   - Observed reply: `"Tôi là LabOps Personal AI Agent V5..."` (lacked `em — Sếp` persona).
3. **Turn 3 — `"hôm nay tôi có công việc gì không"`** (`inb-872716c5962d`)
   - Inbox ingested: `10:42:16.659 UTC`
   - Tool audit (`list_my_tasks`, `run5-21b53edfcc`): `10:42:28.074 UTC` (`+11.41s` to reach tool call; tool DB duration `7ms`)
   - Chat persisted (`2` LLM steps total): `10:42:37.470 UTC` (`+9.40s` LLM synthesis step)
   - Inbox `PROCESSED`: `10:42:37.640 UTC` (`+0.17s`) — **End-to-End**: `20.98s`
   - Coverage gap: missed `2` pending SSH requests, `4` open incidents, and `1` pending proposal in DB.
4. **Turn 4 — `"hãy kiểm tra lại lịch sử công việc"`** (`inb-abe92503e4bd`)
   - Inbox ingested: `10:43:03.280 UTC`
   - Tool audit (`list_my_jobs`, `run5-fc217c8edf`): `10:43:14.090 UTC` (`+10.81s`; `status=READ_APPROVAL_REQUIRED`, `duration_ms=0`)
   - Chat persisted + Proposal (`act5-20b8955e13`, `OPERATIONAL_READ`): `10:43:28.018 UTC` (`+13.93s`)
   - Inbox `PROCESSED`: `10:43:28.191 UTC` (`+0.17s`) — **End-to-End**: `24.91s`
   - Subsequent `"đồng ý"` (`10:43:47.018 UTC`) -> `list_my_jobs` took `290ms` at `10:43:57.134 UTC` -> `PROCESSED` `10:44:19.140 UTC` (`32.12s`).

Note on internal 9Router breakdown: Because V5.0 did not record per-hop 9Router model attempt logs or prompt/completion token timings in SQLite, exact split between prompt-prefill overhead (`53.6 KB` / 80 tools) and upstream queue time for `17:41-17:45` is marked as measured end-to-end backend+gateway span rather than guessed. Stage-level instrumentation is added in Phase P1.

---

## 3. Baseline Test Suite Verification
- Command: `backend/.venv/bin/pytest backend/tests/test_zeroclaw_v5_1_*.py backend/tests/test_assistant_v5_*.py -q`
- Result at `3722038`: **56 passed, 1 warning in 19.52s**.

---

## 4. Updated Architecture Decisions (ADR Summary) & Risk Register
- **ADR-11**: `OperationsRouterV51` is the single V5.1 control plane; activation remains gated behind explicit `v5_1_enabled` / `execution_ownership` (`LEGACY_ACTIVE`, `V5_SHADOW`, `V5_ACTIVE`, `V51_SHADOW`, `V51_STAGING`, `V51_ACTIVE`, `MIGRATION_IN_PROGRESS`, `EMERGENCY_DISABLED`, `ROLLBACK_RESTRICTED`).
- **ADR-12**: Preserve MCP Read-and-Draft-Only security boundary; implement backend `BackendRoutineExecutor` validating candidate intent, owner, scope, quota, parameters, side effects, idempotency, and audit for `AUTO_ROUTINE`.
- **ADR-13**: Reuse `V4ChatSessionRecord.summary_text` via strict JSON envelope (`WorkingContextV51`) preserving non-JSON legacy summaries, separating conversational TTL from durable unresolved commitments and proposals.
- **ADR-14**: Enforce cryptographic `verify_step_up_token` + mandatory `expected_plan_sha256` + pre-execution `evaluate_dynamic_risk` + `VERIFIED_SUCCEEDED` dependency gating in `approve_and_execute_v51_plan`.
- **ADR-15**: Preserve existing catalog/hardware risk thresholds (no invented 2000GB / 75°C / 50% rules without separate policy ADR).

### Initial Risk Register (Top Risks Tracked Across P1–P7)
1. **RISK-01 (`CRITICAL`)**: Step-Up & digest bypass on `POST /v5.1/plans/{plan_id}/approve` -> Addressed in P2.
2. **RISK-02 (`CRITICAL`)**: Worker Head-of-Line blocking & non-durable crash window -> Addressed in P1.
3. **RISK-03 (`CRITICAL`)**: Double-call LLM bug & unpropagated deadlines -> Addressed in P1.
4. **RISK-04 (`HIGH`)**: Lost context across restarts, global `UNKNOWN` lookup, ambiguous entity auto-selection -> Addressed in P3.
5. **RISK-05 (`HIGH`)**: Work-source blind spots & passive watches conflated with actionable work -> Addressed in P4.
6. **RISK-06 (`HIGH`)**: Plain chat approval safety & untrusted tool/RAG injection -> Addressed in P2 & P5.
