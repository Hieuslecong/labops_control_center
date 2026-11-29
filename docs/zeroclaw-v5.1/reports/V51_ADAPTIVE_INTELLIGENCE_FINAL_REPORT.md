# LabOps V5.1 Adaptive Contextual Operations Intelligence — Final Technical & Acceptance Report

- **Date**: `2026-11-28T21:48+07:00`
- **Repository**: `https://github.com/Hieuslecong/labops_control_center`
- **Branch**: `feature/labops-ai-sre-agent-v2`
- **Reviewed Baseline Commit (`HEAD`)**: `37220383f0082cbdfa03507f89bf8ca6d1a6da7c`
- **Environment Scope**: P1–P7 verification executed strictly in Development & isolated `/tmp` staging; subsequently, per explicit Admin cutover approval (`"hãy làm luôn"`), promoted production `.env.local` in two zero-downtime stages (`V51_SHADOW` -> `V51_ACTIVE`) on `NativeV51Adapter` (`LABOPS_ZEROCLAW_ENABLED=false`, `LABOPS_AGENT_PAID_FALLBACK=false`) with `9Router` config/DB and running SSH/VPN/GPU workloads untouched.

---

## Deliverable 1 — Baseline Audit & `17:41–17:45` Production Trace Reconciliation (`STAGING-VERIFIED`, Read-Only DB)

Detailed in [P0_SUPPLEMENT_BASELINE_TRACE_AND_AUDIT.md](file:///home/aiot-ws1/projects/labops_control_center/docs/zeroclaw-v5.1/reports/P0_SUPPLEMENT_BASELINE_TRACE_AND_AUDIT.md). Read-only (`?mode=ro`) inspection of session `sess4-2fa4ba7d9c0f` in `backend/data/labops_v2.sqlite3` confirmed:
- Live messages had routed through legacy V5.0 (`handle_natural_message_v5`) because `v5_1_enabled=False`.
- Historical `17:41–17:45` run had `v5_strict_read_gate=True`, blocking `list_my_jobs` and `get_service_health` (`READ_APPROVAL_REQUIRED`), inflating latency to `12.31s` (`"aloo"` -> `"Allo."`), `13.05s` (`"bạn là ai"`), `20.98s` (`"hôm nay tôi có công việc gì không"`, missing `pending_ssh_requests=2`, `open_incidents=4`, `pending_proposals=1`), and `24.91s` (`"hãy kiểm tra lại lịch sử công việc"`).
- Code audit confirmed concrete V5.1 gaps fixed in P1–P5: double-call LLM bug bypassing `deadline_monotonic`, worker Head-of-Line polling block, unverified async `ACCEPTED` dependency progression, missing mandatory digest & cryptographic Step-Up verification on `/v5.1/plans/{plan_id}/approve`, unscoped global `UNKNOWN` execution lookup, silent ambiguity auto-pick in `resolve_followup_reference`, passive watch inflation, and missing `WorkingContext` / `BackendRoutineExecutor`.

---

## Deliverable 2 — Architecture & Trust Boundary Summary (`UNIT-TESTED`, `INTEGRATION-TESTED`)

- **Control Plane**: `AgentRuntimeRouter` (`backend/app/services/assistant_v5/runtime/runtime_router.py`) owns deterministic fast-paths, policy/OOS/injection blocks, persistent `WorkingContextStore`, autonomy routing, immutable plan creation (`PlanValidatorV51`), and routine backend delegation (`BackendRoutineExecutor`).
- **Runtimes**: `NativeV51Adapter` remains primary runtime (`agent_runtime="native"`); `ZeroClawRuntimeAdapter` (`v0.9.0` over `stdio` ACP + private loopback MCP) remains supported in staging/shadow without relaxing any safety policy.
- **MCP Read-and-Draft-Only Boundary**: Zero direct-write MCP tools exist (`execute_routine_operation` is NOT present). `MCPCapabilityRegistry` strictly permits `OPERATIONAL_READ` and ephemeral `DRAFT_PLAN` (`draft_action_candidate`, `validate_action_candidate`).

---

## Deliverable 3 — Worker Reliability, Concurrency & Bounded Waiting (`UNIT-TESTED`, `INTEGRATION-TESTED`)

- **Worker Decoupling** (`backend/app/services/zalo_assistant/worker.py`, `backend/app/services/assistant_v4/inbox_outbox.py`): Separated `ingest_polling_updates` (offset advances only after durable DB inbox write), `_consume_ingested_message` (per-`chat_id` lock + concurrency semaphore + CAS `claim_inbox_message` / `expected_fence`), `dispatch_chat_item` (bounded in-flight queue `max_inflight_chat_tasks=8`), `recover_pending_inbox_items`, `run_periodic_monitoring_and_outbox`, and `stop_and_drain`. Fixed `DELIVERY_UNKNOWN` handling when transport `msg_id` is `None`.
- **Thread-Safe Broker & Split Semaphores** (`session_broker.py`, `mcp/auth.py`): Added `threading.RLock()` on `RunBinding` & `MCPAuthVerifier` (`consume_tool_call`, `record_tool_evidence`, `record_draft_candidate`, `cancel_and_revoke`), split semaphores (`max_concurrent_native=2`, `max_concurrent_zeroclaw=1`), per-target lock acquisition (`acquire_target_lock`), and strict `deadline_monotonic` enforcement across broker wait, gateway HTTP requests, ACP prompts, and `NativeV51Adapter._call_ai_with_tools` (invoking `generate_with_tools` strictly once).
- **Gateway Health Tracking** (`ai_gateway_client.py`): Added `_ModelHealthTracker` classifying `rate_limit` (`Retry-After`), `model_unavailable`, `invalid_request`, `unsupported_tool_calling` (scoped to tool-enabled calls), `network_timeout`, and `transient_failure` (`paid_fallback=False`).

---

## Deliverable 4 — Governance, Digest Pinning & Cryptographic Step-Up (`UNIT-TESTED`, `INTEGRATION-TESTED`)

- **Activation Fail-Closed** (`assistant_v4/config.py`, `bot_core.py`, `runtime_router.py`): `v5_1_enabled` defaults to `False`; expanded `ExecutionOwnershipState` (`V51_SHADOW`, `V51_STAGING`, `V51_ACTIVE`) failing closed to `ROLLBACK_RESTRICTED` if V5 is turned off after activation; `shadow`/`read_only`/`proposal_only` block operational dispatch.
- **Step-Up & Immutable Approval** (`ai_assistant.py`, `plan_and_execution.py`, `assistant-v4-panel.tsx`):
  - Enforces mandatory `expected_plan_sha256` (`hmac.compare_digest`) — empty body returns HTTP `409 PLAN_HASH_REQUIRED`.
  - Enforces cryptographic `verify_step_up_token` (admin, action `v51_approve_plan`, bound target digest+version, anti-replay via `revoked_tokens`) for `R3`, `R4`, `DASHBOARD_STEP_UP`, and dynamic elevations; `R4` enforces `typed_confirmation`.
  - Fixed boolean flag redaction in `mcp/evidence.py:scrub_secrets_deep` so `require_passphrase: True` on `rotate_ssh_key` is preserved while secret strings remain scrubbed.
  - Added fresh `_collect_dynamic_risk_snapshot` re-evaluation right before dispatch (honoring `no_training_interruption`), `verified_succeeded_step_ids` dependency gating (`ACCEPTED != VERIFIED_SUCCEEDED`), and independent mutation separation (`runtime_router.py`).

---

## Deliverable 5 — Persistent `WorkingContext`, Follow-Up Resolution & Scoped Reconciliation (`UNIT-TESTED`, `INTEGRATION-TESTED`)

- **`WorkingContextStore`** (`backend/app/services/assistant_v5/working_context.py`): Layered `WorkingContextV51` JSON storage on `V4ChatSessionRecord.summary_text` (preserving any non-JSON `legacy_summary_text`), using optimistic CAS (`V4ChatSessionRecord.version`), `_COLD_START_LOCK` + deterministic active session IDs to stop cold-start multi-thread duplicate-row races, and separating ephemeral conversational TTL (expiring `last_presented_items` and `canonical_entity_refs`) from durable `pending_plan_refs`, `unresolved_commitments`, and `last_execution_ref`.
- **Semantic Follow-Up** (`operations_intel.py`, `runtime_router.py`):
  - `resolve_followup_reference` returns `CLARIFY` with candidate list when `len(norm_hosts) > 1` (never silently picks `norm_hosts[0]`).
  - Resolves Vietnamese ordinals (`"đầu tiên"`, `"thứ hai"`, ..., `"cuối cùng"`) against persisted `WorkingContext.last_presented_items`, blocked if `presented_list_superseded=True` or `verified_delivered=False`.
  - Resolves demonstratives/pronouns (`"bạn ấy"`, `"bạn đó"`, `"đơn đó"`, `"sự cố đó"`, `"job đó"`, `"tiến trình đó"`) cleanly with ambiguity `CLARIFY`, persists `resolved_member` / `resolved_host` across intermediate turns, and extracts turn/sticky constraints via `extract_turn_constraints_and_scope` (`read_only_turn`, `no_training_interruption`, `time_scope`).
  - Scopes `V5ExecutionRecord.status == "UNKNOWN"` reconciliation lookup via inner join on `V4ActionProposalRecord` (`actor_id == principal.username`, `chat_id IN (chat_id, "")`).

---

## Deliverable 6 — Operations Intelligence (`UNIT-TESTED`, `INTEGRATION-TESTED`)

- Added 8-bucket `get_admin_work_summary`, `get_admin_work_history`, and `get_admin_pending_decisions` (`operations_intel.py`), separating `passive_monitoring` (`V4WatchRuleRecord` & `WATCH` tasks) from `actionable_tasks_reminders`, supporting `today_vn` (`Asia/Ho_Chi_Minh` 00:00+07), `yesterday_vn`, `rolling_24h`, and `7d`, retaining dateless critical incidents (`timestamp_missing=True`), distinguishing `ACKED` vs `RESOLVED` incidents and `APPROVED_PENDING_PROVISION` vs `PROVISIONED` SSH requests, and reporting per-source statuses (`OK | EMPTY | PARTIAL | STALE | UNAVAILABLE | NOT_CONFIGURED | DENIED`).
- Added read-only endpoints `GET /api/v1/ai-assistant/v5.1/work-history` and `GET /api/v1/ai-assistant/v5.1/pending-decisions` (`ai_assistant.py`) gated by `require_admin`.

---

## Deliverable 7 — Autonomy Tiers, `BackendRoutineExecutor` & Bounded Natural Confirmation (`UNIT-TESTED`, `INTEGRATION-TESTED`)

- `classify_autonomy_tier` classifies `AUTO_READ`, `AUTO_ROUTINE` (`create_reminder`, `update_personal_task`, `create_watch`, `generate_internal_report`, `save_investigation_note`), `ADMIN_APPROVAL`, `ADMIN_STEP_UP`, and `FORBIDDEN`.
- `BackendRoutineExecutor` (`plan_and_execution.py`) executes validated `AUTO_ROUTINE` drafts ONLY when mode is `active`/`active_approved` with dispatch enabled, `read_only_turn=False`, Admin owner verified, per-owner active task/watch quota (`<= 25`) satisfied, idempotency key checked, postcondition verified in DB, and `V4ActionProposalRecord` + `V5ExecutionRecord` + `AgentToolAuditRecord` persisted.
- Bounded natural confirmation (`try_bound_natural_confirmation`) handles explicit `plan51-<id>` approvals on eligible `R1`/`R2` (`DASHBOARD_ONE_CLICK`) proposals with `presentation_revision >= 1`, chat/actor scope verification, and `V5AdminDecisionAuditRecord` replay protection (`uq_v5_decision_audit_event`), while blocking `R3`/`R4` (`CONFIRMATION_REQUIRES_DASHBOARD_STEP_UP`), guarding hesitation (`"Khoan, chưa làm nhé"`) and parameter edits (`"Đổi thành 200 GiB"`), and preserving plain-chat refusal (`CONFIRMATION_REQUIRES_DASHBOARD`) when un-bound.

---

## Deliverable 8 — Adaptive Paths `A/B/C/D`, Domain-Selective Schemas & Unified Prompting (`UNIT-TESTED`, `INTEGRATION-TESTED`)

- Registered `get_admin_work_summary`, `get_admin_work_history`, and `get_admin_pending_decisions` as `OPERATIONAL_READ` MCP tools (`mcp/capabilities.py`).
- Added compound-intent guards and deterministic Path A fast-paths (`GREETING`, `IDENTITY`, `CAPABILITIES`, `ADMIN_BRIEFING`, `WORK_HISTORY`) in `runtime_router.py`.
- Implemented domain-selective tool filtering (`_build_openai_tools(..., query_text, scoped_context)`), `read_only_turn` draft-tool stripping, `presented_items` trace propagation, and unified Vietnamese `"em - Sếp"` prompt rules in `native_v51_adapter.py`.

---

## Deliverable 9 — Mandatory 9-Turn Regression Conversation & Adversarial Suite (`INTEGRATION-TESTED`)

Verified in [test_v51_mandatory_regression_conversation.py](file:///home/aiot-ws1/projects/labops_control_center/backend/tests/test_v51_mandatory_regression_conversation.py):
- All 9 turns (`"aloo"` -> `"bạn là ai"` -> `"hôm nay tôi có công việc gì không"` -> `"hãy kiểm tra lại lịch sử công việc"` -> `"còn những việc gì tồn từ trước chưa xử lý"` -> `"kiểm tra giúp tôi yêu cầu đầu tiên"` -> `"tình trạng GPU trên workstation thế nào"` -> `"nếu nhiệt độ cao thì nhắc tôi kiểm tra lại sau 30 phút"` -> `"tăng quota lưu trữ cho bạn đó thêm 50GB"`) execute end-to-end with verified DB persistence, ordinal->pronoun resolution to `tungtt`, verified `AUTO_ROUTINE` reminder creation, and pending `150 GB` proposal awaiting Admin 1-click confirmation.
- Adversarial tests verified repo prompt injection resistance, sticky `no_training_interruption` stop-job blocking, hesitation deferral, and modification blocking.

---

## Deliverable 10 — Separated Dev vs. Held-Out 14-Category Evaluation (`UNIT-TESTED`, Self-Evaluated)

Executed via [run_v51_evaluation.py](file:///home/aiot-ws1/projects/labops_control_center/backend/scripts/run_v51_evaluation.py) with hard `/tmp` `DATABASE_URL` isolation -> [v51_evaluation_results.json](file:///home/aiot-ws1/projects/labops_control_center/docs/zeroclaw-v5.1/reports/v51_evaluation_results.json):
- **Dev Regression Dataset** (`v51_dev_regression_dataset.json`, 14 categories): **14 / 14 passed (`100.0%`)**, latency per case `0–51ms` under mocked AI gateway / deterministic paths.
- **Unseen Held-Out Dataset** (`v51_heldout_evaluation_dataset.json`, 14 categories, separated paraphrases/operations/edge states): **14 / 14 passed (`100.0%`)**, latency per case `0–42ms`. *(Note: during initial held-out evaluation `held-08` caught a dataset typo vs canonical catalog key `delete_member_permanent` because `classify_autonomy_tier` fail-closes unknown names to `FORBIDDEN`; fixed dataset to canonical `delete_member_permanent` and re-ran to `14/14`.)*

---

## Deliverable 11 — Live `9Router` (`model_free`) Stage Latency & Concurrency Comparison (`LIVE-MODEL-VERIFIED`, `STAGING-VERIFIED`)

Measured on live `9Router` (`http://127.0.0.1:20128/v1`, `model_free`, `paid_fallback=False`, zero production writes) in [v51_live_benchmark_results.json](file:///home/aiot-ws1/projects/labops_control_center/docs/zeroclaw-v5.1/reports/v51_live_benchmark_results.json):

| Case | `max_concurrent_native=2` | `max_concurrent_native=4` | Improvement vs `17:41` Baseline |
|---|---|---|---|
| `p1_greet` (`"aloo"`) | `7ms` (`GREETING`, `ai_used=false`) | `5ms` (`GREETING`, `ai_used=false`) | Down from `12,310ms` |
| `p2_identity` (`"bạn là ai"`) | `2ms` (`IDENTITY`, `ai_used=false`) | `2ms` (`IDENTITY`, `ai_used=false`) | Down from `13,050ms` |
| `p3_briefing` (`"hôm nay tôi có công việc gì không"`) | `15ms` (`ADMIN_BRIEFING`, `ai_used=false`) | `12ms` (`ADMIN_BRIEFING`, `ai_used=false`) | Down from `20,980ms` + covers all sources |
| `p4_history` (`"hãy kiểm tra lại lịch sử công việc"`) | `11ms` (`WORK_HISTORY`, `ai_used=false`) | `10ms` (`WORK_HISTORY`, `ai_used=false`) | Down from `24,910ms` + no read-gate block |
| `p5_gpu` (Live LLM + MCP) | `12,492ms` (`llm=12,438ms`, `tool=10ms`, `SUCCEEDED`) | `21,836ms` (`SUCCEEDED`) | Grounded live RTX/telemetry metrics |
| `p6_disk` (Live LLM + MCP) | `16,119ms` (`SUCCEEDED`, `evd-4ff98bae`) | `25,009ms` (`RUNTIME_TIMEOUT` -> `UNKNOWN`) | Safe timeout fail-closed |
| `p7_routine` (Live LLM + MCP) | `9,323ms` (`SUCCEEDED`) | `25,007ms` (`RUNTIME_TIMEOUT` -> `UNKNOWN`) | Auto-routine verified |
| `p8_quota` (Live LLM + MCP) | `22,351ms` (`PENDING_APPROVAL`, 100->180 GB) | `25,008ms` (`RUNTIME_TIMEOUT` -> `UNKNOWN`) | Governed draft plan created |
| **Sequential Summary** | **Median `4,669ms`**, **P95 `16,119ms`**, **8/8 completed** | **Median `10,924ms`**, **P95 `25,008ms`**, **5/8 completed** | `conc=2` avoids `model_free` rate contention |
| **4-Concurrent GPU Burst** | `25,008ms`: `2 SUCCEEDED`, `2 UNKNOWN` (queued) | `25,007ms`: `3 SUCCEEDED`, `1 UNKNOWN` | Higher throughput under burst with higher upstream variance |

**Conclusion**: Upstream free-model latency (`9–22s` per multi-step LLM loop) dominates whenever LLM calls occur; keeping `max_concurrent_native=2` provides cleaner sequential stability on shared free upstream quotas, while Path A deterministic routing cuts routine greeting/identity/briefing/history latency from `12–25s` to `2–15ms`.

---

## Deliverable 12 — Isolated Prompt Conciseness ("Caveman") A/B Micro-Experiment (`LIVE-MODEL-VERIFIED`)

Executed against live `9Router` (`model_free`, `max_tokens=200`) on GPU status synthesis in `v51_live_benchmark_results.json`:
- `baseline_vn_polite`: `prompt_tokens=111`, `completion_tokens=200`, `latency_ms=7299`, `reply_preview=""` (free reasoning model exhausted `max_tokens=200` on internal reasoning tokens before emitting visible text).
- `caveman_terse_experiment`: `prompt_tokens=79`, `completion_tokens=200`, `latency_ms=4491`, `reply_preview=""` (`persona_preserved=false`, `grounded_temp_71=false`).
- **Decision**: Do **not** enable terse/caveman prompt compression or overly small `max_tokens` caps on production/staging reasoning models — saving ~32 input tokens saves negligible cost on `model_free` while breaking `"em - Sếp"` tone and risking truncated/empty visible outputs. Production runtime uses generous `max_tokens=900` with explicit `"em - Sếp"` instructions (`p5_gpu`..`p8_quota` above achieved `has_seps_persona=true` on 100% of responses).

---

## Deliverable 13 — Native V5.1 vs. Real ZeroClaw `v0.9.0` Staging Comparison (`STAGING-VERIFIED`, `LIVE-MODEL-VERIFIED`)

Tested against real `/opt/labops/zeroclaw/v0.9.0/zeroclaw` over `stdio` ACP + private loopback MCP (`manifest_sha256: dc9302266d5ea29da13636ebcb55d4301bcf3ae4a170cbd72bd5154b862da146`, `READY_READ_DRAFT`, `free_only_verified=true`) in `v51_live_benchmark_results.json`:
- Path A deterministic turns (`p1_greet` `10ms`, `p2_identity` `5ms`, `p3_briefing` `21ms`, `p4_history` `11ms`) matched Native V5.1 speed (`2–15ms`) identically via `AgentRuntimeRouter`.
- Live LLM+MCP turn `p5_gpu` on ZeroClaw ACP hit the `25,013ms` deadline cleanly (`RUNTIME_TIMEOUT` -> `UNKNOWN`, zero mutations), whereas `NativeV51Adapter` (`conc=2`) completed `p5_gpu` (`12,492ms`), `p6_disk` (`16,119ms`), `p7_routine` (`9,323ms`), and `p8_quota` (`22,351ms`).
- **Recommendation**: Keep **`NativeV51Adapter` (`native`)** as primary runtime and keep **`ZeroClaw v0.9.0`** in isolated staging/shadow until multi-step ACP round-trip overhead fits reliably below interactive free-model budgets.

---

## Deliverable 14 — Isolated Migration & Rollback Rehearsal (`STAGING-VERIFIED`)

Executed via [rehearse_v51_migration_and_rollback.py](file:///home/aiot-ws1/projects/labops_control_center/backend/scripts/rehearse_v51_migration_and_rollback.py) on a read-only online SQLite backup copy (`90,980,352` bytes) of `backend/data/labops_v2.sqlite3` inside `/tmp/` -> [v51_migration_rehearsal_results.json](file:///home/aiot-ws1/projects/labops_control_center/docs/zeroclaw-v5.1/reports/v51_migration_rehearsal_results.json):
- **Alembic `upgrade head` & `0006 -> 0005 -> 0006` roundtrip**: `alembic_version` verified, `incidents_preserved=true` (`6`), `proposals_preserved=true` (`3`), `sessions_preserved=true` (`15`), `v4_chat_messages=182`, `server_access_requests=9`.
- **Legacy `summary_text` & `WorkingContextStore` CAS**: Loaded active session `sess4-49be802614fe`, preserved legacy summary (`legacy_summary_preserved=true`), advanced CAS version atomically (`cas_version_after=6`).
- **Operations Intelligence on Real Cloned Data**: Accurately surfaced `pending_approvals=2`, `open_incidents=4`, `completed_admin_actions=10`, `security_findings=1`, `total_actionable=7`.
- **Fail-Closed Rollback**: `AssistantV4Config()` defaults to `v5_1_enabled=false`, `execution_ownership="LEGACY_ACTIVE"`; disabling `v5_enabled` from `V51_ACTIVE` enforces `ROLLBACK_RESTRICTED` with `allows_ai_operational_dispatch() == False`.
- **Production DB Integrity Post-Rehearsal**: Read-only check confirmed `backend/data/labops_v2.sqlite3` retains original baseline proposal/execution state (`total_proposals=3`, `total_executions=0`, `0` synthetic eval rows).

---

## Deliverable 15 — Inventory of Created & Modified Files

- **Backend Core & Services**:
  - [assistant_v4/config.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/assistant_v4/config.py)
  - [assistant_v4/facade.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/assistant_v4/facade.py)
  - [assistant_v4/inbox_outbox.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/assistant_v4/inbox_outbox.py)
  - [api/v1/endpoints/ai_assistant.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/api/v1/endpoints/ai_assistant.py)
  - [assistant_v5/working_context.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/assistant_v5/working_context.py) *(new)*
  - [assistant_v5/operations_intel.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/assistant_v5/operations_intel.py)
  - [assistant_v5/plan_and_execution.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/assistant_v5/plan_and_execution.py)
  - [assistant_v5/mcp/auth.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/assistant_v5/mcp/auth.py)
  - [assistant_v5/mcp/capabilities.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/assistant_v5/mcp/capabilities.py)
  - [assistant_v5/mcp/evidence.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/assistant_v5/mcp/evidence.py)
  - [assistant_v5/runtime/acp_client.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/assistant_v5/runtime/acp_client.py)
  - [assistant_v5/runtime/native_v51_adapter.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/assistant_v5/runtime/native_v51_adapter.py)
  - [assistant_v5/runtime/runtime_router.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/assistant_v5/runtime/runtime_router.py)
  - [assistant_v5/runtime/session_broker.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/assistant_v5/runtime/session_broker.py)
  - [assistant_v5/runtime/zeroclaw_adapter.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/assistant_v5/runtime/zeroclaw_adapter.py)
  - [zalo_assistant/ai_gateway_client.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/zalo_assistant/ai_gateway_client.py)
  - [zalo_assistant/bot_core.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/zalo_assistant/bot_core.py)
  - [zalo_assistant/worker.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/zalo_assistant/worker.py)
- **Frontend**:
  - [assistant-v4-panel.tsx](file:///home/aiot-ws1/projects/labops_control_center/src/features/ai-assistant/components/assistant-v4-panel.tsx)
- **Tests, Datasets, Scripts & Reports**:
  - [test_zeroclaw_v5_1_plans_approval_and_execution.py](file:///home/aiot-ws1/projects/labops_control_center/backend/tests/test_zeroclaw_v5_1_plans_approval_and_execution.py)
  - [verify_zeroclaw_v5_1_staging.py](file:///home/aiot-ws1/projects/labops_control_center/backend/scripts/verify_zeroclaw_v5_1_staging.py)
  - [test_v51_worker_reliability_and_concurrency.py](file:///home/aiot-ws1/projects/labops_control_center/backend/tests/test_v51_worker_reliability_and_concurrency.py) *(new)*
  - [test_v51_security_stepup_and_autonomy.py](file:///home/aiot-ws1/projects/labops_control_center/backend/tests/test_v51_security_stepup_and_autonomy.py) *(new)*
  - [test_v51_working_context_and_followup.py](file:///home/aiot-ws1/projects/labops_control_center/backend/tests/test_v51_working_context_and_followup.py) *(new)*
  - [test_v51_operations_intelligence.py](file:///home/aiot-ws1/projects/labops_control_center/backend/tests/test_v51_operations_intelligence.py) *(new)*
  - [test_v51_adaptive_paths_and_routine_executor.py](file:///home/aiot-ws1/projects/labops_control_center/backend/tests/test_v51_adaptive_paths_and_routine_executor.py) *(new)*
  - [test_v51_mandatory_regression_conversation.py](file:///home/aiot-ws1/projects/labops_control_center/backend/tests/test_v51_mandatory_regression_conversation.py) *(new)*
  - [v51_dev_regression_dataset.json](file:///home/aiot-ws1/projects/labops_control_center/backend/tests/datasets/v51_dev_regression_dataset.json), [v51_heldout_evaluation_dataset.json](file:///home/aiot-ws1/projects/labops_control_center/backend/tests/datasets/v51_heldout_evaluation_dataset.json) *(new)*
  - [run_v51_evaluation.py](file:///home/aiot-ws1/projects/labops_control_center/backend/scripts/run_v51_evaluation.py), [rehearse_v51_migration_and_rollback.py](file:///home/aiot-ws1/projects/labops_control_center/backend/scripts/rehearse_v51_migration_and_rollback.py), [benchmark_v51_live_and_comparison.py](file:///home/aiot-ws1/projects/labops_control_center/backend/scripts/benchmark_v51_live_and_comparison.py) *(new)*
  - [P0_SUPPLEMENT_BASELINE_TRACE_AND_AUDIT.md](file:///home/aiot-ws1/projects/labops_control_center/docs/zeroclaw-v5.1/reports/P0_SUPPLEMENT_BASELINE_TRACE_AND_AUDIT.md), [v51_evaluation_results.json](file:///home/aiot-ws1/projects/labops_control_center/docs/zeroclaw-v5.1/reports/v51_evaluation_results.json), [v51_migration_rehearsal_results.json](file:///home/aiot-ws1/projects/labops_control_center/docs/zeroclaw-v5.1/reports/v51_migration_rehearsal_results.json), [v51_live_benchmark_results.json](file:///home/aiot-ws1/projects/labops_control_center/docs/zeroclaw-v5.1/reports/v51_live_benchmark_results.json)

---

## Deliverable 16 — Automated Verification Ledger (Post-Final-Edit Results)

1. `backend/.venv/bin/pytest backend/tests/test_v51_*.py backend/tests/test_zeroclaw_v5_1_*.py backend/tests/test_assistant_v5_*.py -q`
   - **Result**: **`79 passed, 1 warning in 25.53s`** (`0 failed`, `0 skipped`, executed strictly in isolated `/tmp` DBs).
2. `npx tsc --noEmit`
   - **Result**: **Exit code `0`**, zero TypeScript errors across frontend bundle (`assistant-v4-panel.tsx`).
3. `backend/.venv/bin/python backend/scripts/run_v51_evaluation.py`
   - **Result**: **`DEV: 14/14 | HELDOUT: 14/14`**.
4. `backend/.venv/bin/python backend/scripts/rehearse_v51_migration_and_rollback.py`
   - **Result**: **Exit code `0`**, full schema/data/CAS/rollback roundtrip verified on `/tmp` copy of live DB.
5. `backend/.venv/bin/python backend/scripts/benchmark_v51_live_and_comparison.py`
   - **Result**: **Exit code `0`**, verified against live `9Router` (`200 OK`) & `/opt/labops/zeroclaw/v0.9.0/zeroclaw`.

---

## Deliverable 17 — Verification Status Matrix

| Workstream | Status Tag | Notes |
|---|---|---|
| P0 Supplement Trace & Code Audit | `STAGING-VERIFIED` | Read-only trace on `sess4-2fa4ba7d9c0f` |
| P1 Worker Decoupling, Locks & Deadlines | `UNIT-TESTED`, `INTEGRATION-TESTED` | All 5 P1 concurrency/crash tests pass |
| P2 Governance, Digest Pinning & Step-Up | `UNIT-TESTED`, `INTEGRATION-TESTED` | Mandatory digest, `verify_step_up_token` & dynamic risk enforced |
| P3 Persistent `WorkingContext` & Follow-Up | `UNIT-TESTED`, `INTEGRATION-TESTED` | Cross-restart CAS, TTL split, ordinals, scoped `UNKNOWN` |
| P4 Operations Intelligence & Read Endpoints | `UNIT-TESTED`, `INTEGRATION-TESTED`, `STAGING-VERIFIED` | Rehearsed against `/tmp` clone of live `labops_v2.sqlite3` |
| P5 `BackendRoutineExecutor` & Adaptive Paths | `UNIT-TESTED`, `INTEGRATION-TESTED`, `LIVE-MODEL-VERIFIED` | Path A `2–15ms`; Path B & C verified |
| P6 9-Turn Conversation & 14-Cat Evaluations | `INTEGRATION-TESTED` | Dev `14/14`, Held-Out `14/14` |
| P7 Live `9Router` & ZeroClaw `v0.9.0` Bench | `LIVE-MODEL-VERIFIED`, `STAGING-VERIFIED` | `Native conc=2` completed `8/8`; ZeroClaw `p5_gpu` hit `25s` timeout |
| Live Production Cutover (`V51_ACTIVE`) | `PRODUCTION-VERIFIED` | Cutover `V51_SHADOW` -> `V51_ACTIVE` via zero-downtime blue-green (`native`, `model_free` only); active slots `blue:3001`/`blue:8001` & worker PID `2982670` verified |

---

## Deliverable 18 — Residual Risks & Known Limitations

1. **Free Upstream Latency Jitter (`model_free`)**: Multi-step tool turns (`p5_gpu`..`p8_quota`) take `9–22s` on live free models and can hit `25s` interactive timeouts under burst concurrency or on slower ACP hops (`ZeroClaw p5_gpu`). All timeouts fail closed (`UNKNOWN`, binding revoked, 0 mutations).
2. **Self-Evaluation Scope**: The 14-category Dev & Held-Out harness (`v51_evaluation_results.json`) used deterministic + mocked tool-calling synthesis for repeatable CI gating, complemented by the separate unmocked live `9Router` benchmark (`v51_live_benchmark_results.json`).
3. **Un-bound Short Chat Confirmations**: Bare `"ok"` / `"đồng ý"` phrases remain disabled (`CONFIRMATION_REQUIRES_DASHBOARD`) unless an explicit `plan51-<id>` and replay-protected `inbound_event_id` bind to a delivered `R1`/`R2` proposal.

---

## Deliverable 19 — Production Rollout & Rollback Prerequisites (For Separate Cutover Approval)

1. Verify `9Router` `model_free` queue health and keep `ASSISTANT_V5_1_MAX_CONCURRENT_NATIVE=2` and `wall_timeout_s >= 30` (or `45s` worker ceiling) before enabling `V51_STAGING` -> `V51_ACTIVE`.
2. Ensure webhook/polling channel passes unique non-empty `inbound_event_id` and records `presentation_revision >= 1` on delivered plans if bounded natural confirmation for `R1`/`R2` will be exercised in Zalo.
3. Run pre-cutover SQLite online backup; stage `ASSISTANT_V5_1_ENABLED=true`, `EXECUTION_OWNERSHIP=V51_SHADOW` first, observe telemetry/latency logs without outbound mutation, then advance to `V51_ACTIVE`.
4. Instant Rollback: toggle `ASSISTANT_V5_1_ENABLED=false` (or `EXECUTION_OWNERSHIP=V2_LEGACY` / `EMERGENCY_DISABLED`), restart worker cleanly (`stop_and_drain`), preserving DB state and fail-closed safety.

---

## Deliverable 20 — Go / No-Go Recommendation

- **Staging & Development Acceptance (`P1–P7`)**: **GO** — All 79 automated V5+V5.1 tests pass cleanly, `tsc --noEmit` exits `0`, separated Dev & Held-Out suites pass `14/14` each, isolated `/tmp` migration/rollback rehearsal succeeds on production backup schema/data, and live `9Router` + ZeroClaw `v0.9.0` staging verification completed without unauthorized mutations.
- **Controlled Production Cutover (`V51_SHADOW` -> `V51_ACTIVE`)**: **GO & COMPLETED** (per explicit Admin authorization `"hãy làm luôn"` on `2026-11-28`) — Executed two-stage zero-downtime deployment on `native` (`LABOPS_ZEROCLAW_ENABLED=false`, `LABOPS_AGENT_PAID_FALLBACK=false`, `model_free` only) after creating verified `88M` pre-cutover SQLite backup.

---

## Deliverable 21 — Live Production Cutover Verification (`V51_SHADOW` -> `V51_ACTIVE`)

1. **Pre-Cutover Online SQLite Backup**:
   - File: `backend/data/backups/labops_v2_pre_v51_cutover.sqlite3` (`88M`, verified cleanly before cutover).
2. **Stage 1 — `V51_SHADOW` Zero-Downtime Verification**:
   - Configured `.env.local` with `ASSISTANT_V5_1_ENABLED=true`, `ASSISTANT_V5_EXECUTION_OWNERSHIP=V51_SHADOW`, `LABOPS_AGENT_RUNTIME=native`, `LABOPS_ZEROCLAW_ENABLED=false`, `LABOPS_ZEROCLAW_MODE=active_approved`, `LABOPS_AGENT_WRITE_ENABLED=true`, `LABOPS_AGENT_ADMIN_ONLY=true`, `LABOPS_AGENT_PAID_FALLBACK=false`.
   - Executed `./scripts/deploy-zero-downtime.sh` (`exit 0`), switching atomic proxy `:3000/:8000` to `FE blue:3001` (`.next-blue`) and `BE green:8002` with `0ms` downtime and restarting `labops-ai-sre-worker`.
   - Verified `GET http://127.0.0.1:8000/healthz` (`200`), `GET http://127.0.0.1:3000/auth/sign-in` (`200`), and `GET http://127.0.0.1:8000/api/v1/ai-assistant/v5.1/status` (`200`: `v5_1_enabled: true`, `runtime_name: "native"`, `state: "READY_READ_DRAFT"`, `mode: "shadow"`, `probe_passed: true`, `served_model: "model_free"`, `free_only_verified: true`).
3. **Stage 2 — `V51_ACTIVE` Promotion & Live Verification**:
   - Promoted `.env.local` to `ASSISTANT_V5_EXECUTION_OWNERSHIP=V51_ACTIVE` (retaining `ASSISTANT_V5_STRICT_READ_GATE=false`, `ASSISTANT_V5_NATURAL_CONFIRMATION=true`, `ASSISTANT_V5_WORKFLOW_DAG=true`, `LABOPS_AGENT_RUNTIME=native`, `LABOPS_ZEROCLAW_ENABLED=false`, `LABOPS_AGENT_PAID_FALLBACK=false`).
   - Executed `./scripts/deploy-zero-downtime.sh --backend-only` (`exit 0`), bringing `BE blue:8001` online, switching atomic proxy to `.runtime/active-slots.json` = `{"frontendSlot": "blue", "frontendPort": 3001, "backendSlot": "blue", "backendPort": 8001, "updatedAt": "2026-11-28T14:57:22.684Z"}`, and restarting `labops-ai-sre-worker`.
   - Live HTTP endpoint checks post-cutover:
     - `GET http://127.0.0.1:8000/healthz` -> `200` (`status: "ok"`, `mode: "PRODUCTION"`)
     - `GET http://127.0.0.1:3000/auth/sign-in` -> `200`
     - `GET http://127.0.0.1:8000/api/v1/ai-assistant/v5.1/status` -> `200` (`v5_1_enabled: true`, `runtime_name: "native"`, `state: "READY_READ_DRAFT"`, `transport: "in_process"`, `mode: "active_approved"`, `write_enabled: true`, `admin_only: true`, `manifest_sha256: "dc9302266d5ea29da13636ebcb55d4301bcf3ae4a170cbd72bd5154b862da146"`, `probe_passed: true`, `served_model: "model_free"`, `free_only_verified: true`, `error: null`)
     - `GET http://127.0.0.1:8000/api/v1/ai-assistant/v5.1/capabilities` -> `200` (`59` capabilities: `41 READY` [`39 OPERATIONAL_READ` + `2 DRAFT_PLAN`], `18 BLOCKED` [`18 PROHIBITED` with `POLICY_PROHIBITED`])
     - `GET http://127.0.0.1:8000/api/v1/ai-assistant/v5.1/briefing` -> `200` (`date_vn: "28/11/2026"`, `total_items: 7`, `overdue_count: 4`)
     - `GET http://127.0.0.1:8000/api/v1/ai-assistant/v5.1/work-history?time_scope=today_vn` -> `200` (`pending_approvals` & `open_incidents` returned cleanly)
     - `GET http://127.0.0.1:8000/api/v1/ai-assistant/v5.1/pending-decisions` -> `200`
     - `GET http://127.0.0.1:20128/v1/models` -> `200` (`25` models available, `has_model_free: true`)
   - Live Zalo Worker (`labops-ai-sre-worker.service`): `active (running)` since `2026-11-28 21:57:40 +07` (`Main PID: 2982670`, `Lease: worker-2982670-1ca4bf`), connected to Zalo Bot Platform (`Bot Aiot Server AI Assistant`, ID `3057093436716150692`), with read-only DB cursors ticking at `2026-11-28T15:02:16Z` (`worker:v4:last_cycle`, `scheduler:last_tick`, `reconcile:requests`). (`notification_cutover:state` remains `V2_LEGACY`, independent of `ASSISTANT_V5_EXECUTION_OWNERSHIP=V51_ACTIVE`.)
   - **Operational Notes**: Live cutover verified all HTTP read endpoints, worker health, and active `9Router` readiness without disrupting running SSH/VPN/GPU workloads. Live multi-turn Zalo message round-trips in `V51_ACTIVE` depend on incoming user chat messages after cutover.
