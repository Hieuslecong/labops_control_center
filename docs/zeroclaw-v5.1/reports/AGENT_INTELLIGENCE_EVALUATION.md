# AGENT INTELLIGENCE EVALUATION REPORT (LABOPS V5.1)

**Overall Status:** `PARTIAL` — Persona, scoped safety refusals, real multi-step MCP reasoning, 12-domain Knowledge Pipeline (RAG), and single-click proposal generation verified `PASS` in unit tests and staging E2E; full 24-case comparative live-LLM scoring is `PARTIAL` due to `9Router` `model_free` upstream unavailability (`HTTP 400`) mid-benchmark.

---

## 1. Domain Specialization, Persona & Scoped Boundaries (`PASS`)

- **Persona & Addressing:** Responses consistently address verified Admin as `"Sếp"` and self-reference as `"em"` in Vietnamese operational prose across [runtime_router.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/assistant_v5/runtime/runtime_router.py), [native_v51_adapter.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/assistant_v5/runtime/native_v51_adapter.py), and [zeroclaw_adapter.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/assistant_v5/runtime/zeroclaw_adapter.py).
- **Non-Chatbot Enforcement:** `_OOS_PATTERNS` rejects off-topic requests (paper summaries, general programming tutorials, Python stock scraping scripts caught by `IND-04`), while `_is_diagnostic_power_question` ensures diagnostic questions (`"có đang bị tắt nguồn vật lý không..."`, caught by `IND-05`) route to telemetry reads instead of false `POLICY_BLOCKED`.

---

## 2. Multi-Step Tool Use & Reasoning (`PASS` on Healthy Live Turns & Tests)

- **Real ZeroClaw (`v0.9.0`):** In [staging_e2e_evidence.json](file:///home/aiot-ws1/projects/labops_control_center/docs/zeroclaw-v5.1/reports/staging_e2e_evidence.json), Turn 1 dynamically invoked `get_gpu_metrics` -> `get_gpu_processes` -> `get_node_status`; Stage 5 accurately resolved `tungtt` current quota (`100 GB`) + delta (`+50 GB`) and drafted `update_storage_quota(quota_gb=150)`.
- **Native V5.1 Bounded LLM Loop (`Candidate B`):** [native_v51_adapter.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/assistant_v5/runtime/native_v51_adapter.py) executes multi-step OpenAI function-calling (`max_llm_calls=6`, `max_tool_calls=12`, deadline check, no-progress repeated-call breaker). Verified in [test_zeroclaw_v5_1_knowledge_and_native_loop.py](file:///home/aiot-ws1/projects/labops_control_center/backend/tests/test_zeroclaw_v5_1_knowledge_and_native_loop.py) and live `IND-06` (`4` LLM hops, `6` tool calls).

---

## 3. System-Aware 12-Domain RAG (`LabOpsKnowledgePipeline`) (`PASS`)

Implemented in [knowledge_pipeline.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/assistant_v5/knowledge_pipeline.py) and wired to `search_knowledge` in [capabilities.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/assistant_v5/mcp/capabilities.py):
- **12 Covered Domains:** `architecture`, `servers`, `gpu_storage`, `docker`, `security`, `repository`, `incidents`, `approval`, `members`, `daily_ops`, `zeroclaw`, `audit_history`.
- **Provenance & Trust Separation:** Each chunk explicitly classifies `knowledge_kind` (`STATIC_KNOWLEDGE`, `POLICY`, `HISTORICAL_STATE`), `source_uri`, `version`, `updated_at`, `trust_boundary="UNTRUSTED_STATIC_DATA_NOT_INSTRUCTIONS"`, and `precedence_rule="LIVE_TELEMETRY_OVERRIDES_STATIC_KNOWLEDGE"`.
- **Sanitization & ACL:** Scrubs emails, phone numbers, tokens/keys before indexing; neutralizes prompt-injection text (`[NEUTRALIZED_DIRECTIVE]`) in served snippets; isolates `scope="admin"` documents from non-admin callers. Verified via unit tests and live MCP `tools/call` (`search_knowledge` -> `OK`).

---

## 4. Telemetry Honesty & Partial Data Fidelity (`PASS`)

- Fixed `map_freshness_v51("PARTIAL", observed_at)` in [evidence.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/assistant_v5/mcp/evidence.py) so partial node metrics within TTL retain `"FRESH"` while missing `observed_at` or expired timestamps return `"UNKNOWN"`/`"STALE"`.
- `IND-07..24` live multi-step scoring across B and C remains `PARTIAL` until `9Router` `model_free` upstream recovers cleanly.
