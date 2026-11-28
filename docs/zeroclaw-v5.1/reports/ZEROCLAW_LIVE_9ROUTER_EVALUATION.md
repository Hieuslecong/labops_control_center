# ZEROCLAW LIVE 9ROUTER (`model_free`) EVALUATION REPORT

**Overall Status:** `PARTIAL` — Staging `9Router` integration, tool calling, structured consent JSON, multi-turn retention, and strict `paid_fallback=False` enforcement verified `PASS` in `staging_e2e_evidence.json`; subsequent live 24-case benchmark revealed upstream `9Router` `model_free` availability instability (`HTTP 400: Upstream request failed: Model is unavailable`).

---

## 1. Free-Only Routing & Security Controls (`PASS`)

- Target Gateway: `http://127.0.0.1:20128/v1`, configured model alias `model_free`.
- `paid_fallback = False` strictly enforced across:
  1. [config.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/assistant_v4/config.py) (`enforce_paid_policy`)
  2. [ai_gateway_client.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/zalo_assistant/ai_gateway_client.py) (`_validate_free_route`)
  3. [acp_client.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/assistant_v5/runtime/acp_client.py) & [zeroclaw_adapter.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/assistant_v5/runtime/zeroclaw_adapter.py) (`PAID_FALLBACK_BLOCKED`)
  4. [native_v51_adapter.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/assistant_v5/runtime/native_v51_adapter.py)
- Credentials: `ROUTER_API_KEY` read solely in memory from environment / `.env.local` (staging TOML injects `api_key` into root:`labops-ai` `0640` file); secret scan confirms **0 keys** in logs, stdout, code, or JSON reports.

---

## 2. Live 9Router Staging Verification ([staging_e2e_evidence.json](file:///home/aiot-ws1/projects/labops_control_center/docs/zeroclaw-v5.1/reports/staging_e2e_evidence.json)) (`PASS`)

| Capability Tested | Observed Result |
|---|---|
| `/v1/models` health check | `ONLINE`, `model_available: true`, `available_models_count: 25` |
| Served free model route | `deepseek-v4.1-flash-free` (`paid_fallback_blocked: true`) |
| Live native tool calling (`generate_with_tools`) | Emitted `["get_gpu_metrics"]`, `tool_call_latency_ms: 9665` |
| Structured consent classification (`classify_natural_consent`) | Valid JSON `"decision": "APPROVE_EXACT"` |
| Multi-turn chat context retention | Retained `"workstation"` (`multi_turn_retained: true`) |
| ZeroClaw + 9Router + MCP E2E roundtrips | Completed 3+ MCP calls in real ACP session + Stage 3/4/5/6 proposals |

---

## 3. Gateway Resilience Hardening (`PASS` in Unit Tests)

Upgraded `_urlopen_json_with_retry` & `_normalize_tool_calls` in [ai_gateway_client.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/zalo_assistant/ai_gateway_client.py):
- Retries transient HTTP `{429, 502, 503, 504}`, `URLError`/`TimeoutError`, and HTTP 400 containing `"server_error"` or `"Upstream request failed"` within `deadline_monotonic`, respecting `Retry-After` headers.
- Safely isolates malformed `function.arguments` JSON via `_parse_error` without crashing the agent loop.
- Verified in unit tests (`test_zeroclaw_v5_1_knowledge_and_native_loop.py`).

---

## 4. Upstream `model_free` Outage Observed During Benchmark (`BLOCKED / UPSTREAM_UNSTABLE`)

- **Timestamp (~12:25–12:41 local time):** After completing `IND-01, 02, 04, 06` for Candidate B (`deepseek-v4.1-flash-free`) and briefly `IND-01` for Candidate C, live `http://127.0.0.1:20128/v1/chat/completions` (`model="model_free"`) began returning:
  ```json
  HTTP 400 {"error":{"message":"[400]: {\"error\":{\"type\":\"server_error\",\"message\":\"Upstream request failed: Model is unavailable.\"}}","type":"invalid_request_error","code":"bad_request"}}
  ```
- Verified via two independent minimal probes (`tools=0` and `tools=1`, plus follow-up probe at 12:34–12:41) that the outage was upstream `9Router` `model_free` unavailability (not tool-schema syntax and not paid fallback). Per LabOps policy, runtime stayed fail-closed and did **not** switch to paid models.
