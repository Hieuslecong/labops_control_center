# Phase 1 & Phase 2 — PoC, Transport, Contracts & Protocol Report (LabOps V5.1)

**Date:** 2026-11-27  
**Branch:** `feature/labops-ai-sre-agent-v2`  
**Scope:** Protocol Adapters (`StdioACPClient` vs `LoopbackWSACPClient`), Private Read/Draft MCP (`2025-11-25`), Strict Data Contracts, and Isolated Process Sandbox.

---

## 1. Blockers & Verification Boundaries (Zero Exaggeration)

| Component | Verification Method | Honest Status |
|---|---|---|
| `StdioACPClient` + `LoopbackWSACPClient` + `LabOpsMCPServer` + `ActiveRunBroker` | Executed end-to-end against real subprocess ACP server ([mock_zeroclaw_acp.py](file:///home/aiot-ws1/projects/labops_control_center/backend/tests/fixtures/mock_zeroclaw_acp.py)) | **PASS** (`3/3` test functions in `test_zeroclaw_v5_1_acp_mcp_and_broker.py`) |
| Strict JSON Schemas (`action-plan`, `tool-evidence`, `task-result`) & RFC 8785 | Verified against [contracts/*.schema.json](file:///home/aiot-ws1/projects/labops_control_center/docs/zeroclaw-v5.1/contracts/action-plan.schema.json) | **PASS** (`test_contracts_json_schema_and_rfc8785_hashing`) |
| Upstream `zeroclaw` (`v0.9.0`, `6c78ba5`) compiled Rust binary | Checked via `which zeroclaw` & `cargo --version` | **BLOCKED / NOT_VERIFIED** (Binary & Rust toolchain not installed in sandbox; live install requires Admin authorization) |
| Live `9Router` `model_free` external HTTP provider | Sandbox egress blocked by security boundary (`no network access`) | **BLOCKED / NOT_VERIFIED** in sandbox; client code enforces `paid_fallback=False` |

---

## 2. Transport Decision (`ADR-002`): `stdio` vs Loopback WebSocket

Both transports are implemented in [acp_client.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/assistant_v5/runtime/acp_client.py):
- **`StdioACPClient` (Primary Selected):**
  - Long-lived isolated child subprocess (`cwd` private empty temp dir, `CUDA_VISIBLE_DEVICES=""`, `NVIDIA_VISIBLE_DEVICES="none"`, scrubbed environment stripping `SSH_AUTH_SOCK` / tokens / Docker sockets).
  - Bounded line framing (`1 MiB` limit), dedicated stderr drain thread (`deque(maxlen=50)`), re-entrant `threading.RLock`, and unbuffered `bufsize=0` raw `os.read()` + byte buffer so `session/update`, `session/request_permission`, and `mcp/call` interleaving cannot starve `selectors.DefaultSelector()`. *(Found and fixed both non-reentrant `Lock` deadlock and buffered-pipe starvation during PoC pytest testing.)*
  - Fail-closed `session/request_permission`: denies non-manifest / shell tools (`execute_arbitrary_shell` -> `granted: False`).
  - Zero listening TCP sockets exposed on host.
- **`LoopbackWSACPClient` (Secondary Comparator):**
  - Enforces loopback host (`127.0.0.1` / `localhost` / `::1`) and `Authorization: Bearer` header before WS upgrade (rejects query-string tokens at config validation & runtime).
  - Verified against `websockets 17.4` loopback server with 401 unauthorized rejection and live RPC roundtrip.

---

## 3. Private MCP Server (`2025-11-25`) & Security Proof

Implemented in [backend/app/services/assistant_v5/mcp/](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/assistant_v5/mcp/server.py):
- **Manifest Locking:** `MCPCapabilityRegistry` registers `38` read/draft tools and hashes the canonical sorted manifest into `manifest_sha256`. `ZeroClawRuntimeAdapter.startup_probe()` fails closed into `DEGRADED` if `mcpManifestSha256` mismatches (`SEED-032`).
- **Zero Mutating / Shell Tools:** `V51_PROHIBITED_OPERATIONS` (`18` operations) plus shell/sudo/raw SQL/Docker socket are never registered. `draft_action_candidate` writes ONLY to run-scoped `binding.draft_candidates` in RAM (`SEED-014..018`).
- **Run-Scoped Token Binding:** `ActiveRunBroker` & `MCPAuthVerifier` bind `(run_id, mcp_token, session_id)` to server-resolved `ZaloPrincipal` with single active turn semaphore (`max_queue=32`). Unauthenticated calls (`-32001`), model-claimed `is_admin=True` / `role="ADMIN"` (`SEED-029`), late calls after `cancel_run` (`SEED-033`, `SEED-047`), and cross-session loads (`SEED-034`) all fail closed.
- **Pre-Boundary Redaction (`SEED-031`):** `evidence.py` (`scrub_secrets_deep`) strips PEM private keys, bearer/API tokens, URL query secrets/basic auth, and canary strings BEFORE returning `ToolEvidenceV51` to model, MCP, or session memory.
- **No Paid Fallback (`SEED-048`):** `ZeroClawRuntimeAdapter` and `AssistantV4Config` forbid `paid_fallback=True` and block any response reporting `paid_fallback_used=True`.

