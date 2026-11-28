# ACP & MCP END-TO-END INTEGRATION REPORT (LABOPS V5.1)

**Overall Status:** `PASS` for real subprocess ACP stdio + loopback HTTP MCP + cross-process run-lease on staging; `BLOCKED (SUDO_PASSWORD_REQUIRED)` for host-level `labops-ai` systemd UDS socket activation.

---

## 1. ACP Transport Hardening & Dual Protocol Alignment (`PASS`)

Implemented in [acp_client.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/assistant_v5/runtime/acp_client.py), [zeroclaw_adapter.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/assistant_v5/runtime/zeroclaw_adapter.py), [runtime_router.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/assistant_v5/runtime/runtime_router.py), and [config.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/assistant_v4/config.py):

- **Real ZeroClaw v0.9.0 ACP Wire Format**:
  - `initialize`: sends integer `protocolVersion: 1`, detects `agentInfo.name == "zeroclaw-acp"`.
  - `session/new`: sends `{"cwd": self.workspace_dir}` for real ZeroClaw while preserving `{"clientSessionId": ...}` for `mock_zeroclaw_acp.py`.
  - `session/prompt`: sends array content blocks `[{"type": "text", "text": ...}]`, assembles streamed `session/update` (`agent_message_chunk`, `agent_thought_chunk`, `tool_call`, `tool_call_update`), and exposes `text`/`content`.
  - `session/stop` / cancellation: issues `session/stop` to real ZeroClaw on timeout/cancel and resets dead subprocesses cleanly.
- **Auto-Recovery Fix from Benchmark Diagnostic**: Fixed `ZeroClawRuntimeAdapter.startup_probe()` caching `probe_passed=True` when `self.state == "DEGRADED"` or `not self.acp_client.is_connected`, and raised `OperationsRouterV51` turn deadline from `25.0s` to `45.0s` matching TOML `agentic_timeout_secs = 45`.
- **Workspace Leak Fix & UDS Support**: `StdioACPClient` deletes self-owned temporary `workspace_dir` in `stop()`, recreates lazily on `start()`, and supports `unix_socket_path` (`AF_UNIX`) alongside `OperationsRouterV51` auto-wiring (`has_sock` or `has_bin_cfg` checked before binding loopback MCP).

### Observed Real `zeroclaw v0.9.0` ACP Lifecycle Evidence ([staging_e2e_evidence.json](file:///home/aiot-ws1/projects/labops_control_center/docs/zeroclaw-v5.1/reports/staging_e2e_evidence.json))
- `probe_state`: `READY_READ_DRAFT`
- `turn1_tools`: `["get_gpu_metrics", "get_gpu_processes", "get_node_status"]`
- `turn2_tools`: `["get_node_status", "get_gpu_metrics", "get_gpu_processes", "get_node_status"]`
- `stream_update_types`: `["agent_message_chunk", "agent_thought_chunk", "tool_call", "tool_call_update"]`
- `cancel_issued`: `true`
- `timeout_handled`: `true`
- `pid_before_restart` -> `pid_after_restart`: `2525054` -> `2525607`
- `concurrent_serialized_count`: `2`

---

## 2. MCP Loopback Listener, Stdio Proxy & Cross-Process Run Lease (`PASS`)

Implemented in [server.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/assistant_v5/mcp/server.py), [labops_mcp_proxy.py](file:///home/aiot-ws1/projects/labops_control_center/backend/scripts/labops_mcp_proxy.py), [session_broker.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/assistant_v5/runtime/session_broker.py), [auth.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/assistant_v5/mcp/auth.py), [evidence.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/assistant_v5/mcp/evidence.py), and [capabilities.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/assistant_v5/mcp/capabilities.py):

- `PrivateMCPServerRunner`: binds strictly to `127.0.0.1` (`ThreadingHTTPServer`), enforces `1 MiB` body limit, suppresses token/header logging, forwards `Authorization: Bearer <mcp_token>`, `X-LabOps-Run-Id`, and `X-LabOps-Session-Id` to `LabOpsMCPServer.handle_jsonrpc`.
- `RunLeaseFileManager`: atomic `mkstemp` + `fchmod(0o640/0o600)` + `os.replace`, explicitly refuses `mode & 0o007 != 0`, rejects symlinks via `os.lstat` / `O_NOFOLLOW`, and revokes lease before semaphore release.
- `map_freshness_v51("PARTIAL", obs)`: fixed to preserve `"FRESH"` when `observed_at` is within TTL instead of degrading live partial node snapshots to `"UNKNOWN"`.
- `RunBinding.allowed_tools_scope`: enforced in `MCPCapabilityRegistry.call_tool` (`TOOL_OUTSIDE_RUN_SCOPE`).

### Observed MCP Wire & Group Evidence ([staging_e2e_evidence.json](file:///home/aiot-ws1/projects/labops_control_center/docs/zeroclaw-v5.1/reports/staging_e2e_evidence.json))
- `total_tools_exposed`: `38` (`tools/list` matched `manifestSha256`)
- Representative capability calls across all MCP groups (`get_node_status`, `get_gpu_metrics`, `get_resource_metrics`, `get_storage_usage`, `search_members`, `list_workspaces`, `list_jobs`, `list_access_requests`, `list_pending_repositories`, `list_incidents`, `list_tasks`, `search_knowledge`, `get_system_topology`, `get_capabilities`, `validate_action_candidate`): **15/15 returned `OK`**.
- `mid_run_revocation_error`: `MCP_RUN_REVOKED` after calling `broker.cancel_run(run_id)` between consecutive proxy calls.
