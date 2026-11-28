# RESOURCE AND RELIABILITY REPORT (LABOPS V5.1)

**Overall Status:** `PARTIAL` — Runtime resource bounds, temp workspace cleanup, crash recovery, concurrent serialization, and soak collection tooling are implemented and verified; **7–14 day continuous staging soak is `NOT RUN`**, and upstream `9Router` `model_free` showed external `HTTP 400` availability instability under consecutive benchmark load.

---

## 1. Footprint & Resource Boundaries (`PASS`)

- **Binary & Memory:** Static-pie `zeroclaw` `v0.9.0` musl binary (`78,004,528` bytes), configured with `[memory].backend = "none"`, `CUDA_VISIBLE_DEVICES=""`, `NVIDIA_VISIBLE_DEVICES="none"` (zero GPU VRAM usage).
- **Systemd Quota Profile (Pending Admin `sudo`):** [labops-zeroclaw-acp@.service](file:///home/aiot-ws1/projects/labops_control_center/config/systemd/labops-zeroclaw-acp@.service) enforces `MemoryMax`, `CPUQuota`, `TasksMax`, `NoNewPrivileges=yes`, `ProtectSystem=strict`.
- **Workspace Leak Fix:** `StdioACPClient` tracks self-owned temp `workspace_dir`, deletes it in `stop()`, and recreates cleanly on `start()` (verified by `test_v51_allowed_tools_scope_ws_cleanup_and_partial_freshness`).
- **Schema Compaction:** `NativeV51Adapter._compact_schema` removes redundant JSON schema `"title"` metadata and trims descriptions to `<= 160` chars to curb per-call prompt token inflation (observed at `~16.4k` tokens/turn pre-compaction on 38 uncompacted tools).

---

## 2. Observed Latency, Fault Tolerance & Recovery (`PASS` with Caveat)

| Observation | Measured Result | Source |
|---|---|---|
| Single `9Router` tool call (`deepseek-v4.1-flash-free`) | `9,665 ms` | [staging_e2e_evidence.json](file:///home/aiot-ws1/projects/labops_control_center/docs/zeroclaw-v5.1/reports/staging_e2e_evidence.json) |
| Candidate B healthy benchmark latency (`p50` / `p95`) | `9,284 ms` / `12,916 ms` | [live_benchmark_abc_results.json](file:///home/aiot-ws1/projects/labops_control_center/docs/zeroclaw-v5.1/reports/live_benchmark_abc_results.json) |
| Candidate C pre-fix timeout boundary | Timed out at `25,015–25,029 ms` (`IND-02/04/06`) | [live_benchmark_abc_results.json](file:///home/aiot-ws1/projects/labops_control_center/docs/zeroclaw-v5.1/reports/live_benchmark_abc_results.json) |
| Real ACP restart lifecycle | `PID 2525054 -> 2525607` cleanly | [staging_e2e_evidence.json](file:///home/aiot-ws1/projects/labops_control_center/docs/zeroclaw-v5.1/reports/staging_e2e_evidence.json) |
| Post-timeout `DEGRADED` auto-recovery | Fixed in [zeroclaw_adapter.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/assistant_v5/runtime/zeroclaw_adapter.py) + `45s` turn deadline in [runtime_router.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/assistant_v5/runtime/runtime_router.py) | Unit-verified |
| Concurrent turns serialization | `concurrent_serialized_count: 2` | [staging_e2e_evidence.json](file:///home/aiot-ws1/projects/labops_control_center/docs/zeroclaw-v5.1/reports/staging_e2e_evidence.json) |
| Upstream `9Router` `model_free` availability | Failed with `HTTP 400: Upstream request failed: Model is unavailable` from ~12:25–12:41 | Live `9Router` probes |

---

## 3. Soak Monitoring Status (`NOT RUN`)

- Created read-only collector [collect_v51_soak_metrics.py](file:///home/aiot-ws1/projects/labops_control_center/backend/scripts/collect_v51_soak_metrics.py) (smoke-tested exit `0`, inspecting systemd unit properties, process RSS/CPU/FDs, lease file mode/revocation state, and read-only SQLite V5.1 proposal/execution counters).
- **7–14 Day Staging Soak Status:** `NOT RUN`. Requires Admin `sudo` Option 1 installation and stable `9Router` free upstream availability before beginning soak tracking.
