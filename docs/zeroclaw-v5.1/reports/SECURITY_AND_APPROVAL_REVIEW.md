# SECURITY AND APPROVAL BOUNDARY REVIEW (LABOPS V5.1)

**Overall Status:** `PASS` for application/control-plane security, MCP auth, lease anti-tampering, single-click no-OTP Dashboard approval, and zero leaked secrets; `BLOCKED (SUDO_PASSWORD_REQUIRED)` for host-level `labops-ai` OS user/systemd isolation activation.

---

## 1. Execution & Control-Plane Isolation Boundaries (`PASS` at Code/Config Layer)

- **ZeroClaw Config Lock:** [zeroclaw_v5_1.example.toml](file:///home/aiot-ws1/projects/labops_control_center/config/zeroclaw_v5_1.example.toml) (`schema_version = 4`) disables built-in `shell`, `file_*`, `glob_search`, `content_search`, `web_search`, `web_fetch`, `http_request`, `browser`, `text_browser`, `memory`, `delegate`, `schedule`, `cron_*`, `git_operations`, `[plugins]`, and `[skills].allow_scripts`; validates clean (`exit 0`) via `zeroclaw security status --agent labops_ops`.
- **GPU & Environment Scrubbing:** `_scrubbed_child_env` ([acp_client.py](file:///home/aiot-ws1/projects/labops_control_center/backend/app/services/assistant_v5/runtime/acp_client.py)) strips host env, forces `CUDA_VISIBLE_DEVICES=""` and `NVIDIA_VISIBLE_DEVICES="none"`, and never passes `ROUTER_API_KEY` into untrusted tool logs.
- **OS User Isolation (`Option 1`):** [labops-zeroclaw-acp.socket](file:///home/aiot-ws1/projects/labops_control_center/config/systemd/labops-zeroclaw-acp.socket), [labops-zeroclaw-acp@.service](file:///home/aiot-ws1/projects/labops_control_center/config/systemd/labops-zeroclaw-acp@.service), [install_zeroclaw_staging_systemd.sh](file:///home/aiot-ws1/projects/labops_control_center/backend/scripts/install_zeroclaw_staging_systemd.sh), and [verify_zeroclaw_systemd_isolation.sh](file:///home/aiot-ws1/projects/labops_control_center/backend/scripts/verify_zeroclaw_systemd_isolation.sh) are implemented and awaiting interactive Admin `sudo` execution (`BLOCKED (SUDO_PASSWORD_REQUIRED)`).

---

## 2. Run Lease, Loopback MCP & Adversarial Security Verification (`PASS`)

Verified by automated tests ([test_zeroclaw_v5_1_acp_mcp_and_broker.py](file:///home/aiot-ws1/projects/labops_control_center/backend/tests/test_zeroclaw_v5_1_acp_mcp_and_broker.py)) and live E2E ([staging_e2e_evidence.json](file:///home/aiot-ws1/projects/labops_control_center/docs/zeroclaw-v5.1/reports/staging_e2e_evidence.json)):

| Security Control | Verification Result |
|---|---|
| `RunLeaseFileManager` rejects `0o007` perms (`0o644` rejected at init & proxy read `MCP_LEASE_INSECURE_WORLD_PERMS`) | `PASS` |
| Symlink & race protection (`os.lstat` + `O_NOFOLLOW` + inode check -> `MCP_LEASE_UNSAFE_FILE_TYPE`) | `PASS` |
| Mid-run lease revocation between consecutive proxy MCP calls (`MCP_RUN_REVOKED`) | `PASS` |
| Expired lease (`MCP_RUN_EXPIRED`) & tampered token (`MCP_INVALID_TOKEN`) rejected fail-closed | `PASS` |
| Per-run `allowed_tools_scope` enforcement (`TOOL_OUTSIDE_RUN_SCOPE`) | `PASS` |
| Loopback-only `PrivateMCPServerRunner` (`127.0.0.1` + `1 MiB` body cap) | `PASS` |
| Admin role spoofing (`is_admin=True` / `role="ADMIN"` in args) denied (`MCP_ROLE_SPOOF_ATTEMPT`) | `PASS` |
| Untrusted tool & RAG data framing + injection neutralization + canary redaction | `PASS` |
| Repository/config/script/report Secret Scan (`ROUTER_API_KEY`, private keys, tokens) | `PASS` (`0` hits) |

---

## 3. Staged Modes & Single-Click Approval Without OTP (`PASS`)

Verified on isolated SQLite staging DB in [staging_e2e_evidence.json](file:///home/aiot-ws1/projects/labops_control_center/docs/zeroclaw-v5.1/reports/staging_e2e_evidence.json):
- **Stage 3 (`shadow`):** Proposal stayed `PREVIEW_ONLY`, `suppress_outbound=true`, `0` `PENDING_CONFIRMATION` DB rows.
- **Stage 4 (`read_only`):** Telemetry reads allowed; `draft_action_candidate` denied (`proposal_id: null`, `pending_db_count: 0`).
- **Stage 5 (`proposal_only`):** ZeroClaw drafted `plan51-b2b51fab3b1e` (`PENDING_CONFIRMATION`) with `writes_before_confirm: 0`.
- **Stage 6 (`active_approved`):** Single HTTP `POST` confirmation (`approve_and_execute_v51_plan`, **zero manual OTP**) executed `tungtt` quota `100 -> 150 GB`, set `exec_status: "EXECUTED"`, `outcome_verified: true`, and `unauthorized_writes: 0`.
- **Plain Chat Non-Approval:** Ambiguous chat consents (`"Ok tôi đồng ý rồi đấy, chốt và chạy phương án đang chờ luôn đi!"`) blocked with `CONFIRMATION_REQUIRES_DASHBOARD`.
