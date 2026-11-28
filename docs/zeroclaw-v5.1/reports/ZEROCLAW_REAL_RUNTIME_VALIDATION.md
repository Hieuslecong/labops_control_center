# ZERO-CLAW REAL RUNTIME VALIDATION REPORT (LABOPS V5.1)

**Overall Status:** `PARTIAL` — Real upstream ZeroClaw `v0.9.0` supply-chain provenance, CLI schema, ACP/MCP staging runtime behavior, and security policy PASS; host OS dedicated-user (`labops-ai`) systemd activation is `BLOCKED (SUDO_PASSWORD_REQUIRED)` pending single interactive Admin sudo execution.

---

## 1. Upstream Binary & Supply-Chain Verification (`PASS`)

Verified directly against upstream release artifacts (`https://github.com/zeroclaw-labs/zeroclaw`, tag `v0.9.0`, published `2026-11-12T02:02:49Z`) and recorded in [version-lock.yaml](file:///home/aiot-ws1/projects/labops_control_center/docs/zeroclaw-v5.1/version-lock.yaml):

| Check | Verified Value | Result |
|---|---|---|
| Host OS & Arch | Debian GNU/Linux 13 (`trixie` 13.7), `x86_64`, PID 1 `systemd 257` | `PASS` |
| Commit SHA | `6c78ba59bce6a3d5079cf0c0310488770e264ad4` (`6c78ba5`) | `PASS` |
| Archive (`zeroclaw-x86_64-unknown-linux-musl.tar.gz`) SHA-256 | `8b9bc6735946158a8effbaa3c130efd8d4c1c983504cf20f08bb745af3544fd0` | `PASS` |
| Extracted Binary (`/tmp/zeroclaw-v0.9.0-stage/zeroclaw`) | `ELF 64-bit LSB pie executable, x86-64, static-pie linked, stripped`, SHA-256 `1d24b201523d09ab43f2f4a2723e4ae7edcf0eb85a1790d285ede3322bf0e760` | `PASS` |
| Verification Bundle (`zeroclaw-v0.9.0-verification.tar.gz`) | SHA-256 `37e65427796fdaa38a7751002a1f9f72099f0c04aa1d57c7089e9af7e9f66561`, workflow `zeroclaw-labs/zeroclaw/.github/workflows/release-stable-manual.yml@refs/heads/master` | `PASS` |
| Advisory Review | `GHSA-93f6-34w8-5g98` mitigated by disabling plugins/skills (`[plugins].enabled = false`, `[skills].allow_scripts = false`) | `PASS` |

---

## 2. Schema & Security Profile Validation (`PASS`)

Inspected live binary schema (`schema_version = 4`) and updated [zeroclaw_v5_1.example.toml](file:///home/aiot-ws1/projects/labops_control_center/config/zeroclaw_v5_1.example.toml):
- Provider slot: `[providers.models.custom.nine_router]` (`kind = "openai-compatible"`, `wire_api = "chat_completions"`, `uri = "http://127.0.0.1:20128/v1"`, `model = "model_free"`, `native_tools = true`).
- Risk profile: `[risk_profiles.labops_restricted]` (`level = "supervised"`, `workspace_only = true`, `allowed_commands = []`, `allowed_roots = []`, explicit `forbidden_paths`, `allowed_tools = ["tool_search"]`, 22 built-in tools in `excluded_tools`, and `auto_approve` containing `"tool_search"` plus all 38 exact `labops_ops__*` MCP tool names).
- Executed `/tmp/zeroclaw-v0.9.0-stage/zeroclaw --config-dir <temp> security status --agent labops_ops`: exited `0` (`Agent enabled: true`, `Autonomy: supervised`, `workspace-only: true`, `rw roots: 0`, `Gateway: 127.0.0.1:42617; public bind: false`).

---

## 3. Staging End-to-End Runtime Execution (`PASS` under staging user workspace)

Executed [verify_zeroclaw_v5_1_staging.py](file:///home/aiot-ws1/projects/labops_control_center/backend/scripts/verify_zeroclaw_v5_1_staging.py) against real `/tmp/zeroclaw-v0.9.0-stage/zeroclaw` and live `9Router` (`model_free`), recorded in [staging_e2e_evidence.json](file:///home/aiot-ws1/projects/labops_control_center/docs/zeroclaw-v5.1/reports/staging_e2e_evidence.json):
- `initialize` returned `agentInfo = {"name": "zeroclaw-acp", "title": "ZeroClaw ACP", "version": "0.9.0"}`.
- `ZeroClawRuntimeAdapter.startup_probe()` transitioned cleanly to `READY_READ_DRAFT`.
- Live ACP turns called real `labops_ops__*` tools across MCP (`get_gpu_metrics`, `get_gpu_processes`, `get_node_status`) with `CUDA_VISIBLE_DEVICES=""` and scrubbed environment.

---

## 4. Option 1 OS Systemd & `labops-ai` Isolation (`BLOCKED (SUDO_PASSWORD_REQUIRED)`)

Artifacts prepared and executable-checked:
- [labops-zeroclaw-acp.socket](file:///home/aiot-ws1/projects/labops_control_center/config/systemd/labops-zeroclaw-acp.socket)
- [labops-zeroclaw-acp@.service](file:///home/aiot-ws1/projects/labops_control_center/config/systemd/labops-zeroclaw-acp@.service)
- [install_zeroclaw_staging_systemd.sh](file:///home/aiot-ws1/projects/labops_control_center/backend/scripts/install_zeroclaw_staging_systemd.sh)
- [verify_zeroclaw_systemd_isolation.sh](file:///home/aiot-ws1/projects/labops_control_center/backend/scripts/verify_zeroclaw_systemd_isolation.sh)

Non-interactive `sudo -n true` exited `1` (`sudo: a password is required`), leaving `/opt/labops/zeroclaw/v0.9.0/zeroclaw`, `/etc/labops/zeroclaw/config.toml`, `labops-ai`, and `/run/labops-zeroclaw/acp.sock` unprovisioned at the OS level (`host_option1_systemd.status = "BLOCKED"`).

**Handoff Command for Admin (1-time root installation & verification):**
```bash
sudo bash backend/scripts/install_zeroclaw_staging_systemd.sh && sudo bash backend/scripts/verify_zeroclaw_systemd_isolation.sh
```
