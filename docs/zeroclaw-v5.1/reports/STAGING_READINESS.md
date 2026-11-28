# STAGING READINESS REPORT (LABOPS V5.1 + ZEROCLAW v0.9.0)

**Staging Verdict:** `CONDITIONAL / PARTIAL` — All V5.1 application code, regression tests, schemas, systemd unit manifests, real `zeroclaw v0.9.0` ACP/MCP wire behavior, single-click no-OTP Dashboard execution, and Staging E2E verification are **PASS**. Host OS provisioning (`labops-ai` UID + systemd socket) requires interactive Admin `sudo` execution (`BLOCKED (SUDO_PASSWORD_REQUIRED)`), and live `9Router` `model_free` upstream stability requires verification before soak.

---

## 1. Completed & Verified Readiness Evidence

| Check Area | Evidence / Output | Status |
|---|---|---|
| Backend compile & test suite | `python -m compileall -q backend/app backend/scripts` (`exit 0`); `pytest -q -rs backend/tests` -> **`410 passed, 2 skipped`** (hardware-gated only) | `PASS` |
| Frontend static & unit tests | `tsc --noEmit` (`0` errors / 282 files), `oxlint` (`0` warnings/errors / 201 files), `bun test` -> **`23 pass, 0 fail`** | `PASS` |
| Go workspace | `go vet ./... && go test ./...` -> **13/13 test packages ok** | `PASS` |
| Real ZeroClaw `v0.9.0` E2E | [verify_zeroclaw_v5_1_staging.py](file:///home/aiot-ws1/projects/labops_control_center/backend/scripts/verify_zeroclaw_v5_1_staging.py) -> [staging_e2e_evidence.json](file:///home/aiot-ws1/projects/labops_control_center/docs/zeroclaw-v5.1/reports/staging_e2e_evidence.json): `live_9router=PASS`, `acp_real_lifecycle=PASS`, `mcp_wire_and_groups=PASS` (38 tools, 15/15 groups `OK`), `staged_modes_and_approval=PASS` | `PASS` |
| Secret Hygiene | Secret scan across reports, configs, scripts, and `assistant_v5`: **`0` hits** | `PASS` |
| Staging Config Schema | [zeroclaw_v5_1.example.toml](file:///home/aiot-ws1/projects/labops_control_center/config/zeroclaw_v5_1.example.toml) validated `exit 0` via `zeroclaw security status --agent labops_ops` | `PASS` |
| Production Safety Guarantees | Zero edits to `.env.local`, `backend/data/labops_v2.sqlite3`, IPs, SSH, WireGuard, firewall, storage mounts, student containers, or training jobs; `zeroclaw_enabled` remains disabled in production by default | `PASS` |

---

## 2. Exact Blocking Items for Host Staging Sign-Off

1. **OS-Level Option 1 Dedicated UID & Systemd Socket (`BLOCKED (SUDO_PASSWORD_REQUIRED)`):**
   Run once interactively as Admin:
   ```bash
   sudo bash backend/scripts/install_zeroclaw_staging_systemd.sh && sudo bash backend/scripts/verify_zeroclaw_systemd_isolation.sh
   ```
2. **Upstream `9Router` `model_free` Stability (`PARTIAL / UPSTREAM_UNSTABLE`):**
   Confirm `http://127.0.0.1:20128/v1/chat/completions` (`model="model_free"`, `paid_fallback=false`) responds consistently without `HTTP 400: Upstream request failed: Model is unavailable` before starting continuous soak testing.
3. **7–14 Day Continuous Staging Soak (`NOT RUN`):**
   Monitor via [collect_v51_soak_metrics.py](file:///home/aiot-ws1/projects/labops_control_center/backend/scripts/collect_v51_soak_metrics.py).
