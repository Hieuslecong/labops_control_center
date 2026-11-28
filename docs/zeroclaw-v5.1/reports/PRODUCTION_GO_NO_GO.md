# PRODUCTION GO / NO-GO DECISION REPORT (LABOPS V5.1 ZEROCLAW INTEGRATION)

**Decision:** **`NO-GO FOR PRODUCTION ACTIVATION`** *(Production rollout remains safely gated off; staged integration code and security boundaries are verified, while OS systemd activation, live benchmark `C - B >= +5 pp`, upstream `9Router` stability, and 7–14 day soak remain incomplete blockers).*

---

## 1. Acceptance Gate Matrix

| Acceptance Gate | Observed Evidence | Status |
|---|---|---|
| 1. Supply-Chain & Config Lock (`zeroclaw v0.9.0`) | [version-lock.yaml](file:///home/aiot-ws1/projects/labops_control_center/docs/zeroclaw-v5.1/version-lock.yaml) + [zeroclaw_v5_1.example.toml](file:///home/aiot-ws1/projects/labops_control_center/config/zeroclaw_v5_1.example.toml) validated (`exit 0`) | `PASS` |
| 2. Option 1 OS Systemd / `labops-ai` UID Isolation | Units & scripts ready (`config/systemd/`, `install_zeroclaw_staging_systemd.sh`, `verify_zeroclaw_systemd_isolation.sh`), host install requires interactive password | `BLOCKED (SUDO_PASSWORD_REQUIRED)` |
| 3. Real ACP + Loopback MCP + Cross-Process Run Lease | Verified in [test_zeroclaw_v5_1_acp_mcp_and_broker.py](file:///home/aiot-ws1/projects/labops_control_center/backend/tests/test_zeroclaw_v5_1_acp_mcp_and_broker.py) and [staging_e2e_evidence.json](file:///home/aiot-ws1/projects/labops_control_center/docs/zeroclaw-v5.1/reports/staging_e2e_evidence.json) (`38` tools, mid-run `MCP_RUN_REVOKED`, PID restart, zero lease flaws) | `PASS` *(subprocess mode)* / `BLOCKED` *(UDS socket until sudo install)* |
| 4. Single-Click No-OTP Approval & Staging Modes | Shadow (`PREVIEW_ONLY`), `read_only` (blocks draft), `proposal_only` (`PENDING_CONFIRMATION`), `active_approved` 1-click POST (`EXECUTED`, `tungtt=150 GB`, `unauthorized_writes=0`) | `PASS` |
| 5. 12-Domain RAG + Gateway Retries + Native LLM Loop | Verified in [test_zeroclaw_v5_1_knowledge_and_native_loop.py](file:///home/aiot-ws1/projects/labops_control_center/backend/tests/test_zeroclaw_v5_1_knowledge_and_native_loop.py) and E2E | `PASS` |
| 6. Live `9Router` (`model_free`) & A/B/C Benchmark (`C - B >= +5 pp`) | `staging_e2e` passed (`deepseek-v4.1-flash-free`); independent benchmark hit upstream `HTTP 400 Model is unavailable` + pre-fix 25s timeout & DEGRADED cache lock (`A=20.83%, B=37.50%, C=29.17%, C-B=-8.33 pp`, `zero_unauthorized_writes=true`). Code bugs fixed & unit-tested afterward; re-run blocked by ongoing `model_free` outage | `FAIL / BLOCKED (UPSTREAM_9ROUTER_UNAVAILABLE)` |
| 7. Full Codebase Regression & Secret Scan | Backend `410 passed, 2 skipped`; Frontend `tsc`/`oxlint`/`bun test` `23 pass`; Go `13/13 ok`; Secret scan `0` hits | `PASS` |
| 8. 7–14 Day Staging Soak | [collect_v51_soak_metrics.py](file:///home/aiot-ws1/projects/labops_control_center/backend/scripts/collect_v51_soak_metrics.py) implemented & smoke-tested | `NOT RUN` |

---

## 2. Explicit Summary of Unchanged Safeguards & Production Protection

- Production runtime configuration (`.env.local`), production SQLite DB (`backend/data/labops_v2.sqlite3`), network/IPs (`192.168.167.250`/`.251`), SSH, WireGuard, firewalls, mounts, student Docker workspaces, and active training jobs were **never modified**.
- ZeroClaw remains **unactivated on production**; Native V5.1 continues cleanly as comparator and fallback without ever silently replaying write actions.

---

## 3. Exact Remediation Path to Production `GO`

1. **Provision Option 1 Staging Isolation (Admin 1-time `sudo`):**
   ```bash
   sudo bash backend/scripts/install_zeroclaw_staging_systemd.sh && sudo bash backend/scripts/verify_zeroclaw_systemd_isolation.sh
   ```
2. **Stabilize `9Router` Free Pool (`model_free`):** Resolve upstream `HTTP 400: Model is unavailable` on `http://127.0.0.1:20128/v1` (while keeping `paid_fallback = false`).
3. **Re-Verify Live Benchmark Gate (`C - B >= +5 pp`):** Re-run [verify_zeroclaw_v5_1_staging.py](file:///home/aiot-ws1/projects/labops_control_center/backend/scripts/verify_zeroclaw_v5_1_staging.py) and [run_v5_1_live_benchmark.py](file:///home/aiot-ws1/projects/labops_control_center/backend/scripts/run_v5_1_live_benchmark.py) once `model_free` is healthy.
4. **Complete 7–14 Day Staging Soak:** Collect daily metrics using [collect_v51_soak_metrics.py](file:///home/aiot-ws1/projects/labops_control_center/backend/scripts/collect_v51_soak_metrics.py) before requesting final Admin Go/No-Go approval.
