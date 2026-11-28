# LabOps V5.1 Migration, Backup/Restore & Rollback Runbook

**Generated:** 2026-11-27  
**Branch:** `feature/labops-ai-sre-agent-v2`  
**Active DB Path Verified (Read-Only):** `/home/aiot-ws1/projects/labops_control_center/backend/data/labops_v2.sqlite3`  
**Alembic Revision Verified:** `0006_labops_personal_ai_v5` (62 tables, zero destructive schema alterations required for V5.1).

---

## 1. Isolated SQLite WAL Backup & Restore Rehearsal Results

Executed via [rehearse_v51_backup_restore.py](file:///home/aiot-ws1/projects/labops_control_center/backend/scripts/rehearse_v51_backup_restore.py) and persisted to [backup_restore_rehearsal.json](file:///home/aiot-ws1/projects/labops_control_center/docs/zeroclaw-v5.1/reports/backup_restore_rehearsal.json):

| Check | Measured Output | Status |
|---|---|---|
| Live DB URI Access (`?mode=ro` via `sqlite3.Connection.backup(pages=64)`) | `75,608,064` bytes (~72.1 MiB) | PASS |
| Online Backup Duration | `657.12` ms (~0.66s) | PASS |
| Restore Duration (to isolated temp file) | `568.49` ms (~0.57s) | PASS |
| Restored `PRAGMA integrity_check` | `ok` | PASS |
| Restored `alembic_version` | `0006_labops_personal_ai_v5` | PASS |
| Restored SQLite Table Count | `62` | PASS |
| Flag Rollback Simulation (`v5_1_enabled=false`, `zeroclaw_enabled=false`) | Pending `V5ExecutionRecord` (`EXECUTING`) preserved & reconciled (`reconcile_v51_execution`) | PASS |

---

## 2. Schema Compatibility & Additive Persistence Design

- V5.1 reuses `v4_action_proposals` (`policy_revision="v5.1"`, `unit_kind="PLAN_V51"`, `confirmation_mode="DASHBOARD_ONE_CLICK"`, `canonical_digest`), `v5_execution_records`, `v5_admin_decision_audits`, `v4_assistant_tasks`, `v4_watch_rules`, `v4_notification_outbox`, and `incidents` already present in Alembic revision `0006_labops_personal_ai_v5`.
- No destructive `ALTER TABLE` or column drops occur during V5.1 cutover or rollback.

---

## 3. Staged Rollout Gate Sequence (Requires Explicit Admin Maintenance Approval)

Per `ADR-001`, `ADR-006`, `ADR-010`, and `specs/06_IMPLEMENTATION_ROLLOUT.md`:

1. **Gate 1 (Binary & Live Provider Verification — Currently BLOCKED in Sandbox):**
   - Install pinned `zeroclaw` (`v0.9.0`, commit `6c78ba5`), compute SHA-256 into `docs/zeroclaw-v5.1/version-lock.yaml`, inspect `zeroclaw --help` / config schema, and verify live `9Router` `model_free` endpoint reachability.
2. **Gate 2 (Native V5.1 Shadow / Read-Only Canary):**
   - Keep `LABOPS_AGENT_WRITE_ENABLED=false`, `LABOPS_AGENT_ADMIN_ONLY=true`, `ASSISTANT_V5_1_ENABLED=true`, `LABOPS_AGENT_RUNTIME=native`, `ASSISTANT_V5_SHADOW_MODE=true`. Confirm 0 production DB proposals, 0 writes, and 0 Zalo dispatches.
3. **Gate 3 (ZeroClaw Isolated Service Startup & Read-Only):**
   - Start unprivileged `zeroclaw` over `stdio` (`CUDA_VISIBLE_DEVICES=""`, `NoNewPrivileges=true`, `MemoryHigh=256M`, `MemoryMax=512M`, private empty cwd) with `LABOPS_ZEROCLAW_ENABLED=true` and `LABOPS_ZEROCLAW_MODE=read_only`. Confirm `GET /api/v1/ai-assistant/v5.1/status` reports `probe_passed=true` and `READY_READ_DRAFT`.
4. **Gate 4 (Proposal-Only & Narrow Active-Approved Cutover):**
   - Advance `LABOPS_ZEROCLAW_MODE=proposal_only`, verify Dashboard plan cards render SHA-256 digests without OTP prompts, then authorize `LABOPS_ZEROCLAW_MODE=active_approved` + `LABOPS_AGENT_WRITE_ENABLED=true` after Admin sign-off.

---

## 4. Emergency Rollback Procedure (`< 60s` Flag Revert, Zero Data Loss)

**Rollback Triggers:** unauthorized execution, wrong canonical target, secret disclosure, monitoring failure, cross-session leakage, paid fallback usage, repeated ACP crashes, or excessive memory (`> 512 MiB`).

1. **Halt New Proposals & Disable V5.1/ZeroClaw Intake Immediately:**
   ```bash
   # In authorized maintenance change window (.env.local):
   LABOPS_AGENT_WRITE_ENABLED=false
   LABOPS_ZEROCLAW_MODE=read_only   # or off
   LABOPS_ZEROCLAW_ENABLED=false
   ASSISTANT_V5_1_ENABLED=false     # revert to V5.0 or set LABOPS_AGENT_RUNTIME=native
   ```
2. **Preserve & Reconcile In-Flight Executions (NEVER Kill Blindly):**
   - Do NOT truncate `v4_action_proposals` or `v5_execution_records`.
   - Any `EXECUTING` or `UNKNOWN` operation stays reconcilable via `POST /api/v1/ai-assistant/v5.1/executions/{operation_id}/reconcile` (`reconcile_v51_execution`).
3. **Verify Control Plane Invariance:**
   - Confirm Go node heartbeats, `IncidentEngine`, `OutboxV4Service`, Dashboard UI (`/api/v1/ai-assistant/v4/health`), WireGuard, SSH, and running GPU training jobs are undisturbed.
