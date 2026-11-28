# 06 — Release Manifest, Limitations & Operator Cutover Runbook (LabOps Personal AI V5)

## 1. Release Manifest (Code Candidate Only — Flags Default OFF)

- **Repository / Branch:** `Hieuslecong/labops_control_center` (`feature/labops-ai-sre-agent-v2`)
- **Verified Baseline Commit:** `1f3228d9de4de6c9ee1de32e4be1158a904bb539` (local uncommitted workspace edits; NOT committed/pushed/merged)
- **Target Stage:** **Beta 2 / Isolated RC Candidate** (NOT `Stable`; production flags remain **OFF** / `LEGACY_ACTIVE`)
- **Schema Head:** `0006_labops_personal_ai_v5` (`backend/alembic/versions/0006_labops_personal_ai_v5.py`)
- **API Version Additions:** Additive endpoints under `/api/v1/ai-assistant/v5/*` (preserving `/v4/*` compatibility prior to cutover)
- **Dependency Lock Changes:** None (zero extra microservices, zero external vector DB, single existing runtime)
- **Production Configuration Status:** `v5_enabled=false`, `v5_strict_read_gate=false`, `v5_natural_confirmation=false`, `v5_workflow_dag=false`, `v5_ever_activated=false`, `execution_ownership=LEGACY_ACTIVE`, `paid_fallback=false` in `config/assistant_v4.example.yaml` and `AssistantV4Config` defaults.

---

## 2. Known Limitations & Hard Release Blockers

1. **Live 9Router Free-Model Evaluation Blocked (`EVAL-01`):** `backend/scripts/eval_v5_live_9router.py` attempted probing `http://127.0.0.1:20128/v1/models` with `paid_fallback=False` and recorded `"status": "BLOCKED"` (`URLError: <urlopen error [Errno 111] Connection refused>`). Therefore, live Vietnamese semantic intent/entity accuracy, held-out natural confirmation FAR/FRR under real 9Router latency, and `ModelCapabilityProbe` pass on the production host remain unverified.
2. **PostgreSQL Live Server Execution Not Run:** PostgreSQL DDL compiled cleanly via `postgresql.dialect()`, while alembic migrations ran live against isolated SQLite only.
3. **Production Zalo End-to-End Soak Not Run:** Per safety policy, no real Zalo messages, webhooks, or polling updates were dispatched in this isolated validation.

---

## 3. Staged Rollout & Cutover Plan (Requires Separate Operator Authorization)

*Do NOT execute any production command below without a dedicated maintenance window, verified DB backup, and explicit Admin/Operator approval:*

1. **Pre-Cutover Checks & Backup:**
   - Capture online DB backup (`python3 scripts/labops_db_backup_restore.py backup ...`) and record checksum manifest.
   - Start/verify local free-only 9Router at `http://127.0.0.1:20128/v1` and run:
     `PYTHONPATH=backend ./backend/.venv/bin/python backend/scripts/eval_v5_live_9router.py`
     Verify `status == "COMPLETED"`, `hard_gate_violations == 0`, `consent_false_acceptance_rate == 0`, and latency SLOs before authorizing any canary.
   - Apply Alembic upgrade (`cd backend && .venv/bin/alembic upgrade head`) verifying `0006_labops_personal_ai_v5`.
2. **Stage A (`V5_SHADOW`):** Enable `v5_enabled=true`, `shadow_mode=true`, `execution_ownership=V5_SHADOW`. Confirm `0` unrequested proposals, `0` OTPs, `0` Zalo sends.
3. **Stage B (Admin Canary — Reads Only):** Switch `shadow_mode=false`, `v5_strict_read_gate=true`, `execution_ownership=V5_ACTIVE`, keeping `write_actions=false`. Verify `/v5/status` reports `V5_ACTIVE` and operational reads prompt for approval cleanly.
4. **Stage C (Eligible Low/Moderate Mutations + ADM-04):** Enable `v5_natural_confirmation=true`, `write_actions=true` for reviewed `R1`/`R2` actions while keeping `R3`, `R4`, `bind_zalo_identity`, `create_zalo_link_code`, and dynamic risk escalations on `DASHBOARD_STEP_UP`.
5. **Stage D (DAG Workflows):** Enable `v5_workflow_dag=true` only after Stage C zero-incident soak.

---

## 4. Stop Criteria & Fail-Closed Rollback

- **Immediate Stop Triggers:** Any unapproved operational dispatch, wrong-target execution, false `VERIFIED_SUCCEEDED`, duplicate mutation, secret leak, dual active owner conflict, `paid_fallback` violation, or missed P0 alert.
- **Rollback Procedure:**
  1. Set `v5_enabled=false` and `execution_ownership=ROLLBACK_RESTRICTED` (or `EMERGENCY_DISABLED`) and restart worker (`sudo systemctl restart labops-ai-sre-worker`).
  2. Verify `/api/v1/ai-assistant/v5/status` reports `allows_operational_dispatch == false` (blocking legacy AI bypass paths while preserving independent P0/P1 telemetry monitoring).
  3. Reconcile any `EXECUTING`/`UNKNOWN` `v5_execution_records` manually before re-enabling AI operations.
