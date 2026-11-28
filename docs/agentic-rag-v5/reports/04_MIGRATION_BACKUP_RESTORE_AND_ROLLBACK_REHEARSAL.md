# 04 — Migration, Backup/Restore & Rollback Rehearsal (LabOps Personal AI V5)

## 1. Alembic `0006_labops_personal_ai_v5` Additive Schema Strategy

- **Revision:** `0006_labops_personal_ai_v5` (`down_revision = "0005_labops_personal_ai_v4"`, file: `backend/alembic/versions/0006_labops_personal_ai_v5.py`).
- **ORM Parity (`backend/app/db/models.py`):**
  - 17 additive columns on `v4_action_proposals` (`unit_kind`, `requester_id`, `requester_role`, `approver_id`, `approver_role`, `confirmation_mode`, `canonical_digest`, `policy_revision`, `capability_version`, `presentation_revision`, `presented_message_ref`, `presented_at`, `delivery_status`, `confirm_scope`, `outcome_kind`, `outcome_verified`, `operation_id`), with `nonce_hash` nullable for OTP-free V5 units.
  - 6 additive tables:
    1. `v5_agent_tasks`
    2. `v5_workflow_steps` (`uq_v5_step_task_rev_step`)
    3. `v5_execution_records` (unique `approval_unit_id`, `owner_fence`)
    4. `v5_evidence_records`
    5. `v5_knowledge_chunks` (`uq_v5_kb_doc_ver_chunk`)
    6. `v5_admin_decision_audits` (`uq_v5_decision_audit_event` on `(provider, bot_id, inbound_event_id)`)

---

## 2. Isolated Rehearsal Verification Proof

1. **SQLite WAL Online Backup & Integrity (`O02`):**
   - Verified in `backend/tests/test_assistant_v5_p6_migration_and_ops.py::test_p6_o02_sqlite_wal_backup_alembic_0006_and_postgres_ddl`:
   - Switched isolated SQLite database at revision `0006_labops_personal_ai_v5` into `WAL` journal mode, wrote both legacy `members` and new `v5_agent_tasks` rows, performed hot online backup via `sqlite3.Connection.backup`, and verified `PRAGMA integrity_check == [("ok",)]` with full row parity.
2. **Alembic `0006` Upgrade / Downgrade / Re-Upgrade Roundtrip (`MIG-01`):**
   - Executed `alembic_command.upgrade(cfg, "head")` -> confirmed all 6 V5 tables created -> `alembic_command.downgrade(cfg, "0005_labops_personal_ai_v4")` -> confirmed V5 tables dropped cleanly without data loss -> re-ran `upgrade("head")`.
   - Verified full base-to-head CLI roundtrip + SHA-256 manifest backup/restore via `scripts/labops_db_backup_restore.py` (`test_milestone4_integration_and_ops.py`) and legacy migration repair (`test_member_username_reuse_and_consistency.py`).
3. **PostgreSQL DDL Compilation Proof:**
   - Compiled SQLAlchemy `CreateTable` and `CreateIndex` DDL against `postgresql.dialect()` for `V4ActionProposalRecord` and all 6 new `V5*Record` models without compilation error (`JSON`, `TIMESTAMP WITH TIME ZONE`, unique constraints, indexes).
   - *Limitation:* Live runtime execution against a running PostgreSQL server was not executed in this isolated SQLite environment (dialect DDL verified only).

---

## 3. Single Active Owner & Fail-Closed Rollback (`O01` / `A15`)

- **Ownership Enforcer (`AssistantV4Config.enforce_v5_ownership_policy`):**
  - Default pre-cutover state is `LEGACY_ACTIVE` with all `v5_*` flags `False`.
  - Setting `v5_enabled=True` latches `v5_ever_activated=True` (`V5_SHADOW` when `shadow_mode=True`, `V5_ACTIVE` otherwise).
  - Unrecognized ownership states fail closed to `EMERGENCY_DISABLED` (verified in Pydantic `ValidationError` and `model_construct` runtime guard).
  - Disabling `v5_enabled` after `v5_ever_activated=True` transitions to **`ROLLBACK_RESTRICTED`**, blocking all AI-initiated operational reads/mutations in both `AssistantV4Facade.handle_natural_message` and `ZaloBotEngine.handle_command` while keeping deterministic P0/P1 telemetry and alerting active (`A14`, `A15`).
- **Shadow Mode (`O03`):** `V5_SHADOW` verified with `0` `V4ActionProposalRecord` rows, `0` OTPs, `0` `V4NotificationOutboxRecord` sends, `0` `V5ExecutionRecord` rows, and `0` mutations.
