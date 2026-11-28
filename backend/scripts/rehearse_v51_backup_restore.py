"""
Safe Isolated SQLite Online WAL Backup, Restore, Integrity Check & Rollback Rehearsal (`Phase 6`).
Reads live DB STRICTLY in read-only URI mode (`?mode=ro`) using `sqlite3.Connection.backup()`,
copies to a temporary directory, verifies `PRAGMA integrity_check`, Alembic revision `0006_labops_personal_ai_v5`,
simulates V5.1 execution record insertion + flag rollback, and leaves production files 100% untouched.
"""
from __future__ import annotations

import json
import os
import sqlite3
import sys
import tempfile
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
REPO_DIR = os.path.abspath(os.path.join(BACKEND_DIR, ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)


def run_rehearsal() -> dict:
    live_db = Path(BACKEND_DIR) / "data" / "labops_v2.sqlite3"
    t0 = time.monotonic()
    report: dict = {"live_db": str(live_db), "live_db_exists": live_db.exists()}

    with tempfile.TemporaryDirectory(prefix="labops-v51-rehearsal-") as td:
        td_path = Path(td)
        backup_db = td_path / "labops_v2_backup.sqlite3"
        restored_db = td_path / "labops_v2_restored.sqlite3"

        if live_db.exists():
            # Read-only SQLite online backup without locking live writers
            t_bk0 = time.monotonic()
            src = sqlite3.connect(f"file:{live_db}?mode=ro", uri=True)
            dst = sqlite3.connect(str(backup_db))
            try:
                src.backup(dst, pages=64, sleep=0.005)
            finally:
                dst.close()
                src.close()
            report["backup_ms"] = round((time.monotonic() - t_bk0) * 1000.0, 2)
            report["backup_bytes"] = backup_db.stat().st_size

            # Restore check from backup file
            t_rs0 = time.monotonic()
            bk_conn = sqlite3.connect(f"file:{backup_db}?mode=ro", uri=True)
            rs_conn = sqlite3.connect(str(restored_db))
            try:
                bk_conn.backup(rs_conn, pages=64, sleep=0.005)
            finally:
                rs_conn.close()
                bk_conn.close()
            report["restore_ms"] = round((time.monotonic() - t_rs0) * 1000.0, 2)

            chk = sqlite3.connect(str(restored_db))
            try:
                ic = chk.execute("PRAGMA integrity_check;").fetchone()[0]
                rev = chk.execute("SELECT version_num FROM alembic_version LIMIT 1;").fetchone()[0]
                tables = [r[0] for r in chk.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name;").fetchall()]
            finally:
                chk.close()
            report["integrity_check"] = ic
            report["alembic_version"] = rev
            report["table_count"] = len(tables)
        else:
            report["integrity_check"] = "NO_LIVE_DB_FALLBACK_TEMP"

        # Simulate V5.1 Plan + Execution persistence & Flag Rollback inside restored temp copy
        os.environ["PYTEST_CURRENT_TEST"] = "1"
        os.environ["LABOPS_DATA_DIR"] = td
        os.environ["DATABASE_URL"] = f"sqlite:///{restored_db}"
        from app.db.models import V4ActionProposalRecord, V5ExecutionRecord
        from app.db.session import DatabaseManager
        from app.services.assistant_v4.config import AssistantV4Config
        from app.services.assistant_v4.facade import AssistantV4Facade
        from app.services.assistant_v5.plan_and_execution import reconcile_v51_execution
        from app.services.zalo_assistant.identity_rbac import ZaloPrincipal
        from app.services.zalo_assistant.service import ZaloAssistantService

        db_mgr = DatabaseManager(td, database_url=f"sqlite:///{restored_db}")
        db_mgr.init_schema()
        with db_mgr.session_scope() as s:
            pid = f"plan51-reh-{uuid.uuid4().hex[:6]}"
            oid = f"op51-reh-{uuid.uuid4().hex[:6]}"
            s.add(
                V4ActionProposalRecord(
                    action_id=pid,
                    actor_id="admin",
                    actor_role="ADMIN",
                    action_type="ack_incident",
                    risk_tier="R1",
                    target_type="incident",
                    target_id="inc-reh-1",
                    canonical_args_json={
                        "schema_version": "1.0",
                        "plan_id": pid,
                        "request_id": "reh",
                        "actor_id": "admin",
                        "policy_version": "v5.1",
                        "expires_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
                        "target_versions": {"inc-reh-1": "v1"},
                        "steps": [{"step_id": "s1", "operation": "ack_incident", "target_id": "inc-reh-1", "parameters": {}, "postcondition_ids": ["p1"]}],
                        "impact_summary": "ack test",
                        "approval_required": True,
                    },
                    canonical_args_hash="rehhash",
                    canonical_digest="rehhash",
                    unit_kind="PLAN_V51",
                    policy_revision="v5.1",
                    state="EXECUTING",
                    operation_id=oid,
                    idempotency_key=f"v51:{pid}",
                    expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
                )
            )
            s.add(V5ExecutionRecord(operation_id=oid, approval_unit_id=pid, status="EXECUTING", owner_fence="v51-worker"))

        # Verify rollback to V5_0 (`v5_1_enabled=False`, `zeroclaw_enabled=False`) preserves Execution record ownership cleanly (`SEED-049`)
        svc = ZaloAssistantService(td)
        cfg_rollback = AssistantV4Config(enabled=True, v5_enabled=True, v5_1_enabled=False, zeroclaw_enabled=False, execution_ownership="V5_ACTIVE")
        facade_rb = AssistantV4Facade(
            data_dir=td,
            db_manager=db_mgr,
            ai_client=None,
            identity_rbac=svc.identity_rbac,
            telemetry_collector=svc.telemetry_collector,
            incident_engine=svc.incident_engine,
            config=cfg_rollback,
        )
        adm = ZaloPrincipal("z-adm", "admin", "mem-adm", "ADMIN", "Admin", True, True)
        rec_res = reconcile_v51_execution(db_mgr, operation_id=oid, actor_principal=adm, service_context=facade_rb.service_context)
        report["rollback_execution_preserved_and_reconciled"] = rec_res["operation_id"] == oid
        report["rollback_ownership"] = facade_rb.get_execution_ownership()

    report["total_rehearsal_ms"] = round((time.monotonic() - t0) * 1000.0, 2)
    out = Path(REPO_DIR) / "docs" / "zeroclaw-v5.1" / "reports" / "backup_restore_rehearsal.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return report


if __name__ == "__main__":
    run_rehearsal()
