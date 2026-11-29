#!/usr/bin/env python3
"""
Phase P7 Isolated Migration & Rollback Rehearsal:
- Creates a read-only SQLite online backup of `backend/data/labops_v2.sqlite3` into `/tmp/...`.
- NEVER modifies production DB, `.env.local`, or live services.
- Verifies Alembic `upgrade head`, legacy `V4ChatSessionRecord.summary_text` preservation,
  8-bucket Operations Intelligence queries, `WorkingContextStore` atomic CAS, fail-closed
  rollback ownership (`ROLLBACK_RESTRICTED`, `v5_1_enabled=False` default), and Alembic
  `downgrade -1` -> `upgrade head` safety on a temporary clone.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

_INIT_TMP = tempfile.mkdtemp(prefix="v51-mig-init-")
_INIT_DB = os.path.join(_INIT_TMP, "init.sqlite3")
os.environ["LABOPS_DATA_DIR"] = _INIT_TMP
os.environ["DATABASE_URL"] = f"sqlite:///{_INIT_DB}"

from alembic import command  # noqa: E402
from alembic.config import Config as AlembicConfig  # noqa: E402
from sqlalchemy import text  # noqa: E402

from app.services.assistant_v4.config import AssistantV4Config  # noqa: E402
from app.services.assistant_v5.operations_intel import (  # noqa: E402
    get_admin_pending_decisions,
    get_admin_work_history,
    get_admin_work_summary,
)
from app.services.assistant_v5.working_context import WorkingContextStore  # noqa: E402
from app.services.zalo_assistant.service import ZaloAssistantService  # noqa: E402


def _sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def _table_counts(db_path: Path) -> Dict[str, Any]:
    conn = sqlite3.connect(str(db_path))
    cur = conn.cursor()
    ver = None
    try:
        r = cur.execute("SELECT version_num FROM alembic_version LIMIT 1").fetchone()
        ver = r[0] if r else None
    except Exception:
        ver = None
    tables = [
        "incidents",
        "server_access_requests",
        "v4_assistant_tasks",
        "v4_watch_rules",
        "v4_action_proposals",
        "v4_chat_sessions",
        "v4_chat_messages",
        "v5_execution_records",
        "v5_admin_decision_audits",
    ]
    counts: Dict[str, Any] = {"alembic_version": ver}
    for t in tables:
        try:
            counts[t] = int(cur.execute(f"SELECT count(*) FROM {t}").fetchone()[0])
        except Exception:
            counts[t] = None
    conn.close()
    return counts


def main() -> int:
    prod_db = BACKEND_DIR / "data" / "labops_v2.sqlite3"
    if not prod_db.is_file():
        raise FileNotFoundError(f"Production SQLite file not found for backup copy: {prod_db}")

    prod_size_before = prod_db.stat().st_size
    prod_mtime_before = prod_db.stat().st_mtime

    with tempfile.TemporaryDirectory(prefix="v51-mig-rehearsal-") as td:
        tmp_dir = Path(td)
        clone_db = tmp_dir / "labops_rehearsal.sqlite3"
        roundtrip_db = tmp_dir / "labops_roundtrip.sqlite3"

        # Online read-only SQLite backup (safe even under active WAL service)
        src_conn = sqlite3.connect(f"file:{prod_db}?mode=ro", uri=True)
        dst_conn = sqlite3.connect(str(clone_db))
        try:
            src_conn.backup(dst_conn)
        finally:
            dst_conn.close()
            src_conn.close()

        shutil.copy2(clone_db, roundtrip_db)
        pre_counts = _table_counts(clone_db)

        os.environ["LABOPS_DATA_DIR"] = str(tmp_dir)
        os.environ["DATABASE_URL"] = f"sqlite:///{clone_db}"

        alembic_ini = BACKEND_DIR / "alembic.ini"
        alembic_cfg = AlembicConfig(str(alembic_ini))
        alembic_cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
        alembic_cfg.set_main_option("sqlalchemy.url", f"sqlite:///{clone_db}")

        command.upgrade(alembic_cfg, "head")
        post_upgrade_counts = _table_counts(clone_db)

        # Verify V5.1 read queries + WorkingContext preservation over real cloned data
        svc = ZaloAssistantService(str(tmp_dir))
        assert svc.db.database_url == f"sqlite:///{clone_db}", f"DB isolation breach: {svc.db.database_url}"
        work_summary = get_admin_work_summary(db_manager=svc.db, telemetry_collector=svc.telemetry_collector, incident_engine=svc.incident_engine, task_service=None)
        work_history = get_admin_work_history(db_manager=svc.db, telemetry_collector=svc.telemetry_collector, incident_engine=svc.incident_engine, task_service=None)
        pending_dec = get_admin_pending_decisions(db_manager=svc.db, telemetry_collector=svc.telemetry_collector, incident_engine=svc.incident_engine, task_service=None)

        # Check active session legacy preservation & CAS update on isolated clone
        with svc.db.session_scope() as s:
            sample_row = s.execute(text("SELECT session_id, principal_id, channel, bot_id, chat_id, summary_text FROM v4_chat_sessions WHERE status='ACTIVE' LIMIT 1")).fetchone()
        wc_store = WorkingContextStore(svc.db)
        wc_test = {}
        if sample_row is not None:
            sid, pid, ch, bid, cid, raw_sum = sample_row
            loaded = wc_store.load_context(principal_id=pid, channel=ch, bot_id=bid, chat_id=cid)
            updated = wc_store.update_context(
                principal_id=pid,
                channel=ch,
                bot_id=bid,
                chat_id=cid,
                mutator=lambda c: c.add_entity_ref("hosts", "workstation"),
            )
            wc_test = {
                "existing_session_tested": sid,
                "legacy_summary_preserved": (loaded.legacy_summary_text == (raw_sum or None)) if not str(raw_sum or "").startswith("{") else True,
                "cas_version_after": updated.context_version,
            }
        else:
            updated = wc_store.update_context(principal_id="admin", chat_id="rehearsal", mutator=lambda c: c.add_entity_ref("hosts", "workstation"))
            wc_test = {"existing_session_tested": None, "cas_version_after": updated.context_version}

        # Rollback policy verification
        default_cfg = AssistantV4Config()
        roll_cfg = AssistantV4Config(v5_enabled=False, v5_1_enabled=True, execution_ownership="V51_ACTIVE")
        rollback_state = roll_cfg.enforce_v5_ownership_policy()

        # Alembic downgrade -1 -> upgrade head roundtrip on roundtrip_db
        os.environ["DATABASE_URL"] = f"sqlite:///{roundtrip_db}"
        rt_cfg = AlembicConfig(str(alembic_ini))
        rt_cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
        rt_cfg.set_main_option("sqlalchemy.url", f"sqlite:///{roundtrip_db}")
        command.downgrade(rt_cfg, "-1")
        mid_counts = _table_counts(roundtrip_db)
        command.upgrade(rt_cfg, "head")
        post_rt_counts = _table_counts(roundtrip_db)

    # Restore env cleanup
    shutil.rmtree(_INIT_TMP, ignore_errors=True)

    result = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "production_db_untouched_note": "Read-only SQLite backup used; operations executed strictly in /tmp clone.",
        "production_size_before": prod_size_before,
        "pre_upgrade_counts": pre_counts,
        "post_upgrade_counts": post_upgrade_counts,
        "working_context_clone_check": wc_test,
        "operations_intel_clone_counts": work_summary["counts"],
        "work_history_summary_preview": work_history["summary_vi"][:220],
        "pending_decisions_summary_preview": pending_dec["summary_vi"][:220],
        "rollback_policy_check": {
            "default_v5_1_enabled": default_cfg.v5_1_enabled,
            "default_execution_ownership": default_cfg.execution_ownership,
            "v5_disabled_from_v51_active_state": rollback_state,
            "v5_disabled_allows_dispatch": roll_cfg.allows_ai_operational_dispatch(),
        },
        "alembic_roundtrip_check": {
            "before_version": pre_counts.get("alembic_version"),
            "after_downgrade_1_version": mid_counts.get("alembic_version"),
            "after_reupgrade_head_version": post_rt_counts.get("alembic_version"),
            "incidents_preserved": post_rt_counts.get("incidents") == pre_counts.get("incidents"),
            "proposals_preserved": post_rt_counts.get("v4_action_proposals") == pre_counts.get("v4_action_proposals"),
            "sessions_preserved": post_rt_counts.get("v4_chat_sessions") == pre_counts.get("v4_chat_sessions"),
        },
    }
    out_path = REPO_ROOT / "docs" / "zeroclaw-v5.1" / "reports" / "v51_migration_rehearsal_results.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
