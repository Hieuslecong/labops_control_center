#!/usr/bin/env python3
"""
LabOps V5.1 Read-Only Soak & Runtime Resource Collector (`backend/scripts/collect_v51_soak_metrics.py`).
Inspects ZeroClaw runtime process RSS/CPU/restarts, lease security permissions, and read-only
SQLite V5.1 audit/proposal/execution counts for 7-14 day soak gate evaluation.
NEVER modifies production DB, systemd units, or secrets.
"""
from __future__ import annotations

import argparse
import json
import os
import sqlite3
import stat
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

import psutil


def _collect_systemd_metrics(unit_name: str) -> Dict[str, Any]:
    try:
        res = subprocess.run(
            [
                "systemctl",
                "show",
                unit_name,
                "--property=LoadState,ActiveState,SubState,MainPID,NRestarts,MemoryCurrent,CPUUsageNSec",
            ],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if res.returncode != 0:
            return {"unit": unit_name, "available": False, "detail": res.stderr.strip()[:200]}
        props: Dict[str, str] = {}
        for line in res.stdout.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                props[k.strip()] = v.strip()
        return {"unit": unit_name, "available": True, **props}
    except Exception as exc:
        return {"unit": unit_name, "available": False, "detail": str(exc)[:150]}


def _collect_process_metrics(pid: Optional[int]) -> Dict[str, Any]:
    if not pid or pid <= 0:
        return {"running": False}
    try:
        proc = psutil.Process(pid)
        mem = proc.memory_info()
        return {
            "running": True,
            "pid": pid,
            "username": proc.username(),
            "status": proc.status(),
            "rss_mb": round(mem.rss / (1024 * 1024), 2),
            "vms_mb": round(mem.vms / (1024 * 1024), 2),
            "cpu_percent": round(proc.cpu_percent(interval=0.1), 2),
            "num_threads": proc.num_threads(),
            "num_fds": proc.num_fds() if hasattr(proc, "num_fds") else None,
        }
    except Exception as exc:
        return {"running": False, "pid": pid, "error": str(exc)[:150]}


def _inspect_lease_file(lease_path: str) -> Dict[str, Any]:
    p = Path(lease_path)
    if not p.exists() and not p.is_symlink():
        return {"exists": False, "path": lease_path}
    try:
        st = os.lstat(lease_path)
        is_symlink = stat.S_ISLNK(st.st_mode)
        world_perm = bool(st.st_mode & 0o007)
        info: Dict[str, Any] = {
            "exists": True,
            "path": lease_path,
            "mode_octal": oct(stat.S_IMODE(st.st_mode)),
            "is_symlink": is_symlink,
            "world_accessible": world_perm,
        }
        if not is_symlink and stat.S_ISREG(st.st_mode):
            data = json.loads(p.read_text(encoding="utf-8"))
            info["run_id"] = data.get("run_id")
            info["mode"] = data.get("mode")
            info["revoked"] = bool(data.get("revoked"))
            info["expires_at"] = data.get("expires_at")
            # Never print raw mcp_token
            info["has_token"] = bool(data.get("mcp_token"))
        return info
    except Exception as exc:
        return {"exists": True, "path": lease_path, "error": str(exc)[:150]}


def _collect_db_ro_metrics(db_path: Path) -> Dict[str, Any]:
    if not db_path.is_file():
        return {"db_exists": False, "path": str(db_path)}
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=3.0)
        cur = conn.cursor()

        def _count(sql: str) -> Optional[int]:
            try:
                cur.execute(sql)
                row = cur.fetchone()
                return int(row[0]) if row else 0
            except Exception:
                return None

        metrics = {
            "db_exists": True,
            "v51_proposals_total": _count("SELECT COUNT(*) FROM v4_action_proposals WHERE policy_revision='v5.1'"),
            "v51_proposals_pending": _count("SELECT COUNT(*) FROM v4_action_proposals WHERE policy_revision='v5.1' AND state='PENDING_CONFIRMATION'"),
            "v51_proposals_executed": _count("SELECT COUNT(*) FROM v4_action_proposals WHERE policy_revision='v5.1' AND state='EXECUTED'"),
            "v51_executions_total": _count("SELECT COUNT(*) FROM v5_executions"),
            "v51_executions_failed_or_partial": _count("SELECT COUNT(*) FROM v5_executions WHERE overall_state IN ('FAILED','PARTIAL','UNKNOWN')"),
        }
        conn.close()
        return metrics
    except Exception as exc:
        return {"db_exists": True, "error": str(exc)[:150]}


def main() -> int:
    parser = argparse.ArgumentParser(description="Collect LabOps V5.1 soak & reliability telemetry (read-only).")
    parser.add_argument("--systemd-unit", default="labops-zeroclaw-acp.socket")
    parser.add_argument("--pid", type=int, default=0)
    parser.add_argument("--lease-file", default="/run/labops-zeroclaw/active_run.json")
    parser.add_argument("--db-path", default="backend/data/labops_v2.sqlite3")
    parser.add_argument("--out", default="")
    args = parser.parse_args()

    payload = {
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "systemd": _collect_systemd_metrics(args.systemd_unit),
        "process": _collect_process_metrics(args.pid if args.pid > 0 else None),
        "lease": _inspect_lease_file(args.lease_file),
        "db_metrics": _collect_db_ro_metrics(Path(args.db_path)),
    }
    raw = json.dumps(payload, indent=2, ensure_ascii=False)
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(raw + "\n", encoding="utf-8")
    print(raw)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
