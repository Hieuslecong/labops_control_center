from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import errno
import hashlib
import json
import os
import re
import signal
import threading
import time
from typing import Any, Dict, Iterable, List, Optional, Protocol, Tuple
import uuid

from app.adapters.process_monitor_adapter import (
    PROTECTED_CMD_KEYWORDS,
    PROTECTED_SYSTEM_NAMES,
    classify_workload_kind,
    is_numeric_or_raw_id,
)
from app.core.config import settings
from app.db.models import AuditEventRecord, IdempotencyRecord, TelemetryHistorySampleRecord
from app.schemas.workload_v31 import (
    AnalyticsPoint,
    AnalyticsSeries,
    CapabilityEntry,
    DeviceVramMeta,
    GpuCoveragePair,
    HistoryWorkloadItem,
    ProcessActionResultEnvelope,
    ScopeBase,
    SnapshotGpuItem,
    SnapshotKpis,
    SnapshotNodeItem,
    SnapshotQuality,
    SnapshotScope,
    SnapshotWarning,
    SnapshotWorkloadItem,
    V31ProcessActionRequest,
    WorkloadAnalyticsEnvelope,
    WorkloadComposition,
    WorkloadCpuMetric,
    WorkloadDetailResponse,
    WorkloadEventItem,
    WorkloadEventsEnvelope,
    WorkloadGpuAllocation,
    WorkloadHistoryEnvelope,
    WorkloadMemoryMetric,
    WorkloadSnapshotEnvelope,
    WorkloadVramMetric,
)

MIB_BYTES = 1024 * 1024
DEFAULT_STALE_INTERVAL_SECONDS = 30.0
MAX_HISTORY_RANGE_DAYS = 90
DEFAULT_SNAPSHOT_MAX_ROWS = 2000

CLUSTER_NODE_INVENTORY: Dict[str, Dict[str, Any]] = {
    "workstation": {
        "name": "Server 02 — Workstation",
        "expected_gpus": ["workstation-gpu-01"],
    },
    "track": {
        "name": "Server 01 — Rack Server",
        "expected_gpus": ["track-gpu-01", "track-gpu-02", "track-gpu-03"],
    },
}

SENSITIVE_CMD_RE = re.compile(
    r"(--(?:password|token|secret|key|api_key|auth|credential)[=\s]+)([^\s]+)",
    re.IGNORECASE,
)


def utc_rfc3339(dt: Optional[datetime] = None) -> str:
    cur = dt or datetime.now(timezone.utc)
    if cur.tzinfo is None:
        cur = cur.replace(tzinfo=timezone.utc)
    return cur.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_utc_iso(value: str) -> datetime:
    raw = (value or "").strip()
    if not raw:
        raise ValueError("INVALID_TIMESTAMP: empty timestamp")
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"INVALID_TIMESTAMP: '{raw}' is not valid ISO-8601") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


_ELAPSED_PART_RE = re.compile(r"(\d+)\s*([dhms])", re.IGNORECASE)


def _parse_elapsed_and_started(p: Dict[str, Any]) -> tuple[Optional[int], Optional[str]]:
    """Resolve numeric elapsed_seconds and UTC started_at, deriving from start_time/elapsed_time if omitted."""
    elapsed_sec = p.get("elapsed_seconds")
    elapsed_int: Optional[int] = int(max(0, int(elapsed_sec))) if elapsed_sec is not None else None

    started_dt: Optional[datetime] = None
    started_iso: Optional[str] = None
    raw_utc = p.get("started_at_utc") or p.get("started_at")
    if raw_utc:
        try:
            started_dt = parse_utc_iso(str(raw_utc))
            started_iso = utc_rfc3339(started_dt)
        except ValueError:
            started_dt = None
            started_iso = None

    if started_dt is None and p.get("start_time"):
        raw_st = str(p["start_time"]).strip()
        try:
            local_tz = datetime.now().astimezone().tzinfo or timezone.utc
            naive = datetime.strptime(raw_st[:19], "%Y-%m-%d %H:%M:%S")
            started_dt = naive.replace(tzinfo=local_tz).astimezone(timezone.utc)
            started_iso = utc_rfc3339(started_dt)
        except ValueError:
            started_dt = None

    if elapsed_int is None and p.get("elapsed_time"):
        parts = _ELAPSED_PART_RE.findall(str(p["elapsed_time"]))
        if parts:
            mult = {"d": 86400, "h": 3600, "m": 60, "s": 1}
            elapsed_int = sum(int(val) * mult[unit.lower()] for val, unit in parts)

    now_dt = datetime.now(timezone.utc)
    if elapsed_int is None and started_dt is not None:
        elapsed_int = max(0, int((now_dt - started_dt).total_seconds()))
    if started_iso is None and elapsed_int is not None:
        started_iso = utc_rfc3339(now_dt - timedelta(seconds=elapsed_int))
    return elapsed_int, started_iso


def sanitize_message(text: Optional[str], max_len: int = 1000) -> str:
    if not text:
        return ""
    cleaned = SENSITIVE_CMD_RE.sub(r"\1********", str(text))
    cleaned = cleaned.replace("\r", " ").replace("\n", " ").strip()
    return cleaned[:max_len]


def encode_cursor(payload: Dict[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def decode_cursor(cursor: Optional[str]) -> Optional[Dict[str, Any]]:
    if not cursor:
        return None
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        obj = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        return obj if isinstance(obj, dict) else None
    except Exception as exc:
        raise ValueError("INVALID_CURSOR: malformed pagination cursor") from exc


def export_workloads_csv(
    workloads: List[SnapshotWorkloadItem],
    *,
    scope: SnapshotScope,
    max_rows: int = DEFAULT_SNAPSHOT_MAX_ROWS,
) -> str:
    """Export safe scoped CSV with spreadsheet formula injection protection and zero raw cmdline."""
    import csv
    import io

    def _safe_cell(val: Any) -> str:
        s = "" if val is None else str(val)
        s = s.replace("\r", " ").replace("\n", " ")
        if s and s[0] in ("=", "+", "-", "@", "\t"):
            return "'" + s
        return s

    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(
        [
            "workload_id",
            "node_id",
            "username",
            "member_id",
            "group_id",
            "workspace",
            "host_pid",
            "display_name",
            "workload_kind",
            "gpu_associated",
            "cpu_percent",
            "memory_bytes",
            "memory_method",
            "vram_bytes",
            "vram_attribution",
            "elapsed_seconds",
            "state",
            "quality",
            "observed_at_utc",
            "scope_node_id",
            "scope_member_id",
        ]
    )
    for row in workloads[:max_rows]:
        writer.writerow(
            [
                _safe_cell(row.id),
                _safe_cell(row.node_id),
                _safe_cell(row.username),
                _safe_cell(row.member_id),
                _safe_cell(row.group_id),
                _safe_cell(row.workspace),
                _safe_cell(row.host_pid),
                _safe_cell(row.display_name),
                _safe_cell(row.workload_kind),
                _safe_cell(row.gpu_associated),
                _safe_cell(row.cpu.value_percent),
                _safe_cell(row.memory.value_bytes),
                _safe_cell(row.memory.method),
                _safe_cell(row.vram.value_bytes),
                _safe_cell(row.vram.attribution),
                _safe_cell(row.elapsed_seconds),
                _safe_cell(row.state),
                _safe_cell(row.quality),
                _safe_cell(row.observed_at),
                _safe_cell(scope.node_id),
                _safe_cell(scope.member_id),
            ]
        )
    return out.getvalue()


def validate_contract_invariants(payload: Dict[str, Any], kind: str) -> None:
    """Executable contract and cross-field invariant check matching V3.1 JSON schemas & validate_contracts.py."""
    if kind == "workload-snapshot":
        WorkloadSnapshotEnvelope.model_validate(payload)
        rows = payload["workloads"]
        q = payload["quality"]
        k = payload["kpis"]
        nodes = payload["nodes"]
        gpus = payload["gpus"]

        assert len({r["id"] for r in rows}) == len(rows), "Duplicate workload IDs"
        assert len({n["id"] for n in nodes}) == len(nodes), "Duplicate node IDs"
        assert len({g["gpu_uuid"] for g in gpus}) == len(gpus), "Duplicate GPU UUIDs"
        node_ids = {n["id"] for n in nodes}
        assert all(r["node_id"] in node_ids for r in rows), "Workload references unknown node"
        assert q["fresh_nodes"] == sum(n["quality"] == "FRESH" for n in nodes)
        assert q["fresh_workload_nodes"] == sum(n["workload_quality"] == "FRESH" for n in nodes)

        fresh = [r for r in rows if r["quality"] == "FRESH"]
        stale = [r for r in rows if r["quality"] == "STALE"]
        assert all(r["quality"] != "FRESH" or r["observed_at"] for r in rows)
        assert k["last_known_workloads"] == (len(stale) if stale else None)

        if not q["fresh_workload_nodes"]:
            for m in (
                "observed_workloads",
                "gpu_associated_workloads",
                "gpu_association_unknown",
                "observed_members",
                "unmapped_member_workloads",
            ):
                assert k[m] is None, f"Expected {m} to be null when no fresh workload nodes"
            assert payload["composition"] is None and not fresh
        else:
            assert k["observed_workloads"] == len(fresh)
            assert k["gpu_associated_workloads"] == sum(r["gpu_associated"] is True for r in fresh)
            assert k["gpu_association_unknown"] == sum(r["gpu_associated"] is None for r in fresh)
            assert k["observed_members"] == len({r["member_id"] for r in fresh if r["member_id"]})
            assert k["unmapped_member_workloads"] == sum(r["member_id"] is None for r in fresh)
            comp = dict.fromkeys(
                ("gpu_non_monitoring", "non_gpu_compute", "monitoring", "other_unknown"), 0
            )
            for r in fresh:
                wk = r["workload_kind"]
                ga = r["gpu_associated"]
                key = (
                    "monitoring"
                    if wk == "MONITORING"
                    else "gpu_non_monitoring"
                    if ga is True
                    else "non_gpu_compute"
                    if ga is False and wk in {"TRAINING", "INFERENCE", "NOTEBOOK", "GENERAL_COMPUTE"}
                    else "other_unknown"
                )
                comp[key] += 1
            assert payload["composition"] == comp

        assert q["fresh_gpus"] == sum(g["quality"] == "FRESH" for g in gpus) == k["gpu_coverage"]["fresh"]
        assert q["expected_gpus"] == k["gpu_coverage"]["expected"]
        for a, b in (("fresh_gpus", "expected_gpus"), ("fresh_nodes", "expected_nodes")):
            assert q[b] is None or q[a] <= q[b]
        pairs = [
            g
            for g in gpus
            if g["quality"] == "FRESH"
            and g["vram_used_bytes"] is not None
            and g["vram_capacity_bytes"] is not None
        ]
        assert k["device_vram_used_bytes"] == (sum(g["vram_used_bytes"] for g in pairs) if pairs else None)
        assert k["device_vram_capacity_bytes"] == (sum(g["vram_capacity_bytes"] for g in pairs) if pairs else None)
        gpu_uuids = {g["gpu_uuid"] for g in gpus}
        for r in rows:
            allocs = r["gpu_allocations"]
            if allocs is not None:
                assert len({a["gpu_uuid"] for a in allocs}) == len(allocs)
                assert all(a["gpu_uuid"] in gpu_uuids for a in allocs)
                assert sum(a["value_bytes"] for a in allocs) == r["vram"]["value_bytes"]
    elif kind == "workload-analytics":
        WorkloadAnalyticsEnvelope.model_validate(payload)
        from_dt = parse_utc_iso(payload["from"])
        to_dt = parse_utc_iso(payload["to"])
        for series in payload["series"]:
            times = [parse_utc_iso(pt["ts"]) for pt in series["points"]]
            assert times == sorted(set(times))
            assert all(from_dt <= t < to_dt for t in times)
            assert all(pt["quality"] != "NO_DATA" or pt["value"] is None for pt in series["points"])
    elif kind == "workload-history":
        WorkloadHistoryEnvelope.model_validate(payload)
        for item in payload["items"]:
            assert item["state"] == "EXIT_CONFIRMED" or item["exit_code"] is None
            assert item["actionable"] is False
    elif kind == "workload-events":
        WorkloadEventsEnvelope.model_validate(payload)
    elif kind == "process-action-result":
        ProcessActionResultEnvelope.model_validate(payload)
    else:
        raise ValueError(f"Unknown contract kind: {kind}")


@dataclass
class LiveProcIdentity:
    pid: int
    ppid: int
    uid: int
    username: str
    name: str
    cmdline: str
    start_ticks: int
    boot_id: Optional[str]
    container_id: str
    state: str = "R"


class ProcessControlBackend(Protocol):
    def inspect_pid(self, pid: int) -> Optional[LiveProcIdentity]:
        ...

    def list_children(self, root_pid: int) -> List[LiveProcIdentity]:
        ...

    def send_signal_pidfd(
        self,
        pid: int,
        expected_ticks: int,
        expected_uid: int,
        sig: int,
    ) -> None:
        ...


class OSPidfdProcessBackend:
    """Fail-closed /proc + pidfd backend for local host verification (no numeric PID fallback on ENOSYS)."""

    @staticmethod
    def _read_boot_id() -> Optional[str]:
        try:
            with open("/proc/sys/kernel/random/boot_id", "r", encoding="utf-8") as bf:
                return bf.read().strip() or None
        except Exception:
            return None

    @staticmethod
    def _read_container(pid: int) -> str:
        try:
            with open(f"/proc/{pid}/cgroup", "r", encoding="utf-8", errors="ignore") as cf:
                for line in cf:
                    if "lxc.payload." in line:
                        m = re.search(r"lxc\.payload\.([^/]+)", line)
                        if m:
                            return m.group(1)
                    if "docker-" in line and ".scope" in line:
                        m = re.search(r"docker-([a-f0-9]{12})[a-f0-9]*\.scope", line)
                        if m:
                            return m.group(1)
                    if "/docker/" in line:
                        parts = line.strip().split("/docker/")
                        if len(parts) > 1 and parts[1]:
                            return parts[1][:12]
        except Exception:
            pass
        return "host"

    def inspect_pid(self, pid: int) -> Optional[LiveProcIdentity]:
        try:
            with open(f"/proc/{pid}/stat", "r", encoding="utf-8", errors="ignore") as sf:
                raw = sf.read()
        except OSError:
            return None
        lp, rp = raw.find("("), raw.rfind(")")
        if lp == -1 or rp == -1 or rp <= lp:
            return None
        name = raw[lp + 1 : rp]
        fields = raw[rp + 2 :].split()
        if len(fields) < 20:
            return None
        state = fields[0]
        ppid = int(fields[1])
        start_ticks = int(fields[19])
        uid = -1
        try:
            with open(f"/proc/{pid}/status", "r", encoding="utf-8", errors="ignore") as stf:
                for line in stf:
                    if line.startswith("Uid:"):
                        parts = line.split()
                        if len(parts) >= 2:
                            uid = int(parts[1])
                        break
        except OSError:
            return None
        cmdline = name
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as cf:
                cmd_raw = cf.read().replace(b"\x00", b" ").decode("utf-8", errors="ignore").strip()
                if cmd_raw:
                    cmdline = sanitize_message(cmd_raw, 2000)
        except OSError:
            pass
        uname = str(uid)
        try:
            import pwd

            uname = pwd.getpwuid(uid).pw_name
        except Exception:
            pass
        return LiveProcIdentity(
            pid=pid,
            ppid=ppid,
            uid=uid,
            username=uname,
            name=name,
            cmdline=cmdline,
            start_ticks=start_ticks,
            boot_id=self._read_boot_id(),
            container_id=self._read_container(pid),
            state=state,
        )

    def list_children(self, root_pid: int) -> List[LiveProcIdentity]:
        by_ppid: Dict[int, List[LiveProcIdentity]] = {}
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            cpid = int(entry)
            if cpid <= 1:
                continue
            ident = self.inspect_pid(cpid)
            if ident is not None:
                by_ppid.setdefault(ident.ppid, []).append(ident)
        out: List[LiveProcIdentity] = []
        queue = [root_pid]
        seen = {root_pid}
        while queue:
            cur = queue.pop(0)
            for ch in by_ppid.get(cur, []):
                if ch.pid not in seen:
                    seen.add(ch.pid)
                    out.append(ch)
                    queue.append(ch.pid)
        return out

    def send_signal_pidfd(
        self,
        pid: int,
        expected_ticks: int,
        expected_uid: int,
        sig: int,
    ) -> None:
        pidfd_open = getattr(os, "pidfd_open", None)
        pidfd_send_signal = getattr(signal, "pidfd_send_signal", None)
        if not callable(pidfd_open) or not callable(pidfd_send_signal):
            raise RuntimeError("PIDFD_UNSUPPORTED_FAIL_CLOSED: kernel/runtime lacks pidfd_open")
        try:
            fd = pidfd_open(pid, 0)
        except OSError as exc:
            if exc.errno == errno.ENOSYS:
                raise RuntimeError("PIDFD_UNSUPPORTED_FAIL_CLOSED: pidfd_open ENOSYS") from exc
            if exc.errno == errno.ESRCH:
                raise LookupError(f"PROCESS_NOT_FOUND: PID {pid} not found") from exc
            if exc.errno in (errno.EPERM, errno.EACCES):
                raise PermissionError(f"PERMISSION_DENIED: cannot open pidfd for PID {pid}") from exc
            raise RuntimeError(f"PIDFD_OPEN_FAILED: {exc}") from exc

        try:
            live = self.inspect_pid(pid)
            if live is None:
                raise LookupError(f"PROCESS_NOT_FOUND: PID {pid} exited before signal")
            if live.start_ticks != expected_ticks:
                raise ValueError("PID_RECYCLED: start_ticks changed while holding pidfd")
            if live.uid != expected_uid:
                raise PermissionError("UID_MISMATCH: process UID changed before signal")
            pidfd_send_signal(fd, sig)
        except OSError as exc:
            if exc.errno == errno.ENOSYS:
                raise RuntimeError("PIDFD_UNSUPPORTED_FAIL_CLOSED: pidfd_send_signal ENOSYS") from exc
            if exc.errno == errno.ESRCH:
                raise LookupError(f"PROCESS_NOT_FOUND: PID {pid} exited") from exc
            if exc.errno in (errno.EPERM, errno.EACCES):
                raise PermissionError(f"PERMISSION_DENIED: {exc}") from exc
            raise RuntimeError(f"SIGNAL_FAILED: {exc}") from exc
        finally:
            try:
                os.close(fd)
            except OSError:
                pass


def is_identity_protected(ident: LiveProcIdentity) -> bool:
    if ident.pid <= 1 or ident.pid == 2 or ident.ppid == 2 or ident.pid == os.getpid():
        return True
    name_low = (ident.name or "").lower()
    cmd_low = (ident.cmdline or "").lower()
    if name_low in PROTECTED_SYSTEM_NAMES:
        return True
    if any(kw in cmd_low for kw in PROTECTED_CMD_KEYWORDS):
        return True
    if "sshd" in name_low and ident.container_id in ("", "host"):
        return True
    if ident.uid == 0 or (0 <= ident.uid < 1000 and ident.container_id in ("", "host")):
        return True
    return False


MAX_HISTORY_GAP_SECONDS: float = 180.0


def clip_interval(
    start: datetime,
    end: datetime,
    win_start: datetime,
    win_end: datetime,
) -> Optional[Tuple[datetime, datetime]]:
    """Clip `[start, end]` strictly to `[win_start, win_end]`; return None if disjoint or empty."""
    s = start if start >= win_start else win_start
    e = end if end <= win_end else win_end
    if e <= s:
        return None
    return (s, e)


def merge_time_intervals(intervals: List[Tuple[datetime, datetime]]) -> List[Tuple[datetime, datetime]]:
    """Compute union of closed/half-open time intervals so concurrent processes do not stack."""
    if not intervals:
        return []
    ordered = sorted((s, e) for s, e in intervals if e > s)
    if not ordered:
        return []
    merged: List[Tuple[datetime, datetime]] = [ordered[0]]
    for s, e in ordered[1:]:
        prev_s, prev_e = merged[-1]
        if s <= prev_e:
            merged[-1] = (prev_s, e if e > prev_e else prev_e)
        else:
            merged.append((s, e))
    return merged


def intervals_total_seconds(intervals: List[Tuple[datetime, datetime]]) -> float:
    merged = merge_time_intervals(intervals)
    return sum((e - s).total_seconds() for s, e in merged)


class WorkloadIntelligenceService:
    """
    Isolated Workload Intelligence V3.1 read/analytics/security service.
    Reads existing LabOps collectors and `telemetry_history_samples` read-only without
    touching Zalo AI workers, queues, prompts, or notification state.
    """

    def __init__(self, core_service: Any, *, action_backend: Optional[ProcessControlBackend] = None) -> None:
        self._core = core_service
        self._lock = threading.RLock()
        self._last_good_nodes: Dict[str, Dict[str, Any]] = {}
        self._last_good_workloads: Dict[str, List[Dict[str, Any]]] = {}
        self._last_good_gpus: Dict[str, List[Dict[str, Any]]] = {}
        self._last_success_at: Dict[str, str] = {}
        self._action_backend: ProcessControlBackend = action_backend or OSPidfdProcessBackend()
        self._action_target_locks: Dict[str, threading.Lock] = {}
        self._in_flight_refs: set[str] = set()
        self._operation_store: Dict[Tuple[str, str], Tuple[str, ProcessActionResultEnvelope]] = {}
        self._telemetry_collector: Optional[Any] = None
        self.collector_call_count = 0

    def _maybe_capture_live_analytics_sample(self, to_dt: datetime) -> None:
        """Auto-record a fresh telemetry sample when querying up to 'now' and DB history is stale."""
        try:
            now_dt = datetime.now(timezone.utc)
            if (now_dt - to_dt).total_seconds() >= 300:
                return
            data_dir = getattr(self._core, "data_dir", None)
            if not data_dir or getattr(self._core, "host_monitor", None) is None:
                return
            if bool(getattr(self._core, "demo_mode", False)):
                return
            with self._core.db.session_scope() as session:
                latest = (
                    session.query(TelemetryHistorySampleRecord.collected_at)
                    .order_by(TelemetryHistorySampleRecord.collected_at.desc())
                    .limit(1)
                    .scalar()
                )
            if latest is not None:
                if latest.tzinfo is None:
                    latest = latest.replace(tzinfo=timezone.utc)
                if (now_dt - latest).total_seconds() < 45.0:
                    return
            if self._telemetry_collector is None:
                from app.services.zalo_assistant.telemetry_collector import UnifiedTelemetryCollector

                self._telemetry_collector = UnifiedTelemetryCollector(
                    data_dir,
                    db_manager=self._core.db,
                    core_service=self._core,
                )
            self._telemetry_collector.record_sample(min_interval_seconds=45.0)
        except Exception:
            pass

    def is_actions_enabled(self) -> bool:
        return os.getenv("LABOPS_WORKLOAD_V31_ACTIONS_ENABLED", "false").strip().lower() == "true"

    def _db_ready(self) -> bool:
        db = getattr(self._core, "db", None)
        if db is None:
            return False
        enabled_attr = getattr(db, "enabled", None)
        if enabled_attr is not None:
            return bool(enabled_attr)
        return hasattr(db, "session_scope") and hasattr(db, "engine")

    @staticmethod
    def _normalize_node_quality(server_dict: Optional[Dict[str, Any]], node_id: str, now_dt: datetime) -> Tuple[str, Optional[str]]:
        if not server_dict:
            return "OFFLINE", None
        freshness = str(server_dict.get("freshness_status") or server_dict.get("status") or "").upper()
        source = str(server_dict.get("telemetry_source") or "").lower()
        collected_raw = server_dict.get("collected_at")
        age_sec = server_dict.get("age_seconds")

        if source == "remote_unverified" or freshness in ("OFFLINE", "UNKNOWN"):
            return "OFFLINE", None
        if freshness == "NOT_CONFIGURED":
            return "NOT_CONFIGURED", None

        observed_iso: Optional[str] = None
        if collected_raw:
            try:
                obs_dt = parse_utc_iso(str(collected_raw))
                observed_iso = utc_rfc3339(obs_dt)
                computed_age = (now_dt - obs_dt).total_seconds()
                if age_sec is None:
                    age_sec = computed_age
            except ValueError:
                observed_iso = None

        if age_sec is not None and float(age_sec) > DEFAULT_STALE_INTERVAL_SECONDS:
            return "STALE", observed_iso
        if freshness in ("STALE", "DEGRADED"):
            return "STALE", observed_iso
        if freshness in ("ONLINE", "FRESH"):
            return "FRESH", observed_iso or utc_rfc3339(now_dt)
        return "UNKNOWN", observed_iso

    def _member_indexes(self) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, Dict[str, Any]]]:
        by_username: Dict[str, Dict[str, Any]] = {}
        by_id: Dict[str, Dict[str, Any]] = {}
        for m in list(getattr(self._core, "members", []) or []):
            status = str(m.get("status") or "").upper()
            if status in ("DELETED", "ARCHIVED"):
                continue
            mid = str(m.get("id") or "").strip()
            uname = str(m.get("username") or "").strip()
            if mid:
                by_id[mid] = m
            if uname:
                by_username[uname] = m
        return by_username, by_id

    def _member_and_workspace_indexes(self) -> Dict[str, Any]:
        """Build multi-key member & workspace lookup tables (username, id, uid, container_id, workspace_name)."""
        by_username, by_id = self._member_indexes()
        by_username_lower = {k.lower(): v for k, v in by_username.items()}
        by_id_lower = {k.lower(): v for k, v in by_id.items()}
        by_uid: Dict[int, str] = {}
        by_container: Dict[str, str] = {}
        by_ws_name: Dict[str, str] = {}

        for m in by_username.values():
            uname = str(m.get("username") or "").strip()
            if not uname:
                continue
            raw_uid = m.get("uid")
            if raw_uid is None and isinstance(m.get("payload_json"), dict):
                raw_uid = m["payload_json"].get("uid")
            if raw_uid is not None:
                try:
                    by_uid[int(raw_uid)] = uname
                except (TypeError, ValueError):
                    pass
            ws_name = str(m.get("workspace_name") or "").strip().lower()
            if ws_name:
                by_ws_name[ws_name] = uname
            cid_m = str(m.get("container_id") or "").strip().lower()
            if cid_m:
                by_container[cid_m] = uname
                by_container[cid_m[:12]] = uname

        ws_ctrl = getattr(self._core, "workspace_controller", None)
        if ws_ctrl is not None and hasattr(ws_ctrl, "list_workspaces"):
            try:
                for w in ws_ctrl.list_workspaces():
                    owner = str(w.get("owner") or "").strip()
                    if not owner:
                        continue
                    canon = (by_username.get(owner) or by_username_lower.get(owner.lower()) or {}).get("username") or owner
                    if is_numeric_or_raw_id(canon):
                        continue
                    w_uid = w.get("uid")
                    if w_uid is not None:
                        try:
                            by_uid.setdefault(int(w_uid), canon)
                        except (TypeError, ValueError):
                            pass
                    w_cid = str(w.get("container_id") or "").strip().lower()
                    if w_cid:
                        by_container.setdefault(w_cid, canon)
                        by_container.setdefault(w_cid[:12], canon)
                    w_name = str(w.get("name") or "").strip().lower()
                    if w_name:
                        by_ws_name.setdefault(w_name, canon)
            except Exception:
                pass

        return {
            "by_username": by_username,
            "by_username_lower": by_username_lower,
            "by_id_lower": by_id_lower,
            "by_uid": by_uid,
            "by_container": by_container,
            "by_ws_name": by_ws_name,
        }

    @staticmethod
    def _resolve_workload_identity(
        idx: Dict[str, Any],
        *,
        raw_username: Optional[str],
        uid: Any = None,
        container_id: Optional[str] = None,
        workspace: Optional[str] = None,
    ) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
        """Resolve canonical username & member record; suppress numeric Linux UIDs and raw internal IDs."""
        by_u = idx["by_username"]
        by_u_low = idx["by_username_lower"]
        by_id_low = idx["by_id_lower"]
        by_uid = idx["by_uid"]
        by_cid = idx["by_container"]
        by_ws = idx["by_ws_name"]

        resolved_name: Optional[str] = None
        m_rec: Optional[Dict[str, Any]] = None

        cid = str(container_id or "").strip().lower()
        if cid:
            resolved_name = by_cid.get(cid) or by_cid.get(cid[:12])

        if not resolved_name and workspace:
            ws_low = str(workspace or "").strip().lower()
            resolved_name = by_ws.get(ws_low)
            if not resolved_name and ws_low.startswith("docker-"):
                dcid = ws_low[len("docker-"):].strip()
                resolved_name = by_cid.get(dcid) or by_cid.get(dcid[:12])
            if not resolved_name and ws_low.startswith("ws-"):
                cand = ws_low[len("ws-"):].strip()
                if cand in by_u_low:
                    resolved_name = str(by_u_low[cand]["username"])

        raw_u = str(raw_username or "").strip()
        uid_int: Optional[int] = None
        if uid is not None:
            try:
                uid_int = int(uid)
            except (TypeError, ValueError):
                uid_int = None
        elif raw_u.isdigit():
            try:
                uid_int = int(raw_u)
            except (TypeError, ValueError):
                uid_int = None

        if not resolved_name and uid_int is not None and uid_int in by_uid:
            resolved_name = by_uid[uid_int]

        if not resolved_name and raw_u:
            if raw_u.lower() in by_id_low:
                m_rec = by_id_low[raw_u.lower()]
                resolved_name = str(m_rec.get("username") or "").strip() or None
            elif raw_u in by_u:
                m_rec = by_u[raw_u]
                resolved_name = raw_u
            elif raw_u.lower() in by_u_low:
                m_rec = by_u_low[raw_u.lower()]
                resolved_name = str(m_rec.get("username") or "").strip() or None
            elif not is_numeric_or_raw_id(raw_u) and raw_u.lower() not in {"unknown", "unattributed", "chưa xác định"}:
                resolved_name = raw_u

        if resolved_name and m_rec is None:
            m_rec = by_u.get(resolved_name) or by_u_low.get(resolved_name.lower())

        if m_rec and m_rec.get("username") and not is_numeric_or_raw_id(str(m_rec["username"])):
            resolved_name = str(m_rec["username"]).strip()
        elif resolved_name and (
            is_numeric_or_raw_id(resolved_name)
            or resolved_name.lower() in {"unknown", "unattributed", "chưa xác định"}
        ):
            resolved_name = None

        return resolved_name, m_rec

    @staticmethod
    def _normalize_group_id(member: Optional[Dict[str, Any]]) -> Optional[str]:
        if not member:
            return None
        rg = member.get("research_group")
        if isinstance(rg, str) and rg.strip():
            return rg.strip()
        payload = member.get("payload_json")
        if isinstance(payload, dict):
            prg = payload.get("research_group")
            if isinstance(prg, str) and prg.strip():
                return prg.strip()
        return None

    def _get_host_raw_processes(self, node_id: str) -> Dict[str, Any]:
        self.collector_call_count += 1
        local_id = getattr(settings, "LOCAL_HOST_ID", "workstation")
        if node_id == local_id:
            return self._core.process_monitor.get_real_processes(filter_type="workloads")
        # Remote nodes must never fall back to local /proc
        return {
            "source_host": node_id,
            "collection_timestamp": utc_rfc3339(),
            "collector_status": "NOT_CONFIGURED",
            "actual_observations": [],
            "error_details": "Remote node collector is offline or not configured.",
        }

    @staticmethod
    def _parse_usage_window(
        *,
        window: Optional[str] = None,
        from_ts: Optional[str] = None,
        to_ts: Optional[str] = None,
        now_dt: Optional[datetime] = None,
    ) -> Tuple[datetime, datetime, str]:
        now = now_dt or datetime.now(timezone.utc)
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)
        if from_ts or to_ts:
            end_dt = parse_utc_iso(to_ts) if to_ts else now
            if end_dt is None:
                end_dt = now
            start_dt = parse_utc_iso(from_ts) if from_ts else (end_dt - timedelta(hours=24))
            if start_dt is None or start_dt >= end_dt:
                raise ValueError("INVALID_TIME_RANGE: start_dt must be strictly before end_dt")
            lbl = str(window or "custom")
            return start_dt, end_dt, lbl

        norm = str(window or "24h").strip().lower()
        vn_tz = timezone(timedelta(hours=7))
        if norm in {"7d", "7_days", "week", "7ngay"}:
            return now - timedelta(days=7), now, "7d"
        if norm in {"30d", "30_days", "month"}:
            return now - timedelta(days=30), now, "30d"
        if norm in {"today", "today_vn", "hom_nay"}:
            vn_now = now.astimezone(vn_tz)
            vn_start = vn_now.replace(hour=0, minute=0, second=0, microsecond=0).astimezone(timezone.utc)
            return vn_start, now, "today_vn"
        if norm in {"yesterday", "yesterday_vn", "hom_qua"}:
            vn_now = now.astimezone(vn_tz)
            vn_today = vn_now.replace(hour=0, minute=0, second=0, microsecond=0)
            vn_yest = vn_today - timedelta(days=1)
            return vn_yest.astimezone(timezone.utc), vn_today.astimezone(timezone.utc), "yesterday_vn"
        return now - timedelta(hours=24), now, "24h"

    def get_usage_summary(
        self,
        *,
        window: Optional[str] = "24h",
        from_ts: Optional[str] = None,
        to_ts: Optional[str] = None,
        member: Optional[str] = None,
        host_id: Optional[str] = None,
        max_gap_seconds: float = MAX_HISTORY_GAP_SECONDS,
        include_processes: bool = True,
        now_dt: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """
        Aggregate unioned member workload & GPU duration strictly from `telemetry_history_samples`:
        - Computes mathematical union of intervals per member (`wall_clock_hours`), never stacking concurrent PIDs.
        - Clips intervals strictly to `[window_start, window_end]` and breaks telemetry gaps `> max_gap_seconds` or explicit OFFLINE gaps.
        - Separates wall-clock hours, GPU VRAM-hold hours, GPU-hours, single-tenant GPU compute hours
          (marking concurrent shared GPUs unattributable), and raw process-hours.
        """
        start_dt, end_dt, norm_window = self._parse_usage_window(
            window=window,
            from_ts=from_ts,
            to_ts=to_ts,
            now_dt=now_dt,
        )
        window_seconds = max(1.0, (end_dt - start_dt).total_seconds())
        gap_limit = max(30.0, float(max_gap_seconds or MAX_HISTORY_GAP_SECONDS))
        query_start = start_dt - timedelta(seconds=gap_limit)

        identity_idx = self._member_and_workspace_indexes()
        target_member: Optional[str] = None
        if member and str(member).strip():
            resolved_filter, _ = self._resolve_workload_identity(identity_idx, raw_username=str(member).strip().lstrip("@"))
            target_member = (resolved_filter or str(member).strip().lstrip("@")).lower()

        rows: List[TelemetryHistorySampleRecord] = []
        with self._core.db.session_scope() as session:
            q = session.query(TelemetryHistorySampleRecord).filter(
                TelemetryHistorySampleRecord.collected_at >= query_start,
                TelemetryHistorySampleRecord.collected_at <= end_dt,
            )
            if host_id and str(host_id).strip():
                q = q.filter(TelemetryHistorySampleRecord.host_id == str(host_id).strip())
            rows = q.order_by(TelemetryHistorySampleRecord.collected_at.asc()).all()

        # Group chronological samples by host_id so each host's freshness and steps are evaluated independently
        rows_by_host: Dict[str, List[TelemetryHistorySampleRecord]] = {}
        for row in rows:
            hid = str(row.host_id or "workstation").strip() or "workstation"
            rows_by_host.setdefault(hid, []).append(row)

        monitored_intervals_all: List[Tuple[datetime, datetime]] = []
        host_coverage: List[Dict[str, Any]] = []
        missing_gaps: List[Dict[str, Any]] = []

        member_wall_intervals: Dict[str, List[Tuple[datetime, datetime]]] = {}
        member_vram_hold_intervals: Dict[str, List[Tuple[datetime, datetime]]] = {}
        member_gpu_hold_by_gpu: Dict[Tuple[str, str], List[Tuple[datetime, datetime]]] = {}
        member_compute_intervals: Dict[str, List[Tuple[datetime, datetime]]] = {}
        member_shared_unattr_intervals: Dict[str, List[Tuple[datetime, datetime]]] = {}
        member_proc_intervals: Dict[Tuple[str, str], List[Tuple[datetime, datetime]]] = {}
        member_proc_meta: Dict[Tuple[str, str], Dict[str, Any]] = {}
        member_vram_samples: Dict[str, List[Tuple[float, float]]] = {}
        member_sample_counts: Dict[str, int] = {}

        # Per `(hid, stable_proc_key)` continuity tracker for PID reuse detection
        prev_proc_sig_by_key: Dict[Tuple[str, str], Tuple[datetime, str, str]] = {}
        proc_gen_counter: Dict[Tuple[str, str], int] = {}

        for hid, h_rows in rows_by_host.items():
            # Compute median positive step between online samples for safe terminal sample attribution
            online_ts: List[datetime] = []
            parsed_rows: List[Tuple[datetime, bool, TelemetryHistorySampleRecord]] = []
            for r in h_rows:
                ts = r.collected_at
                if ts.tzinfo is None:
                    ts = ts.replace(tzinfo=timezone.utc)
                is_on = str(r.freshness_status or "").upper() in {"ONLINE", "FRESH"}
                parsed_rows.append((ts, is_on, r))
                if is_on:
                    online_ts.append(ts)

            step_deltas = [
                (online_ts[idx + 1] - online_ts[idx]).total_seconds()
                for idx in range(len(online_ts) - 1)
                if 0 < (online_ts[idx + 1] - online_ts[idx]).total_seconds() <= gap_limit
            ]
            if step_deltas:
                s_sorted = sorted(step_deltas)
                nominal_step = min(120.0, max(15.0, float(s_sorted[len(s_sorted) // 2])))
            else:
                nominal_step = 60.0

            host_monitored_raw: List[Tuple[datetime, datetime]] = []
            last_online_ts: Optional[datetime] = None
            saw_offline_between = False
            for i, (ts, is_on, r) in enumerate(parsed_rows):
                next_ts = parsed_rows[i + 1][0] if i + 1 < len(parsed_rows) else None
                next_is_on = parsed_rows[i + 1][1] if i + 1 < len(parsed_rows) else False

                if not is_on:
                    saw_offline_between = True
                    continue

                if last_online_ts is not None:
                    online_gap_s = (ts - last_online_ts).total_seconds()
                    if online_gap_s > gap_limit or saw_offline_between:
                        g_clip = clip_interval(last_online_ts, ts, start_dt, end_dt)
                        if g_clip is not None and (g_clip[1] - g_clip[0]).total_seconds() > gap_limit:
                            missing_gaps.append(
                                {
                                    "host_id": hid,
                                    "start": utc_rfc3339(g_clip[0]),
                                    "end": utc_rfc3339(g_clip[1]),
                                    "gap_seconds": round((g_clip[1] - g_clip[0]).total_seconds(), 1),
                                    "reason": "OFFLINE_SAMPLE" if saw_offline_between else "TELEMETRY_GAP",
                                }
                            )
                last_online_ts = ts
                saw_offline_between = False

                if next_ts is not None:
                    delta = (next_ts - ts).total_seconds()
                    if next_is_on and 0 < delta <= gap_limit:
                        seg_end = next_ts
                    else:
                        seg_end = min(end_dt, ts + timedelta(seconds=nominal_step))
                else:
                    seg_end = min(end_dt, ts + timedelta(seconds=nominal_step))

                clipped = clip_interval(ts, seg_end, start_dt, end_dt)
                if clipped is None:
                    continue
                c_start, c_end = clipped
                c_secs = (c_end - c_start).total_seconds()
                if c_secs <= 0:
                    continue
                host_monitored_raw.append((c_start, c_end))
                monitored_intervals_all.append((c_start, c_end))

                # Reconcile GPU & Job evidence in this sample WITHOUT double-counting
                gpus_list = list(r.gpus_json or [])
                jobs_list = list(r.jobs_json or [])
                default_gk = str(
                    (gpus_list[0].get("gpu_uuid") or gpus_list[0].get("gpu_key") or gpus_list[0].get("gpu_id") or f"{hid}:gpu-0")
                    if gpus_list
                    else f"{hid}:gpu-0"
                ).strip()
                gpu_alias_to_canon: Dict[str, str] = {}
                for g_idx_a, g_obj in enumerate(gpus_list):
                    if not isinstance(g_obj, dict):
                        continue
                    c_gk = str(g_obj.get("gpu_uuid") or g_obj.get("gpu_key") or g_obj.get("gpu_id") or f"{hid}:gpu-{g_idx_a}").strip()
                    idx_v = g_obj.get("index", g_idx_a)
                    for al_k in (
                        g_obj.get("gpu_uuid"),
                        g_obj.get("uuid"),
                        g_obj.get("gpu_key"),
                        g_obj.get("gpu_id"),
                        g_obj.get("id"),
                        f"{hid}:{g_obj.get('gpu_uuid')}" if g_obj.get("gpu_uuid") else None,
                        f"gpu-{idx_v}",
                        str(idx_v),
                    ):
                        if al_k is not None and str(al_k).strip():
                            gpu_alias_to_canon[str(al_k).strip()] = c_gk
                if len(gpus_list) == 1:
                    gpu_alias_to_canon.setdefault("gpu-0", default_gk)
                    gpu_alias_to_canon.setdefault(f"{hid}:gpu-0", default_gk)
                    gpu_alias_to_canon.setdefault("", default_gk)

                def _canon_hist_gk(raw_gk: Any) -> str:
                    s_gk = str(raw_gk or "").strip()
                    if s_gk in gpu_alias_to_canon:
                        return gpu_alias_to_canon[s_gk]
                    if ":" in s_gk:
                        tail = s_gk.split(":", 1)[1].strip()
                        if tail in gpu_alias_to_canon:
                            return gpu_alias_to_canon[tail]
                    return s_gk or default_gk

                gpu_util_by_key: Dict[str, float] = {}
                alloc_mb_by_user_gpu: Dict[Tuple[str, str], float] = {}
                proc_mb_by_user_gpu: Dict[Tuple[str, str], float] = {}
                seen_sample_pids: set[Tuple[str, str]] = set()
                active_members_in_sample: set[str] = set()
                sample_proc_tracks: Dict[Tuple[str, str], Dict[str, Any]] = {}

                for g in gpus_list:
                    if not isinstance(g, dict):
                        continue
                    gk = _canon_hist_gk(g.get("gpu_uuid") or g.get("gpu_key") or g.get("gpu_id") or default_gk)
                    util_v = g.get("utilization_gpu")
                    if util_v is not None:
                        try:
                            gpu_util_by_key[gk] = float(util_v)
                        except (TypeError, ValueError):
                            pass
                    for al in (g.get("allocations") or []):
                        if not isinstance(al, dict):
                            continue
                        st_al = str(al.get("status") or "").upper()
                        raw_u = str(al.get("username") or "").strip()
                        uname, _ = self._resolve_workload_identity(identity_idx, raw_username=raw_u)
                        if not uname:
                            continue
                        v_mb = al.get("vram_used_mb")
                        if v_mb is None and al.get("vram_used_gb") is not None:
                            try:
                                v_mb = float(al.get("vram_used_gb") or 0.0) * 1024.0
                            except (TypeError, ValueError):
                                v_mb = 0.0
                        try:
                            v_mb_f = max(0.0, float(v_mb or 0.0))
                        except (TypeError, ValueError):
                            v_mb_f = 0.0
                        if st_al == "IN_USE" or v_mb_f > 0:
                            active_members_in_sample.add(uname)
                            k_ug = (uname, gk)
                            alloc_mb_by_user_gpu[k_ug] = max(alloc_mb_by_user_gpu.get(k_ug, 0.0), v_mb_f)

                    for ap in (g.get("active_processes") or []):
                        if not isinstance(ap, dict):
                            continue
                        raw_pid = ap.get("pid")
                        pid_s = str(raw_pid).strip() if raw_pid is not None and str(raw_pid).strip() not in {"", "0"} else ""
                        if pid_s:
                            if (gk, pid_s) in seen_sample_pids:
                                continue
                            seen_sample_pids.add((gk, pid_s))
                        uname, _ = self._resolve_workload_identity(
                            identity_idx,
                            raw_username=str(ap.get("username") or "").strip(),
                            uid=ap.get("uid"),
                            container_id=ap.get("container_id"),
                            workspace=ap.get("workspace"),
                        )
                        if not uname:
                            continue
                        try:
                            v_mb_f = max(0.0, float(ap.get("vram_mb") or ap.get("vram_used_mb") or 0.0))
                        except (TypeError, ValueError):
                            v_mb_f = 0.0
                        active_members_in_sample.add(uname)
                        k_ug = (uname, gk)
                        proc_mb_by_user_gpu[k_ug] = proc_mb_by_user_gpu.get(k_ug, 0.0) + v_mb_f
                        base_id = f"pid:{pid_s}" if pid_s else f"name:{ap.get('name') or 'gpu-proc'}"
                        st_sig = str(ap.get("start_time") or "")
                        cmd_sig = str(ap.get("name") or "")
                        sample_proc_tracks[(uname, base_id)] = {
                            "base_id": base_id,
                            "pid": pid_s or None,
                            "name": cmd_sig or "gpu-process",
                            "script": cmd_sig,
                            "gpu_key": gk,
                            "vram_mb": v_mb_f,
                            "start_time": st_sig,
                            "is_gpu": True,
                        }

                for jb in jobs_list:
                    if not isinstance(jb, dict):
                        continue
                    st_jb = str(jb.get("status") or "RUNNING").upper()
                    if st_jb not in {"RUNNING", "ACTIVE", "UNKNOWN"}:
                        continue
                    raw_pid = jb.get("pid")
                    pid_s = str(raw_pid).strip() if raw_pid is not None and str(raw_pid).strip() not in {"", "0"} else ""
                    gk = _canon_hist_gk(jb.get("gpu_uuid") or jb.get("gpu_key") or default_gk)
                    uname, _ = self._resolve_workload_identity(
                        identity_idx,
                        raw_username=str(jb.get("owner") or jb.get("username") or "").strip(),
                        uid=jb.get("uid"),
                        container_id=jb.get("container_id"),
                        workspace=jb.get("workspace"),
                    )
                    if not uname:
                        continue
                    raw_v = jb.get("vram_used_mb")
                    try:
                        v_mb_f = max(0.0, float(raw_v or 0.0))
                    except (TypeError, ValueError):
                        v_mb_f = 0.0
                    is_gpu_jb = bool(jb.get("is_gpu") or v_mb_f > 0 or str(jb.get("classification") or "").upper() == "GPU_PROCESS")
                    j_name = str(jb.get("script") or jb.get("name") or jb.get("id") or "workload").strip()
                    low_bin = j_name.rsplit("/", 1)[-1].split()[0].lower() if j_name else ""
                    if low_bin in {"gpustat", "nvidia-smi", "nvtop", "htop", "top"} and not is_gpu_jb:
                        continue

                    active_members_in_sample.add(uname)
                    if pid_s:
                        if (gk, pid_s) in seen_sample_pids:
                            # Already accounted for in `active_processes`
                            continue
                        seen_sample_pids.add((gk, pid_s))
                    if is_gpu_jb and v_mb_f > 0:
                        k_ug = (uname, gk)
                        proc_mb_by_user_gpu[k_ug] = proc_mb_by_user_gpu.get(k_ug, 0.0) + v_mb_f

                    base_id = (
                        f"pid:{pid_s}"
                        if pid_s
                        else (f"jid:{jb.get('id')}" if jb.get("id") else f"name:{j_name}")
                    )
                    st_sig = str(jb.get("start_time") or jb.get("started_at") or "")
                    if (uname, base_id) not in sample_proc_tracks:
                        sample_proc_tracks[(uname, base_id)] = {
                            "base_id": base_id,
                            "pid": pid_s or None,
                            "name": j_name,
                            "script": str(jb.get("script") or ""),
                            "gpu_key": gk if is_gpu_jb else None,
                            "vram_mb": v_mb_f,
                            "start_time": st_sig,
                            "is_gpu": is_gpu_jb,
                        }

                # Determine GPU occupants per GPU in this sample for single-tenant vs shared attribution
                gpu_occupants: Dict[str, set[str]] = {}
                for u2, gk2 in set(alloc_mb_by_user_gpu.keys()) | set(proc_mb_by_user_gpu.keys()):
                    gpu_occupants.setdefault(gk2, set()).add(u2)

                for uname in active_members_in_sample:
                    if target_member and uname.lower() != target_member:
                        continue
                    member_sample_counts[uname] = member_sample_counts.get(uname, 0) + 1
                    member_wall_intervals.setdefault(uname, []).append((c_start, c_end))

                    user_gpus = {gk2 for (u2, gk2) in (set(alloc_mb_by_user_gpu.keys()) | set(proc_mb_by_user_gpu.keys())) if u2 == uname}
                    sample_actual_vram_mb = 0.0
                    holds_any_vram = False
                    for gk2 in user_gpus:
                        av = alloc_mb_by_user_gpu.get((uname, gk2), 0.0)
                        pv = proc_mb_by_user_gpu.get((uname, gk2), 0.0)
                        ug_vram = max(av, pv)
                        sample_actual_vram_mb += ug_vram
                        if ug_vram > 0 or (uname, gk2) in alloc_mb_by_user_gpu:
                            holds_any_vram = True
                            member_gpu_hold_by_gpu.setdefault((uname, gk2), []).append((c_start, c_end))
                            util_val = gpu_util_by_key.get(gk2)
                            if util_val is not None and util_val >= 1.0:
                                occs = gpu_occupants.get(gk2, set())
                                if len(occs) == 1:
                                    member_compute_intervals.setdefault(uname, []).append((c_start, c_end))
                                else:
                                    member_shared_unattr_intervals.setdefault(uname, []).append((c_start, c_end))

                    if holds_any_vram:
                        member_vram_hold_intervals.setdefault(uname, []).append((c_start, c_end))
                        member_vram_samples.setdefault(uname, []).append((sample_actual_vram_mb, c_secs))

                # Update PID-reuse aware process tracks
                for (uname, base_id), p_info in sample_proc_tracks.items():
                    if target_member and uname.lower() != target_member:
                        continue
                    track_raw_key = (hid, f"{uname}:{base_id}")
                    prev = prev_proc_sig_by_key.get(track_raw_key)
                    sig_start = str(p_info.get("start_time") or "")
                    sig_cmd = str(p_info.get("name") or "")
                    gen = proc_gen_counter.get(track_raw_key, 0)
                    if prev is not None:
                        prev_ts, prev_start, prev_cmd = prev
                        time_jumped = (ts - prev_ts).total_seconds() > gap_limit
                        start_changed = bool(sig_start and prev_start and sig_start != prev_start)
                        cmd_changed = bool(p_info.get("pid") and sig_cmd and prev_cmd and sig_cmd != prev_cmd)
                        if time_jumped or start_changed or cmd_changed:
                            gen += 1
                            proc_gen_counter[track_raw_key] = gen
                    prev_proc_sig_by_key[track_raw_key] = (ts, sig_start, sig_cmd)
                    full_proc_key = f"{hid}:{uname}:{base_id}#{gen}"
                    member_proc_intervals.setdefault((uname, full_proc_key), []).append((c_start, c_end))
                    meta = member_proc_meta.setdefault(
                        (uname, full_proc_key),
                        {
                            "name": p_info["name"],
                            "script": p_info["script"],
                            "pid": p_info["pid"],
                            "host_id": hid,
                            "is_gpu": p_info["is_gpu"],
                            "peak_vram_mb": 0.0,
                            "reused_split": gen > 0,
                        },
                    )
                    meta["peak_vram_mb"] = max(float(meta["peak_vram_mb"]), float(p_info["vram_mb"]))

            h_mon_secs = intervals_total_seconds(host_monitored_raw)
            host_coverage.append(
                {
                    "host_id": hid,
                    "online_samples": len([1 for _, on, _ in parsed_rows if on]),
                    "total_samples": len(parsed_rows),
                    "monitored_hours": round(h_mon_secs / 3600.0, 2),
                    "coverage_pct": round(min(100.0, 100.0 * h_mon_secs / window_seconds), 1),
                }
            )

        # Union monitored time across hosts (or use primary active host coverage)
        total_monitored_secs = intervals_total_seconds(monitored_intervals_all)
        coverage_pct = round(min(100.0, 100.0 * total_monitored_secs / window_seconds), 1)

        all_users = (
            set(member_wall_intervals.keys())
            | set(member_vram_hold_intervals.keys())
            | {u for (u, _) in member_proc_intervals.keys()}
        )
        member_rows: List[Dict[str, Any]] = []
        for uname in sorted(all_users):
            wall_secs = intervals_total_seconds(member_wall_intervals.get(uname, []))
            vram_hold_secs = intervals_total_seconds(member_vram_hold_intervals.get(uname, []))
            gpu_hours = sum(
                intervals_total_seconds(ivs) / 3600.0
                for (u2, _gk), ivs in member_gpu_hold_by_gpu.items()
                if u2 == uname
            )
            compute_active_secs = intervals_total_seconds(member_compute_intervals.get(uname, []))
            shared_unattr_secs = intervals_total_seconds(member_shared_unattr_intervals.get(uname, []))

            proc_list: List[Dict[str, Any]] = []
            process_secs_total = 0.0
            for (u2, pk), ivs in member_proc_intervals.items():
                if u2 != uname:
                    continue
                p_secs = intervals_total_seconds(ivs)
                process_secs_total += p_secs
                if include_processes:
                    m_meta = member_proc_meta[(u2, pk)]
                    proc_list.append(
                        {
                            "name": m_meta["name"],
                            "pid": m_meta["pid"],
                            "host_id": m_meta["host_id"],
                            "duration_hours": round(p_secs / 3600.0, 2),
                            "peak_vram_gib": round(float(m_meta["peak_vram_mb"]) / 1024.0, 2),
                            "is_gpu": bool(m_meta["is_gpu"]),
                        }
                    )
            if include_processes:
                proc_list.sort(key=lambda p: (-float(p["duration_hours"]), str(p["name"])))

            v_samples = member_vram_samples.get(uname, [])
            if v_samples:
                peak_vram_mb = max(v for v, _ in v_samples)
                tot_w = sum(w for _, w in v_samples)
                avg_vram_mb = (sum(v * w for v, w in v_samples) / tot_w) if tot_w > 0 else 0.0
            else:
                peak_vram_mb = 0.0
                avg_vram_mb = 0.0

            member_rows.append(
                {
                    "username": uname,
                    "wall_clock_hours": round(wall_secs / 3600.0, 2),
                    "wall_clock_seconds": round(wall_secs, 1),
                    "gpu_vram_hold_hours": round(vram_hold_secs / 3600.0, 2),
                    "gpu_hours_vram_hold": round(gpu_hours, 2),
                    "gpu_compute_active_hours": round(compute_active_secs / 3600.0, 2),
                    "shared_gpu_compute_unattributable_hours": round(shared_unattr_secs / 3600.0, 2),
                    "compute_attribution_note": (
                        "GPU dùng chung nhiều người đồng thời — không tách riêng % compute theo từng tiến trình"
                        if shared_unattr_secs > 0 and compute_active_secs == 0
                        else ("Có giai đoạn dùng chung GPU không tách riêng % compute" if shared_unattr_secs > 0 else "Single-tenant verified")
                    ),
                    "process_hours": round(process_secs_total / 3600.0, 2),
                    "peak_vram_gib": round(peak_vram_mb / 1024.0, 2),
                    "avg_vram_gib": round(avg_vram_mb / 1024.0, 2),
                    "process_count": sum(1 for (u2, _) in member_proc_intervals if u2 == uname),
                    "sample_count": member_sample_counts.get(uname, 0),
                    "top_processes": proc_list[:5] if include_processes else [],
                }
            )

        member_rows.sort(
            key=lambda m: (
                -float(m["wall_clock_hours"]),
                -float(m["gpu_vram_hold_hours"]),
                -float(m["peak_vram_gib"]),
                str(m["username"]),
            )
        )
        presented_items: List[Dict[str, Any]] = []
        for idx, m in enumerate(member_rows, start=1):
            m["rank"] = idx
            top_nm = m["top_processes"][0]["name"] if m.get("top_processes") else None
            presented_items.append(
                {
                    "display_index": idx,
                    "entity_type": "MEMBER",
                    "entity_id": m["username"],
                    "label": f"@{m['username']}",
                    "actor_or_member": m["username"],
                    "wall_clock_hours": m["wall_clock_hours"],
                    "gpu_vram_hold_hours": m["gpu_vram_hold_hours"],
                    "peak_vram_gib": m["peak_vram_gib"],
                    "primary_process": top_nm,
                }
            )

        warnings_out: List[str] = []
        if total_monitored_secs <= 0:
            warnings_out.append("Không có mẫu telemetry ONLINE nào trong cửa sổ truy vấn.")
        elif coverage_pct < 95.0:
            warnings_out.append(
                f"Độ phủ dữ liệu đạt {coverage_pct}% ({round(total_monitored_secs / 3600.0, 2)}h / {round(window_seconds / 3600.0, 2)}h); không nội suy qua khoảng mất telemetry."
            )
        if missing_gaps:
            warnings_out.append(f"Ghi nhận {len(missing_gaps)} khoảng ngắt quãng telemetry (> {int(gap_limit)}s).")

        return {
            "window": norm_window,
            "from": utc_rfc3339(start_dt),
            "to": utc_rfc3339(end_dt),
            "window_hours": round(window_seconds / 3600.0, 2),
            "monitored_hours": round(total_monitored_secs / 3600.0, 2),
            "coverage_pct": coverage_pct,
            "host_coverage": host_coverage,
            "missing_gaps": missing_gaps[:20],
            "missing_gaps_count": len(missing_gaps),
            "total_samples_scanned": len(rows),
            "members": member_rows,
            "presented_items": presented_items,
            "warnings": warnings_out,
            "methodology": "unioned_wall_clock_interval_with_gap_breaking_no_interpolation",
        }

    def validate_scope_params(
        self,
        *,
        node_id: Optional[str] = None,
        gpu_uuid: Optional[str] = None,
        member_id: Optional[str] = None,
        group_id: Optional[str] = None,
    ) -> SnapshotScope:
        if node_id is not None and node_id not in CLUSTER_NODE_INVENTORY:
            raise ValueError(f"INVALID_SCOPE: unknown node_id '{node_id}'")
        if node_id and gpu_uuid:
            # Check known cluster catalog contradictions
            for nid, cfg in CLUSTER_NODE_INVENTORY.items():
                if nid != node_id and gpu_uuid in cfg["expected_gpus"]:
                    raise ValueError(
                        f"INVALID_SCOPE_COMBINATION: GPU '{gpu_uuid}' belongs to node '{nid}', not '{node_id}'"
                    )
        return SnapshotScope(
            node_id=node_id,
            gpu_uuid=gpu_uuid,
            member_id=member_id,
            group_id=group_id,
            mode="workloads",
        )

    def get_snapshot(
        self,
        *,
        node_id: Optional[str] = None,
        gpu_uuid: Optional[str] = None,
        member_id: Optional[str] = None,
        group_id: Optional[str] = None,
        raw_observations_override: Optional[Dict[str, Dict[str, Any]]] = None,
        servers_override: Optional[List[Dict[str, Any]]] = None,
        gpus_override: Optional[List[Dict[str, Any]]] = None,
        now_dt: Optional[datetime] = None,
    ) -> WorkloadSnapshotEnvelope:
        scope = self.validate_scope_params(
            node_id=node_id,
            gpu_uuid=gpu_uuid,
            member_id=member_id,
            group_id=group_id,
        )
        now = now_dt or datetime.now(timezone.utc)
        received_iso = utc_rfc3339(now)
        actions_flag = self.is_actions_enabled()
        identity_idx = self._member_and_workspace_indexes()

        target_nodes = [scope.node_id] if scope.node_id else list(CLUSTER_NODE_INVENTORY.keys())
        raw_servers = servers_override if servers_override is not None else list(self._core.servers or [])
        server_map = {str(s.get("id") or ""): s for s in raw_servers if s.get("id")}
        raw_gpus = gpus_override if gpus_override is not None else list(self._core.gpus or [])

        nodes_out: List[SnapshotNodeItem] = []
        gpus_out: List[SnapshotGpuItem] = []
        gpu_alias_to_uuid: Dict[str, str] = {}
        workloads_unfiltered: List[SnapshotWorkloadItem] = []
        warnings: List[SnapshotWarning] = []
        fresh_observed_times: List[str] = []
        expected_gpu_count = 0

        for nid in target_nodes:
            node_cfg = CLUSTER_NODE_INVENTORY[nid]
            srv = server_map.get(nid)
            node_q, node_obs_iso = self._normalize_node_quality(srv, nid, now)

            if raw_observations_override is not None and nid in raw_observations_override:
                proc_res = raw_observations_override[nid]
            else:
                try:
                    proc_res = self._get_host_raw_processes(nid)
                except Exception as exc:
                    proc_res = {
                        "collector_status": "ERROR",
                        "actual_observations": [],
                        "error_details": sanitize_message(str(exc), 200),
                    }

            col_status = str(proc_res.get("collector_status") or "UNKNOWN").upper()
            wk_obs_iso: Optional[str] = None
            raw_obs_list = list(proc_res.get("actual_observations") or [])

            if col_status == "OK":
                wk_q = "FRESH"
                wk_obs_iso = node_obs_iso or received_iso
                with self._lock:
                    self._last_success_at[nid] = wk_obs_iso
                    self._last_good_workloads[nid] = list(raw_obs_list)
            elif col_status == "NOT_CONFIGURED":
                wk_q = "OFFLINE" if node_q == "OFFLINE" else "NOT_CONFIGURED"
            elif col_status in ("STALE", "ERROR", "FAILED", "UNAVAILABLE"):
                with self._lock:
                    cached_rows = self._last_good_workloads.get(nid)
                    prev_ok = self._last_success_at.get(nid)
                if cached_rows is not None and col_status != "NOT_CONFIGURED":
                    wk_q = "STALE"
                    node_q = "STALE" if node_q == "FRESH" else node_q
                    raw_obs_list = cached_rows
                    wk_obs_iso = prev_ok
                    warnings.append(
                        SnapshotWarning(
                            code=f"STALE_SOURCE_{nid.upper()}",
                            message=f"Bộ thu tiến trình trên node '{nid}' tạm gián đoạn; đang hiển thị dữ liệu quan sát gần nhất ({prev_ok or 'unknown'}).",
                        )
                    )
                else:
                    wk_q = "OFFLINE" if node_q == "OFFLINE" else "ERROR"
                    raw_obs_list = []
                    warnings.append(
                        SnapshotWarning(
                            code=f"COLLECTOR_{col_status}_{nid.upper()}",
                            message=f"Không thể đọc tiến trình trên node '{nid}' ({col_status}).",
                        )
                    )
            else:
                wk_q = "OFFLINE" if node_q == "OFFLINE" else "UNKNOWN"

            with self._lock:
                last_ok = self._last_success_at.get(nid)
            if node_q == "FRESH" and node_obs_iso:
                last_ok = node_obs_iso
                with self._lock:
                    self._last_success_at[nid] = node_obs_iso
            if wk_q == "FRESH" and wk_obs_iso:
                fresh_observed_times.append(wk_obs_iso)

            nodes_out.append(
                SnapshotNodeItem(
                    id=nid,
                    quality=node_q,  # type: ignore[arg-type]
                    workload_quality=wk_q,  # type: ignore[arg-type]
                    observed_at=node_obs_iso if node_q == "FRESH" else None,
                    last_success_at=last_ok,
                )
            )

            # Build GPUs for this node
            node_raw_gpus = [g for g in raw_gpus if str(g.get("server_id") or "") == nid]
            node_expected = len(node_cfg["expected_gpus"])
            if scope.gpu_uuid:
                matching = [
                    g
                    for g in node_raw_gpus
                    if g.get("uuid") == scope.gpu_uuid or g.get("id") == scope.gpu_uuid
                ]
                if scope.gpu_uuid in node_cfg["expected_gpus"] or matching:
                    expected_gpu_count += 1
                node_raw_gpus = matching
            else:
                expected_gpu_count += max(node_expected, len(node_raw_gpus))

            seen_gpu_uuids: set[str] = {g.gpu_uuid.lower() for g in gpus_out}
            for g in node_raw_gpus:
                guuid = str(g.get("uuid") or g.get("id") or "").strip()
                if not guuid or guuid.lower() in seen_gpu_uuids:
                    continue
                seen_gpu_uuids.add(guuid.lower())
                gpu_alias_to_uuid[guuid] = guuid
                if g.get("id"):
                    gpu_alias_to_uuid[str(g["id"])] = guuid
                gf_raw = str(g.get("freshness_status") or g.get("freshness") or "").upper()
                g_obs = None
                if node_q == "FRESH" and gf_raw in ("ONLINE", "FRESH", ""):
                    g_quality = "FRESH"
                    g_obs = utc_rfc3339(parse_utc_iso(str(g.get("collected_at") or received_iso)))
                    fresh_observed_times.append(g_obs)
                elif node_q == "STALE" or gf_raw == "STALE":
                    g_quality = "STALE"
                elif node_q == "OFFLINE":
                    g_quality = "OFFLINE"
                else:
                    g_quality = "UNKNOWN"

                used_mb = g.get("vram_used_mb")
                cap_mb = g.get("vram_total_mb")
                util_pct = g.get("gpu_util_percent")
                gpus_out.append(
                    SnapshotGpuItem(
                        gpu_uuid=guuid,
                        node_id=nid,
                        quality=g_quality,  # type: ignore[arg-type]
                        observed_at=g_obs,
                        vram_used_bytes=int(round(float(used_mb) * MIB_BYTES))
                        if used_mb is not None and g_quality in ("FRESH", "STALE")
                        else None,
                        vram_capacity_bytes=int(round(float(cap_mb) * MIB_BYTES))
                        if cap_mb is not None and float(cap_mb) > 0
                        else None,
                        utilization_percent=min(100.0, max(0.0, float(util_pct)))
                        if util_pct is not None and g_quality in ("FRESH", "STALE")
                        else None,
                    )
                )

            # Build root workload rows for this node
            seen_wl_ids: set[str] = set()
            known_node_gpu_uuids = {g.gpu_uuid for g in gpus_out if g.node_id == nid}
            for p in raw_obs_list:
                if not p.get("is_root_workload", True):
                    continue
                pid = int(p.get("pid") or 0)
                if pid <= 0:
                    continue
                uname = str(p.get("username") or "").strip() or None
                container_id = str(p.get("container_id") or "").strip() or None
                if uname in ("root", "aiot-ws1", "systemd", "daemon") and not container_id:
                    continue

                is_prot = bool(p.get("is_protected") or p.get("classification") == "SYSTEM_PROCESS")
                if is_prot:
                    continue

                start_ticks = p.get("start_time_ticks")
                start_ticks_int = int(start_ticks) if start_ticks is not None else None
                boot_id = str(p.get("boot_id") or "").strip() or None
                digest_src = f"{nid}:{boot_id or 'noboot'}:{container_id or 'host'}:{pid}:{start_ticks_int or 0}"
                wl_id = "wl-" + hashlib.sha256(digest_src.encode("utf-8")).hexdigest()[:20]
                if wl_id in seen_wl_ids:
                    continue
                seen_wl_ids.add(wl_id)

                uname, m_rec = self._resolve_workload_identity(
                    identity_idx,
                    raw_username=p.get("username"),
                    uid=p.get("uid"),
                    container_id=container_id,
                    workspace=p.get("workspace"),
                )
                mapped_member_id = str(m_rec["id"]) if (m_rec and m_rec.get("id")) else None
                mapped_group_id = self._normalize_group_id(m_rec)

                # Taxonomy conservative + independent from GPU
                wk_kind = p.get("workload_kind")
                wk_conf = p.get("kind_confidence") or "HEURISTIC"
                wk_ev = list(p.get("kind_evidence") or [])
                total_vram_mb = p.get("total_vram_mb", p.get("vram_mb", 0))
                is_gpu_proc = p.get("tree_is_gpu")
                if is_gpu_proc is None:
                    is_gpu_proc = p.get("is_gpu_process")
                if not wk_kind:
                    wk_kind, wk_conf, wk_ev = classify_workload_kind(
                        str(p.get("name") or p.get("script_display") or ""),
                        str(p.get("cmdline") or ""),
                        is_gpu=bool(is_gpu_proc or (total_vram_mb or 0) > 0),
                        vram_mb=int(total_vram_mb or 0),
                        is_protected=False,
                    )
                if wk_kind == "SYSTEM":
                    continue

                gpu_associated: Optional[bool]
                if p.get("gpu_associated") is not None:
                    gpu_associated = bool(p["gpu_associated"])
                elif is_gpu_proc is True or (total_vram_mb or 0) > 0:
                    gpu_associated = True
                elif wk_q == "FRESH" and is_gpu_proc is False and int(total_vram_mb or 0) == 0:
                    gpu_associated = False
                else:
                    gpu_associated = None

                # GPU allocations per device (avoid double counting or inventing multi-GPU split)
                raw_allocs = p.get("gpu_allocations")
                alloc_items: Optional[List[WorkloadGpuAllocation]] = None
                vram_bytes: Optional[int] = (
                    int(round(float(total_vram_mb) * MIB_BYTES))
                    if total_vram_mb is not None
                    else None
                )
                vram_attr = "UNKNOWN"
                if isinstance(raw_allocs, list) and len(raw_allocs) > 0:
                    dedup_allocs: Dict[str, int] = {}
                    for a in raw_allocs:
                        auuid = str(a.get("gpu_uuid") or "").strip()
                        if not auuid or auuid not in known_node_gpu_uuids:
                            continue
                        abytes = int(
                            a.get("value_bytes")
                            if a.get("value_bytes") is not None
                            else round(float(a.get("vram_mb") or 0) * MIB_BYTES)
                        )
                        dedup_allocs[auuid] = dedup_allocs.get(auuid, 0) + max(0, abytes)
                    if dedup_allocs:
                        alloc_items = [
                            WorkloadGpuAllocation(
                                gpu_uuid=u,
                                value_bytes=b,
                                quality="STALE" if wk_q == "STALE" else "FRESH",
                            )
                            for u, b in sorted(dedup_allocs.items())
                        ]
                        vram_bytes = sum(x.value_bytes for x in alloc_items)
                        vram_attr = "PER_DEVICE_VERIFIED"
                elif gpu_associated:
                    rep_uuid = str(p.get("tree_gpu_uuid") or p.get("gpu_uuid") or "").strip()
                    if rep_uuid and rep_uuid in known_node_gpu_uuids and len(node_raw_gpus) == 1 and vram_bytes is not None:
                        alloc_items = [
                            WorkloadGpuAllocation(
                                gpu_uuid=rep_uuid,
                                value_bytes=vram_bytes,
                                quality="STALE" if wk_q == "STALE" else "FRESH",
                            )
                        ]
                        vram_attr = "LEGACY_AGGREGATE"
                    else:
                        vram_attr = "LEGACY_AGGREGATE"
                elif gpu_associated is False:
                    alloc_items = []
                    vram_bytes = 0
                    vram_attr = "PER_DEVICE_VERIFIED"

                # CPU & RAM metrics
                cpu_val = p.get("total_cpu_percent", p.get("cpu_percent"))
                ram_mb = p.get("total_memory_rss_mb", p.get("memory_rss_mb"))
                children_cnt = int(p.get("children_count") or 0)
                mem_method = "TREE_RSS_SUM" if children_cnt > 0 else "PROCESS_RSS"

                # Runtime elapsed_seconds numeric
                elapsed_int, started_iso = _parse_elapsed_and_started(p)

                # Fail-closed action gating
                block_reason: Optional[str] = None
                if not actions_flag:
                    block_reason = "V3.1 process actions are disabled by feature flag."
                elif wk_q != "FRESH":
                    block_reason = f"Workload state is {wk_q}; destructive controls disabled on stale data."
                elif not boot_id or not start_ticks_int or not p.get("ref"):
                    block_reason = "Trusted boot_id, ProcessRef, or start_ticks identity unavailable."

                row_quality = "STALE" if wk_q == "STALE" else "FRESH"
                row_state = "STALE" if wk_q == "STALE" else "OBSERVED"
                row_obs_at = (
                    wk_obs_iso
                    if row_quality == "FRESH"
                    else (wk_obs_iso or last_ok)
                )

                workloads_unfiltered.append(
                    SnapshotWorkloadItem(
                        id=wl_id,
                        ref=str(p.get("ref")) if p.get("ref") else None,
                        node_id=nid,
                        boot_id=boot_id,
                        host_pid=pid,
                        start_ticks=start_ticks_int,
                        container_id=container_id,
                        uid=int(p["uid"]) if p.get("uid") is not None else None,
                        member_id=mapped_member_id,
                        username=uname,
                        group_id=mapped_group_id,
                        workspace=str(p.get("workspace") or "").strip() or None,
                        display_name=str(p.get("script_display") or p.get("name") or f"pid-{pid}")[:256],
                        workload_kind=wk_kind,  # type: ignore[arg-type]
                        kind_confidence=wk_conf,  # type: ignore[arg-type]
                        kind_evidence=[str(e)[:2048] for e in wk_ev[:12]],
                        gpu_associated=gpu_associated,
                        cpu=WorkloadCpuMetric(
                            value_percent=round(float(cpu_val), 1) if cpu_val is not None else None,
                            basis="HOST_CAPACITY_PERCENT" if cpu_val is not None else "UNKNOWN",
                        ),
                        memory=WorkloadMemoryMetric(
                            value_bytes=int(round(float(ram_mb) * MIB_BYTES)) if ram_mb is not None else None,
                            method=mem_method if ram_mb is not None else "UNKNOWN",
                            unique_memory=False if ram_mb is not None else None,
                        ),
                        vram=WorkloadVramMetric(
                            value_bytes=vram_bytes,
                            attribution=vram_attr,  # type: ignore[arg-type]
                        ),
                        gpu_allocations=alloc_items,
                        elapsed_seconds=elapsed_int,
                        started_at=started_iso,
                        state=row_state,  # type: ignore[arg-type]
                        quality=row_quality,  # type: ignore[arg-type]
                        observed_at=row_obs_at,
                        is_protected=False,
                        actions_allowed=(block_reason is None),
                        action_block_reason=block_reason,
                    )
                )

        # Apply GPU, member, and group filters strictly per contract
        target_gpu_uuid = gpu_alias_to_uuid.get(scope.gpu_uuid, scope.gpu_uuid) if scope.gpu_uuid else None
        filtered_workloads: List[SnapshotWorkloadItem] = []
        for w in workloads_unfiltered:
            if target_gpu_uuid:
                alloc_match = any(a.gpu_uuid == target_gpu_uuid for a in (w.gpu_allocations or []))
                if not alloc_match:
                    continue
            if scope.member_id:
                if w.member_id != scope.member_id and w.username != scope.member_id:
                    continue
            if scope.group_id:
                if w.group_id != scope.group_id:
                    continue
            filtered_workloads.append(w)

        fresh_nodes_cnt = sum(1 for n in nodes_out if n.quality == "FRESH")
        fresh_wk_nodes_cnt = sum(1 for n in nodes_out if n.workload_quality == "FRESH")
        fresh_gpus_cnt = sum(1 for g in gpus_out if g.quality == "FRESH")
        expected_nodes_cnt = len(target_nodes)

        fresh_rows = [w for w in filtered_workloads if w.quality == "FRESH"]
        stale_rows = [w for w in filtered_workloads if w.quality == "STALE"]

        paired_fresh_gpus = [
            g
            for g in gpus_out
            if g.quality == "FRESH"
            and g.vram_used_bytes is not None
            and g.vram_capacity_bytes is not None
        ]
        device_vram_used = (
            sum(int(g.vram_used_bytes or 0) for g in paired_fresh_gpus)
            if paired_fresh_gpus
            else None
        )
        device_vram_cap = (
            sum(int(g.vram_capacity_bytes or 0) for g in paired_fresh_gpus)
            if paired_fresh_gpus
            else None
        )

        # Device vs workload reconciliation without forcing sums
        reconcile = "UNKNOWN"
        if any((g.vram_used_bytes or 0) > (g.vram_capacity_bytes or 0) for g in paired_fresh_gpus):
            reconcile = "MISMATCH"
            warnings.append(
                SnapshotWarning(
                    code="VRAM_EXCEEDS_CAPACITY",
                    message="VRAM sử dụng báo cáo trên GPU vượt quá dung lượng vật lý; kiểm tra telemetry thiết bị.",
                )
            )
        elif scope.member_id or scope.group_id or not paired_fresh_gpus or not fresh_wk_nodes_cnt:
            reconcile = "NOT_COMPARABLE"
        else:
            unfiltered_fresh = [w for w in workloads_unfiltered if w.quality == "FRESH"]
            if any(w.vram.value_bytes is None or w.vram.attribution == "UNKNOWN" for w in unfiltered_fresh):
                reconcile = "NOT_COMPARABLE"
            else:
                wl_vram_sum = sum(int(w.vram.value_bytes or 0) for w in unfiltered_fresh)
                dev_used = int(device_vram_used or 0)
                tol = max(64 * MIB_BYTES, int(0.05 * max(dev_used, 1)))
                if abs(dev_used - wl_vram_sum) <= tol:
                    reconcile = "CONSISTENT"
                else:
                    reconcile = "MISMATCH"
                    warnings.append(
                        SnapshotWarning(
                            code="VRAM_RECONCILIATION_MISMATCH",
                            message="Tổng VRAM báo cáo theo tiến trình khác với mức sử dụng cấp thiết bị (chênh lệch thời điểm lấy mẫu hoặc tiến trình ngoài bộ lọc).",
                        )
                    )

        # Composition & KPIs
        if fresh_wk_nodes_cnt == 0:
            observed_wk: Optional[int] = None
            gpu_assoc_cnt: Optional[int] = None
            gpu_unknown_cnt: Optional[int] = None
            observed_mem_cnt: Optional[int] = None
            unmapped_cnt: Optional[int] = None
            composition: Optional[WorkloadComposition] = None
        else:
            observed_wk = len(fresh_rows)
            gpu_assoc_cnt = sum(1 for w in fresh_rows if w.gpu_associated is True)
            gpu_unknown_cnt = sum(1 for w in fresh_rows if w.gpu_associated is None)
            observed_mem_cnt = len({w.member_id for w in fresh_rows if w.member_id})
            unmapped_cnt = sum(1 for w in fresh_rows if w.member_id is None)
            comp_counts = {
                "gpu_non_monitoring": 0,
                "non_gpu_compute": 0,
                "monitoring": 0,
                "other_unknown": 0,
            }
            for w in fresh_rows:
                if w.workload_kind == "MONITORING":
                    comp_counts["monitoring"] += 1
                elif w.gpu_associated is True:
                    comp_counts["gpu_non_monitoring"] += 1
                elif w.gpu_associated is False and w.workload_kind in {
                    "TRAINING",
                    "INFERENCE",
                    "NOTEBOOK",
                    "GENERAL_COMPUTE",
                }:
                    comp_counts["non_gpu_compute"] += 1
                else:
                    comp_counts["other_unknown"] += 1
            composition = WorkloadComposition(**comp_counts)

        attention_conditions = sum(
            1
            for n in nodes_out
            if n.quality in ("OFFLINE", "STALE", "ERROR") or n.workload_quality in ("OFFLINE", "STALE", "ERROR")
        )
        if reconcile == "MISMATCH":
            attention_conditions += 1

        if any(n.quality == "OFFLINE" or n.workload_quality == "OFFLINE" for n in nodes_out) and fresh_nodes_cnt == 0:
            snap_status = "OFFLINE"
        elif any(n.quality == "STALE" or n.workload_quality == "STALE" for n in nodes_out) and fresh_nodes_cnt == 0 and fresh_wk_nodes_cnt == 0:
            snap_status = "STALE"
        elif fresh_nodes_cnt < expected_nodes_cnt or fresh_wk_nodes_cnt < expected_nodes_cnt:
            snap_status = "PARTIAL"
        elif fresh_nodes_cnt == expected_nodes_cnt and fresh_wk_nodes_cnt == expected_nodes_cnt:
            snap_status = "FRESH"
        else:
            snap_status = "UNKNOWN"

        snapshot_observed_at = max(fresh_observed_times) if fresh_observed_times else None
        all_last_ok = [n.last_success_at for n in nodes_out if n.last_success_at]
        snapshot_last_ok = max(all_last_ok) if all_last_ok else None

        envelope = WorkloadSnapshotEnvelope(
            schema_version=1,
            snapshot_id=f"snap-{uuid.uuid4().hex[:16]}",
            observed_at=snapshot_observed_at,
            received_at=received_iso,
            scope=scope,
            quality=SnapshotQuality(
                status=snap_status,  # type: ignore[arg-type]
                expected_nodes=expected_nodes_cnt,
                fresh_nodes=fresh_nodes_cnt,
                fresh_workload_nodes=fresh_wk_nodes_cnt,
                expected_gpus=expected_gpu_count,
                fresh_gpus=fresh_gpus_cnt,
                last_success_at=snapshot_last_ok,
            ),
            nodes=nodes_out,
            gpus=gpus_out,
            kpis=SnapshotKpis(
                observed_workloads=observed_wk,
                last_known_workloads=len(stale_rows) if stale_rows else None,
                gpu_associated_workloads=gpu_assoc_cnt,
                gpu_association_unknown=gpu_unknown_cnt,
                observed_members=observed_mem_cnt,
                unmapped_member_workloads=unmapped_cnt,
                device_vram_used_bytes=device_vram_used,
                device_vram_capacity_bytes=device_vram_cap,
                attention_count=attention_conditions,
                gpu_coverage=GpuCoveragePair(fresh=fresh_gpus_cnt, expected=expected_gpu_count),
            ),
            composition=composition,
            workloads=filtered_workloads[:DEFAULT_SNAPSHOT_MAX_ROWS],
            device_vram=DeviceVramMeta(
                scope="DEVICE_WIDE",
                member_filter_applied=False,
                reconciliation=reconcile,  # type: ignore[arg-type]
            ),
            warnings=warnings[:100],
        )
        return envelope

    def get_workload_detail(self, workload_id: str) -> WorkloadDetailResponse:
        snap = self.get_snapshot()
        match = next((w for w in snap.workloads if w.id == workload_id or w.ref == workload_id), None)
        if match is None:
            raise LookupError(f"WORKLOAD_NOT_FOUND: '{workload_id}' not present in current snapshot")

        _, members_by_id = self._member_indexes()
        member_full_name = None
        if match.member_id and match.member_id in members_by_id:
            member_full_name = str(members_by_id[match.member_id].get("full_name") or "") or None

        gpu_labels: Dict[str, str] = {}
        for g in list(self._core.gpus or []):
            guuid = str(g.get("uuid") or g.get("id") or "").strip()
            if guuid:
                gpu_labels[guuid] = str(g.get("display_label") or g.get("model") or guuid)

        cmdline_sanitized: Optional[str] = None
        children_count = 0
        if match.node_id == getattr(settings, "LOCAL_HOST_ID", "workstation"):
            proc_res = self._get_host_raw_processes(match.node_id)
            for raw_p in proc_res.get("actual_observations", []):
                if int(raw_p.get("pid") or 0) == match.host_pid:
                    cmdline_sanitized = sanitize_message(raw_p.get("cmdline"), 1024) or None
                    children_count = int(raw_p.get("children_count") or 0)
                    break

        return WorkloadDetailResponse(
            schema_version=1,
            workload=match,
            node_name=CLUSTER_NODE_INVENTORY.get(match.node_id, {}).get("name", match.node_id),
            member_full_name=member_full_name,
            gpu_labels=gpu_labels,
            cmdline_sanitized=cmdline_sanitized,
            children_count=children_count,
            pss_bytes=None,
            pss_status="UNSUPPORTED",
            group_attribution_mode="CURRENT_MEMBER_PROFILE" if match.group_id else "UNVERIFIED",
            metric_definitions={
                "memory": "RSS cộng dồn có thể tính trùng trang nhớ chia sẻ giữa tiến trình cha-con; PSS chỉ đo theo yêu cầu.",
                "cpu": "Phần trăm tổng công suất CPU cấp host theo khoảng đo của Go Collector / psutil.",
                "vram": "Dữ liệu thiết bị lấy từ NVML; phân bổ theo PID chỉ hiển thị per-device khi xác minh từng GPU.",
            },
            actions_enabled_by_flag=self.is_actions_enabled(),
        )

    @staticmethod
    def _validate_time_range(from_str: Optional[str], to_str: Optional[str]) -> Tuple[datetime, datetime]:
        now = datetime.now(timezone.utc).replace(microsecond=0)
        to_dt = parse_utc_iso(to_str) if to_str else now
        from_dt = parse_utc_iso(from_str) if from_str else (to_dt - timedelta(hours=24))
        if from_dt >= to_dt:
            raise ValueError("INVALID_TIME_RANGE: 'from' must be strictly less than 'to'")
        if (to_dt - from_dt) > timedelta(days=MAX_HISTORY_RANGE_DAYS):
            raise ValueError(f"INVALID_TIME_RANGE: maximum supported range is {MAX_HISTORY_RANGE_DAYS} days")
        return from_dt, to_dt

    @staticmethod
    def _choose_bucket_seconds(total_seconds: float, requested_bucket: Optional[int]) -> int:
        allowed = (60, 300, 900, 3600, 86400)
        if requested_bucket is not None and requested_bucket not in allowed:
            raise ValueError(f"INVALID_BUCKET: bucket_seconds must be one of {allowed}")
        min_bucket = max(60, requested_bucket or 60)
        for b in allowed:
            if b >= min_bucket and (total_seconds / b) <= 600:
                return b
        return 86400

    def get_analytics(
        self,
        *,
        node_id: Optional[str] = None,
        gpu_uuid: Optional[str] = None,
        member_id: Optional[str] = None,
        group_id: Optional[str] = None,
        from_ts: Optional[str] = None,
        to_ts: Optional[str] = None,
        bucket_seconds: Optional[int] = None,
    ) -> WorkloadAnalyticsEnvelope:
        scope_snap = self.validate_scope_params(
            node_id=node_id,
            gpu_uuid=gpu_uuid,
            member_id=member_id,
            group_id=group_id,
        )
        scope = ScopeBase(
            node_id=scope_snap.node_id,
            gpu_uuid=scope_snap.gpu_uuid,
            member_id=scope_snap.member_id,
            group_id=scope_snap.group_id,
        )
        from_dt, to_dt = self._validate_time_range(from_ts, to_ts)
        total_span = (to_dt - from_dt).total_seconds()
        bucket = self._choose_bucket_seconds(total_span, bucket_seconds)

        capabilities: Dict[str, CapabilityEntry] = {
            "per_workload_cpu_history": CapabilityEntry(
                status="UNSUPPORTED",
                reason="telemetry_history_samples.jobs_json hiện chỉ ghi nhận vram_used_mb và trạng thái cơ bản, chưa có CPU/RAM theo từng workload.",
            ),
            "per_workload_ram_history": CapabilityEntry(
                status="UNSUPPORTED",
                reason="telemetry_history_samples.jobs_json chưa ghi nhận bộ nhớ RSS/PSS theo từng workload.",
            ),
            "research_group_attribution": CapabilityEntry(
                status="UNSUPPORTED",
                reason="Dữ liệu lịch sử chưa lưu group_id tại thời điểm quan sát; không suy diễn nhóm từ username.",
            ),
            "member_device_hours": CapabilityEntry(
                status="DEFERRED",
                reason="Cần bảng đối soát phân bổ GPU độc quyền/chia sẻ theo thời gian từ nguồn không thuộc Zalo trước khi tính GPU-hours cá nhân.",
            ),
            "history_v2_durable_collector": CapabilityEntry(
                status="DEFERRED",
                reason="Tránh can thiệp bộ thu telemetry của nhánh Zalo đang phát triển song song.",
            ),
        }

        if not self._db_ready():
            capabilities["host_and_gpu_history"] = CapabilityEntry(
                status="NO_DATA",
                reason="Cơ sở dữ liệu lịch sử chưa được kích hoạt trong phiên này.",
            )
            return WorkloadAnalyticsEnvelope(
                schema_version=1,
                scope=scope,
                from_ts=utc_rfc3339(from_dt),
                to_ts=utc_rfc3339(to_dt),
                bucket_seconds=bucket,
                coverage_ratio=None,
                series=[],
                capabilities=capabilities,
            )

        self._maybe_capture_live_analytics_sample(to_dt)

        with self._core.db.session_scope() as session:
            q = session.query(TelemetryHistorySampleRecord).filter(
                TelemetryHistorySampleRecord.collected_at >= from_dt,
                TelemetryHistorySampleRecord.collected_at < to_dt,
            )
            if scope.node_id:
                q = q.filter(TelemetryHistorySampleRecord.host_id == scope.node_id)
            rows = (
                q.order_by(
                    TelemetryHistorySampleRecord.host_id.asc(),
                    TelemetryHistorySampleRecord.collected_at.asc(),
                )
                .limit(50000)
                .all()
            )

        if not rows:
            capabilities["host_and_gpu_history"] = CapabilityEntry(
                status="NO_DATA",
                reason="Không có mẫu telemetry lịch sử nào trong khoảng thời gian đã chọn.",
            )
            return WorkloadAnalyticsEnvelope(
                schema_version=1,
                scope=scope,
                from_ts=utc_rfc3339(from_dt),
                to_ts=utc_rfc3339(to_dt),
                bucket_seconds=bucket,
                coverage_ratio=0.0,
                series=[],
                capabilities=capabilities,
            )

        capabilities["host_and_gpu_history"] = CapabilityEntry(
            status="SUPPORTED",
            reason="Đọc chỉ-đọc từ telemetry_history_samples qua chỉ mục (host_id, collected_at).",
        )

        # Bucket boundaries aligned cleanly from from_dt
        from_epoch = int(from_dt.timestamp())
        to_epoch = int(to_dt.timestamp())

        def _bucket_dt(dt_val: datetime) -> datetime:
            if dt_val.tzinfo is None:
                dt_val = dt_val.replace(tzinfo=timezone.utc)
            ep = int(dt_val.timestamp())
            idx = max(0, (ep - from_epoch) // bucket)
            b_ep = from_epoch + idx * bucket
            if b_ep >= to_epoch:
                b_ep = max(from_epoch, to_epoch - bucket)
            return datetime.fromtimestamp(b_ep, tz=timezone.utc)

        # Aggregate values into (metric, entity_id, unit, agg) -> {bucket_dt: [vals / qualities]}
        buckets: Dict[Tuple[str, str, str, str], Dict[datetime, List[Tuple[Optional[float], str]]]] = {}
        host_online_samples: Dict[str, List[datetime]] = {}
        gpu_samples: Dict[str, List[Tuple[datetime, float, bool]]] = {}

        for row in rows:
            ts = row.collected_at
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            if not (from_dt <= ts < to_dt):
                continue
            b_ts = _bucket_dt(ts)
            hid = str(row.host_id)
            fresh_str = str(row.freshness_status or "UNKNOWN").upper()
            is_online = fresh_str in ("ONLINE", "FRESH")

            if row.cpu_percent is not None:
                k_cpu = ("host_cpu_percent", hid, "percent", "mean")
                buckets.setdefault(k_cpu, {}).setdefault(b_ts, []).append(
                    (float(row.cpu_percent) if is_online else None, "FRESH" if is_online else "OFFLINE")
                )
            if row.ram_used_gb is not None:
                k_ram = ("host_ram_used_gib", hid, "GiB", "mean")
                buckets.setdefault(k_ram, {}).setdefault(b_ts, []).append(
                    (float(row.ram_used_gb) if is_online else None, "FRESH" if is_online else "OFFLINE")
                )
            if is_online:
                host_online_samples.setdefault(hid, []).append(ts)

            for g in list(row.gpus_json or []):
                guuid = str(g.get("gpu_uuid") or g.get("gpu_id") or "").strip()
                if not guuid:
                    continue
                if scope.gpu_uuid and guuid != scope.gpu_uuid:
                    continue
                g_online = bool(g.get("host_online", is_online))
                util = g.get("utilization_gpu")
                vram_mb = g.get("vram_used_mb")
                vram_total_mb = g.get("vram_total_mb")
                vram_pct = g.get("vram_percent")
                if vram_pct is None and vram_mb is not None:
                    denom_mb = float(vram_total_mb) if vram_total_mb else 24576.0
                    vram_pct = round((float(vram_mb) / denom_mb) * 100.0, 1) if denom_mb > 0 else 0.0
                temp_c = g.get("temp_celsius")

                if util is not None or not g_online:
                    k_gu = ("gpu_utilization_percent", guuid, "percent", "mean")
                    val = float(util) if (g_online and util is not None) else None
                    buckets.setdefault(k_gu, {}).setdefault(b_ts, []).append(
                        (val, "FRESH" if val is not None else "NO_DATA")
                    )
                    if g_online and util is not None:
                        active_occ = float(util) > 0 or any(
                            str(a.get("status") or "").upper() == "IN_USE"
                            for a in list(g.get("allocations") or [])
                        )
                        gpu_samples.setdefault(guuid, []).append((ts, float(util), active_occ))
                if vram_pct is not None or not g_online:
                    k_gp = ("gpu_vram_utilization_percent", guuid, "percent", "mean")
                    val = float(vram_pct) if (g_online and vram_pct is not None) else None
                    buckets.setdefault(k_gp, {}).setdefault(b_ts, []).append(
                        (val, "FRESH" if val is not None else "NO_DATA")
                    )
                if vram_mb is not None or not g_online:
                    k_gm = ("gpu_vram_used_gib", guuid, "GiB", "mean")
                    val = round(float(vram_mb) / 1024.0, 2) if (g_online and vram_mb is not None) else None
                    buckets.setdefault(k_gm, {}).setdefault(b_ts, []).append(
                        (val, "FRESH" if val is not None else "NO_DATA")
                    )
                if temp_c is not None or not g_online:
                    k_gt = ("gpu_temperature_celsius", guuid, "celsius", "mean")
                    val = float(temp_c) if (g_online and temp_c is not None) else None
                    buckets.setdefault(k_gt, {}).setdefault(b_ts, []).append(
                        (val, "FRESH" if val is not None else "NO_DATA")
                    )

        # Compute observed device occupancy hours & compute-equivalent hours (bounded intervals <= 180s)
        for guuid, pts in gpu_samples.items():
            pts.sort(key=lambda x: x[0])
            occ_per_bucket: Dict[datetime, float] = {}
            comp_per_bucket: Dict[datetime, float] = {}
            for idx in range(1, len(pts)):
                prev_ts, prev_util, prev_occ = pts[idx - 1]
                cur_ts, _, _ = pts[idx]
                dt_s = (cur_ts - prev_ts).total_seconds()
                if 0 < dt_s <= 180.0:
                    b_ts = _bucket_dt(prev_ts)
                    if prev_occ:
                        occ_per_bucket[b_ts] = occ_per_bucket.get(b_ts, 0.0) + (dt_s / 3600.0)
                    comp_per_bucket[b_ts] = comp_per_bucket.get(b_ts, 0.0) + (dt_s * (prev_util / 100.0) / 3600.0)
            k_occ = ("device_occupancy_hours", guuid, "hours", "sum")
            for b_ts, hrs in occ_per_bucket.items():
                buckets.setdefault(k_occ, {}).setdefault(b_ts, []).append((round(hrs, 4), "FRESH"))
            k_comp = ("device_compute_equivalent_hours", guuid, "hours", "sum")
            for b_ts, hrs in comp_per_bucket.items():
                buckets.setdefault(k_comp, {}).setdefault(b_ts, []).append((round(hrs, 4), "FRESH"))

        # Insert explicit null gap points when consecutive bucket gap > 2 * bucket
        expected_total_buckets = max(1, int(total_span // bucket))
        series_list: List[AnalyticsSeries] = []
        coverages: List[float] = []

        # Prioritize GPU series first, then host CPU/RAM, capped at 20 series
        priority = {
            "gpu_utilization_percent": 0,
            "gpu_vram_utilization_percent": 1,
            "gpu_vram_used_gib": 2,
            "gpu_temperature_celsius": 3,
            "host_cpu_percent": 4,
            "host_ram_used_gib": 5,
            "device_occupancy_hours": 6,
            "device_compute_equivalent_hours": 7,
        }
        ordered_keys_raw = sorted(buckets.keys(), key=lambda k: (priority.get(k[0], 99), k[1]))
        seen_metric_entity: set[Tuple[str, str]] = set()
        ordered_keys = []
        for k in ordered_keys_raw:
            dedup_k = (k[0], k[1].lower())
            if dedup_k in seen_metric_entity:
                continue
            seen_metric_entity.add(dedup_k)
            ordered_keys.append(k)
            if len(ordered_keys) >= 20:
                break

        for k in ordered_keys:
            metric, entity_id, unit, agg = k
            bmap = buckets[k]
            sorted_ts = sorted(bmap.keys())
            pts_out: List[AnalyticsPoint] = []
            valid_cnt = 0
            prev_valid_ts: Optional[datetime] = None

            for b_ts in sorted_ts:
                if prev_valid_ts is not None and (b_ts - prev_valid_ts).total_seconds() > (2 * bucket):
                    gap_ts = prev_valid_ts + timedelta(seconds=bucket)
                    if gap_ts < b_ts and len(pts_out) < 599:
                        pts_out.append(AnalyticsPoint(ts=utc_rfc3339(gap_ts), value=None, quality="NO_DATA"))
                entries = bmap[b_ts]
                numeric_vals = [v for v, q_st in entries if v is not None and q_st == "FRESH"]
                if numeric_vals:
                    agg_val = sum(numeric_vals) if agg == "sum" else (sum(numeric_vals) / len(numeric_vals))
                    pts_out.append(
                        AnalyticsPoint(
                            ts=utc_rfc3339(b_ts),
                            value=round(agg_val, 3),
                            quality="FRESH",
                        )
                    )
                    valid_cnt += 1
                    prev_valid_ts = b_ts
                else:
                    pts_out.append(AnalyticsPoint(ts=utc_rfc3339(b_ts), value=None, quality="NO_DATA"))
                if len(pts_out) >= 600:
                    break

            cov = min(1.0, round(valid_cnt / expected_total_buckets, 4))
            coverages.append(cov)
            series_list.append(
                AnalyticsSeries(
                    metric=metric,
                    entity_id=entity_id,
                    unit=unit,
                    aggregation=agg,
                    coverage_ratio=cov,
                    points=pts_out,
                )
            )

        agg_cov = round(sum(coverages) / len(coverages), 4) if coverages else 0.0
        return WorkloadAnalyticsEnvelope(
            schema_version=1,
            scope=scope,
            from_ts=utc_rfc3339(from_dt),
            to_ts=utc_rfc3339(to_dt),
            bucket_seconds=bucket,
            coverage_ratio=agg_cov,
            series=series_list,
            capabilities=capabilities,
        )

    def get_history(
        self,
        *,
        node_id: Optional[str] = None,
        gpu_uuid: Optional[str] = None,
        member_id: Optional[str] = None,
        group_id: Optional[str] = None,
        from_ts: Optional[str] = None,
        to_ts: Optional[str] = None,
        cursor: Optional[str] = None,
        limit: int = 50,
    ) -> WorkloadHistoryEnvelope:
        scope_snap = self.validate_scope_params(
            node_id=node_id,
            gpu_uuid=gpu_uuid,
            member_id=member_id,
            group_id=group_id,
        )
        scope = ScopeBase(
            node_id=scope_snap.node_id,
            gpu_uuid=scope_snap.gpu_uuid,
            member_id=scope_snap.member_id,
            group_id=scope_snap.group_id,
        )
        from_dt, to_dt = self._validate_time_range(from_ts, to_ts)
        if limit < 1 or limit > 100:
            raise ValueError("INVALID_LIMIT: limit must be between 1 and 100")
        cursor_obj = decode_cursor(cursor)

        if not self._db_ready():
            return WorkloadHistoryEnvelope(
                schema_version=1,
                scope=scope,
                from_ts=utc_rfc3339(from_dt),
                to_ts=utc_rfc3339(to_dt),
                items=[],
                next_cursor=None,
                capability="NO_DATA",
            )

        identity_idx = self._member_and_workspace_indexes()
        with self._core.db.session_scope() as session:
            q = session.query(TelemetryHistorySampleRecord).filter(
                TelemetryHistorySampleRecord.collected_at >= from_dt,
                TelemetryHistorySampleRecord.collected_at < to_dt,
            )
            if scope.node_id:
                q = q.filter(TelemetryHistorySampleRecord.host_id == scope.node_id)
            rows = (
                q.order_by(
                    TelemetryHistorySampleRecord.host_id.asc(),
                    TelemetryHistorySampleRecord.collected_at.asc(),
                )
                .limit(20000)
                .all()
            )

        if not rows:
            return WorkloadHistoryEnvelope(
                schema_version=1,
                scope=scope,
                from_ts=utc_rfc3339(from_dt),
                to_ts=utc_rfc3339(to_dt),
                items=[],
                next_cursor=None,
                capability="NO_DATA",
            )

        # Aggregate observed workload intervals conservatively without fabricating exits on offline gaps
        tracks: Dict[str, Dict[str, Any]] = {}
        latest_online_ts_by_host: Dict[str, datetime] = {}
        prev_start_by_track: Dict[str, str] = {}
        pid_reuse_gen: Dict[str, int] = {}

        for row in rows:
            ts = row.collected_at
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            hid = str(row.host_id)
            fresh_up = str(row.freshness_status or "").upper()
            if fresh_up in ("ONLINE", "FRESH"):
                latest_online_ts_by_host[hid] = max(latest_online_ts_by_host.get(hid, ts), ts)
            if fresh_up in {"OFFLINE", "ERROR", "FAILED", "STALE", "UNAVAILABLE"}:
                continue
            for j in list(row.jobs_json or []):
                raw_owner = str(j.get("owner") or j.get("username") or "").strip()
                jid = str(j.get("id") or j.get("name") or "").strip()
                if not jid:
                    continue
                uname, m_rec = self._resolve_workload_identity(
                    identity_idx,
                    raw_username=raw_owner,
                    uid=j.get("uid"),
                    container_id=j.get("container_id"),
                    workspace=j.get("workspace"),
                )
                mapped_mid = str(m_rec["id"]) if (m_rec and m_rec.get("id")) else None
                mapped_gid = self._normalize_group_id(m_rec)
                if scope.member_id and mapped_mid != scope.member_id and (uname or raw_owner) != scope.member_id:
                    continue
                if scope.group_id and mapped_gid != scope.group_id:
                    continue
                if scope.gpu_uuid and str(j.get("gpu_key") or "") != scope.gpu_uuid:
                    continue

                base_track_k = f"{hid}:{jid}:{uname or raw_owner}"
                start_sig = str(j.get("start_time") or j.get("started_at") or "").strip()
                gen = pid_reuse_gen.get(base_track_k, 0)
                if start_sig:
                    prev_sig = prev_start_by_track.get(base_track_k)
                    if prev_sig and prev_sig != start_sig:
                        gen += 1
                        pid_reuse_gen[base_track_k] = gen
                    prev_start_by_track[base_track_k] = start_sig

                key_raw = f"{base_track_k}:{gen}" if gen > 0 else base_track_k
                obs_id = "hist-" + hashlib.sha256(key_raw.encode("utf-8")).hexdigest()[:18]

                entry = tracks.get(obs_id)
                if not entry:
                    tracks[obs_id] = {
                        "id": obs_id,
                        "node_id": hid,
                        "member_id": mapped_mid,
                        "username": uname,
                        "group_id": None,  # Legacy JSON lacks observation-time group_id
                        "first_seen": ts,
                        "last_seen": ts,
                        "timestamps": [ts],
                        "samples": 1,
                        "raw_id": jid,
                    }
                else:
                    entry["first_seen"] = min(entry["first_seen"], ts)
                    entry["last_seen"] = max(entry["last_seen"], ts)
                    entry["timestamps"].append(ts)
                    entry["samples"] += 1

        all_items: List[HistoryWorkloadItem] = []
        for entry in tracks.values():
            hid = entry["node_id"]
            last_dt = entry["last_seen"]
            first_dt = entry["first_seen"]
            host_latest = latest_online_ts_by_host.get(hid)
            still_observed = bool(host_latest and (host_latest - last_dt).total_seconds() <= 120.0)
            ts_list = sorted(entry.get("timestamps") or [])
            obs_ivs: List[Tuple[datetime, datetime]] = []
            for idx_t in range(len(ts_list) - 1):
                t_a = ts_list[idx_t]
                t_b = ts_list[idx_t + 1]
                dt_s = (t_b - t_a).total_seconds()
                if 0 < dt_s <= MAX_HISTORY_GAP_SECONDS:
                    clipped = clip_interval(t_a, t_b, from_dt, to_dt)
                    if clipped is not None:
                        obs_ivs.append(clipped)
            obs_secs = max(0, int(round(intervals_total_seconds(obs_ivs))))
            all_items.append(
                HistoryWorkloadItem(
                    id=entry["id"],
                    node_id=hid,
                    member_id=entry["member_id"],
                    username=entry.get("username"),
                    group_id=entry["group_id"],
                    first_seen_at=utc_rfc3339(first_dt),
                    last_seen_at=utc_rfc3339(last_dt),
                    observed_seconds=obs_secs,
                    state="OBSERVED" if still_observed else "MISSING_UNCONFIRMED",
                    exit_code=None,
                    exit_reason=None,
                    evidence=(
                        f"Quan sát {entry['samples']} mẫu telemetry ({entry['raw_id']}); dữ liệu legacy không lưu exit code."
                    ),
                    actionable=False,
                )
            )

        all_items.sort(key=lambda x: (x.last_seen_at or "", x.id), reverse=True)
        if cursor_obj:
            c_ts = str(cursor_obj.get("last_seen_at") or "")
            c_id = str(cursor_obj.get("id") or "")
            all_items = [it for it in all_items if (it.last_seen_at or "", it.id) < (c_ts, c_id)]

        page_items = all_items[:limit]
        next_cur = None
        if len(all_items) > limit and page_items:
            last_it = page_items[-1]
            next_cur = encode_cursor({"last_seen_at": last_it.last_seen_at or "", "id": last_it.id})

        return WorkloadHistoryEnvelope(
            schema_version=1,
            scope=scope,
            from_ts=utc_rfc3339(from_dt),
            to_ts=utc_rfc3339(to_dt),
            items=page_items,
            next_cursor=next_cur,
            capability="PARTIAL" if page_items else "NO_DATA",
        )

    def get_events(
        self,
        *,
        node_id: Optional[str] = None,
        gpu_uuid: Optional[str] = None,
        member_id: Optional[str] = None,
        group_id: Optional[str] = None,
        from_ts: Optional[str] = None,
        to_ts: Optional[str] = None,
        cursor: Optional[str] = None,
        limit: int = 50,
    ) -> WorkloadEventsEnvelope:
        scope_snap = self.validate_scope_params(
            node_id=node_id,
            gpu_uuid=gpu_uuid,
            member_id=member_id,
            group_id=group_id,
        )
        scope = ScopeBase(
            node_id=scope_snap.node_id,
            gpu_uuid=scope_snap.gpu_uuid,
            member_id=scope_snap.member_id,
            group_id=scope_snap.group_id,
        )
        from_dt, to_dt = self._validate_time_range(from_ts, to_ts)
        if limit < 1 or limit > 100:
            raise ValueError("INVALID_LIMIT: limit must be between 1 and 100")
        cursor_obj = decode_cursor(cursor)

        workload_actions = {
            "PROCESS_SIGTERM",
            "PROCESS_SIGKILL",
            "V31_PROCESS_ACTION",
            "V31_PROCESS_ACTION_DENIED",
            "JOB_STOP",
        }
        items: List[WorkloadEventItem] = []
        raw_logs = list(getattr(self._core, "audit_logs", []) or [])

        if self._db_ready():
            try:
                with self._core.db.session_scope() as session:
                    db_rows = (
                        session.query(AuditEventRecord)
                        .filter(AuditEventRecord.action.in_(workload_actions))
                        .order_by(AuditEventRecord.timestamp.desc(), AuditEventRecord.id.desc())
                        .limit(500)
                        .all()
                    )
                    seen_ids = set()
                    combined = []
                    for r in db_rows:
                        seen_ids.add(r.id)
                        combined.append(
                            {
                                "id": r.id,
                                "timestamp": r.timestamp,
                                "actor": r.actor,
                                "action": r.action,
                                "target_id": r.target_id,
                                "result": r.result,
                                "correlation_id": r.correlation_id,
                                "details": r.details,
                            }
                        )
                    for mem_entry in raw_logs:
                        if mem_entry.get("id") not in seen_ids and mem_entry.get("action") in workload_actions:
                            combined.append(mem_entry)
                    raw_logs = combined
            except Exception:
                pass

        for entry in raw_logs:
            action = str(entry.get("action") or "")
            if action not in workload_actions:
                continue
            ts_raw = str(entry.get("timestamp") or "")
            try:
                ts_dt = parse_utc_iso(ts_raw)
            except ValueError:
                continue
            if not (from_dt <= ts_dt < to_dt):
                continue
            res_id = str(entry.get("target_id") or "unknown")
            if scope.node_id and not res_id.startswith(f"{scope.node_id}:") and scope.node_id not in res_id:
                continue
            items.append(
                WorkloadEventItem(
                    id=str(entry.get("id") or f"evt-{uuid.uuid4().hex[:12]}"),
                    occurred_at=utc_rfc3339(ts_dt),
                    event_type=action,
                    resource_id=res_id[:256],
                    actor_id=str(entry.get("actor") or "")[:256] or None,
                    result=str(entry.get("result") or "UNKNOWN")[:256],
                    message=sanitize_message(entry.get("details"), 1024),
                    evidence="Verified audit_events record",
                    correlation_id=str(entry.get("correlation_id") or "")[:256] or None,
                )
            )

        items.sort(key=lambda x: (x.occurred_at, x.id), reverse=True)
        if cursor_obj:
            c_ts = str(cursor_obj.get("occurred_at") or "")
            c_id = str(cursor_obj.get("id") or "")
            items = [it for it in items if (it.occurred_at, it.id) < (c_ts, c_id)]

        page_items = items[:limit]
        next_cur = None
        if len(items) > limit and page_items:
            last_it = page_items[-1]
            next_cur = encode_cursor({"occurred_at": last_it.occurred_at, "id": last_it.id})

        return WorkloadEventsEnvelope(
            schema_version=1,
            scope=scope,
            from_ts=utc_rfc3339(from_dt),
            to_ts=utc_rfc3339(to_dt),
            items=page_items,
            next_cursor=next_cur,
            capability="PARTIAL" if page_items else "NO_DATA",
        )

    def _audit_action(
        self,
        actor: str,
        action: str,
        target_ref: str,
        result: str,
        correlation_id: str,
        message: str,
    ) -> None:
        safe_msg = sanitize_message(message, 1000)
        if hasattr(self._core, "_audit"):
            self._core._audit(actor, action, "PROCESS", target_ref, result, safe_msg)

    def _persist_idempotency(
        self,
        *,
        actor: str,
        endpoint: str,
        key: str,
        req_hash: str,
        envelope: ProcessActionResultEnvelope,
    ) -> None:
        with self._lock:
            self._operation_store[(actor, key)] = (req_hash, envelope)
        if self._db_ready():
            try:
                with self._core.db.session_scope() as session:
                    existing = (
                        session.query(IdempotencyRecord)
                        .filter_by(actor=actor, endpoint=endpoint, idempotency_key=key)
                        .first()
                    )
                    if existing is None:
                        session.add(
                            IdempotencyRecord(
                                actor=actor,
                                endpoint=endpoint,
                                idempotency_key=key,
                                request_hash=req_hash,
                                status_code=200,
                                response_json=envelope.model_dump(mode="json"),
                                expires_at=datetime.now(timezone.utc) + timedelta(hours=24),
                            )
                        )
            except Exception:
                pass

    def _lookup_idempotency(
        self,
        *,
        actor: str,
        endpoint: str,
        key: str,
        req_hash: str,
    ) -> Optional[ProcessActionResultEnvelope]:
        with self._lock:
            mem = self._operation_store.get((actor, key))
            if mem is not None:
                prev_hash, prev_env = mem
                if prev_hash != req_hash:
                    raise RuntimeError("IDEMPOTENCY_CONFLICT: operation_key reused with different payload")
                return prev_env

        if self._db_ready():
            with self._core.db.session_scope() as session:
                rec = (
                    session.query(IdempotencyRecord)
                    .filter_by(actor=actor, endpoint=endpoint, idempotency_key=key)
                    .first()
                )
                if rec is not None:
                    if rec.request_hash != req_hash:
                        raise RuntimeError("IDEMPOTENCY_CONFLICT: operation_key reused with different payload")
                    return ProcessActionResultEnvelope.model_validate(rec.response_json)
        return None

    def _delegate_signal_via_go_agent(
        self,
        *,
        ref_node: str,
        container_id: str,
        target: LiveProcIdentity,
        sig: int,
    ) -> bool:
        """Delegate signal delivery to local Go Agent only after OS pidfd EPERM."""
        pm = getattr(self._core, "process_monitor", None)
        query_agent = getattr(pm, "_query_go_agent", None) if pm is not None else None
        if not callable(query_agent):
            return False
        t_ref = f"{ref_node}:{container_id}:{target.pid}:{target.start_ticks}"
        is_kill = int(sig) == int(signal.SIGKILL)
        agent_path = "/api/v1/agent/processes/kill" if is_kill else "/api/v1/agent/processes/terminate"
        agent_payload: Dict[str, Any] = (
            {"ref": t_ref, "force": True, "kill_tree": False}
            if is_kill
            else {"ref": t_ref, "timeout_seconds": 1, "terminate_tree": False}
        )
        res = query_agent(agent_path, method="POST", payload=agent_payload, timeout=5.0 if is_kill else 3.0)
        return isinstance(res, dict) and "_error_status" not in res

    def execute_v31_process_action(
        self,
        *,
        ref: str,
        req: V31ProcessActionRequest,
        actor: str,
        is_admin: bool,
        allow_when_flag_off: bool = False,
    ) -> ProcessActionResultEnvelope:
        """Hardened V3.1 process action with durable idempotency, target lock, identity re-check, and fail-closed pidfd."""
        correlation_id = f"corr-v31-{uuid.uuid4().hex[:12]}"
        action_id = f"act-{uuid.uuid4().hex[:12]}"
        if not is_admin:
            self._audit_action(actor, "V31_PROCESS_ACTION_DENIED", ref, "DENIED", correlation_id, "Non-admin actor denied")
            raise PermissionError("Chỉ quản trị viên mới có quyền điều khiển tiến trình V3.1")

        if not allow_when_flag_off and not self.is_actions_enabled():
            self._audit_action(actor, "V31_PROCESS_ACTION_DENIED", ref, "DENIED", correlation_id, "Actions disabled by feature flag")
            raise PermissionError("V31_ACTIONS_DISABLED: Thao tác điều khiển tiến trình V3.1 đang bị khóa theo feature flag")

        parts = str(ref or "").split(":", 3)
        if len(parts) != 4:
            raise ValueError(f"INVALID_PROCESS_REF: '{ref}' must follow server:container:pid:start_ticks")
        ref_node, ref_container, pid_raw, ticks_raw = parts
        try:
            pid = int(pid_raw)
            ref_ticks = int(ticks_raw)
        except ValueError as exc:
            raise ValueError("INVALID_PROCESS_REF: pid and start_ticks must be integers") from exc

        if pid <= 1:
            self._audit_action(actor, "V31_PROCESS_ACTION_DENIED", ref, "DENIED", correlation_id, f"Protected PID {pid}")
            raise PermissionError(f"PROTECTED_PROCESS_DENIED: PID {pid} is protected")

        if req.action == "SIGKILL":
            if not req.force_confirmed:
                raise ValueError("FORCE_CONFIRMATION_REQUIRED: SIGKILL requires force_confirmed=true")
            expected_confirm = f"KILL {pid}"
            if (req.typed_confirmation or "").strip() not in (expected_confirm, ref):
                raise ValueError(f"TYPED_CONFIRMATION_REQUIRED: expected '{expected_confirm}'")

        endpoint_key = f"v31_action:{ref}"
        canonical_req = {
            "ref": ref,
            "action": req.action,
            "reason": req.reason.strip(),
            "terminate_tree": bool(req.terminate_tree),
            "expected_boot_id": req.expected_boot_id,
            "expected_start_ticks": req.expected_start_ticks,
            "expected_uid": req.expected_uid,
            "expected_container_id": req.expected_container_id,
        }
        req_hash = hashlib.sha256(
            json.dumps(canonical_req, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()

        prev = self._lookup_idempotency(
            actor=actor,
            endpoint=endpoint_key,
            key=req.operation_key,
            req_hash=req_hash,
        )
        if prev is not None:
            return prev

        with self._lock:
            if ref in self._in_flight_refs:
                raise RuntimeError(f"ACTION_IN_FLIGHT: An operation for '{ref}' is already in progress")
            self._in_flight_refs.add(ref)

        try:
            local_host_id = getattr(settings, "LOCAL_HOST_ID", "workstation")
            if ref_node != local_host_id and self._action_backend.__class__ is OSPidfdProcessBackend:
                raise RuntimeError(f"REMOTE_UNSUPPORTED_FAIL_CLOSED: remote node '{ref_node}' has no live pidfd channel")

            root_live = self._action_backend.inspect_pid(pid)
            if root_live is None:
                raise LookupError(f"PROCESS_NOT_FOUND: PID {pid} no longer exists")

            expected_ticks = req.expected_start_ticks if req.expected_start_ticks is not None else ref_ticks
            if root_live.start_ticks != expected_ticks:
                raise ValueError("PID_RECYCLED: start_ticks mismatch on live verification")
            if not req.expected_boot_id or not root_live.boot_id or root_live.boot_id != req.expected_boot_id:
                raise ValueError("BOOT_IDENTITY_MISMATCH: missing or changed host boot_id")
            expected_cid = req.expected_container_id if req.expected_container_id is not None else ref_container
            actual_cid = root_live.container_id or "host"
            if actual_cid != (expected_cid or "host"):
                raise PermissionError(f"CONTAINER_MISMATCH: expected '{expected_cid}', got '{actual_cid}'")
            if req.expected_uid is not None and root_live.uid != req.expected_uid:
                raise PermissionError(f"UID_MISMATCH: expected uid {req.expected_uid}, got {root_live.uid}")
            if is_identity_protected(root_live):
                raise PermissionError(f"PROTECTED_PROCESS_DENIED: target '{root_live.name}' (PID {pid}) is protected")

            targets: List[LiveProcIdentity] = [root_live]
            skipped_desc: List[str] = []
            if req.terminate_tree:
                for ch in self._action_backend.list_children(root_live.pid):
                    if ch.pid == root_live.pid or ch.pid <= 2:
                        continue
                    if ch.uid != root_live.uid:
                        skipped_desc.append(f"pid={ch.pid} owner_mismatch({ch.username}!={root_live.username})")
                        continue
                    ch_cid = ch.container_id or "host"
                    if ch_cid != actual_cid:
                        skipped_desc.append(f"pid={ch.pid} container_mismatch({ch_cid}!={actual_cid})")
                        continue
                    if is_identity_protected(ch):
                        skipped_desc.append(f"pid={ch.pid} protected({ch.name})")
                        continue
                    targets.append(ch)

            sig = signal.SIGKILL if req.action == "SIGKILL" else signal.SIGTERM
            signal_errors: Dict[int, str] = {}
            for t in reversed(targets):
                try:
                    self._action_backend.send_signal_pidfd(t.pid, t.start_ticks, t.uid, int(sig))
                except LookupError:
                    continue
                except PermissionError as pe:
                    delegated = False
                    if (
                        self._action_backend.__class__ is OSPidfdProcessBackend
                        and "PERMISSION_DENIED" in str(pe)
                    ):
                        delegated = self._delegate_signal_via_go_agent(
                            ref_node=ref_node,
                            container_id=actual_cid,
                            target=t,
                            sig=int(sig),
                        )
                    if not delegated:
                        if t.pid == root_live.pid:
                            raise
                        signal_errors[t.pid] = str(pe)
                except Exception as exc:
                    if t.pid == root_live.pid and "PIDFD_UNSUPPORTED_FAIL_CLOSED" in str(exc):
                        raise
                    signal_errors[t.pid] = sanitize_message(str(exc), 200)

            # Bounded exit verification without optimistic success
            wait_budget = 0.25 if req.action == "SIGKILL" else min(5.0, float(req.timeout_seconds))
            deadline = time.monotonic() + wait_budget
            remaining: List[int] = []
            while True:
                remaining = []
                for t in targets:
                    after = self._action_backend.inspect_pid(t.pid)
                    if after is not None and after.start_ticks == t.start_ticks and after.state != "Z":
                        remaining.append(t.pid)
                if not remaining or time.monotonic() >= deadline:
                    break
                time.sleep(0.05)

            executed_iso = utc_rfc3339()
            root_alive = root_live.pid in remaining
            if root_alive:
                status = "FAILED_STILL_RUNNING" if req.action == "SIGKILL" else "TIMEOUT_STILL_RUNNING"
                verif = "STILL_RUNNING"
                msg = f"Tiến trình gốc PID {root_live.pid} vẫn đang chạy sau thời gian chờ xác minh."
            elif remaining or skipped_desc or signal_errors:
                status = "PARTIAL_FAILURE"
                verif = "PARTIAL_FAILURE"
                msg = (
                    f"Tiến trình gốc PID {root_live.pid} đã thoát nhưng còn {len(remaining)} tiến trình con hoặc {len(skipped_desc)} tiến trình bỏ qua."
                )
            else:
                status = "KILLED" if req.action == "SIGKILL" else "TERMINATED"
                verif = "VERIFIED"
                msg = f"Đã {req.action} và xác minh thoát hoàn toàn cho PID {root_live.pid}."

            env = ProcessActionResultEnvelope(
                schema_version=1,
                action_id=action_id,
                action=req.action,
                status=status,  # type: ignore[arg-type]
                verification=verif,  # type: ignore[arg-type]
                pids_remaining=sorted(set(remaining)),
                skipped_descendants=skipped_desc,
                message=sanitize_message(msg, 500),
                correlation_id=correlation_id,
                executed_at=executed_iso,
            )
            self._persist_idempotency(
                actor=actor,
                endpoint=endpoint_key,
                key=req.operation_key,
                req_hash=req_hash,
                envelope=env,
            )
            self._audit_action(
                actor,
                "V31_PROCESS_ACTION",
                ref,
                env.status,
                correlation_id,
                f"action={req.action} verification={env.verification} remaining={env.pids_remaining} reason={sanitize_message(req.reason, 200)}",
            )
            return env
        finally:
            with self._lock:
                self._in_flight_refs.discard(ref)


_WORKLOAD_SERVICE: Optional[WorkloadIntelligenceService] = None


def get_workload_intelligence_service(core_service: Optional[Any] = None) -> WorkloadIntelligenceService:
    global _WORKLOAD_SERVICE
    if core_service is not None:
        if _WORKLOAD_SERVICE is None or _WORKLOAD_SERVICE._core is not core_service:
            _WORKLOAD_SERVICE = WorkloadIntelligenceService(core_service)
        return _WORKLOAD_SERVICE
    if _WORKLOAD_SERVICE is None:
        from app.services.labops_service import service

        _WORKLOAD_SERVICE = WorkloadIntelligenceService(service)
    return _WORKLOAD_SERVICE
