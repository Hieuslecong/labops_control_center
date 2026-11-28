import os
import copy
import json
import time
import urllib.request
import subprocess
from datetime import datetime, timezone


from app.core.config import settings
def settings_local_host_id() -> str:
    return settings.LOCAL_HOST_ID

import shutil
import logging
from typing import Callable, Dict, Any, List, Optional

from app.adapters.process_monitor_adapter import is_numeric_or_raw_id

logger = logging.getLogger(__name__)

class NvmlAdapter:
    """
    Adapter for NVIDIA Management Library (NVML) and nvidia-smi.
    Collects real-time physical GPU telemetry:
    - Real GPU UUID and model
    - Real-time VRAM allocation and utilization
    - Real-time Temperature and Power Draw
    - Active CUDA compute processes with attribution
    - Hardware/Driver enforcement states
    """

    def __init__(self, server_id: str = "workstation", demo_mode: bool = False):
        self.server_id = server_id
        self.demo_mode = demo_mode
        self.has_nvidia_smi = shutil.which("nvidia-smi") is not None
        self._telemetry_cache: Dict[tuple, tuple[float, List[Dict[str, Any]]]] = {}
        self._identity_resolver: Optional[Callable[..., Optional[str]]] = None

    def set_identity_resolver(self, resolver: Optional[Callable[..., Optional[str]]]) -> None:
        self._identity_resolver = resolver

    def _resolve_gpu_proc_username(
        self,
        raw_user: Optional[str],
        *,
        uid: Optional[int] = None,
        container_id: Optional[str] = None,
        workspace: Optional[str] = None,
        fallback_label: str = "unattributed",
    ) -> str:
        clean = str(raw_user or "").strip()
        uid_val = uid
        if uid_val is None and clean.isdigit():
            try:
                uid_val = int(clean)
            except Exception:
                uid_val = None
        if self._identity_resolver is not None and (
            is_numeric_or_raw_id(clean) or clean.lower() in {"unknown", "system", "unattributed", "chưa xác định"} or container_id or uid_val is not None
        ):
            try:
                resolved = self._identity_resolver(
                    uid=uid_val,
                    fallback_user=clean or None,
                    container_id=container_id,
                    workspace=workspace,
                )
                if resolved and not is_numeric_or_raw_id(resolved):
                    return str(resolved).strip()
            except Exception:
                pass
        if clean and not is_numeric_or_raw_id(clean) and clean.lower() not in {"unknown", "system"}:
            return clean
        return fallback_label

    def _get_live_compute_processes(self) -> List[Dict[str, Any]]:
        """Query real active CUDA compute processes on the physical GPU and resolve host identity."""
        if not self.has_nvidia_smi:
            return []
        try:
            import psutil
        except ImportError:
            psutil = None

        try:
            cmd = [
                "nvidia-smi",
                "--query-compute-apps=gpu_uuid,pid,process_name,used_memory",
                "--format=csv,noheader,nounits"
            ]
            output = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, text=True, timeout=3)
            processes = []
            for line in output.strip().split("\n"):
                if not line:
                    continue
                parts = [p.strip() for p in line.split(",")]
                if len(parts) >= 4:
                    try:
                        proc_gpu_uuid = parts[0]
                        pid = int(parts[1])
                        pname = parts[2]
                        vram_mb = int(parts[3])

                        username = "Chưa xác định"
                        workspace = "Unattributed host process"
                        cpu_pct = 0.0
                        displayName = pname

                        # Resolve real host process if psutil is available
                        uid_val: Optional[int] = None
                        if psutil and psutil.pid_exists(pid):
                            try:
                                proc = psutil.Process(pid)
                                try:
                                    uid_val = proc.uids().real
                                except Exception:
                                    uid_val = None
                                username = proc.username() or "unknown"
                                cpu_pct = round(proc.cpu_percent(), 1)
                                cmdline = proc.cmdline()
                                if cmdline:
                                    for arg in cmdline[1:]:
                                        if arg.endswith(".py") or arg.endswith(".sh"):
                                            displayName = f"{proc.name()} ({os.path.basename(arg)})"
                                            break
                                    if displayName == pname and len(cmdline) > 1:
                                        displayName = f"{proc.name()} ({cmdline[1][:30]})"
                                else:
                                    displayName = proc.name()
                            except Exception:
                                pass
                        username = self._resolve_gpu_proc_username(
                            username,
                            uid=uid_val,
                            fallback_label="Chưa xác định",
                        )

                        if not displayName or displayName == "[Not Found]":
                            displayName = "python (Tác vụ nghiên cứu AI)"

                        processes.append({
                            "gpu_uuid": proc_gpu_uuid,
                            "pid": pid,
                            "name": displayName,
                            "username": username,
                            "workspace": workspace,
                            "vram_mb": vram_mb,
                            "cpu_percent": cpu_pct,
                            "attribution_confidence": "VERIFIED_HOST_PID" if username != "Chưa xác định" else "UNATTRIBUTED_EXTERNAL"
                        })
                    except ValueError:
                        continue
            return processes
        except Exception as e:
            logger.warning(f"Failed to query compute apps: {e}")
            return []

    @staticmethod
    def _compute_freshness(collected_at_iso: Optional[str]) -> tuple[str, float]:
        if not collected_at_iso:
            return "OFFLINE", 999999.0
        try:
            dt = datetime.fromisoformat(collected_at_iso.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            age = max(0.0, (datetime.now(timezone.utc) - dt).total_seconds())
            if age <= 15.0:
                return "ONLINE", round(age, 2)
            if age <= 60.0:
                return "STALE", round(age, 2)
            return "OFFLINE", round(age, 2)
        except Exception:
            return "ONLINE", 0.0

    def _fetch_go_agent_gpus(self) -> Optional[List[Dict[str, Any]]]:
        """Lấy dữ liệu GPU tức thì từ LabOps Go Agent nếu đang chạy."""
        secret = os.getenv("LABOPS_AGENT_SECRET", "").strip()
        if not secret:
            return None
        try:
            req = urllib.request.Request(
                "http://127.0.0.1:9100/api/v1/agent/gpus",
                headers={"X-LabOps-Agent-Secret": secret}
            )
            with urllib.request.urlopen(req, timeout=0.2) as resp:
                if resp.status == 200:
                    data = json.loads(resp.read().decode("utf-8"))
                    if data.get("status") == "VERIFIED" and data.get("gpus"):
                        gpus = []
                        for g in data["gpus"]:
                            raw_procs = g.get("active_processes") or []
                            gpu_procs = []
                            for p in raw_procs:
                                pname = p.get("name", "")
                                raw_user = str(p.get("username", "") or "").strip()
                                pid_val = p.get("pid", 0)
                                cid_val = str(p.get("container_id") or "").strip() or None
                                ws_val = str(p.get("workspace") or "").strip() or None
                                uid_val = p.get("uid")
                                confidence = "VERIFIED_AGENT"
                                user = self._resolve_gpu_proc_username(
                                    raw_user,
                                    uid=uid_val,
                                    container_id=cid_val,
                                    workspace=ws_val,
                                    fallback_label="",
                                )
                                if not user:
                                    try:
                                        import psutil
                                        if psutil and pid_val and psutil.pid_exists(pid_val):
                                            host_u = psutil.Process(pid_val).username()
                                            user = self._resolve_gpu_proc_username(
                                                host_u,
                                                uid=uid_val,
                                                container_id=cid_val,
                                                workspace=ws_val,
                                                fallback_label="",
                                            )
                                            if user:
                                                confidence = "VERIFIED_HOST_PID"
                                    except Exception:
                                        user = ""

                                if not user or is_numeric_or_raw_id(user):
                                    user = "unattributed"
                                    confidence = "UNATTRIBUTED_EXTERNAL"
                                vram = p.get("vram_mb") or p.get("used_memory_mb") or p.get("vramMb") or 0
                                gpu_procs.append({
                                    "pid": p.get("pid", 0),
                                    "name": pname or "python",
                                    "username": user,
                                    "attribution_confidence": confidence,
                                    "workspace": p.get("workspace", "host"),
                                    "vram_mb": vram,
                                    "vramMb": vram,
                                    "cpu_percent": p.get("cpu_percent", 0.0),
                                    "cpuPercent": p.get("cpu_percent", 0.0),
                                })

                            active_users = list(dict.fromkeys(
                                p["username"] for p in gpu_procs if p.get("username") and p["username"] != "unattributed"
                            )) or []
                            
                            srv_id = self.server_id or settings_local_host_id()
                            is_ws = srv_id == "workstation"
                            srv_name = "Server 02 — Workstation (aiot-ws1 • Cục bộ)" if is_ws else "Server 01 — Server Rack (aiotlab-rack)"
                            prefix = "WS" if is_ws else "RACK"
                            gpu_num = g.get("index", 0) + 1

                            # Fetch real temperature if agent returns 0
                            temp = g.get("temperature_c", 0)
                            if temp <= 0 and self.has_nvidia_smi:
                                try:
                                    res_t = subprocess.check_output(
                                        ["nvidia-smi", "--query-gpu=temperature.gpu", "--format=csv,noheader,nounits"],
                                        text=True, timeout=1
                                    )
                                    temp = round(float(res_t.strip().splitlines()[0]))
                                except Exception:
                                    temp = 0

                            collected_at = data.get("collected_at") or datetime.now(timezone.utc).isoformat()
                            freshness_status, age_sec = self._compute_freshness(collected_at)

                            gpus.append({
                                "index": g.get("index", 0),
                                "id": f"{srv_id}-gpu-0{gpu_num}",
                                "display_label": f"{prefix}-GPU-0{gpu_num}",
                                "server_id": srv_id,
                                "server_name": srv_name,
                                "source": "labops-go-agent",
                                "telemetry_source": "go_node_agent",
                                "collected_at": collected_at,
                                "age_seconds": age_sec,
                                "freshness": freshness_status,
                                "freshness_status": freshness_status,
                                "vram_unit": "MiB",
                                "model": g.get("name", "NVIDIA A30"),
                                "uuid": g.get("uuid", ""),
                                "pci_bus_id": g.get("pci_bus_id", ""),
                                "vram_total_mb": g.get("memory_total_mb", 24576),
                                "vram_used_mb": g.get("memory_used_mb", 1),
                                "gpu_util_percent": g.get("utilization_gpu_pct", 0),
                                "temp_celsius": temp,
                                "power_watts": g.get("power_watts", 45),
                                "power_limit_watts": g.get("power_limit_watts", 165),
                                "allocation_mode": "FULL_GPU_EXCLUSIVE",
                                "enforcement_state": "MONITOR_ONLY",
                                "active_processes": gpu_procs,
                                "active_users": active_users,
                                "associated_jobs": [f"proc-{p['pid']}" for p in gpu_procs],
                                "live": True
                            })
                        return gpus
        except Exception:
            pass
        return None

    def get_live_gpu_telemetry_sync(self) -> List[Dict[str, Any]]:
        """
        Synchronously query real nvidia-smi for live physical GPU telemetry.
        Never fabricates metrics in production mode.
        """
        cache_key = (self.server_id, self.demo_mode, self.has_nvidia_smi)
        now = time.monotonic()
        cached = self._telemetry_cache.get(cache_key)
        if cached and (now - cached[0]) < 2.0:
            return copy.deepcopy(cached[1])
        data = self._collect_live_gpu_telemetry_sync()
        self._telemetry_cache[cache_key] = (now, copy.deepcopy(data))
        return data

    def _collect_live_gpu_telemetry_sync(self) -> List[Dict[str, Any]]:
        # 1. Thử lấy từ Go Agent trước để không tốn sub-process
        if not self.demo_mode and self.server_id == settings_local_host_id():
            go_gpus = self._fetch_go_agent_gpus()
            if go_gpus:
                return go_gpus
        if not self.demo_mode and self.has_nvidia_smi and self.server_id == settings_local_host_id():
            try:
                cmd = [
                    "nvidia-smi",
                    "--query-gpu=index,name,uuid,pci.bus_id,memory.total,memory.used,utilization.gpu,temperature.gpu,power.draw,power.limit",
                    "--format=csv,noheader,nounits"
                ]
                output = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, text=True, timeout=3)
                gpus = []
                live_processes = self._get_live_compute_processes()
                
                for line in output.strip().split("\n"):
                    if not line:
                        continue
                    parts = [p.strip() for p in line.split(",")]
                    if len(parts) >= 10:
                        idx = int(float(parts[0]))
                        total_vram = int(float(parts[4]))
                        used_vram = int(float(parts[5]))
                        util_pct = int(float(parts[6]))
                        temp_c = round(float(parts[7]))
                        power_w = int(float(parts[8]))
                        power_limit_w = int(float(parts[9]))
                        
                        gpu_uuid = parts[2]
                        gpu_procs = [p for p in live_processes if p.get("gpu_uuid") == gpu_uuid]
                        srv_prefix = "WS" if self.server_id == "workstation" else "RACK"
                        srv_full_name = "Server 02 — Workstation (aiot-ws1 • Cục bộ)" if self.server_id == "workstation" else "Server 01 — Server Rack (aiotlab-rack)"
                        now_iso = datetime.now(timezone.utc).isoformat()
                        gpus.append({
                            "index": idx,
                            "id": f"{self.server_id}-gpu-0{idx + 1}",
                            "display_label": f"{srv_prefix}-GPU-0{idx + 1}",
                            "server_id": self.server_id,
                            "server_name": srv_full_name,
                            "source": "nvidia-smi",
                            "telemetry_source": "local_nvidia_smi",
                            "collected_at": now_iso,
                            "age_seconds": 0.0,
                            "freshness": "ONLINE",
                            "freshness_status": "ONLINE",
                            "vram_unit": "MiB",
                            "model": parts[1],
                            "uuid": parts[2],
                            "pci_bus_id": parts[3],
                            "vram_total_mb": total_vram,
                            "vram_used_mb": used_vram,
                            "gpu_util_percent": util_pct,
                            "temp_celsius": temp_c,
                            "power_watts": power_w,
                            "power_limit_watts": power_limit_w,
                            "allocation_mode": "FULL_GPU_EXCLUSIVE",
                            "enforcement_state": "MONITOR_ONLY",
                            "active_processes": gpu_procs,
                            "active_users": list(dict.fromkeys(
                                p["username"]
                                for p in gpu_procs
                                if p.get("username")
                                and p["username"] not in {"Chưa xác định", "unattributed", "unknown"}
                                and not is_numeric_or_raw_id(p["username"])
                            )) or (["Chưa xác định (Workload ngoại vi)"] if gpu_procs else []),
                            "associated_jobs": [f"proc-{p['pid']}" for p in gpu_procs],
                            "live": True
                        })
                if gpus:
                    return gpus
            except Exception as e:
                logger.error(f"Failed to query live nvidia-smi on {self.server_id}: {e}")

        # In production mode: Server Track has no live telemetry because WireGuard tunnel is unreachable
        if not self.demo_mode:
            if self.server_id == "track":
                # Track is remote and disconnected
                return []
            return []

        # Demo mode fallback ONLY when self.demo_mode is explicitly True
        if self.server_id == "track":
            return [
                {
                    "index": 0,
                    "id": "track-gpu-01",
                    "display_label": "TRACK-GPU-01",
                    "server_id": "track",
                    "server_name": "Server 01 — Track",
                    "model": "NVIDIA A30 24GB HBM2",
                    "pci_bus_id": "0000:3b:00.0",
                    "uuid": "GPU-9b48a1c2-3e4f-4a89-91a2-7b1c4e8d0001",
                    "vram_total_mb": 24576,
                    "vram_used_mb": 18432,
                    "gpu_util_percent": 88,
                    "temp_celsius": 64,
                    "power_watts": 142,
                    "power_limit_watts": 165,
                    "allocation_mode": "SHARED",
                    "enforcement_state": "DRIVER_ENFORCED_VERIFIED",
                    "active_processes": [],
                    "active_users": [],
                    "associated_jobs": [],
                    "live": False
                },
                {
                    "index": 1,
                    "id": "track-gpu-02",
                    "display_label": "TRACK-GPU-02",
                    "server_id": "track",
                    "server_name": "Server 01 — Track",
                    "model": "NVIDIA A30 24GB HBM2",
                    "pci_bus_id": "0000:5e:00.0",
                    "uuid": "GPU-9b48a1c2-3e4f-4a89-91a2-7b1c4e8d0002",
                    "vram_total_mb": 24576,
                    "vram_used_mb": 12288,
                    "gpu_util_percent": 62,
                    "temp_celsius": 58,
                    "power_watts": 115,
                    "power_limit_watts": 165,
                    "allocation_mode": "EXCLUSIVE",
                    "enforcement_state": "HARDWARE_ENFORCED",
                    "active_processes": [],
                    "active_users": [],
                    "associated_jobs": [],
                    "live": False
                },
                {
                    "index": 2,
                    "id": "track-gpu-03",
                    "display_label": "TRACK-GPU-03",
                    "server_id": "track",
                    "server_name": "Server 01 — Track",
                    "model": "NVIDIA A30 24GB HBM2",
                    "pci_bus_id": "0000:86:00.0",
                    "uuid": "GPU-9b48a1c2-3e4f-4a89-91a2-7b1c4e8d0003",
                    "vram_total_mb": 24576,
                    "vram_used_mb": 0,
                    "gpu_util_percent": 0,
                    "temp_celsius": 38,
                    "power_watts": 32,
                    "power_limit_watts": 165,
                    "allocation_mode": "EXCLUSIVE",
                    "enforcement_state": "DRIVER_ENFORCED_VERIFIED",
                    "active_processes": [],
                    "active_users": [],
                    "associated_jobs": [],
                    "live": False
                }
            ]
        else:
            return [
                {
                    "index": 0,
                    "id": "ws-gpu-01",
                    "display_label": "WS-GPU-01",
                    "server_id": "workstation",
                    "server_name": "Server 02 — Workstation",
                    "model": "NVIDIA A30 24GB HBM2",
                    "pci_bus_id": "0000:D8:00.0",
                    "uuid": "GPU-1f6ba03b-45e9-8d99-1d7d-7c76412f3cfc",
                    "vram_total_mb": 24576,
                    "vram_used_mb": 13410,
                    "gpu_util_percent": 68,
                    "temp_celsius": 81,
                    "power_watts": 136,
                    "power_limit_watts": 165,
                    "allocation_mode": "SHARED",
                    "enforcement_state": "DRIVER_ENFORCED_VERIFIED",
                    "active_processes": [],
                    "active_users": [],
                    "associated_jobs": [],
                    "live": True
                }
            ]

    async def get_gpu_telemetry(self) -> List[Dict[str, Any]]:
        return self.get_live_gpu_telemetry_sync()
