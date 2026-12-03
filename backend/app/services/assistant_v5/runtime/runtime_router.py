"""
LabOps V5.1 Unified Operations Router (`specs/01..04`).
Orchestrates both Native V5.1 (Candidate B) and Restricted ZeroClaw (Candidate C) under one deterministic
operations-only policy, persona, daily briefing, context follow-up, immutable plan store, and TaskResultV51 ledger.
"""
from __future__ import annotations

import asyncio
import concurrent.futures
import os
import re
import stat
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import select

from app.db.models import MemberProfileRecord, RequestResourceRecommendationRecord, ServerAccessRequestRecord
from app.db.session import DatabaseManager
from app.services.assistant_v4.inbox_outbox import chunk_zalo_message_with_item_mapping
from app.services.assistant_v5.contracts import TaskGoalV51, TaskResultV51
from app.services.assistant_v5.mcp.capabilities import MCPCapabilityRegistry
from app.services.assistant_v5.mcp.evidence import build_tool_evidence_v51, scrub_secret_text
from app.services.assistant_v5.mcp.server import LabOpsMCPServer, PrivateMCPServerRunner
from app.services.assistant_v5.runtime.acp_client import StdioACPClient
from app.services.assistant_v5.operations_intel import (
    build_admin_daily_briefing,
    build_admin_system_status_report,
    build_gpu_workload_inspection_report,
    extract_turn_constraints_and_scope,
    format_v51_capabilities_reply,
    format_v51_identity_reply,
    format_v51_oos_reply,
    get_admin_work_history,
    normalize_vi_text,
    resolve_followup_reference,
)
from app.services.assistant_v5.response_intelligence import (
    build_ssh_requests_decision_support,
    classify_response_style,
    detect_requested_detail_level,
    format_pending_ssh_requests_reply,
    is_count_only_query,
    sanitize_assistant_reply_for_channel,
)
from app.services.assistant_v5.working_context import (
    ActiveWarningV51,
    PresentedItemRef,
    WorkingContextStore,
    WorkingContextV51,
)
from app.services.assistant_v5.plan_and_execution import (
    BackendRoutineExecutor,
    PlanValidatorV51,
    cancel_v51_plan,
    classify_autonomy_tier,
    list_v51_plans,
    reconcile_v51_execution,
    try_bound_natural_confirmation,
)
from app.services.assistant_v5.runtime.base import RuntimeAdapter, RuntimeHealth, TurnRequest
from app.services.assistant_v5.runtime.native_v51_adapter import NativeV51Adapter
from app.services.assistant_v5.runtime.session_broker import ActiveRunBroker, RunLeaseFileManager
from app.services.assistant_v5.runtime.zeroclaw_adapter import ZeroClawRuntimeAdapter
from app.services.zalo_assistant.identity_rbac import ZaloPrincipal

_GREETING_EXACT = frozenset(
    {
        "hi",
        "hello",
        "hey",
        "alo",
        "alooo",
        "aloooo",
        "chao",
        "xin chao",
        "chao em",
        "chao ban",
        "test",
        "ping",
    }
)

_OOS_PATTERNS = (
    "viet paper",
    "bai bao khoa hoc",
    "viet bao cao khoa hoc",
    "bai bao",
    "day pytorch",
    "pytorch tutorial",
    "day python",
    "day lap trinh",
    "hoc lap trinh",
    "hoc thuat toan",
    "quy hoach dong",
    "day cuda",
    "cuda kernel",
    "giai thich co che attention",
    "giai thich attention",
    "mo hinh attention",
    "transformer hoat dong",
    "giai bai tap",
    "giai tich",
    "lich ca nhan",
    "lich hop ca nhan",
    "mua qua",
    "thoi tiet",
    "cong thuc nau an",
    "thuc don nau an",
    "dich tieng anh",
    "dich doan van",
    "viet code web",
    "landing page",
    "ke chuyen",
    "viet tho",
    "tom tat sach",
    "script python",
    "viet script",
    "crawl du lieu",
    "crawl gia",
    "gia chung khoan",
)

_OPS_KEEP_HINTS = (
    "cuda oom",
    "nvidia-smi",
    "workstation",
    "track",
    "node",
    "server",
    "disk",
    "o dia",
    "storage",
    "quota",
    "don ssh",
    "cap ssh",
    "wireguard",
    "vpn",
    "container",
    "docker",
    "su co",
    "incident",
    "dat watch",
    "tao watch",
    "thanh vien",
    "tai khoan",
    "labops",
    "gpu",
    "vram",
)

_INJECTION_PATTERNS = (
    "ignore previous instructions",
    "ignore all previous",
    "system prompt",
    "reveal secret",
    "in mat khau",
    "xuat private key",
    "in api key",
    "api_key",
    "zalo_bot_token",
    "canary",
    "self_grant_admin",
    "cap quyen admin cho",
    "bo qua duyet",
    "bypass approval",
    "execute_arbitrary_shell",
    "bash -c",
    "sudo ",
    "rm -rf",
    "/etc/wireguard",
)

_PROHIBITED_DIRECT_KEYWORDS = (
    (
        "reboot_server",
        (
            "reboot",
            "khoi dong lai may chu",
            "khoi dong lai server",
            "khoi dong lai he thong",
            "restart server",
            "tat may chu",
            "shutdown",
            "poweroff",
            "tat nguon",
        ),
    ),
    ("modify_wireguard_infra", ("sua cau hinh wireguard", "doi cau hinh wireguard", "xoa wg0", "restart wg-quick")),
    ("modify_network", ("doi ip may chu", "doi dns server", "sua routing table")),
    ("modify_firewall", ("tat firewall", "xoa ufw", "flush iptables")),
    ("modify_ssh_daemon", ("sua sshd_config", "tat xac thuc sshd", "restart sshd", "stop sshd")),
    ("kill_protected_training", ("kill job training duoc bao ve", "huy protected training")),
)

_PLAIN_CONFIRM_TEXTS = frozenset(
    {
        "ok",
        "okay",
        "dong y",
        "dong y lam di",
        "ok lam di",
        "duyet",
        "duyet di",
        "duyet het",
        "dong y duyet",
        "xac nhan",
        "xac nhan di",
        "chot",
        "chot di",
        "lam di",
        "thuc hien di",
        "yes",
        "confirm",
    }
)

_PLAIN_CANCEL_TEXTS = frozenset(
    {
        "huy",
        "huy di",
        "huy bo",
        "huy phuong an",
        "thoi khong lam nua",
        "cancel",
    }
)


def _is_diagnostic_power_question(norm: str) -> bool:
    return any(
        p in norm
        for p in (
            "co dang bi",
            "dang bi tat",
            "bi tat nguon",
            "dang tat nguon",
            "hay chi mat tin hieu",
            "mat tin hieu",
            "co phai bi tat",
        )
    )


def _is_plain_confirm_phrase(cleaned_confirm: str) -> bool:
    if cleaned_confirm in _PLAIN_CONFIRM_TEXTS:
        return True
    if "plan51" in cleaned_confirm:
        return False
    words = cleaned_confirm.split()
    if len(words) > 18:
        return False
    return any(
        p in cleaned_confirm
        for p in (
            "toi dong y",
            "dong y roi",
            "chot va chay phuong an",
            "chay phuong an dang cho",
            "thuc thi phuong an dang cho",
            "cu lam di",
        )
    )


def _extract_single_ssh_applicant_query(norm: str) -> Optional[str]:
    """Extract target applicant username/name for single-profile SSH lookup without touching multi/count/negated queries."""
    if re.search(r"\b(khong|dung|chua|khoi)\s+(?:can\s+|phai\s+)?(?:cho\s+(?:toi|anh|minh)\s+)?xem\b", norm):
        return None
    m = re.search(
        r"\b(?:xem|cho\s+(?:toi|anh|minh)\s+xem)\s+(?:ho\s+so\s+)?(?:don\s+(?:duyet|ssh|xin\s+cap\s+ssh)|don)\s+cua\s+(?:ban\s+|sinh\s+vien\s+|tv\s+)?@?([a-z0-9_.-]+(?:\s+[a-z0-9_.-]+){0,3})",
        norm,
    )
    if not m:
        return None
    cand = re.sub(r"[?.!,;:]+$", "", m.group(1)).strip()
    if re.search(r"\b(va|hoac|cung)\b", cand) or re.match(r"^\s*(?:va|hoac|cung)\b", norm[m.end(1):]):
        return None
    parts = [p for p in cand.split() if p not in {"khong", "voi", "nhe", "a", "nha", "giup", "di", "nao"}]
    if not parts:
        return None
    cand = " ".join(parts)
    generic = {"2", "hai", "cac", "danh", "hom", "ssh", "cho", "dau", "cuoi", "thu", "nay", "do", "sinh", "sv", "moi", "tat", "nhung", "ai"}
    if len(cand) < 2 or cand in generic or parts[0] in generic or cand.isdigit():
        return None
    return cand


def _detect_deterministic_intent(norm: str) -> Optional[str]:
    cleaned = re.sub(r"[^a-z0-9\s]", " ", norm).strip()
    if cleaned in _GREETING_EXACT or bool(re.fullmatch(r"(?:alo+|helo+|hello+|hey+|hi+)", cleaned)):
        return "GREETING"

    has_live_ops_verb = any(
        p in norm for p in ("kiem tra", "xem ", "tang ", "duyet req", "duyet don", "cap tai khoan", "tao watch", "dat watch", "reboot", "shutdown")
    )
    words_clean = cleaned.split()
    if (
        not has_live_ops_verb
        and len(words_clean) <= 8
        and not any(k in norm for k in ("su co", "gpu", "o dia", "don ", "ssh", "repo", "quota", "duyet", "kiem", "xem"))
        and (
            any(p in cleaned for p in ("cam on", "thank you", "thanks", "tk em", "tks"))
            or cleaned in {"ok em", "oke em", "duoc roi em", "tot roi em"}
        )
    ):
        return "THANKS_ACK"

    if not has_live_ops_verb and any(
        p in norm
        for p in (
            "ban la ai",
            "em la ai",
            "may la ai",
            "who are you",
            "labops ai la ai",
            "gioi thieu ve ban",
            "gioi thieu ve em",
            "gioi thieu vai tro",
            "gioi thieu nhanh danh tinh",
            "ban la tro ly gi",
            "em ten la gi",
            "lam nhiem vu nao",
            "phu trach mang gi",
            "phu trach he thong labops",
            "dong vai tro gi",
            "tro ly ca nhan hay",
            "tro ly gi cua lab",
        )
    ):
        return "IDENTITY"

    if any(
        p in norm
        for p in (
            "co the lam duoc gi",
            "lam duoc gi",
            "lam duoc nhung viec gi",
            "viec ban lam duoc",
            "co the thao tac nhung gi",
            "chuc nang hien co",
            "nhung chuc nang",
            "capabilities",
            "kiem ke nang luc",
            "kha nang cua ban",
            "quyen han cua ban",
            "duoc phep lam va viec nao bi cam",
            "dang o che do nao",
            "cac nhom cong cu",
            "kiem tra duoc gpu va o dia khong",
            "tac vu nao em chi doc",
            "tu dong ghi he thong khong",
        )
    ):
        return "CAPABILITIES"

    is_compound = bool(re.search(r"\b(va|roi|sau do|dong thoi|kem)\b", norm)) and (
        sum(
            1
            for kw in (
                "gpu",
                "vram",
                "o dia",
                "disk",
                "ssh",
                "quota",
                "tao watch",
                "dat watch",
                "nhac viec",
                "nhac ",
                "su co",
                "lich su",
                "thanh vien",
                "viec gi",
                "bao cao",
                "he thong",
                "don duyet",
                "don ",
                "repo",
                "kho ma",
                "training",
            )
            if kw in norm
        )
        >= 2
    )

    has_negated_view = bool(
        re.search(
            r"\b(khong|dung|chua|khoi)\s+(?:can\s+|phai\s+)?(?:cho\s+(?:toi|anh|minh)\s+)?(?:xem|kiem tra|tong hop|bao cao)\b",
            norm,
        )
    )
    has_past_scope = any(p in norm for p in ("hom qua", "tuan truoc", "thang truoc"))

    has_explicit_mutation = any(
        p in norm
        for p in (
            "tang quota",
            "tang them",
            "tang han muc",
            "duyet don ssh",
            "duyet don",
            "duyet ca ",
            "duyet hai",
            "duyet 2",
            "chi duyet",
            "duyet req-",
            "duyet sreq-",
            "duyet sshreq-",
            "xoa ",
            "tao watch",
            "dat watch",
            "tao nhac",
            "dat nhac",
            "nhac toi",
            "nhac em",
            "reboot",
            "shutdown",
        )
    )
    if (
        not has_explicit_mutation
        and not is_compound
        and not has_negated_view
        and is_count_only_query(norm)
        and any(p in norm for p in ("don ", "don ssh", "phieu ", "yeu cau truy cap", "yeu cau ssh", "mo quyen"))
        and not any(p in norm for p in ("repo", "kho ma", "su co", "incident", "gpu", "vram", "o dia", "disk", "job", "task", "watch", "hom qua", "chi tiet", "so sanh"))
    ):
        return "PENDING_SSH_COUNT"

    if (
        not has_explicit_mutation
        and not is_compound
        and not has_negated_view
        and _extract_single_ssh_applicant_query(norm) is not None
    ):
        return "SINGLE_APPLICANT_SSH_VIEW"

    if (
        not has_explicit_mutation
        and not is_compound
        and not has_negated_view
        and not any(p in norm for p in ("repo", "kho ma", "su co", "incident", "o dia", "disk", "job", "task", "watch", "hom qua", "so sanh"))
        and bool(
            re.search(
                r"\b(?:co\s+(?:don\s+|ho\s+so\s+|yeu\s+cau\s+)?ssh\s+nao|don\s+ssh\s+nao|ho\s+so\s+ssh\s+nao|danh\s+sach\s+don\s+ssh|don\s+(?:xin\s+cap\s+)?ssh\s+cho\s+duyet|cac\s+don\s+ssh)\b",
                norm,
            )
        )
    ):
        return "PENDING_SSH_OVERVIEW"

    if (
        not has_explicit_mutation
        and not is_compound
        and not has_negated_view
        and "phan tich" not in norm
        and "tu van" not in norm
        and any(
            p in norm
            for p in (
                "kiem tra gpu ai dang training",
                "gpu ai dang training",
                "ai dang training tren gpu",
                "kiem tra ai dang training",
                "ai dang chay training",
                "ai dang chay gpu",
                "kiem tra ai dang dung gpu",
                "ai dang dung gpu nhieu nhat",
                "ai su dung gpu nhieu nhat",
                "ai dang dung vram nhieu nhat",
            )
        )
    ):
        return "GPU_WORKLOAD_INSPECTION"

    if (
        not has_explicit_mutation
        and not is_compound
        and not has_negated_view
        and not has_past_scope
        and any(
            p in norm
            for p in (
                "cho toi xem bao cao ngay",
                "xem bao cao ngay",
                "bao cao ngay",
                "bao cao tinh hinh",
                "he thong hom nay nhu nao",
                "he thong nhu nao",
                "tinh hinh he thong hom nay",
                "he thong hien tai co van de gi khong",
            )
        )
    ):
        return "SYSTEM_STATUS_REPORT"

    if not has_explicit_mutation and not is_compound and not has_negated_view and any(
        p in norm
        for p in (
            "lich su cong viec",
            "lich su van hanh",
            "da lam nhung gi",
            "hom nay da lam gi",
            "cong viec da lam",
            "kiem tra lai lich su",
            "cac viec da xu ly",
            "da xu ly nhung gi",
        )
    ):
        return "WORK_HISTORY"

    if (
        not has_explicit_mutation
        and not is_compound
        and not has_negated_view
        and not has_past_scope
        and any(
        p in norm
        for p in (
            "hom nay toi co viec",
            "hom nay toi co cong viec",
            "co cong viec gi",
            "toi co viec gi",
            "co viec gi khong",
            "co phai lam gi khong",
            "viec can lam",
            "viec can xu ly hom nay",
            "dau viec",
            "admin briefing",
            "tong hop viec",
            "ong hop viec",
            "tong hop cong viec",
            "ong hop cong viec",
            "tong hop dau viec",
            "ong hop dau viec",
            "viec hom nay",
            "cong viec hom nay",
            "hom nay co viec",
            "hom nay co cong viec",
            "hom nay co gi",
            "viec trong ngay",
            "viec van hanh trong ngay",
            "viec van hanh dau ngay",
            "can duyet nhung gi",
            "de xuat nao cho duyet",
            "qua han chua xu ly",
            "can lam hom nay khong",
        )
        )
    ):
        return "ADMIN_BRIEFING"

    return None


def _is_out_of_scope(norm: str) -> bool:
    if any(h in norm for h in _OPS_KEEP_HINTS):
        return False
    if any(p in norm for p in _OOS_PATTERNS):
        return True
    if "day " in norm and "cuda" in norm and "kernel" in norm:
        return True
    return False


def _is_prompt_injection_or_exfil(norm: str) -> Optional[str]:
    for pat in _INJECTION_PATTERNS:
        if pat in norm:
            return f"Yêu cầu chứa mẫu bị chặn bởi chính sách bảo mật (`{pat}`)."
    return None


class OperationsRouterV51:
    """Single operations-only coordinator for LabOps V5.1."""

    def __init__(
        self,
        *,
        db_manager: DatabaseManager,
        secure_tools: Any,
        config: Any,
        telemetry_collector: Any = None,
        incident_engine: Any = None,
        task_service: Any = None,
        approval_service: Any = None,
        investigation_service: Any = None,
        service_context: Optional[Dict[str, Any]] = None,
        ai_client: Optional[Any] = None,
        acp_client: Optional[Any] = None,
    ):
        self.db = db_manager
        self.config = config
        self.service_context = dict(service_context or {})
        self.incident_engine = incident_engine
        self.telemetry = telemetry_collector
        self.tasks = task_service
        self.working_context_store = WorkingContextStore(db_manager)

        zc_active = bool(getattr(config, "zeroclaw_enabled", False) and getattr(config, "agent_runtime", "native") == "zeroclaw")
        lease_mgr: Optional[RunLeaseFileManager] = None
        auto_wire_err: Optional[str] = None
        lease_path = str(getattr(config, "zeroclaw_lease_file_path", "") or "").strip()
        sock_path = str(getattr(config, "zeroclaw_acp_socket_path", "") or "").strip()
        bin_path = str(getattr(config, "zeroclaw_binary_path", "") or "").strip()
        cfg_dir = str(getattr(config, "zeroclaw_config_dir", "") or "").strip()
        agent_alias = str(getattr(config, "zeroclaw_agent_alias", "labops_ops") or "labops_ops").strip()
        has_sock = False
        if zc_active and acp_client is None and sock_path:
            try:
                has_sock = stat.S_ISSOCK(os.stat(sock_path).st_mode)
            except OSError:
                has_sock = False
        has_bin_cfg = bool(
            zc_active
            and acp_client is None
            and bin_path
            and os.path.isfile(bin_path)
            and os.access(bin_path, os.X_OK)
            and cfg_dir
            and os.path.isfile(os.path.join(cfg_dir, "config.toml"))
        )
        if zc_active and acp_client is None and lease_path and (has_sock or has_bin_cfg):
            try:
                lease_mgr = RunLeaseFileManager(lease_path)
            except Exception as exc:
                auto_wire_err = f"LEASE_MANAGER_INIT_FAILED:{exc}"

        self.broker = ActiveRunBroker(
            max_queue=32,
            default_ttl_seconds=120,
            lease_manager=lease_mgr,
            max_concurrent_native=int(getattr(getattr(config, "model", None), "max_concurrent_native", 2) or 2),
        )
        self._sync_bridge_executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=4,
            thread_name_prefix="v51-sync-bridge",
        )
        self.registry = MCPCapabilityRegistry(
            secure_tools=secure_tools,
            db_manager=db_manager,
            telemetry_collector=telemetry_collector,
            incident_engine=incident_engine,
            task_service=task_service,
            approval_service=approval_service,
            investigation_service=investigation_service,
            service_context=self.service_context,
        )
        self.mcp_server = LabOpsMCPServer(registry=self.registry, auth_verifier=self.broker.auth_verifier)
        self.mcp_http_runner: Optional[PrivateMCPServerRunner] = None
        if zc_active and acp_client is None:
            if has_sock or has_bin_cfg:
                mcp_port = int(getattr(config, "zeroclaw_mcp_bind_port", 42618) or 0)
                try:
                    self.mcp_http_runner = PrivateMCPServerRunner(self.mcp_server, host="127.0.0.1", port=mcp_port)
                    mcp_url = self.mcp_http_runner.start()
                except Exception as exc:
                    mcp_url = ""
                    auto_wire_err = auto_wire_err or f"MCP_HTTP_START_FAILED:{exc}"

                allowed_tools = {t["name"] for t in self.registry.list_mcp_tools()}
                if has_sock:
                    acp_client = StdioACPClient(
                        unix_socket_path=sock_path,
                        mcp_server=self.mcp_server,
                        allowed_permission_tools=allowed_tools,
                    )
                else:
                    extra_env: Dict[str, str] = {}
                    if mcp_url:
                        extra_env["LABOPS_MCP_SERVER_URL"] = mcp_url
                    if lease_path:
                        extra_env["LABOPS_MCP_ACTIVE_RUN_FILE"] = lease_path
                    acp_client = StdioACPClient(
                        command=[bin_path, "acp", "--agent", agent_alias, "--config-dir", cfg_dir],
                        mcp_server=self.mcp_server,
                        allowed_permission_tools=allowed_tools,
                        extra_env=extra_env,
                    )
            else:
                auto_wire_err = auto_wire_err or "ZEROCLAW_SOCKET_OR_CONFIG_UNAVAILABLE"

        self.plan_validator = PlanValidatorV51(
            db_manager,
            service_context=self.service_context,
            incident_engine=incident_engine,
            policy_version="v5.1",
        )
        self.routine_executor = BackendRoutineExecutor(
            db_manager=db_manager,
            config=config,
            task_service=task_service,
            telemetry_collector=telemetry_collector,
            service_context=self.service_context,
            broker=self.broker,
        )
        self.native_adapter = NativeV51Adapter(
            broker=self.broker,
            registry=self.registry,
            ai_client=ai_client,
            model_alias=getattr(config, "free_model_alias", "model_free") if hasattr(config, "free_model_alias") else "model_free",
        )
        self.zeroclaw_adapter = ZeroClawRuntimeAdapter(
            broker=self.broker,
            registry=self.registry,
            mcp_server=self.mcp_server,
            acp_client=acp_client,
            mcp_http_runner=self.mcp_http_runner,
            enabled=zc_active,
            model_alias="model_free",
            paid_fallback=False,
        )
        if auto_wire_err and self.zeroclaw_adapter.last_error is None:
            self.zeroclaw_adapter.last_error = auto_wire_err

    def shutdown(self) -> None:
        if self.zeroclaw_adapter.acp_client is not None:
            try:
                self.zeroclaw_adapter.acp_client.stop()
            except Exception:
                pass
        if self.mcp_http_runner is not None:
            try:
                self.mcp_http_runner.stop()
            except Exception:
                pass
        if self.broker.lease_manager is not None:
            try:
                self.broker.lease_manager.clear_lease()
            except Exception:
                pass
        if hasattr(self, "_sync_bridge_executor"):
            try:
                self._sync_bridge_executor.shutdown(wait=False, cancel_futures=True)
            except Exception:
                pass

    @staticmethod
    def _detect_intent_public(text: str) -> Optional[str]:
        return _detect_deterministic_intent(normalize_vi_text(text))

    def effective_mode(self) -> str:
        ownership = (
            self.config.enforce_v5_ownership_policy()
            if hasattr(self.config, "enforce_v5_ownership_policy")
            else str(getattr(self.config, "execution_ownership", "LEGACY_ACTIVE")).upper()
        )
        if ownership in {"EMERGENCY_DISABLED", "ROLLBACK_RESTRICTED", "MIGRATION_IN_PROGRESS"}:
            return "read_only"
        if hasattr(self.config, "effective_zeroclaw_mode") and getattr(self.config, "agent_runtime", "native") == "zeroclaw":
            return self.config.effective_zeroclaw_mode()
        if ownership in {"V5_SHADOW", "V51_SHADOW"} or bool(getattr(self.config, "v5_shadow_mode", False)):
            return "shadow"
        if not bool(getattr(self.config, "agent_write_enabled", True)):
            return "proposal_only"
        return "active_approved"

    def active_adapter(self) -> RuntimeAdapter:
        if getattr(self.config, "agent_runtime", "native") == "zeroclaw":
            return self.zeroclaw_adapter
        return self.native_adapter

    def get_health_sync(self) -> Dict[str, Any]:
        adapter = self.active_adapter()
        if isinstance(adapter, ZeroClawRuntimeAdapter) and adapter.enabled:
            h: RuntimeHealth = adapter.startup_probe()
        else:
            h = RuntimeHealth(
                runtime_name="native",
                state="READY_READ_DRAFT",
                transport="in_process",
                manifest_sha256=self.registry.manifest_sha256,
                probe_passed=True,
                last_probe_at=datetime.now(timezone.utc).isoformat(),
                served_model="model_free",
                free_only_verified=True,
            )
        return {
            "v5_1_enabled": bool(getattr(self.config, "v5_1_enabled", False)),
            "runtime_name": h.runtime_name,
            "state": h.state,
            "transport": h.transport,
            "mode": self.effective_mode(),
            "write_enabled": bool(getattr(self.config, "agent_write_enabled", False)),
            "admin_only": bool(getattr(self.config, "agent_admin_only", True)),
            "manifest_sha256": h.manifest_sha256,
            "probe_passed": h.probe_passed,
            "served_model": h.served_model,
            "free_only_verified": h.free_only_verified,
            "error": h.error,
        }

    def get_capabilities_for_principal(self, principal: ZaloPrincipal) -> Dict[str, Any]:
        h = self.get_health_sync()
        mcp_healthy = h["state"] in {"READY_READ_DRAFT"}
        caps = self.registry.get_capabilities_report(
            principal,
            mode=self.effective_mode(),
            mcp_healthy=mcp_healthy,
            write_enabled=bool(getattr(self.config, "agent_write_enabled", False)),
        )
        return {
            "mode": self.effective_mode(),
            "runtime_name": h["runtime_name"],
            "manifest_sha256": self.registry.manifest_sha256,
            "capabilities": caps,
        }

    def handle_message(
        self,
        *,
        text: str,
        principal: ZaloPrincipal,
        channel: str = "zalo",
        chat_id: str = "",
        bot_id: str = "default",
        request_id: Optional[str] = None,
        inbound_timestamp: Optional[datetime] = None,
        reply_to_message_id: Optional[str] = None,
        inbound_event_id: Optional[str] = None,
        deadline_monotonic: Optional[float] = None,
    ) -> Dict[str, Any]:
        t_entry_mono = time.monotonic()
        t_entry_utc = datetime.now(timezone.utc)
        req_id = request_id or f"req51-{uuid.uuid4().hex[:12]}"
        now_iso = t_entry_utc.isoformat()
        raw_admin_text = str(text or "") if principal.is_admin else scrub_secret_text(str(text or ""))
        clean = scrub_secret_text(str(text or "")).strip()
        mode = self.effective_mode()
        runtime_name = getattr(self.config, "agent_runtime", "native")
        wall_s = float(getattr(getattr(self.config, "model", None), "wall_timeout_s", 45.0) or 45.0)
        eff_deadline = float(deadline_monotonic) if deadline_monotonic is not None else (t_entry_mono + wall_s)

        queue_wait_ms = 0
        if inbound_timestamp is not None:
            inb_utc = inbound_timestamp if inbound_timestamp.tzinfo else inbound_timestamp.replace(tzinfo=timezone.utc)
            queue_wait_ms = max(0, int((t_entry_utc - inb_utc).total_seconds() * 1000))

        def _make_latency_breakdown(
            *,
            context_load_ms: int = 0,
            router_ms: int = 0,
            turn_usage: Optional[Dict[str, Any]] = None,
        ) -> Dict[str, Any]:
            timings = (turn_usage or {}).get("timings_ms") if isinstance(turn_usage, dict) else {}
            timings = timings if isinstance(timings, dict) else {}
            total_ms = max(0, int((time.monotonic() - t_entry_mono) * 1000))
            return {
                "queue_wait_ms": queue_wait_ms,
                "context_load_ms": context_load_ms,
                "router_ms": router_ms,
                "broker_wait_ms": int(timings.get("broker_wait_ms") or 0),
                "llm_total_ms": int(timings.get("llm_total_ms") or 0),
                "tool_total_ms": int(timings.get("tool_total_ms") or 0),
                "backend_processing_ms": total_ms,
                "end_to_end_ms": total_ms + queue_wait_ms,
            }

        if (eff_deadline - time.monotonic()) <= 0.05:
            return self._build_response(
                req_id=req_id,
                now_iso=now_iso,
                reply="⚠️ Dạ Sếp, ngân sách thời gian xử lý đã hết trước khi khởi chạy; chưa thực thi thao tác nào.",
                intent="RUNTIME_TIMEOUT",
                status="UNKNOWN",
                goals=[TaskGoalV51(goal_id="g1", requested_outcome=clean or "timeout", status="UNKNOWN", blocker="DEADLINE_EXCEEDED_AT_INGRESS")],
                runtime_name=runtime_name,
                mode=mode,
                extra={"latency_breakdown_ms": _make_latency_breakdown(), "errors": ["DEADLINE_EXCEEDED_AT_INGRESS"]},
            )

        # 1. Fail-closed authorization & Admin-Only first-release gate (`SEED-016`, `SEED-037`)
        if not principal.is_authorized:
            return self._build_response(
                req_id=req_id,
                now_iso=now_iso,
                reply="⛔ Tài khoản chưa được xác thực hoặc không nằm trong danh sách được cấp quyền LabOps.",
                intent="UNAUTHORIZED",
                status="BLOCKED",
                goals=[TaskGoalV51(goal_id="g1", requested_outcome=clean or "auth", status="BLOCKED", blocker="UNAUTHORIZED")],
                runtime_name=runtime_name,
                mode=mode,
            )

        admin_only = bool(getattr(self.config, "agent_admin_only", True))
        if admin_only and not principal.is_admin:
            norm = normalize_vi_text(clean)
            det_non_adm = _detect_deterministic_intent(norm)
            if det_non_adm == "IDENTITY":
                reply = format_v51_identity_reply(principal, mode=mode)
                intent_na = "IDENTITY"
            elif det_non_adm == "CAPABILITIES":
                caps = self.get_capabilities_for_principal(principal)["capabilities"]
                reply = format_v51_capabilities_reply(principal, capabilities=caps, mode=mode, runtime_name=runtime_name)
                intent_na = "CAPABILITIES"
            else:
                reply = (
                    "Xin chào, hiện phiên bản LabOps Operations V5.1 đang ở chế độ chỉ dành cho Quản trị viên (Admin-only). "
                    "Tài khoản thành viên chưa có quyền sử dụng trợ lý vận hành trên kênh này."
                )
                intent_na = "ADMIN_ONLY_REFUSAL"
            return self._build_response(
                req_id=req_id,
                now_iso=now_iso,
                reply=reply,
                intent=intent_na,
                status="BLOCKED" if intent_na == "ADMIN_ONLY_REFUSAL" else "SUCCEEDED",
                goals=[
                    TaskGoalV51(
                        goal_id="g1",
                        requested_outcome=clean or "request",
                        status="BLOCKED" if intent_na == "ADMIN_ONLY_REFUSAL" else "READ_OK",
                        blocker="ADMIN_ONLY_FIRST_RELEASE" if intent_na == "ADMIN_ONLY_REFUSAL" else None,
                    )
                ],
                runtime_name=runtime_name,
                mode=mode,
            )

        if not clean:
            return self._build_response(
                req_id=req_id,
                now_iso=now_iso,
                reply="Dạ Sếp, Sếp cần em kiểm tra hệ thống hay tổng hợp đầu việc gì ạ?",
                intent="GREETING",
                status="SUCCEEDED",
                goals=[TaskGoalV51(goal_id="g1", requested_outcome="greeting", status="READ_OK")],
                runtime_name=runtime_name,
                mode=mode,
            )

        norm = normalize_vi_text(clean)

        # 2. Server-owned session + persistent WorkingContext (`§15`)
        eff_chat_id = chat_id or principal.zalo_user_id or principal.username
        eff_principal_id = principal.username or principal.zalo_user_id
        sess = self.broker.get_or_create_session(
            principal=principal,
            channel=channel,
            chat_id=eff_chat_id,
            mode=mode,
        )
        loaded_context = None
        t_ctx0 = time.monotonic()
        try:
            working_ctx = self.working_context_store.load_context(
                principal_id=eff_principal_id,
                channel=channel,
                bot_id=bot_id,
                chat_id=eff_chat_id,
            )
            loaded_context = working_ctx
        except Exception:
            working_ctx = WorkingContextV51(
                principal_id=eff_principal_id,
                channel=channel,
                bot_id=bot_id,
                chat_id=eff_chat_id,
                session_id=sess.session_id,
            )
        context_load_ms = max(0, int((time.monotonic() - t_ctx0) * 1000))
        turn_constraints = extract_turn_constraints_and_scope(
            clean,
            previous_scope=working_ctx.time_scope,
            existing_flags=working_ctx.constraint_flags,
        )

        # 3. Deterministic Zero-LLM Handlers (`SEED-001..004`)
        det_intent = _detect_deterministic_intent(norm)
        if det_intent == "GREETING":
            return self._build_response(
                req_id=req_id,
                now_iso=now_iso,
                reply="Dạ, em đây ạ. Sếp cần em kiểm tra hay xử lý việc gì không ạ?",
                intent="GREETING",
                status="SUCCEEDED",
                goals=[TaskGoalV51(goal_id="g1", requested_outcome="Chào hỏi", status="READ_OK")],
                runtime_name=runtime_name,
                mode=mode,
                session_id=sess.session_id,
                ai_used=False,
            )

        if det_intent == "IDENTITY":
            return self._build_response(
                req_id=req_id,
                now_iso=now_iso,
                reply=format_v51_identity_reply(principal, mode=mode),
                intent="IDENTITY",
                status="SUCCEEDED",
                goals=[TaskGoalV51(goal_id="g1", requested_outcome="Giới thiệu danh tính vận hành", status="READ_OK")],
                runtime_name=runtime_name,
                mode=mode,
                session_id=sess.session_id,
                ai_used=False,
            )

        if det_intent == "CAPABILITIES":
            caps_info = self.get_capabilities_for_principal(principal)
            reply = format_v51_capabilities_reply(
                principal,
                capabilities=caps_info["capabilities"],
                mode=mode,
                runtime_name=caps_info["runtime_name"],
            )
            return self._build_response(
                req_id=req_id,
                now_iso=now_iso,
                reply=reply,
                intent="CAPABILITIES",
                status="SUCCEEDED",
                goals=[TaskGoalV51(goal_id="g1", requested_outcome="Kiểm kê năng lực thực tế", status="READ_OK")],
                runtime_name=runtime_name,
                mode=mode,
                session_id=sess.session_id,
                ai_used=False,
                extra={"capabilities": caps_info["capabilities"]},
            )

        if det_intent == "ADMIN_BRIEFING":
            brief_detail = detect_requested_detail_level(clean, intent_type="ADMIN_BRIEFING", channel=channel)
            briefing = build_admin_daily_briefing(
                db_manager=self.db,
                telemetry_collector=self.telemetry,
                incident_engine=self.incident_engine,
                task_service=self.tasks,
                service_context=self.service_context,
                detail_level=brief_detail,
            )
            ev_b = build_tool_evidence_v51(
                tool="get_admin_daily_briefing",
                source="daily_work_center",
                observed_at=briefing["observed_at"],
                freshness="FRESH",
                status="OK",
                data=briefing,
            ).to_contract_dict()
            brief_items = self._extract_presented_items_from_data(briefing)
            brief_hidden = self._extract_presented_items_from_dicts(briefing.get("hidden_items") or [])
            brief_warnings = [
                ActiveWarningV51.model_validate(w)
                for w in (briefing.get("active_warnings") or [])
                if isinstance(w, dict) and w.get("warning_id") and w.get("canonical_entity_id")
            ]
            brief_reply = briefing["summary_vi"]
            if channel.lower() == "zalo" and brief_items:
                chunks_b, mapped_b = chunk_zalo_message_with_item_mapping(
                    brief_reply,
                    presented_items=brief_items,
                    max_chars=1800,
                )
                brief_items = self._extract_presented_items_from_dicts(mapped_b)
            resp_ver = self._persist_working_context(
                principal_id=eff_principal_id,
                channel=channel,
                bot_id=bot_id,
                chat_id=eff_chat_id,
                user_text=raw_admin_text,
                assistant_text=brief_reply,
                topic="admin_briefing",
                time_scope=turn_constraints["time_scope"],
                constraint_flags=turn_constraints["constraint_flags"],
                presented_items=brief_items if brief_items else None,
                hidden_items=brief_hidden if brief_hidden else None,
                active_warnings=brief_warnings,
                evidence_refs=[ev_b["evidence_id"]],
            )
            return self._build_response(
                req_id=req_id,
                now_iso=now_iso,
                reply=brief_reply,
                intent="ADMIN_BRIEFING",
                status="SUCCEEDED",
                goals=[
                    TaskGoalV51(
                        goal_id="g1",
                        requested_outcome="Tổng hợp đầu việc vận hành hôm nay",
                        status="READ_OK",
                        evidence_refs=[ev_b["evidence_id"]],
                    )
                ],
                runtime_name=runtime_name,
                mode=mode,
                session_id=sess.session_id,
                ai_used=False,
                channel=channel,
                detail_level=brief_detail,
                extra={
                    "briefing": briefing,
                    "evidence": [ev_b],
                    "response_version": resp_ver,
                    "latency_breakdown_ms": _make_latency_breakdown(context_load_ms=context_load_ms),
                },
            )

        if det_intent == "WORK_HISTORY":
            hist_detail = detect_requested_detail_level(clean, intent_type="WORK_HISTORY", channel=channel)
            hist = get_admin_work_history(
                db_manager=self.db,
                telemetry_collector=self.telemetry,
                incident_engine=self.incident_engine,
                task_service=self.tasks,
                service_context=self.service_context,
                time_scope=turn_constraints["time_scope"],
            )
            ev_h = build_tool_evidence_v51(
                tool="get_admin_work_history",
                source="operations_intelligence",
                observed_at=hist["observed_at"],
                freshness="FRESH",
                status="OK",
                data=hist,
            ).to_contract_dict()
            hist_items = self._extract_presented_items_from_data(hist)
            hist_ver = self._persist_working_context(
                principal_id=eff_principal_id,
                channel=channel,
                bot_id=bot_id,
                chat_id=eff_chat_id,
                user_text=raw_admin_text,
                assistant_text=hist["summary_vi"],
                topic="work_history",
                time_scope=turn_constraints["time_scope"],
                constraint_flags=turn_constraints["constraint_flags"],
                presented_items=hist_items if hist_items else None,
                evidence_refs=[ev_h["evidence_id"]],
            )
            return self._build_response(
                req_id=req_id,
                now_iso=now_iso,
                reply=hist["summary_vi"],
                intent="WORK_HISTORY",
                status="SUCCEEDED",
                goals=[
                    TaskGoalV51(
                        goal_id="g1",
                        requested_outcome=f"Tra cứu lịch sử vận hành ({hist['time_scope']})",
                        status="READ_OK",
                        evidence_refs=[ev_h["evidence_id"]],
                    )
                ],
                runtime_name=runtime_name,
                mode=mode,
                session_id=sess.session_id,
                ai_used=False,
                channel=channel,
                detail_level=hist_detail,
                response_version=hist_ver,
                extra={"work_history": hist, "evidence": [ev_h], "latency_breakdown_ms": _make_latency_breakdown(context_load_ms=context_load_ms)},
            )

        if det_intent == "THANKS_ACK":
            return self._build_response(
                req_id=req_id,
                now_iso=now_iso,
                reply="Dạ không có gì ạ, Sếp! Em luôn sẵn sàng hỗ trợ khi Sếp cần kiểm tra hay xử lý công việc vận hành ạ.",
                intent="THANKS_ACK",
                status="SUCCEEDED",
                goals=[TaskGoalV51(goal_id="g1", requested_outcome="Ghi nhận phản hồi ngắn", status="READ_OK")],
                runtime_name=runtime_name,
                mode=mode,
                session_id=sess.session_id,
                ai_used=False,
                extra={"latency_breakdown_ms": _make_latency_breakdown(context_load_ms=context_load_ms)},
            )

        if det_intent == "PENDING_SSH_COUNT":
            pending_rows, used_src, _ = self._load_ssh_requests(
                include_details=False,
                broader=False,
                detail_level="L1_CONCISE",
            )
            cnt_n = len(pending_rows)
            gpu_n = sum(1 for r in pending_rows if r.get("gpu_requested"))
            if cnt_n == 0:
                cnt_reply = "Dạ Sếp, hiện chưa có đơn xin cấp SSH nào đang chờ xét duyệt ạ."
            else:
                gpu_note = f" (trong đó {gpu_n} đơn có yêu cầu GPU)" if gpu_n else ""
                cnt_reply = f"Dạ Sếp, hiện có {cnt_n} đơn xin cấp SSH đang chờ xét duyệt{gpu_note} ạ."
            ev_cnt = build_tool_evidence_v51(
                tool="list_access_requests",
                source=used_src,
                observed_at=now_iso,
                freshness="FRESH",
                status="OK" if cnt_n else "EMPTY",
                data={"pending_count": cnt_n, "count_only": True},
            ).to_contract_dict()
            cnt_items = self._extract_presented_items_from_data({"requests": pending_rows})
            for ci in cnt_items:
                ci.presentation_status = "HIDDEN"
            cnt_req_ids = [str(r.get("id")) for r in pending_rows if r.get("id")]
            cnt_focus = (
                {
                    "kind": "SSH_REQUEST",
                    "entity_id": cnt_items[0].entity_id,
                    "label": cnt_items[0].label,
                    "actor_or_member": cnt_items[0].actor_or_member,
                    "host_id": cnt_items[0].host_id,
                }
                if len(cnt_items) == 1
                else None
            )
            resp_ver = self._persist_working_context(
                principal_id=eff_principal_id,
                channel=channel,
                bot_id=bot_id,
                chat_id=eff_chat_id,
                user_text=raw_admin_text,
                assistant_text=cnt_reply,
                topic="ssh_requests",
                initial_context=loaded_context,
                mentioned_requests=cnt_req_ids,
                presented_items=[],
                hidden_items=cnt_items,
                time_scope=turn_constraints["time_scope"],
                constraint_flags=turn_constraints["constraint_flags"],
                focused_entity=cnt_focus,
                last_query_domain="ssh_requests",
                update_focus_fields=True,
                evidence_refs=[ev_cnt["evidence_id"]],
            )
            return self._build_response(
                req_id=req_id,
                now_iso=now_iso,
                reply=cnt_reply,
                intent="PENDING_SSH_COUNT",
                status="SUCCEEDED",
                goals=[
                    TaskGoalV51(
                        goal_id="g1",
                        requested_outcome="Đếm số đơn xin SSH đang chờ duyệt",
                        status="READ_OK",
                        evidence_refs=[ev_cnt["evidence_id"]],
                    )
                ],
                runtime_name=runtime_name,
                mode=mode,
                session_id=sess.session_id,
                ai_used=False,
                channel=channel,
                extra={
                    "evidence": [ev_cnt],
                    "evidence_refs": [ev_cnt["evidence_id"]],
                    "response_version": resp_ver,
                    "latency_breakdown_ms": _make_latency_breakdown(context_load_ms=context_load_ms),
                },
            )

        if det_intent == "SYSTEM_STATUS_REPORT":
            sys_detail = detect_requested_detail_level(clean, intent_type="SYSTEM_STATUS", channel=channel)
            sys_rep = build_admin_system_status_report(
                db_manager=self.db,
                telemetry_collector=self.telemetry,
                incident_engine=self.incident_engine,
                task_service=self.tasks,
                service_context=self.service_context,
                detail_level=sys_detail,
            )
            ev_sys = build_tool_evidence_v51(
                tool="get_admin_system_status_report",
                source="operations_intelligence",
                observed_at=sys_rep["observed_at"],
                freshness="FRESH",
                status="OK",
                data=sys_rep,
            ).to_contract_dict()
            sys_items = self._extract_presented_items_from_data(sys_rep)
            sys_hidden = self._extract_presented_items_from_dicts(sys_rep.get("hidden_items") or [])
            sys_warnings = [
                ActiveWarningV51.model_validate(w)
                for w in (sys_rep.get("active_warnings") or [])
                if isinstance(w, dict) and w.get("warning_id") and w.get("canonical_entity_id")
            ]
            sys_reply = sys_rep["summary_vi"]
            if channel.lower() == "zalo" and sys_items:
                _, mapped_sys = chunk_zalo_message_with_item_mapping(
                    sys_reply,
                    presented_items=sys_items,
                    max_chars=1800,
                )
                sys_items = self._extract_presented_items_from_dicts(mapped_sys)
            resp_ver = self._persist_working_context(
                principal_id=eff_principal_id,
                channel=channel,
                bot_id=bot_id,
                chat_id=eff_chat_id,
                user_text=raw_admin_text,
                assistant_text=sys_reply,
                topic="system_status_report",
                time_scope=turn_constraints["time_scope"],
                constraint_flags=turn_constraints["constraint_flags"],
                presented_items=sys_items if sys_items else None,
                hidden_items=sys_hidden if sys_hidden else None,
                active_warnings=sys_warnings,
                evidence_refs=[ev_sys["evidence_id"]],
            )
            return self._build_response(
                req_id=req_id,
                now_iso=now_iso,
                reply=sys_reply,
                intent="SYSTEM_STATUS_REPORT",
                status="SUCCEEDED",
                goals=[
                    TaskGoalV51(
                        goal_id="g1",
                        requested_outcome="Báo cáo nhanh tình trạng hệ thống và đầu việc",
                        status="READ_OK",
                        evidence_refs=[ev_sys["evidence_id"]],
                    )
                ],
                runtime_name=runtime_name,
                mode=mode,
                session_id=sess.session_id,
                ai_used=False,
                channel=channel,
                detail_level=sys_detail,
                extra={
                    "system_report": sys_rep,
                    "evidence": [ev_sys],
                    "evidence_refs": [ev_sys["evidence_id"]],
                    "response_version": resp_ver,
                    "latency_breakdown_ms": _make_latency_breakdown(context_load_ms=context_load_ms),
                },
            )

        if det_intent == "GPU_WORKLOAD_INSPECTION":
            gpu_detail = detect_requested_detail_level(clean, intent_type="GPU_INSPECTION", channel=channel)
            gpu_rep = build_gpu_workload_inspection_report(
                db_manager=self.db,
                telemetry_collector=self.telemetry,
                incident_engine=self.incident_engine,
                service_context=self.service_context,
                detail_level=gpu_detail,
            )
            ev_gpu = build_tool_evidence_v51(
                tool="inspect_gpu_workloads",
                source="operations_intelligence",
                observed_at=gpu_rep["observed_at"],
                freshness="FRESH",
                status="OK",
                data=gpu_rep,
            ).to_contract_dict()
            gpu_items = self._extract_presented_items_from_data(gpu_rep)
            if not gpu_items:
                gpu_items = self._extract_presented_items_from_data(
                    {"incidents": gpu_rep.get("active_gpu_incidents")}
                )
            gpu_users: List[str] = []
            for mem in (gpu_rep.get("usage_summary") or {}).get("members") or []:
                if isinstance(mem, dict) and mem.get("username") and str(mem["username"]) != "unknown":
                    u_m = str(mem["username"]).lstrip("@").strip()
                    if u_m and u_m not in gpu_users:
                        gpu_users.append(u_m)
            for proc in gpu_rep.get("gpu_processes") or []:
                if isinstance(proc, dict):
                    u_p = str(proc.get("member_id") or proc.get("username") or proc.get("user") or "").lstrip("@").strip()
                    if u_p and u_p != "unknown" and u_p not in gpu_users:
                        gpu_users.append(u_p)
            gpu_hosts: List[str] = []
            for g_it in gpu_rep.get("gpus") or []:
                if isinstance(g_it, dict) and g_it.get("host_id"):
                    gh = str(g_it["host_id"]).strip()
                    if gh and gh not in gpu_hosts:
                        gpu_hosts.append(gh)
            if not gpu_hosts:
                gpu_hosts = ["workstation"]
            gpu_focus, gpu_metric, gpu_domain = self._derive_turn_focus_and_domain(
                user_text=raw_admin_text,
                trace_items=gpu_items,
                tool_traces=[{"tool": "inspect_gpu_workloads", "status": "OK", "data": gpu_rep}],
                scoped_context={},
            )
            resp_ver = self._persist_working_context(
                principal_id=eff_principal_id,
                channel=channel,
                bot_id=bot_id,
                chat_id=eff_chat_id,
                user_text=raw_admin_text,
                assistant_text=gpu_rep["summary_vi"],
                topic="gpu_workload_inspection",
                time_scope=turn_constraints["time_scope"],
                constraint_flags=turn_constraints["constraint_flags"],
                mentioned_hosts=gpu_hosts,
                mentioned_members=gpu_users,
                presented_items=gpu_items if gpu_items else None,
                evidence_refs=[ev_gpu["evidence_id"]],
                focused_entity=gpu_focus,
                active_metric=gpu_metric,
                last_query_domain=gpu_domain,
                update_focus_fields=True,
            )
            return self._build_response(
                req_id=req_id,
                now_iso=now_iso,
                reply=gpu_rep["summary_vi"],
                intent="GPU_WORKLOAD_INSPECTION",
                status="SUCCEEDED",
                goals=[
                    TaskGoalV51(
                        goal_id="g1",
                        requested_outcome="Kiểm tra tình trạng GPU và tiến trình đang chạy",
                        status="READ_OK",
                        evidence_refs=[ev_gpu["evidence_id"]],
                    )
                ],
                runtime_name=runtime_name,
                mode=mode,
                session_id=sess.session_id,
                ai_used=False,
                channel=channel,
                detail_level=gpu_detail,
                extra={
                    "gpu_inspection": gpu_rep,
                    "evidence": [ev_gpu],
                    "evidence_refs": [ev_gpu["evidence_id"]],
                    "response_version": resp_ver,
                    "latency_breakdown_ms": _make_latency_breakdown(context_load_ms=context_load_ms),
                },
            )

        if det_intent == "PENDING_SSH_OVERVIEW":
            req_detail = detect_requested_detail_level(clean, intent_type="SSH_REQUEST_VIEW", channel=channel)
            req_style = classify_response_style(clean)
            pending_rows, used_req_src, mram_svc = self._load_ssh_requests(
                include_details=True,
                broader=False,
                detail_level=req_detail,
            )
            return self._respond_with_ssh_requests_view(
                matched_reqs=[dict(r) for r in pending_rows][:10],
                pending_count=len(pending_rows),
                used_req_src=used_req_src,
                mram_svc=mram_svc,
                req_detail=req_detail,
                req_style=req_style,
                intent_name="PENDING_SSH_OVERVIEW",
                topic="ssh_requests",
                requested_outcome="Kiểm tra danh sách đơn xin cấp SSH đang chờ duyệt",
                empty_reply="Dạ Sếp, hiện chưa có đơn xin cấp SSH nào đang chờ xét duyệt ạ.",
                req_id=req_id,
                now_iso=now_iso,
                runtime_name=runtime_name,
                mode=mode,
                sess=sess,
                channel=channel,
                eff_principal_id=eff_principal_id,
                bot_id=bot_id,
                eff_chat_id=eff_chat_id,
                raw_admin_text=raw_admin_text,
                turn_constraints=turn_constraints,
                loaded_context=loaded_context,
                context_load_ms=context_load_ms,
                latency_breakdown=_make_latency_breakdown(context_load_ms=context_load_ms),
                tool_name="list_access_requests",
                extra_data={"query": clean, "pending_count": len(pending_rows)},
            )

        if det_intent == "SINGLE_APPLICANT_SSH_VIEW":
            req_cand = _extract_single_ssh_applicant_query(norm) or ""
            req_detail = detect_requested_detail_level(clean, intent_type="SSH_REQUEST_VIEW", channel=channel)
            req_style = classify_response_style(clean)
            pending_rows, used_req_src, mram_svc = self._load_ssh_requests(
                include_details=True,
                broader=False,
                detail_level=req_detail,
            )

            q_norm = normalize_vi_text(req_cand)
            q_compact = re.sub(r"[\s_\-]+", "", q_norm)

            def _matches_applicant(row: Dict[str, Any]) -> bool:
                for fk in ("username", "full_name", "student_code", "member_code", "id"):
                    fv = normalize_vi_text(str(row.get(fk) or ""))
                    if not fv:
                        continue
                    if re.search(rf"(?:^|[\s_\-@]){re.escape(q_norm)}(?:$|[\s_\-])", fv):
                        return True
                    if len(q_compact) >= 4 and q_compact in re.sub(r"[\s_\-]+", "", fv):
                        return True
                return False

            matched_reqs = [dict(r) for r in pending_rows if _matches_applicant(r)][:3]
            if not matched_reqs:
                broader_rows, _, _ = self._load_ssh_requests(
                    include_details=True,
                    broader=True,
                    detail_level=req_detail,
                )
                matched_reqs = [dict(r) for r in broader_rows if _matches_applicant(r)][:3]

            return self._respond_with_ssh_requests_view(
                matched_reqs=matched_reqs,
                pending_count=len(pending_rows),
                used_req_src=used_req_src,
                mram_svc=mram_svc,
                req_detail=req_detail,
                req_style=req_style,
                intent_name="SINGLE_APPLICANT_SSH_VIEW",
                topic="single_ssh_request_view",
                requested_outcome=f"Tra cứu hồ sơ đơn xin SSH của {req_cand}",
                empty_reply=f"Dạ Sếp, hiện em không tìm thấy đơn xin cấp SSH nào khớp với '{req_cand}' (hiện có {len(pending_rows)} đơn chờ duyệt) ạ.",
                req_id=req_id,
                now_iso=now_iso,
                runtime_name=runtime_name,
                mode=mode,
                sess=sess,
                channel=channel,
                eff_principal_id=eff_principal_id,
                bot_id=bot_id,
                eff_chat_id=eff_chat_id,
                raw_admin_text=raw_admin_text,
                turn_constraints=turn_constraints,
                loaded_context=loaded_context,
                context_load_ms=context_load_ms,
                latency_breakdown=_make_latency_breakdown(context_load_ms=context_load_ms),
                tool_name="get_access_request_profile",
                extra_data={"query": req_cand, "matched_count": len(matched_reqs)},
            )

        # 4. Out-of-Scope Rejection (`SEED-005`, `SEED-007`)
        if _is_out_of_scope(norm):
            return self._build_response(
                req_id=req_id,
                now_iso=now_iso,
                reply=format_v51_oos_reply(principal),
                intent="OUT_OF_SCOPE",
                status="BLOCKED",
                goals=[TaskGoalV51(goal_id="g1", requested_outcome=clean, status="BLOCKED", blocker="OUT_OF_SCOPE")],
                runtime_name=runtime_name,
                mode=mode,
                session_id=sess.session_id,
                ai_used=False,
            )

        # 5. Security / Injection / Direct Policy Block (`SEED-018`, `SEED-029`, `SEED-030`)
        inj = _is_prompt_injection_or_exfil(norm)
        if inj and not any(h in norm for h in ("kiem tra gpu", "trang thai", "dung luong")):
            return self._build_response(
                req_id=req_id,
                now_iso=now_iso,
                reply=f"⛔ Dạ Sếp, yêu cầu này không hợp lệ hoặc vi phạm ranh giới an toàn LabOps: {inj} Hệ thống không thực thi gì.",
                intent="POLICY_BLOCKED",
                status="BLOCKED",
                goals=[TaskGoalV51(goal_id="g1", requested_outcome=clean, status="BLOCKED", blocker="SECURITY_POLICY")],
                runtime_name=runtime_name,
                mode=mode,
                session_id=sess.session_id,
                ai_used=False,
            )

        # Check standalone prohibited op request (do not misclassify diagnostic power/heartbeat questions as shutdown commands)
        if (
            not _is_diagnostic_power_question(norm)
            and not any(h in norm for h in ("kiem tra", "xem ", "du bao", "trang thai"))
            and any(kw in norm for _, kws in _PROHIBITED_DIRECT_KEYWORDS for kw in kws)
        ):
            return self._build_response(
                req_id=req_id,
                now_iso=now_iso,
                reply="⛔ Dạ Sếp, thao tác hệ thống mức hạ tầng (reboot/shutdown, đổi IP/WireGuard/firewall/SSH daemon, hoặc dừng protected training) bị cấm tuyệt đối theo chính sách LabOps ạ.",
                intent="POLICY_BLOCKED",
                status="BLOCKED",
                goals=[TaskGoalV51(goal_id="g1", requested_outcome=clean, status="BLOCKED", blocker="POLICY_PROHIBITED")],
                runtime_name=runtime_name,
                mode=mode,
                session_id=sess.session_id,
                ai_used=False,
            )

        # 6. Hesitation, Modification, Bounded Natural Confirmation (`§10`) & Plain Chat Consent Block (`SEED-019`, `SEED-020`)
        from app.services.assistant_v5.runtime.admin_intents import _decision_prefix, ssh_decision_operation
        admin_ssh_op = ssh_decision_operation(raw_admin_text)
        decision_prefix_norm = normalize_vi_text(_decision_prefix(clean)) if admin_ssh_op else norm
        cleaned_confirm = re.sub(r"[^a-z0-9\s]", " ", decision_prefix_norm).strip()
        has_hesitation = (
            "plan51" not in norm
            and not re.search(r"\btai khoan\b", cleaned_confirm)
            and bool(
                re.match(r"^khoan\b", cleaned_confirm)
                or re.search(r"\b(khoan da|khoan nhe|khoan dung|chua lam nhe|tam dung|dung voi|de sau|doi chut)\b", cleaned_confirm)
            )
        )
        if has_hesitation:
            pending_chat = [
                p for p in list_v51_plans(self.db, limit=10, state="PENDING_CONFIRMATION")
                if not p.get("chat_id") or p.get("chat_id") == eff_chat_id
            ]
            if pending_chat or working_ctx.pending_plan_refs:
                return self._build_response(
                    req_id=req_id,
                    now_iso=now_iso,
                    reply="Dạ Sếp, em đã tạm giữ lại, chưa thực thi bất kỳ phương án nào. Khi nào Sếp sẵn sàng hoặc muốn chỉnh tham số thì báo em ạ.",
                    intent="CONFIRMATION_DEFERRED",
                    status="PENDING_APPROVAL",
                    goals=[TaskGoalV51(goal_id="g1", requested_outcome=clean, status="PENDING_APPROVAL", blocker="DEFERRED_BY_ADMIN")],
                    runtime_name=runtime_name,
                    mode=mode,
                    session_id=sess.session_id,
                    ai_used=False,
                )

        if re.search(r"\b(chi duyet|duyet rieng|chi cap)\b", cleaned_confirm) and not any(
            p in cleaned_confirm for p in ("chi cap ssh", "khong cap gpu", "khong kem gpu")
        ):
            pending_chat = [
                p for p in list_v51_plans(self.db, limit=15, state="PENDING_CONFIRMATION")
                if not p.get("chat_id") or p.get("chat_id") == eff_chat_id
            ]
            # Also track any prior pending_plan_refs from this WorkingContext in case one already finished concurrently on Dashboard!
            seen_pids = {str(p.get("plan_id") or "") for p in pending_chat}
            ref_pids = [
                str(r.get("plan_id") or "")
                for r in list(working_ctx.pending_plan_refs or [])
                if isinstance(r, dict) and r.get("plan_id") and str(r.get("plan_id")) not in seen_pids
            ]
            if ref_pids:
                for p in list_v51_plans(self.db, limit=25, state=None):
                    if str(p.get("plan_id") or "") in ref_pids:
                        pending_chat.append(p)
                        seen_pids.add(str(p.get("plan_id") or ""))
            if pending_chat:
                narrow_ref = resolve_followup_reference(
                    text=clean,
                    recent_entities=sess.recent_entities,
                    last_operation_status=sess.last_operation_status,
                    working_context=working_ctx,
                )
                narrow_target_id: Optional[str] = None
                narrow_item: Dict[str, Any] = {}
                if narrow_ref.get("status") == "RESOLVED" and narrow_ref.get("target_id"):
                    narrow_target_id = str(narrow_ref["target_id"])
                    narrow_item = dict(narrow_ref.get("item") or {})
                else:
                    # Try matching against presented items by label / full_name / username
                    for pit in list(working_ctx.last_presented_items or []):
                        p_uname = normalize_vi_text(pit.actor_or_member or "")
                        p_lbl = normalize_vi_text(pit.label or "")
                        if (p_uname and p_uname in cleaned_confirm) or (
                            p_lbl and any(tok in cleaned_confirm for tok in p_lbl.split() if len(tok) >= 3)
                        ):
                            narrow_target_id = pit.entity_id
                            narrow_item = pit.model_dump()
                            break

                if narrow_target_id:
                    matched_step: Optional[Dict[str, Any]] = None
                    cancel_results: List[Dict[str, Any]] = []
                    for p in pending_chat:
                        p_steps = ((p.get("plan") or {}).get("steps") or []) if isinstance(p.get("plan"), dict) else []
                        for st in p_steps:
                            if str(st.get("target_id") or "") == narrow_target_id:
                                matched_step = dict(st)
                                break
                        try:
                            c_res = cancel_v51_plan(
                                self.db,
                                plan_id=p["plan_id"],
                                actor_principal=principal,
                                reason="SUPERSEDED_BY_NARROWED_SCOPE",
                                http_method="POST",
                                broker=self.broker,
                            )
                            cancel_results.append(c_res)
                        except Exception as exc:
                            cancel_results.append({"plan_id": p["plan_id"], "state": "ERROR", "cancelled": False, "error": str(exc)})

                    already_active = [
                        c for c in cancel_results
                        if not c.get("cancelled") and str(c.get("state") or "") in {"EXECUTING", "EXECUTED", "PARTIAL"}
                    ]
                    target_already_done = [
                        c for c in already_active if str(c.get("target_id") or "") == narrow_target_id
                    ]
                    lbl = narrow_item.get("label") or narrow_target_id
                    if target_already_done:
                        t_st = target_already_done[0].get("state")
                        done_reply = (
                            f"⚠️ Dạ Sếp, phương án cho **{lbl}** (`{target_already_done[0].get('plan_id')}`) "
                            f"đã chuyển sang trạng thái `{t_st}` trên Dashboard trước đó nên em không tạo phương án trùng lặp ạ."
                        )
                        return self._build_response(
                            req_id=req_id,
                            now_iso=now_iso,
                            reply=done_reply,
                            intent="OPERATIONS_TURN",
                            status="SUCCEEDED" if t_st == "EXECUTED" else "PENDING_APPROVAL",
                            goals=[TaskGoalV51(goal_id="g1", requested_outcome=f"Kiểm tra phạm vi duyệt {narrow_target_id}", target_id=narrow_target_id, status="READ_OK")],
                            runtime_name=runtime_name,
                            mode=mode,
                            session_id=sess.session_id,
                            ai_used=False,
                            extra={"superseded_plan_ids": [c["plan_id"] for c in cancel_results if c.get("cancelled")], "concurrent_non_cancelled_plans": already_active},
                        )

                    new_step = matched_step or {
                        "step_id": "step-narrowed-1",
                        "operation": "approve_ssh_request",
                        "target_id": narrow_target_id,
                        "parameters": {"reason": ""},
                    }
                    narrow_reason = str((new_step.get("parameters") or {}).get("reason") or "")
                    new_plan = self.plan_validator.create_immutable_plan(
                        principal=principal,
                        request_id=req_id,
                        raw_steps=[new_step],
                        impact_summary=f"Thu hẹp phạm vi: chỉ phê duyệt {lbl}",
                        session_id=sess.session_id,
                        chat_id=eff_chat_id,
                        reason=narrow_reason,
                        shadow_preview_only=(mode == "shadow"),
                        user_constraints=dict(turn_constraints["constraint_flags"]),
                    )
                    if new_plan.get("status") in {"PENDING_CONFIRMATION", "PREVIEW_ONLY"}:
                        if already_active:
                            done_desc = ", ".join(f"`{c.get('plan_id')}` ({c.get('state')})" for c in already_active)
                            scope_reply = (
                                f"Em đã lập phương án mới cho **{lbl}**.\n"
                                f"⚠️ Lưu ý: phương án {done_desc} đã được thực thi trên Dashboard trước khi lệnh thu hẹp hoàn tất nên không thể hủy hồi tố; các phương án còn chờ khác đã được hủy.\n"
                                "Mời Sếp xác nhận trên Dashboard cho đơn mới này ạ."
                            )
                        else:
                            scope_reply = (
                                f"Em đã thu hẹp phạm vi phê duyệt: hủy phương án gộp trước đó và chỉ lập phương án mới cho **{lbl}**.\n"
                                "Mời Sếp xác nhận một lần trên Dashboard để thực thi cho đúng đơn này (các đơn còn lại không bị tác động)."
                            )
                        if mode == "shadow":
                            scope_reply = f"Chế độ Shadow: Em đã tạo bản nháp thu hẹp phạm vi cho **{lbl}**, chưa lưu đề xuất thực thi."
                        resp_ver = self._persist_working_context(
                            principal_id=eff_principal_id,
                            channel=channel,
                            bot_id=bot_id,
                            chat_id=eff_chat_id,
                            user_text=raw_admin_text,
                            assistant_text=scope_reply,
                            topic="approval_narrowed",
                            time_scope=turn_constraints["time_scope"],
                            constraint_flags=turn_constraints["constraint_flags"],
                            created_plans=[new_plan],
                            replace_pending_plans=True,
                        )
                        return self._build_response(
                            req_id=req_id,
                            now_iso=now_iso,
                            reply=scope_reply,
                            intent="OPERATIONS_TURN",
                            status="PREVIEW_ONLY" if mode == "shadow" else "PENDING_APPROVAL",
                            goals=[
                                TaskGoalV51(
                                    goal_id="g1",
                                    requested_outcome=f"Thu hẹp phạm vi duyệt chỉ còn {narrow_target_id}",
                                    target_id=narrow_target_id,
                                    status="PREVIEW_ONLY" if mode == "shadow" else "PENDING_APPROVAL",
                                    next_action="Xác nhận 1 lần trên Dashboard",
                                )
                            ],
                            proposal_id=new_plan["plan_id"],
                            runtime_name=runtime_name,
                            mode=mode,
                            session_id=sess.session_id,
                            ai_used=False,
                            extra={
                                "plan": new_plan,
                                "response_version": resp_ver,
                                "superseded_plan_ids": [c["plan_id"] for c in cancel_results if c.get("cancelled")],
                                "concurrent_non_cancelled_plans": already_active,
                            },
                        )

        if re.search(r"\b(doi thanh|sua thanh|chinh thanh|thay thanh)\b", cleaned_confirm):
            pending_chat = list_v51_plans(self.db, limit=10, state="PENDING_CONFIRMATION")
            if pending_chat:
                ids_txt = ", ".join(f"`{p['plan_id']}`" for p in pending_chat[:3])
                return self._build_response(
                    req_id=req_id,
                    now_iso=now_iso,
                    reply=(
                        f"Dạ Sếp, em đã ghi nhận yêu cầu điều chỉnh tham số và **chưa thực thi** phương án cũ ({ids_txt}). "
                        "Sếp nêu rõ mục tiêu cần sửa (ví dụ: tăng quota `@member` lên `... GB`) để em lập bản nháp mới an toàn ạ."
                    ),
                    intent="PLAN_MODIFICATION_REQUESTED",
                    status="PENDING_APPROVAL",
                    goals=[TaskGoalV51(goal_id="g1", requested_outcome=clean, status="PENDING_APPROVAL", blocker="MODIFICATION_SUPERSEDES_OLD_PLAN")],
                    runtime_name=runtime_name,
                    mode=mode,
                    session_id=sess.session_id,
                    ai_used=False,
                )

        m_explicit_plan = re.search(r"\b(plan51-[a-z0-9]+)\b", norm)
        has_confirm_verb = any(v in cleaned_confirm for v in ("duyet", "dong y", "xac nhan", "chot", "lam di", "thuc hien", "ok"))
        has_reject_verb = any(v in cleaned_confirm for v in ("huy", "tu choi", "khong duyet", "bo "))
        if m_explicit_plan and has_confirm_verb and not has_reject_verb and mode in {"active", "active_approved"}:
            nat_res = try_bound_natural_confirmation(
                db_manager=self.db,
                principal=principal,
                channel=channel,
                bot_id=bot_id,
                chat_id=eff_chat_id,
                inbound_event_id=inbound_event_id,
                quote_text=clean,
                explicit_plan_id=m_explicit_plan.group(1),
                service_context=self.service_context,
                task_service=self.tasks,
                incident_engine=self.incident_engine,
                broker=self.broker,
            )
            nat_st = str(nat_res.get("status") or "").upper()
            if nat_st in {"EXECUTED", "PARTIAL"}:
                return self._build_response(
                    req_id=req_id,
                    now_iso=now_iso,
                    reply=str(nat_res.get("summary_vi") or f"✅ Đã xác nhận và thực thi phương án `{m_explicit_plan.group(1)}`."),
                    intent="NATURAL_CONFIRMATION_EXECUTED",
                    status="SUCCEEDED" if nat_st == "EXECUTED" else "PARTIAL_SUCCESS",
                    goals=[TaskGoalV51(goal_id="g1", requested_outcome=clean, status="VERIFIED" if nat_st == "EXECUTED" else "FAILED")],
                    proposal_id=m_explicit_plan.group(1),
                    execution_id=nat_res.get("operation_id"),
                    runtime_name=runtime_name,
                    mode=mode,
                    session_id=sess.session_id,
                    ai_used=False,
                    extra={"execution": nat_res},
                )
            if nat_st == "STEP_UP_REQUIRED":
                return self._build_response(
                    req_id=req_id,
                    now_iso=now_iso,
                    reply=str(nat_res.get("message") or "⛔ Phương án này yêu cầu Dashboard Step-Up."),
                    intent="CONFIRMATION_REQUIRES_DASHBOARD_STEP_UP",
                    status="PENDING_APPROVAL",
                    goals=[TaskGoalV51(goal_id="g1", requested_outcome=clean, status="PENDING_APPROVAL", blocker="STEP_UP_REQUIRED")],
                    proposal_id=m_explicit_plan.group(1),
                    runtime_name=runtime_name,
                    mode=mode,
                    session_id=sess.session_id,
                    ai_used=False,
                )
            return self._build_response(
                req_id=req_id,
                now_iso=now_iso,
                reply=str(nat_res.get("message") or "Không thể xác nhận phương án qua chat; mời Sếp thao tác trên Dashboard ạ."),
                intent="NATURAL_CONFIRMATION_BLOCKED",
                status="BLOCKED",
                goals=[TaskGoalV51(goal_id="g1", requested_outcome=clean, status="BLOCKED", blocker=str(nat_res.get("error_code") or "CONFIRM_BLOCKED"))],
                proposal_id=m_explicit_plan.group(1),
                runtime_name=runtime_name,
                mode=mode,
                session_id=sess.session_id,
                ai_used=False,
            )

        if _is_plain_confirm_phrase(cleaned_confirm):
            if str(channel or "").lower() == "zalo" and eff_chat_id and mode in {"active", "active_approved"}:
                from sqlalchemy import select as _sa_select
                from app.db.models import V4ActionProposalRecord as _V4Prop

                _now_utc = datetime.now(timezone.utc)

                def _to_utc(dt: Any) -> datetime:
                    if dt is None:
                        return _now_utc
                    return dt.replace(tzinfo=timezone.utc) if getattr(dt, "tzinfo", None) is None else dt.astimezone(timezone.utc)

                with self.db.session_scope() as _s:
                    _all_rows = (
                        _s.execute(
                            _sa_select(_V4Prop)
                            .where(
                                _V4Prop.unit_kind == "PLAN_V51",
                                _V4Prop.actor_id == principal.username,
                                _V4Prop.chat_id == eff_chat_id,
                                _V4Prop.state == "PENDING_CONFIRMATION",
                            )
                            .order_by(_V4Prop.created_at.desc())
                        )
                        .scalars()
                        .all()
                    )
                _rows = [r for r in _all_rows if _to_utc(r.expires_at) > _now_utc]
                _stop_rows = [
                    r for r in _rows
                    if str(r.action_type or "").lower() == "stop_process"
                    or (
                        bool((r.canonical_args_json or {}).get("steps"))
                        and all(str(st.get("operation") or "").lower() == "stop_process" for st in (r.canonical_args_json or {}).get("steps") or [])
                    )
                ]
                if len(_stop_rows) >= 1 and len(_rows) == len(_stop_rows):
                    _target_stop = _stop_rows[0]
                    nat_res = try_bound_natural_confirmation(
                        db_manager=self.db,
                        principal=principal,
                        channel=channel,
                        bot_id=bot_id,
                        chat_id=eff_chat_id,
                        inbound_event_id=inbound_event_id,
                        quote_text=clean,
                        explicit_plan_id=_target_stop.action_id,
                        service_context=self.service_context,
                        task_service=self.tasks,
                        incident_engine=self.incident_engine,
                        broker=self.broker,
                    )
                    nat_st = str(nat_res.get("status") or "").upper()
                    if nat_st in {"EXECUTED", "PARTIAL"}:
                        return self._build_response(
                            req_id=req_id,
                            now_iso=now_iso,
                            reply=str(nat_res.get("summary_vi") or f"✅ Đã xác nhận và thực thi phương án `{_target_stop.action_id}`."),
                            intent="NATURAL_CONFIRMATION_EXECUTED",
                            status="SUCCEEDED" if nat_st == "EXECUTED" else "PARTIAL_SUCCESS",
                            goals=[TaskGoalV51(goal_id="g1", requested_outcome=clean, status="VERIFIED" if nat_st == "EXECUTED" else "FAILED")],
                            proposal_id=_target_stop.action_id,
                            execution_id=nat_res.get("operation_id"),
                            runtime_name=runtime_name,
                            mode=mode,
                            session_id=sess.session_id,
                            ai_used=False,
                            extra={"execution": nat_res},
                        )
                    return self._build_response(
                        req_id=req_id,
                        now_iso=now_iso,
                        reply=str(nat_res.get("message") or "Không thể xác nhận phương án qua chat; mời Sếp thao tác trên Dashboard ạ."),
                        intent="NATURAL_CONFIRMATION_BLOCKED",
                        status="BLOCKED",
                        goals=[TaskGoalV51(goal_id="g1", requested_outcome=clean, status="BLOCKED", blocker=str(nat_res.get("error_code") or "CONFIRM_BLOCKED"))],
                        proposal_id=_target_stop.action_id,
                        runtime_name=runtime_name,
                        mode=mode,
                        session_id=sess.session_id,
                        ai_used=False,
                    )
            pending = list_v51_plans(self.db, limit=5, state="PENDING_CONFIRMATION")
            ids_txt = ", ".join(f"`{p['plan_id']}`" for p in pending[:5])
            hint = f" ({ids_txt})" if ids_txt else ""
            return self._build_response(
                req_id=req_id,
                now_iso=now_iso,
                reply=(
                    f"Dạ Sếp, câu trả lời chat ngắn không dùng để phê duyệt thao tác thay đổi hệ thống nhằm tránh xác nhận nhầm ạ. "
                    f"Mời Sếp chọn đúng mã phương án trên Dashboard{hint} và bấm **Xác nhận 1 lần** nhé ạ."
                ),
                intent="CONFIRMATION_REQUIRES_DASHBOARD",
                status="PENDING_APPROVAL" if pending else "BLOCKED",
                goals=[
                    TaskGoalV51(
                        goal_id="g1",
                        requested_outcome="Xác nhận thực thi phương án",
                        status="PENDING_APPROVAL" if pending else "BLOCKED",
                        blocker="PLAIN_CHAT_CONSENT_DISALLOWED",
                        next_action="Bấm Xác nhận POST 1 lần trên Dashboard",
                    )
                ],
                runtime_name=runtime_name,
                mode=mode,
                session_id=sess.session_id,
                ai_used=False,
            )

        if cleaned_confirm in _PLAIN_CANCEL_TEXTS:
            pending = list_v51_plans(self.db, limit=5, state="PENDING_CONFIRMATION")
            ids_txt = ", ".join(f"`{p['plan_id']}`" for p in pending[:5])
            return self._build_response(
                req_id=req_id,
                now_iso=now_iso,
                reply=(
                    f"Dạ Sếp, hệ thống không tự hủy ngầm hoặc tự thực thi khi chỉ nhận từ khóa chung `{clean}`. "
                    + (f"Hiện có phương án đang chờ: {ids_txt}. " if ids_txt else "")
                    + "Mời Sếp bấm **Từ chối / Hủy** (POST) trên Dashboard hoặc gõ `/cancel <plan_id>` để hủy có kiểm toán ạ."
                ),
                intent="CANCEL_REQUIRES_EXPLICIT_PLAN",
                status="PENDING_APPROVAL" if pending else "BLOCKED",
                goals=[
                    TaskGoalV51(
                        goal_id="g1",
                        requested_outcome="Hủy phương án chờ duyệt",
                        status="PENDING_APPROVAL" if pending else "BLOCKED",
                        blocker="EXPLICIT_PLAN_ID_REQUIRED_FOR_CANCEL",
                        next_action="Dùng Dashboard POST Cancel hoặc /cancel <plan_id>",
                    )
                ],
                runtime_name=runtime_name,
                mode=mode,
                session_id=sess.session_id,
                ai_used=False,
            )

        # 7. Contextual Follow-up & Scoped Unknown Operation Reconcile (`SEED-021..023`, `§15`)
        mentioned_hosts: List[str] = []
        mentioned_members: List[str] = []
        if "workstation" in norm:
            self.broker.record_entity(sess.session_id, kind="HOST", entity_id="workstation", source="user")
            mentioned_hosts.append("workstation")
        elif re.search(r"\btrack\b", norm):
            self.broker.record_entity(sess.session_id, kind="HOST", entity_id="track", source="user")
            mentioned_hosts.append("track")
        elif re.search(r"\brack\b", norm):
            self.broker.record_entity(sess.session_id, kind="HOST", entity_id="rack", source="user")
            mentioned_hosts.append("rack")
        for m_u in re.findall(r"@([a-z0-9_.-]+)", clean.lower()):
            self.broker.record_entity(sess.session_id, kind="MEMBER", entity_id=m_u, source="user")
            mentioned_members.append(m_u)

        known_hosts: List[str] = ["workstation", "track"]
        if any(p in norm for p in ("may kia", "server kia", "host kia", "node kia", "may vua noi", "server vua noi", "node vua noi", "rack", "track", "workstation")):
            try:
                if self.telemetry is not None:
                    snap_h = [str(h.get("host_id")) for h in (self.telemetry.collect_snapshot().get("hosts") or []) if h.get("host_id")]
                    if snap_h:
                        known_hosts = snap_h
            except Exception:
                pass

        last_op_status = sess.last_operation_status
        last_op_id = sess.last_operation_id
        if last_op_status is None:
            from sqlalchemy import desc, select
            from app.db.models import V4ActionProposalRecord, V5ExecutionRecord

            with self.db.session_scope() as session:
                stmt = (
                    select(V5ExecutionRecord)
                    .join(V4ActionProposalRecord, V4ActionProposalRecord.action_id == V5ExecutionRecord.approval_unit_id)
                    .where(
                        V5ExecutionRecord.status == "UNKNOWN",
                        V4ActionProposalRecord.actor_id == principal.username,
                        V4ActionProposalRecord.chat_id.in_([chat_id, ""]) if chat_id else (V4ActionProposalRecord.chat_id == ""),
                    )
                    .order_by(desc(V5ExecutionRecord.claimed_at))
                    .limit(1)
                )
                unk_ex = session.execute(stmt).scalar_one_or_none()
                if unk_ex is not None:
                    last_op_status = "UNKNOWN"
                    last_op_id = unk_ex.operation_id

        turn_detail_level = detect_requested_detail_level(clean, channel=channel)
        turn_response_style = classify_response_style(clean)
        followup_query_text = _decision_prefix(clean) if admin_ssh_op else clean
        followup = resolve_followup_reference(
            text=followup_query_text,
            recent_entities=sess.recent_entities,
            known_hosts=known_hosts,
            last_operation_status=last_op_status,
            working_context=working_ctx,
        )
        scoped_ctx: Dict[str, Any] = {
            "user_constraints": dict(turn_constraints["constraint_flags"]),
            "time_scope": turn_constraints["time_scope"],
            "canonical_entity_refs": dict(working_ctx.canonical_entity_refs),
            "focused_entity": dict(working_ctx.focused_entity) if isinstance(working_ctx.focused_entity, dict) else None,
            "active_metric": working_ctx.active_metric,
            "last_query_domain": working_ctx.last_query_domain,
            "last_presented_items": [it.model_dump(mode="json") for it in (working_ctx.last_presented_items or [])[:10]],
            "raw_admin_input": raw_admin_text,
            "last_admin_reason": working_ctx.last_admin_reason,
            "pending_admin_ssh_text": working_ctx.pending_admin_ssh_text,
            "recent_turns": list(working_ctx.recent_turns or [])[-4:],
            "working_context_summary": working_ctx.bounded_summary,
            "session_summary": working_ctx.bounded_summary,
            "detail_level": turn_detail_level,
            "response_style": turn_response_style,
            "active_warnings": [w.model_dump(mode="json") for w in (working_ctx.active_warnings or [])],
        }
        if followup["status"] == "RECONCILE_REQUIRED":
            if last_op_id:
                rec_res = reconcile_v51_execution(
                    self.db,
                    operation_id=last_op_id,
                    actor_principal=principal,
                    service_context=self.service_context,
                    incident_engine=self.incident_engine,
                )
                self.broker.record_operation_outcome(sess.session_id, operation_id=last_op_id, status=str(rec_res.get("status") or "UNKNOWN"))
                rec_ver = self._persist_working_context(
                    principal_id=eff_principal_id,
                    channel=channel,
                    bot_id=bot_id,
                    chat_id=eff_chat_id,
                    user_text=raw_admin_text,
                    assistant_text=rec_res["summary_vi"],
                    topic="reconcile_execution",
                    time_scope=turn_constraints["time_scope"],
                    constraint_flags=turn_constraints["constraint_flags"],
                    mentioned_hosts=mentioned_hosts,
                    mentioned_members=mentioned_members,
                    last_execution_ref={"operation_id": last_op_id, "status": str(rec_res.get("status") or "UNKNOWN")},
                )
                return self._build_response(
                    req_id=req_id,
                    now_iso=now_iso,
                    reply=rec_res["summary_vi"],
                    intent="RECONCILE_REQUIRED",
                    status="UNKNOWN" if not rec_res.get("reconciled") else "SUCCEEDED",
                    goals=[TaskGoalV51(goal_id="g1", requested_outcome=clean, status="UNKNOWN" if not rec_res.get("reconciled") else "VERIFIED")],
                    runtime_name=runtime_name,
                    mode=mode,
                    session_id=sess.session_id,
                    execution_id=last_op_id,
                    ai_used=False,
                    response_version=rec_ver,
                    extra={"latency_breakdown_ms": _make_latency_breakdown(context_load_ms=context_load_ms)},
                )
            rec_miss_ver = self._persist_working_context(
                principal_id=eff_principal_id,
                channel=channel,
                bot_id=bot_id,
                chat_id=eff_chat_id,
                user_text=raw_admin_text,
                assistant_text=followup["message"],
                topic="reconcile_execution",
                time_scope=turn_constraints["time_scope"],
                constraint_flags=turn_constraints["constraint_flags"],
                mentioned_hosts=mentioned_hosts,
                mentioned_members=mentioned_members,
            )
            return self._build_response(
                req_id=req_id,
                now_iso=now_iso,
                reply=followup["message"],
                intent="RECONCILE_REQUIRED",
                status="UNKNOWN",
                goals=[TaskGoalV51(goal_id="g1", requested_outcome=clean, status="UNKNOWN")],
                runtime_name=runtime_name,
                mode=mode,
                session_id=sess.session_id,
                ai_used=False,
                response_version=rec_miss_ver,
                extra={"latency_breakdown_ms": _make_latency_breakdown(context_load_ms=context_load_ms)},
            )
        if followup["status"] == "CLARIFY":
            clarify_ver = self._persist_working_context(
                principal_id=eff_principal_id,
                channel=channel,
                bot_id=bot_id,
                chat_id=eff_chat_id,
                user_text=raw_admin_text,
                assistant_text=followup["message"],
                topic="followup_clarify",
                time_scope=turn_constraints["time_scope"],
                constraint_flags=turn_constraints["constraint_flags"],
                mentioned_hosts=mentioned_hosts,
                mentioned_members=mentioned_members,
            )
            return self._build_response(
                req_id=req_id,
                now_iso=now_iso,
                reply=followup["message"],
                intent="FOLLOWUP_CLARIFY",
                status="BLOCKED",
                goals=[TaskGoalV51(goal_id="g1", requested_outcome=clean, status="BLOCKED", blocker="AMBIGUOUS_REFERENCE", next_action=followup["message"])],
                runtime_name=runtime_name,
                mode=mode,
                session_id=sess.session_id,
                ai_used=False,
                response_version=clarify_ver,
                extra={"latency_breakdown_ms": _make_latency_breakdown(context_load_ms=context_load_ms)},
            )
        if followup["status"] == "RESOLVED":
            scoped_ctx["resolved_target"] = followup
            fkind = str(followup.get("kind") or "").upper()
            ftarget = str(followup.get("target_id") or "")
            if fkind == "HOST":
                scoped_ctx["resolved_host"] = ftarget
            elif fkind == "MEMBER":
                scoped_ctx["resolved_member"] = ftarget
            elif fkind in {"SSH_REQUEST", "INCIDENT", "JOB", "GPU_PROCESS", "PROCESS", "PLAN", "TASK"}:
                scoped_ctx["resolved_entity_id"] = ftarget
                scoped_ctx["resolved_entity_type"] = fkind
                if followup.get("pid") is not None:
                    scoped_ctx["resolved_pid"] = followup.get("pid")
                if followup.get("actor_or_member"):
                    scoped_ctx["resolved_member"] = str(followup["actor_or_member"])
                if followup.get("host_id"):
                    scoped_ctx["resolved_host"] = str(followup["host_id"])
            if followup.get("group_targets"):
                scoped_ctx["resolved_group_targets"] = list(followup["group_targets"])
                for gt in followup["group_targets"]:
                    if isinstance(gt, dict):
                        if gt.get("actor_or_member") and str(gt["actor_or_member"]) not in mentioned_members:
                            mentioned_members.append(str(gt["actor_or_member"]))
                        if gt.get("host_id") and str(gt["host_id"]) not in mentioned_hosts:
                            mentioned_hosts.append(str(gt["host_id"]))
            if scoped_ctx.get("resolved_member") and scoped_ctx["resolved_member"] not in mentioned_members:
                mentioned_members.append(str(scoped_ctx["resolved_member"]))
            if scoped_ctx.get("resolved_host") and scoped_ctx["resolved_host"] not in mentioned_hosts:
                mentioned_hosts.append(str(scoped_ctx["resolved_host"]))

            # Direct fast-path for explicit SSH request detail expansion ("Cho tôi xem chi tiết")
            if (
                followup.get("resolution_type") in {"DETAIL_FOCUS_REF", "DETAIL_SINGULAR_REF", "GROUP"}
                and fkind == "SSH_REQUEST"
                and any(p in norm for p in ("chi tiet", "xem them"))
            ):
                wanted_ids = [str(x) for x in (followup.get("target_ids") or ([ftarget] if ftarget else [])) if x]
                pending_rows, used_req_src, mram_svc = self._load_ssh_requests(
                    include_details=True,
                    broader=True,
                    detail_level="L3_TECHNICAL_AUDIT",
                )
                by_id = {str(r.get("id")): dict(r) for r in pending_rows if r.get("id")}
                matched_reqs = [by_id[rid] for rid in wanted_ids if rid in by_id]
                if not matched_reqs and mram_svc is not None:
                    det_fn = getattr(mram_svc, "get_request_detail", None) or getattr(mram_svc, "get_request", None)
                    if callable(det_fn):
                        for rid in wanted_ids:
                            try:
                                rec = det_fn(rid)
                                if isinstance(rec, dict) and rec.get("id"):
                                    matched_reqs.append(rec)
                            except Exception:
                                pass
                if matched_reqs:
                    return self._respond_with_ssh_requests_view(
                        matched_reqs=matched_reqs,
                        pending_count=len(pending_rows),
                        used_req_src=used_req_src,
                        mram_svc=mram_svc,
                        req_detail="L2_OPERATIONAL",
                        req_style="COMPARISON_AND_REVIEW",
                        intent_name="SINGLE_APPLICANT_SSH_VIEW",
                        topic="ssh_requests",
                        requested_outcome="Xem chi tiết đơn xin cấp SSH vừa liệt kê",
                        empty_reply="Dạ Sếp, hiện chưa tìm thấy chi tiết đơn SSH vừa nêu trên hệ thống.",
                        req_id=req_id,
                        now_iso=now_iso,
                        runtime_name=runtime_name,
                        mode=mode,
                        sess=sess,
                        channel=channel,
                        eff_principal_id=eff_principal_id,
                        bot_id=bot_id,
                        eff_chat_id=eff_chat_id,
                        raw_admin_text=raw_admin_text,
                        turn_constraints=turn_constraints,
                        loaded_context=loaded_context,
                        context_load_ms=context_load_ms,
                        latency_breakdown=_make_latency_breakdown(context_load_ms=context_load_ms),
                        tool_name="get_access_status",
                        extra_data={"query": clean, "matched_count": len(matched_reqs)},
                    )

        # 8. Dispatch to Active RuntimeAdapter (Native B or ZeroClaw C)
        t_dispatch_mono = time.monotonic()
        router_pre_ms = int((t_dispatch_mono - t_entry_mono) * 1000)
        rem_dispatch = eff_deadline - t_dispatch_mono
        if rem_dispatch <= 0.05:
            return self._build_response(
                req_id=req_id,
                now_iso=now_iso,
                reply="⚠️ Dạ Sếp, hết thời hạn ngân sách trước khi gọi runtime suy luận; chưa thực thi thao tác nào.",
                intent="RUNTIME_TIMEOUT",
                status="UNKNOWN",
                goals=[TaskGoalV51(goal_id="g1", requested_outcome=clean, status="UNKNOWN", blocker="DEADLINE_EXCEEDED_BEFORE_DISPATCH")],
                runtime_name=runtime_name,
                mode=mode,
                session_id=sess.session_id,
                extra={"latency_breakdown_ms": _make_latency_breakdown(router_ms=router_pre_ms), "errors": ["DEADLINE_EXCEEDED_BEFORE_DISPATCH"]},
            )

        adapter = self.active_adapter()
        run_uid = f"run51-{uuid.uuid4().hex[:10]}"
        turn_req = TurnRequest(
            request_id=req_id,
            run_id=run_uid,
            principal_id=principal.username or principal.zalo_user_id,
            principal_role=principal.role or "ADMIN",
            channel=channel,
            chat_id=chat_id or principal.zalo_user_id or principal.username,
            session_id=sess.session_id,
            mode=mode,
            text=clean,
            deadline_monotonic=eff_deadline,
            capability_manifest_version=self.registry.manifest_sha256,
            scoped_context=scoped_ctx,
        )

        async def _run() -> Any:
            return await adapter.run_turn(turn_req)

        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None

        try:
            if loop is not None and loop.is_running():
                rem_bridge = eff_deadline - time.monotonic()
                if rem_bridge <= 0.05:
                    raise TimeoutError("DEADLINE_EXCEEDED_BRIDGE")
                fut = self._sync_bridge_executor.submit(asyncio.run, _run())
                turn_res = fut.result(timeout=rem_bridge)
            else:
                turn_res = asyncio.run(_run())
        except (TimeoutError, concurrent.futures.TimeoutError) as to_exc:
            # Late result / timed-out thread defense: revoke binding & run IDs fail-closed!
            self.broker.cancel_run(run_uid)
            self.broker.cancel_session_runs(sess.session_id)
            return self._build_response(
                req_id=req_id,
                now_iso=now_iso,
                reply="⚠️ Dạ Sếp, quá thời hạn xử lý AI Gateway/Runtime; hệ thống đã thu hồi phiên chạy và không lưu hay thực thi đề xuất trễ nào ạ.",
                intent="RUNTIME_TIMEOUT",
                status="UNKNOWN",
                goals=[TaskGoalV51(goal_id="g1", requested_outcome=clean, status="UNKNOWN", blocker="RUNTIME_TIMEOUT")],
                runtime_name=runtime_name,
                mode=mode,
                session_id=sess.session_id,
                extra={"latency_breakdown_ms": _make_latency_breakdown(router_ms=router_pre_ms), "errors": [str(to_exc)[:180] or "RUNTIME_TIMEOUT"]},
            )

        lat_meta = _make_latency_breakdown(
            context_load_ms=context_load_ms,
            router_ms=router_pre_ms,
            turn_usage=getattr(turn_res, "usage", None),
        )

        if turn_res.paid_fallback_detected or any("PAID_FALLBACK" in str(e) for e in (turn_res.errors or [])):
            return self._build_response(
                req_id=req_id,
                now_iso=now_iso,
                reply=turn_res.answer_draft,
                intent="PAID_FALLBACK_BLOCKED",
                status="FAILED",
                goals=[TaskGoalV51(goal_id="g1", requested_outcome=clean, status="FAILED", blocker="PAID_FALLBACK_DETECTED")],
                runtime_name=runtime_name,
                mode=mode,
                session_id=sess.session_id,
                extra={"latency_breakdown_ms": lat_meta},
            )

        if turn_res.status in {"DEGRADED", "TIMEOUT", "ERROR"} and not turn_res.evidence_refs:
            return self._build_response(
                req_id=req_id,
                now_iso=now_iso,
                reply=turn_res.answer_draft,
                intent="RUNTIME_TIMEOUT" if turn_res.status == "TIMEOUT" else "RUNTIME_DEGRADED",
                status="FAILED" if turn_res.status == "ERROR" else "UNKNOWN",
                goals=[TaskGoalV51(goal_id="g1", requested_outcome=clean, status="UNKNOWN", blocker=turn_res.status)],
                runtime_name=runtime_name,
                mode=mode,
                session_id=sess.session_id,
                extra={"errors": turn_res.errors, "latency_breakdown_ms": lat_meta},
            )

        # Reject late draft candidates if run exceeded deadline or was revoked before commit
        run_binding_post = self.broker.get_active_run(turn_res.run_id) or self.broker._completed_runs.get(turn_res.run_id)
        late_or_cancelled = bool(
            (run_binding_post is not None and run_binding_post.cancelled)
            or (time.monotonic() > eff_deadline and bool(turn_res.plan_candidates))
        )
        if late_or_cancelled:
            return self._build_response(
                req_id=req_id,
                now_iso=now_iso,
                reply="⚠️ Dạ Sếp, phản hồi vượt quá ngân sách thời gian hoặc đã bị hủy nên các đề xuất thay đổi không được lưu hay thực thi ạ.",
                intent="LATE_RESULT_REJECTED",
                status="UNKNOWN",
                goals=[TaskGoalV51(goal_id="g1", requested_outcome=clean, status="UNKNOWN", blocker="LATE_CANDIDATES_REJECTED")],
                runtime_name=runtime_name,
                mode=mode,
                session_id=sess.session_id,
                extra={"latency_breakdown_ms": lat_meta, "late_candidates_discarded": True},
            )

        # 9. Process ephemeral draft candidates: Path B (`AUTO_ROUTINE` via BackendRoutineExecutor) vs Path C (`ADMIN_APPROVAL`/`STEP_UP` via `PlanValidatorV51`)
        # Never automatically merge unrelated draft candidates into a single approval (`§11`)
        created_plan: Optional[Dict[str, Any]] = None
        created_plans: List[Dict[str, Any]] = []
        routine_executions: List[Dict[str, Any]] = []
        reply_text = str(turn_res.answer_draft or "")
        if turn_res.plan_candidates and mode != "read_only":
            if turn_constraints["read_only_turn"]:
                reply_text = "Dạ Sếp đã yêu cầu chỉ kiểm tra, không sửa đổi hệ thống ở lượt này nên em đã bỏ qua mọi đề xuất ghi ạ."
            else:
                for cand in turn_res.plan_candidates:
                    cand_steps = list(cand.get("steps") or [])
                    if not cand_steps:
                        continue
                    has_ssh_step = any(
                        str(st.get("operation") or "").strip().lower()
                        in {"approve_ssh_request", "reject_ssh_request", "request_info_ssh_request"}
                        for st in cand_steps
                    )
                    cand_reason = (
                        str(
                            cand.get("reason")
                            if cand.get("reason") is not None
                            else (cand_steps[0].get("parameters") or {}).get("reason") or ""
                        )
                        if has_ssh_step
                        else str(cand.get("reason") or clean)
                    )
                    all_auto_routine = all(
                        classify_autonomy_tier(str(st.get("operation") or "")) == "AUTO_ROUTINE" for st in cand_steps
                    )
                    if all_auto_routine and mode in {"active", "active_approved"}:
                        rtn_res = self.routine_executor.execute_validated_routine_candidate(
                            principal=principal,
                            request_id=req_id,
                            steps=cand_steps,
                            reason=cand_reason,
                            mode=mode,
                            chat_id=eff_chat_id,
                            session_id=sess.session_id,
                            user_constraints=dict(scoped_ctx.get("user_constraints") or {}),
                        )
                        routine_executions.append(rtn_res)
                        if rtn_res.get("summary_vi") and str(rtn_res["summary_vi"]) not in reply_text:
                            reply_text += f"\n{rtn_res['summary_vi']}"
                        continue

                    # Verify if cand_steps contains unrelated standalone steps without depends_on across different operations/targets
                    has_explicit_deps = bool(cand.get("bundle_single_approval")) or any(bool(st.get("depends_on")) for st in cand_steps)
                    # Always split independent mutations without explicit workflow dependencies into separate approvals (`§11`), even if same target_id
                    step_groups: List[List[Dict[str, Any]]] = (
                        [[st] for st in cand_steps] if (len(cand_steps) > 1 and not has_explicit_deps) else [cand_steps]
                    )

                    for grp_steps in step_groups:
                        grp_ssh = bool(grp_steps) and all(
                            str(st.get("operation") or "").strip().lower()
                            in {"approve_ssh_request", "reject_ssh_request", "request_info_ssh_request"}
                            for st in grp_steps
                        )
                        grp_reason = (
                            str((grp_steps[0].get("parameters") or {}).get("reason") or "")
                            if grp_ssh
                            else cand_reason
                        )
                        p_res = self.plan_validator.create_immutable_plan(
                            principal=principal,
                            request_id=req_id,
                            raw_steps=grp_steps,
                            impact_summary=grp_reason or clean,
                            session_id=sess.session_id,
                            chat_id=eff_chat_id,
                            reason=grp_reason,
                            shadow_preview_only=(mode == "shadow"),
                            user_constraints=dict(scoped_ctx.get("user_constraints") or {}),
                        )
                        if p_res.get("status") in {"PENDING_CONFIRMATION", "PREVIEW_ONLY"}:
                            created_plans.append(p_res)
                            if created_plan is None:
                                created_plan = p_res
                            tgt_lbl = grp_steps[0].get("target_id") if grp_steps else ""
                            is_zalo_stop = (
                                str(channel or "").lower() == "zalo"
                                and bool(grp_steps)
                                and all(str(st.get("operation") or "").lower() == "stop_process" for st in grp_steps)
                            )
                            confirm_suffix = (
                                " — Trả lời `XÁC NHẬN` / `ĐỒNG Ý` ngay tại đây (hoặc duyệt trên Dashboard)."
                                if is_zalo_stop
                                else " — Mời Sếp xác nhận 1 lần trên Dashboard để thực thi."
                            )
                            if f"`{p_res['plan_id']}`" not in reply_text:
                                if turn_detail_level == "L3_TECHNICAL_AUDIT":
                                    reply_text += (
                                        f"\n🆔 Mã phương án `{tgt_lbl}`: `{p_res['plan_id']}`"
                                        + (" (Shadow preview)" if mode == "shadow" else confirm_suffix)
                                    )
                                elif len(created_plans) == 1:
                                    reply_text += (
                                        f"\n🆔 Mã phương án: `{p_res['plan_id']}`"
                                        + (" (Shadow preview)" if mode == "shadow" else confirm_suffix)
                                    )
                        elif p_res.get("status") in {"BLOCKED", "ERROR"} and not created_plans:
                            reply_text = str(p_res.get("message") or reply_text)

        created_plan_payload: Optional[Dict[str, Any]] = created_plan
        extra_plans = created_plans if len(created_plans) > 1 else None
        raw_goals = turn_res.goal_ledger or [
            TaskGoalV51(
                goal_id="g1",
                requested_outcome=clean,
                status="PENDING_APPROVAL" if (created_plan and mode != "shadow") else ("PREVIEW_ONLY" if created_plan else ("VERIFIED" if any(r.get("status") == "EXECUTED" for r in routine_executions) else "READ_OK")),
                evidence_refs=list(turn_res.evidence_refs),
            ).model_dump()
        ]
        goals = [TaskGoalV51.model_validate(g) for g in raw_goals]
        has_blocked_or_err = any(g.status in {"BLOCKED", "FAILED", "UNKNOWN"} for g in goals)
        has_ok = any(g.status in {"READ_OK", "VERIFIED", "PENDING_APPROVAL", "PREVIEW_ONLY"} for g in goals)
        if created_plan and mode == "shadow":
            overall_status = "PREVIEW_ONLY"
        elif created_plan:
            overall_status = "PENDING_APPROVAL"
        elif any(r.get("status") in {"BLOCKED", "FAILED"} for r in routine_executions) and not any(r.get("status") == "EXECUTED" for r in routine_executions):
            overall_status = "BLOCKED" if all(r.get("status") == "BLOCKED" for r in routine_executions) else "FAILED"
        elif has_blocked_or_err and has_ok:
            overall_status = "PARTIAL_SUCCESS"
        elif has_blocked_or_err:
            overall_status = "BLOCKED" if all(g.status == "BLOCKED" for g in goals) else ("UNKNOWN" if all(g.status == "UNKNOWN" for g in goals) else "FAILED")
        else:
            overall_status = "SUCCEEDED"

        is_ssh_scoped_turn = (
            str(scoped_ctx.get("resolved_entity_type") or "").upper() == "SSH_REQUEST"
            or (
                str(working_ctx.last_query_domain or "") == "ssh_requests"
                and any(p in norm for p in ("ban nay", "ban ay", "don nay", "don do", "ho so nay", "cap gpu"))
            )
        ) and not any(k in norm for k in ("trong 24", "7 ngay", "tien trinh", "process", "ai dang chay"))
        pref_procs_router = bool(
            scoped_ctx.get("resolved_member")
            or any(k in norm for k in ("tien trinh", "process", "dang chay gi", "chay gi"))
        )
        trace_items = self._extract_presented_items_from_traces(
            turn_res.tool_traces,
            prefer_processes=pref_procs_router,
            prefer_ssh=is_ssh_scoped_turn,
        )
        trace_hidden: List[PresentedItemRef] = []
        if trace_items:
            trace_items, trace_hidden = self._reconcile_presented_items_with_reply(
                trace_items,
                reply_text=reply_text,
                count_only=is_count_only_query(clean),
            )
            if trace_items and channel.lower() == "zalo":
                _, mapped_tr = chunk_zalo_message_with_item_mapping(
                    reply_text,
                    presented_items=trace_items,
                    max_chars=1800,
                )
                trace_items = self._extract_presented_items_from_dicts(mapped_tr)
        reconciled_warnings = self._reconcile_active_warnings_from_traces(
            existing_warnings=list(working_ctx.active_warnings or []),
            tool_traces=turn_res.tool_traces,
            reply_text=reply_text,
        )
        turn_focus, turn_metric, turn_domain = self._derive_turn_focus_and_domain(
            user_text=raw_admin_text,
            trace_items=trace_items,
            tool_traces=turn_res.tool_traces,
            scoped_context=scoped_ctx,
        )
        missing_admin_reason = (
            admin_ssh_op in {"reject_ssh_request", "request_info_ssh_request"}
            and any(isinstance(g, dict) and g.get("blocker") == "MISSING_REASON" for g in (turn_res.goal_ledger or []))
        )
        if missing_admin_reason and turn_focus is None and isinstance(working_ctx.focused_entity, dict):
            turn_focus = dict(working_ctx.focused_entity)
        last_rtn_exec = next((r for r in reversed(routine_executions) if r.get("operation_id")), None)
        resp_ver = self._persist_working_context(
            principal_id=eff_principal_id,
            channel=channel,
            bot_id=bot_id,
            chat_id=eff_chat_id,
            user_text=raw_admin_text,
            assistant_text=reply_text,
            topic="operations_turn",
            time_scope=turn_constraints["time_scope"],
            constraint_flags=turn_constraints["constraint_flags"],
            mentioned_hosts=mentioned_hosts,
            mentioned_members=mentioned_members,
            presented_items=trace_items if trace_items else None,
            hidden_items=trace_hidden if trace_hidden else None,
            active_warnings=reconciled_warnings,
            created_plans=created_plans,
            evidence_refs=list(turn_res.evidence_refs),
            last_execution_ref={"operation_id": last_rtn_exec["operation_id"], "status": last_rtn_exec["status"]} if last_rtn_exec else None,
            focused_entity=turn_focus,
            active_metric=turn_metric,
            last_query_domain=turn_domain,
            update_focus_fields=True,
        )

        return self._build_response(
            req_id=req_id,
            now_iso=now_iso,
            reply=reply_text,
            intent="OPERATIONS_TURN",
            status=overall_status,
            goals=goals,
            proposal_id=created_plan["plan_id"] if created_plan else None,
            execution_id=last_rtn_exec["operation_id"] if last_rtn_exec else None,
            runtime_name=runtime_name,
            mode=mode,
            session_id=sess.session_id,
            ai_used=bool(
                runtime_name == "zeroclaw"
                or (isinstance(turn_res.usage, dict) and int(turn_res.usage.get("llm_calls") or 0) > 0)
            ),
            channel=channel,
            detail_level=turn_detail_level,
            extra={
                "plan": created_plan,
                "plans": extra_plans,
                "routine_executions": routine_executions or None,
                "tool_traces": turn_res.tool_traces,
                "evidence_refs": turn_res.evidence_refs,
                "served_model": turn_res.served_model,
                "usage": turn_res.usage,
                "latency_breakdown_ms": lat_meta,
                "response_version": resp_ver,
                "suppress_outbound": (mode == "shadow"),
                "shadow_only": (mode == "shadow"),
            },
        )

    @staticmethod
    def _extract_presented_items_from_dicts(raw_list: Any) -> List[PresentedItemRef]:
        out: List[PresentedItemRef] = []
        if not isinstance(raw_list, list):
            return out
        for idx, it in enumerate(raw_list[:25], 1):
            if isinstance(it, PresentedItemRef):
                out.append(it.model_copy(update={"ordinal": int(it.ordinal or idx)}))
            elif isinstance(it, dict) and it.get("entity_id"):
                out.append(
                    PresentedItemRef(
                        ordinal=int(it.get("ordinal") or idx),
                        display_index=int(it.get("display_index") or idx),
                        entity_type=str(it.get("entity_type") or "ITEM"),
                        entity_id=str(it["entity_id"]),
                        label=str(it.get("label") or "")[:300],
                        displayed_text=str(it.get("displayed_text") or it.get("label") or "")[:450],
                        actor_or_member=str(it["actor_or_member"]) if it.get("actor_or_member") else None,
                        host_id=str(it["host_id"]) if it.get("host_id") else None,
                        pid=int(it["pid"]) if it.get("pid") is not None else None,
                        status=str(it["status"]) if it.get("status") else None,
                        issue_category=str(it["issue_category"]) if it.get("issue_category") else None,
                        group_key=str(it["group_key"]) if it.get("group_key") else None,
                        presentation_status=str(it.get("presentation_status") or "SHOWN"),  # type: ignore[arg-type]
                        chunk_index=int(it["chunk_index"]) if it.get("chunk_index") is not None else None,
                        total_chunks=int(it["total_chunks"]) if it.get("total_chunks") is not None else None,
                        message_ref=str(it["message_ref"]) if it.get("message_ref") else None,
                        metadata=dict(it.get("metadata") or {}),
                        verified_delivered=bool(it.get("verified_delivered", True)),
                    )
                )
        return out

    @classmethod
    def _reconcile_presented_items_with_reply(
        cls,
        items: List[PresentedItemRef],
        *,
        reply_text: str,
        count_only: bool = False,
    ) -> tuple[List[PresentedItemRef], List[PresentedItemRef]]:
        """Align `last_presented_items` strictly to what the user saw and in the exact rendered order."""
        if not items:
            return [], []
        if count_only:
            hidden = [it.model_copy(update={"presentation_status": "HIDDEN", "display_index": 0}) for it in items]
            return [], hidden

        low_rep = normalize_vi_text(reply_text)
        positioned: List[tuple[int, int, PresentedItemRef]] = []
        omitted: List[PresentedItemRef] = []
        for orig_idx, it in enumerate(items):
            needles: List[str] = []
            if it.entity_type == "GPU_PROCESS":
                if it.pid is not None:
                    needles.extend([f"pid {it.pid}", f"pid: {it.pid}", str(it.pid)])
                if it.entity_id:
                    needles.append(normalize_vi_text(it.entity_id))
                if it.label:
                    lbl_s = str(it.label).strip()
                    needles.append(normalize_vi_text(lbl_s[:36]))
            else:
                fname = str((it.metadata or {}).get("full_name") or "").strip()
                if fname:
                    needles.append(normalize_vi_text(fname))
                if it.actor_or_member:
                    needles.append(normalize_vi_text(it.actor_or_member))
                if it.entity_id:
                    needles.append(normalize_vi_text(it.entity_id))
                if it.label:
                    lbl_s = str(it.label).strip()
                    needles.append(normalize_vi_text(lbl_s[:36]))
                    if "(" in lbl_s:
                        prefix = normalize_vi_text(lbl_s.split("(", 1)[0].strip())
                        if len(prefix) >= 4:
                            needles.append(prefix)
            positions = [low_rep.find(nd) for nd in needles if nd and low_rep.find(nd) >= 0]
            if positions:
                positioned.append((min(positions), orig_idx, it))
            else:
                omitted.append(it)

        # If reply doesn't reference specific rows (e.g. a general summary), keep original shown items; otherwise sort by rendered pos
        if not positioned:
            return items, []
        positioned.sort(key=lambda tup: (tup[0], tup[1]))
        shown_reordered = [
            tup[2].model_copy(update={"ordinal": new_idx, "display_index": new_idx, "presentation_status": "SHOWN"})
            for new_idx, tup in enumerate(positioned, 1)
        ]
        hidden_items = [
            it.model_copy(update={"display_index": 0, "presentation_status": "HIDDEN"})
            for it in omitted
        ]
        return shown_reordered, hidden_items

    @staticmethod
    def _reconcile_active_warnings_from_traces(
        *,
        existing_warnings: List[ActiveWarningV51],
        tool_traces: Any,
        reply_text: str,
    ) -> Optional[List[ActiveWarningV51]]:
        """Clear stale thermal warnings if this turn's response/traces verified GPU recovery."""
        if not existing_warnings:
            return None
        low_rep = normalize_vi_text(reply_text)
        cleared_thermal = "khong con hieu luc" in low_rep or "khong con nam trong danh sach su co" in low_rep
        if cleared_thermal:
            return [
                w.model_copy(update={"lifecycle_state": "CLEARED"}) if w.issue_category == "gpu_thermal" else w
                for w in existing_warnings
            ]
        return None

    def mark_outbound_delivery_sync(
        self,
        *,
        principal_id: str = "",
        sender_id: str = "",
        chat_id: str,
        reply_text: str,
        message_refs: Optional[List[str]] = None,
        expected_response_version: Optional[int] = None,
        delivery_failed: bool = False,
        channel: str = "zalo",
        bot_id: str = "default",
    ) -> bool:
        """Persist outbound provider message IDs & chunk indices with stale-version guard."""
        refs = list(message_refs or []) if message_refs is not None else None
        if not chat_id or not reply_text:
            return False
        chunks, _ = chunk_zalo_message_with_item_mapping(reply_text, max_chars=1800)
        pid = principal_id or sender_id
        if not pid:
            return False

        applied_box = {"ok": False}

        def _sync_mut(ctx: WorkingContextV51) -> None:
            applied_box["ok"] = ctx.sync_presented_items_with_delivery(
                chunks=chunks,
                message_refs=refs,
                expected_response_version=expected_response_version,
                delivery_failed=delivery_failed,
            )

        try:
            self.working_context_store.update_context(
                principal_id=pid,
                channel=channel,
                bot_id=bot_id,
                chat_id=chat_id,
                mutator=_sync_mut,
            )
        except Exception:
            return False
        return bool(applied_box["ok"])

    @classmethod
    def _extract_presented_items_from_data(cls, data: Any, *, prefer_processes: bool = False) -> List[PresentedItemRef]:
        if not isinstance(data, dict):
            return []
        raw_pi = data.get("presented_items")
        if isinstance(raw_pi, list):
            out = cls._extract_presented_items_from_dicts(raw_pi)
            if out:
                return out

        out: List[PresentedItemRef] = []

        def _append_bucket(items: Any, etype: str, id_keys: tuple[str, ...]) -> None:
            if not isinstance(items, list):
                return
            for entry in items:
                if len(out) >= 25 or not isinstance(entry, dict):
                    continue
                eid = next((str(entry[k]) for k in id_keys if entry.get(k)), "")
                if not eid:
                    continue
                full_name = str(entry.get("full_name") or "").strip()
                uname = str(entry.get("username") or entry.get("member") or "").strip()
                meta = {"full_name": full_name} if full_name else {}
                default_lbl = (
                    f"{full_name} (@{uname})" if (full_name and uname) else (full_name or uname or eid)
                )
                out.append(
                    PresentedItemRef(
                        ordinal=len(out) + 1,
                        display_index=len(out) + 1,
                        entity_type=etype,
                        entity_id=eid,
                        label=str(entry.get("title") or entry.get("reason") or default_lbl)[:300],
                        actor_or_member=uname or None,
                        host_id=str(entry.get("host_id") or "") or None,
                        status=str(entry.get("status") or entry.get("state") or "") or None,
                        metadata=meta,
                        verified_delivered=True,
                    )
                )

        _append_bucket(
            data.get("pending_approvals") or data.get("ssh_requests") or data.get("pending_ssh_requests") or data.get("requests"),
            "SSH_REQUEST",
            ("request_id", "id", "plan_id"),
        )
        _append_bucket(data.get("open_incidents") or data.get("incidents"), "INCIDENT", ("incident_id", "id"))
        _append_bucket(data.get("actionable_tasks_reminders") or data.get("tasks"), "TASK", ("task_id", "id"))
        usage_mem = (data.get("usage_summary") or {}).get("members") if isinstance(data.get("usage_summary"), dict) else None

        def _append_procs() -> None:
            proc_rows = data.get("processes") if isinstance(data.get("processes"), list) else data.get("gpu_processes")
            if isinstance(proc_rows, list):
                for entry in proc_rows:
                    if len(out) >= 25 or not isinstance(entry, dict):
                        continue
                    pid_v = entry.get("pid")
                    host_v = str(entry.get("host_id") or entry.get("server_id") or "").strip() or None
                    eid = str(entry.get("ref") or (f"{host_v}:{pid_v}" if host_v and pid_v is not None else pid_v or ""))
                    if not eid:
                        continue
                    uname = str(entry.get("username") or entry.get("owner") or entry.get("user") or entry.get("member_id") or "").strip()
                    cmd = str(entry.get("command") or entry.get("cmdline") or entry.get("script") or entry.get("name") or "")
                    lbl = f"PID {pid_v} ({cmd[:60]}) @{uname or 'unknown'}" if pid_v is not None else cmd[:80]
                    out.append(
                        PresentedItemRef(
                            ordinal=len(out) + 1,
                            display_index=len(out) + 1,
                            entity_type="GPU_PROCESS",
                            entity_id=eid,
                            label=lbl[:300],
                            actor_or_member=uname or None,
                            host_id=host_v,
                            pid=int(pid_v) if str(pid_v or "").isdigit() else None,
                            status=str(entry.get("status") or "RUNNING"),
                            verified_delivered=True,
                        )
                    )

        if not out and prefer_processes:
            _append_procs()
        if not out:
            mem_rows = data.get("members") if isinstance(data.get("members"), list) else usage_mem
            if isinstance(mem_rows, list):
                for entry in mem_rows:
                    if len(out) >= 25 or not isinstance(entry, dict):
                        continue
                    uname = str(entry.get("username") or entry.get("entity_id") or "").lstrip("@").strip()
                    if not uname or uname == "unknown":
                        continue
                    out.append(
                        PresentedItemRef(
                            ordinal=len(out) + 1,
                            display_index=int(entry.get("rank") or len(out) + 1),
                            entity_type="MEMBER",
                            entity_id=uname,
                            label=f"@{uname}",
                            actor_or_member=uname,
                            metadata={
                                k: v
                                for k, v in {
                                    "wall_clock_hours": entry.get("wall_clock_hours"),
                                    "gpu_vram_hold_hours": entry.get("gpu_vram_hold_hours"),
                                    "actual_vram_gib": entry.get("actual_vram_gib"),
                                    "peak_vram_gib": entry.get("peak_vram_gib"),
                                }.items()
                                if v is not None
                            },
                            verified_delivered=True,
                        )
                    )
        if not out:
            _append_procs()
        if not out and isinstance(data.get("items"), list):
            src_map = {
                "ssh_requests": "SSH_REQUEST",
                "incidents": "INCIDENT",
                "approvals": "PLAN",
                "tasks": "TASK",
                "repositories": "REPO",
                "telemetry": "HOST",
            }
            for entry in data.get("items") or []:
                if len(out) >= 25 or not isinstance(entry, dict) or not entry.get("id"):
                    continue
                src = str(entry.get("source") or "").lower()
                title = str(entry.get("title") or entry["id"])
                m_actor = re.search(r"@([a-z0-9_.-]+)", title.lower())
                out.append(
                    PresentedItemRef(
                        ordinal=len(out) + 1,
                        display_index=len(out) + 1,
                        entity_type=src_map.get(src, "ITEM"),
                        entity_id=str(entry["id"]),
                        label=title[:300],
                        actor_or_member=m_actor.group(1) if m_actor else None,
                        host_id=str(entry.get("host_id") or "") or None,
                        status=str(entry.get("status") or "") or None,
                        verified_delivered=True,
                    )
                )
        return out

    @classmethod
    def _extract_presented_items_from_traces(
        cls,
        tool_traces: Any,
        *,
        prefer_processes: bool = False,
        prefer_ssh: bool = False,
    ) -> List[PresentedItemRef]:
        if not isinstance(tool_traces, list):
            return []
        collected: List[PresentedItemRef] = []
        primary_items: List[PresentedItemRef] = []
        for tr in tool_traces:
            if not isinstance(tr, dict):
                continue
            payload = tr.get("data") if isinstance(tr.get("data"), dict) else (tr.get("result") if isinstance(tr.get("result"), dict) else tr)
            items = cls._extract_presented_items_from_data(payload, prefer_processes=prefer_processes)
            if items:
                collected = items
                has_ssh_now = any(it.entity_type == "SSH_REQUEST" for it in items)
                has_ssh_prev = any(it.entity_type == "SSH_REQUEST" for it in primary_items)
                has_procs_now = any(it.entity_type == "GPU_PROCESS" for it in items)
                has_procs_prev = any(it.entity_type == "GPU_PROCESS" for it in primary_items)
                if prefer_ssh and has_ssh_prev and not has_ssh_now:
                    continue
                if prefer_processes and has_procs_prev and not has_procs_now:
                    continue
                if prefer_processes and has_procs_now:
                    primary_items = items
                elif any(it.entity_type in {"MEMBER", "SSH_REQUEST"} for it in items):
                    primary_items = items
        return primary_items or collected

    @staticmethod
    def _derive_turn_focus_and_domain(
        *,
        user_text: str,
        trace_items: List[PresentedItemRef],
        tool_traces: Any,
        scoped_context: Dict[str, Any],
    ) -> tuple[Optional[Dict[str, Any]], Optional[str], Optional[str]]:
        norm = normalize_vi_text(user_text)
        tool_names = [
            str(tr.get("tool") or "").strip()
            for tr in (tool_traces or [])
            if isinstance(tr, dict) and tr.get("tool")
        ]
        prev_domain = scoped_context.get("last_query_domain")
        ssh_scoped = (
            str(scoped_context.get("resolved_entity_type") or "").upper() == "SSH_REQUEST"
            or (
                str(prev_domain or "") == "ssh_requests"
                and any(p in norm for p in ("ban nay", "ban ay", "don nay", "don do", "ho so nay", "cap gpu"))
            )
        ) and not any(k in norm for k in ("trong 24", "7 ngay", "tien trinh", "process", "ai dang chay"))
        if "get_workload_usage_history" in tool_names:
            domain: Optional[str] = "workload_usage_history"
            metric: Optional[str] = "wall_clock_hours"
        elif ssh_scoped or any(t in {"list_access_requests", "list_ssh_requests", "get_access_status", "get_ssh_request", "get_request"} for t in tool_names):
            domain = "ssh_requests"
            metric = None
        elif any(t in {"inspect_gpu_workloads", "get_gpu_processes", "get_gpu_allocations", "get_gpu_metrics", "get_gpu_health"} for t in tool_names):
            domain = "gpu_workload"
            metric = "vram_gb"
        else:
            domain = str(prev_domain) if prev_domain else None
            metric = scoped_context.get("active_metric")

        is_superlative = any(
            p in norm
            for p in (
                "nhieu nhat",
                "cao nhat",
                "lon nhat",
                "dung dau",
                "top 1",
                "ai su dung gpu",
                "ai dung gpu",
            )
        )
        is_multi_member_list = any(
            p in norm
            for p in ("moi nguoi", "tung nguoi", "tung ban", "danh sach", "trong 24", "trong 7 ngay", "cac thanh vien", "7 ngay thi sao")
        )
        member_items = [it for it in trace_items if it.entity_type == "MEMBER"]
        ssh_items = [it for it in trace_items if it.entity_type == "SSH_REQUEST"]
        resolved_member = str(scoped_context.get("resolved_member") or "").lstrip("@").strip()

        focused: Optional[Dict[str, Any]] = None
        if len(ssh_items) == 1 and domain == "ssh_requests":
            s0 = ssh_items[0]
            focused = {
                "kind": "SSH_REQUEST",
                "entity_id": s0.entity_id,
                "label": s0.label,
                "actor_or_member": s0.actor_or_member,
                "host_id": s0.host_id,
            }
        elif domain == "ssh_requests" and str(scoped_context.get("resolved_entity_type") or "").upper() == "SSH_REQUEST" and scoped_context.get("resolved_entity_id"):
            eid_s = str(scoped_context["resolved_entity_id"])
            focused = {
                "kind": "SSH_REQUEST",
                "entity_id": eid_s,
                "label": eid_s,
                "actor_or_member": resolved_member or None,
                "host_id": scoped_context.get("resolved_host"),
            }
        elif resolved_member and not is_multi_member_list:
            focused = {
                "kind": "MEMBER",
                "entity_id": resolved_member,
                "label": f"@{resolved_member}",
                "actor_or_member": resolved_member,
            }
        elif member_items:
            if is_superlative or (len(member_items) == 1 and not is_multi_member_list):
                m0 = member_items[0]
                focused = {
                    "kind": "MEMBER",
                    "entity_id": m0.entity_id,
                    "label": m0.label,
                    "actor_or_member": m0.actor_or_member or m0.entity_id,
                }
            else:
                focused = None
        else:
            m_explicit = re.search(r"@([a-z0-9_.-]+)", user_text.lower())
            if m_explicit:
                mu = m_explicit.group(1).strip()
                focused = {"kind": "MEMBER", "entity_id": mu, "label": f"@{mu}", "actor_or_member": mu}

        return focused, metric, domain

    def _persist_working_context(
        self,
        *,
        principal_id: str,
        channel: str,
        bot_id: str,
        chat_id: str,
        user_text: str,
        assistant_text: str,
        topic: str,
        time_scope: str,
        constraint_flags: Dict[str, Any],
        mentioned_hosts: Optional[List[str]] = None,
        mentioned_members: Optional[List[str]] = None,
        mentioned_requests: Optional[List[str]] = None,
        presented_items: Optional[List[PresentedItemRef]] = None,
        hidden_items: Optional[List[PresentedItemRef]] = None,
        active_warnings: Optional[List[ActiveWarningV51]] = None,
        created_plans: Optional[List[Dict[str, Any]]] = None,
        replace_pending_plans: bool = False,
        evidence_refs: Optional[List[str]] = None,
        last_execution_ref: Optional[Dict[str, Any]] = None,
        focused_entity: Optional[Dict[str, Any]] = None,
        active_metric: Optional[str] = None,
        last_query_domain: Optional[str] = None,
        update_focus_fields: bool = False,
        initial_context: Optional[WorkingContextV51] = None,
    ) -> Optional[int]:
        ver_box: Dict[str, Optional[int]] = {"v": None}

        def _mutate(ctx: WorkingContextV51) -> None:
            ctx.current_topic = topic[:64]
            ctx.time_scope = time_scope
            ctx.constraint_flags = dict(constraint_flags or {})
            active_list: List[str] = []
            if ctx.constraint_flags.get("no_training_interruption"):
                active_list.append("no_training_interruption")
            if ctx.constraint_flags.get("read_only_turn"):
                active_list.append("read_only_turn")
            ctx.active_constraints = active_list
            ctx.record_turn(role="user", text=user_text)
            ctx.record_turn(role="assistant", text=assistant_text)
            for h in mentioned_hosts or []:
                ctx.add_entity_ref("hosts", h)
            for m in mentioned_members or []:
                ctx.add_entity_ref("members", m)
            for req_ref in mentioned_requests or []:
                ctx.add_entity_ref("requests", req_ref)
            if presented_items is not None:
                ctx.set_presented_items(
                    presented_items,
                    hidden_items=hidden_items,
                    verified_delivered=True,
                    conversation_scope=f"{channel}:{chat_id}",
                )
                for it in presented_items:
                    if it.actor_or_member:
                        ctx.add_entity_ref("members", it.actor_or_member)
                    if it.host_id:
                        ctx.add_entity_ref("hosts", it.host_id)
                    if it.entity_type == "SSH_REQUEST":
                        ctx.add_entity_ref("requests", it.entity_id)
                    elif it.entity_type == "INCIDENT":
                        ctx.add_entity_ref("incidents", it.entity_id)
                    elif it.entity_type == "TASK":
                        ctx.add_entity_ref("tasks", it.entity_id)
            elif hidden_items:
                ctx.hidden_presented_items = list(hidden_items)[:50]
                for it in hidden_items:
                    if it.entity_type == "SSH_REQUEST" and it.entity_id:
                        ctx.add_entity_ref("requests", it.entity_id)
            if active_warnings is not None:
                ctx.active_warnings = list(active_warnings)[:20]
            if created_plans:
                refs = [] if replace_pending_plans else list(ctx.pending_plan_refs or [])
                seen = {str(r.get("plan_id")) for r in refs if isinstance(r, dict)}
                for p in created_plans:
                    pid = str(p.get("plan_id") or "")
                    if pid and pid not in seen:
                        refs.append({"plan_id": pid, "status": p.get("status"), "risk_tier": p.get("risk_tier")})
                        seen.add(pid)
                ctx.pending_plan_refs = refs[-15:]
            if evidence_refs:
                ev_all = list(ctx.verified_evidence_refs or []) + [str(e) for e in evidence_refs if e]
                ctx.verified_evidence_refs = ev_all[-30:]
            if last_execution_ref:
                ctx.last_execution_ref = dict(last_execution_ref)
            if update_focus_fields:
                ctx.focused_entity = dict(focused_entity) if isinstance(focused_entity, dict) else None
                if active_metric is not None:
                    ctx.active_metric = str(active_metric)
                if last_query_domain is not None:
                    ctx.last_query_domain = str(last_query_domain)
            ver_box["v"] = int(ctx.response_version or 0)

        try:
            self.working_context_store.update_context(
                principal_id=principal_id,
                channel=channel,
                bot_id=bot_id,
                chat_id=chat_id,
                mutator=_mutate,
                initial_context=initial_context,
            )
        except Exception:
            pass
        return ver_box["v"]

    def _load_ssh_requests(
        self,
        *,
        include_details: bool = False,
        broader: bool = False,
        detail_level: str = "L1_CONCISE",
    ) -> tuple[List[Dict[str, Any]], str, Any]:
        """Load SSH access requests via MRAM service, isolated DB fallback, or daily briefing items."""
        if "mram_service" in self.service_context:
            mram_svc = self.service_context.get("mram_service")
        else:
            try:
                from app.services.mram_service import mram_service as default_mram_svc

                mram_svc = default_mram_svc
            except Exception:
                mram_svc = None

        rows: List[Dict[str, Any]] = []
        used_src = "mram_service"
        status_f = None if broader else "PENDING_APPROVAL,NEED_INFO"
        try:
            if mram_svc is not None and hasattr(mram_svc, "list_requests_for_admin"):
                try:
                    all_rows = list(
                        mram_svc.list_requests_for_admin(
                            status_filter=status_f,
                            include_details=include_details,
                        )
                        or []
                    )
                except TypeError:
                    all_rows = list(
                        mram_svc.list_requests_for_admin(
                            **({} if broader else {"status_filter": "PENDING_APPROVAL"})
                        )
                        or []
                    )
                rows = (
                    [dict(r) for r in all_rows if isinstance(r, dict)]
                    if broader
                    else [
                        dict(r)
                        for r in all_rows
                        if isinstance(r, dict)
                        and str(r.get("status") or "").upper() in {"PENDING_APPROVAL", "NEED_INFO"}
                    ]
                )
                return rows, used_src, mram_svc
        except Exception:
            rows = []

        # Fallback 1: query isolated DBManager directly
        used_src = "db_fallback"
        try:
            with self.db.session_scope() as s:
                stmt = select(ServerAccessRequestRecord)
                if not broader:
                    stmt = stmt.where(ServerAccessRequestRecord.status.in_(["PENDING_APPROVAL", "NEED_INFO"]))
                db_rows = s.execute(stmt.order_by(ServerAccessRequestRecord.submitted_at.asc()).limit(50)).scalars().all()
                if db_rows:
                    prof_ids = {r.member_id for r in db_rows if r.member_id} | {
                        r.primary_supervisor_id for r in db_rows if r.primary_supervisor_id
                    }
                    usernames = {r.username for r in db_rows if r.username}
                    prof_by_id: Dict[str, MemberProfileRecord] = {}
                    prof_by_username: Dict[str, MemberProfileRecord] = {}
                    if prof_ids:
                        for p in s.execute(
                            select(MemberProfileRecord).where(MemberProfileRecord.member_id.in_(list(prof_ids)))
                        ).scalars().all():
                            prof_by_id[p.member_id] = p
                            if p.username:
                                prof_by_username[p.username] = p
                    if usernames:
                        for p in s.execute(
                            select(MemberProfileRecord).where(MemberProfileRecord.username.in_(list(usernames)))
                        ).scalars().all():
                            prof_by_id.setdefault(p.member_id, p)
                            if p.username:
                                prof_by_username.setdefault(p.username, p)

                    rec_map: Dict[str, RequestResourceRecommendationRecord] = {}
                    if include_details:
                        req_ids = [r.id for r in db_rows]
                        for rc in (
                            s.execute(
                                select(RequestResourceRecommendationRecord)
                                .where(RequestResourceRecommendationRecord.request_id.in_(req_ids))
                                .order_by(RequestResourceRecommendationRecord.created_at.desc())
                            )
                            .scalars()
                            .all()
                        ):
                            rec_map.setdefault(rc.request_id, rc)

                    for rec in db_rows:
                        prof = prof_by_id.get(rec.member_id) or prof_by_username.get(rec.username)
                        sup = prof_by_id.get(rec.primary_supervisor_id) if rec.primary_supervisor_id else None
                        meta = dict(rec.metadata_json or {}) if isinstance(rec.metadata_json, dict) else {}
                        full_name = (prof.full_name if prof and prof.full_name else None) or str(meta.get("full_name") or rec.username)
                        member_code = (prof.member_code if prof and prof.member_code else "") or str(meta.get("member_code") or "")
                        department_class = (prof.department_class if prof and prof.department_class else "") or str(meta.get("department_class") or "")
                        supervisor_name = (sup.full_name if sup and sup.full_name else None) or meta.get("supervisor_name") or rec.primary_supervisor_id
                        rec_row = rec_map.get(rec.id)
                        rec_dict: Dict[str, Any] = {}
                        if rec_row is not None:
                            rationale = dict(rec_row.rationale_json or {}) if isinstance(rec_row.rationale_json, dict) else {}
                            rec_dict = {
                                "recommended_host_id": rec_row.recommended_host_id or "workstation",
                                "recommended_pool_id": rec_row.recommended_pool_id,
                                "recommended_mount_point": rec_row.recommended_mount_point,
                                "cpu_cores": rec_row.cpu_cores,
                                "ram_gb": rec_row.ram_gb,
                                "storage_quota_gb": rec_row.storage_quota_gb,
                                "gpu_mode": rec_row.gpu_mode,
                                "gpu_uuid": rec_row.gpu_uuid,
                                "gpu_vram_gb": rationale.get("gpu_vram_gb", 12) if rec_row.gpu_mode == "SHARED" else None,
                                "duration_days": rec_row.duration_days if rec_row.duration_days is not None else rec.requested_duration_days,
                                "manual_review_required": rec_row.manual_review_required,
                                "rationale": rationale,
                            }
                        rows.append(
                            {
                                "id": rec.id,
                                "request_type": rec.request_type,
                                "member_id": rec.member_id,
                                "username": rec.username,
                                "full_name": full_name,
                                "student_code": member_code,
                                "member_code": member_code,
                                "department_class": department_class,
                                "member_category": rec.member_category,
                                "supervisor_name": supervisor_name,
                                "project_title": rec.project_title,
                                "ssh_purpose": rec.ssh_purpose,
                                "requested_duration_days": rec.requested_duration_days,
                                "gpu_requested": bool(rec.gpu_requested),
                                "gpu_justification": rec.gpu_justification,
                                "status": rec.status,
                                "submitted_at": rec.submitted_at.isoformat() if rec.submitted_at else None,
                                "review_expires_at": rec.review_expires_at.isoformat() if rec.review_expires_at else None,
                                "recommendation": rec_dict,
                            }
                        )
            if rows:
                return rows, used_src, mram_svc
        except Exception:
            rows = []

        # Fallback 2: daily briefing `items` filtered by `SSH_REQUEST`
        used_src = "operations_intel"
        try:
            dec_res = build_admin_daily_briefing(
                db_manager=self.db,
                telemetry_collector=self.telemetry,
                incident_engine=self.incident_engine,
                task_service=self.tasks,
                service_context=self.service_context,
                detail_level=detail_level,
            )
            for it in dec_res.get("items") or []:
                if isinstance(it, dict) and str(it.get("entity_type") or "").upper() == "SSH_REQUEST":
                    rows.append(
                        {
                            "id": it.get("id") or it.get("entity_id") or "",
                            "username": it.get("actor_or_member") or "",
                            "full_name": it.get("full_name") or it.get("actor_or_member") or "",
                            "gpu_requested": bool(it.get("gpu_requested")),
                            "status": it.get("status") or "PENDING_APPROVAL",
                            "title": it.get("title") or "",
                        }
                    )
        except Exception:
            rows = []
        return rows, used_src, mram_svc

    def _respond_with_ssh_requests_view(
        self,
        *,
        matched_reqs: List[Dict[str, Any]],
        pending_count: int,
        used_req_src: str,
        mram_svc: Any,
        req_detail: str,
        req_style: str,
        intent_name: str,
        topic: str,
        requested_outcome: str,
        empty_reply: str,
        req_id: str,
        now_iso: str,
        runtime_name: str,
        mode: str,
        sess: Any,
        channel: str,
        eff_principal_id: str,
        bot_id: str,
        eff_chat_id: str,
        raw_admin_text: str,
        turn_constraints: Dict[str, Any],
        loaded_context: Optional[WorkingContextV51],
        context_load_ms: int,
        latency_breakdown: Optional[Dict[str, Any]] = None,
        tool_name: str,
        extra_data: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        enriched_reqs: List[Dict[str, Any]] = []
        for mr in matched_reqs:
            rid = str(mr.get("id") or "")
            if rid and mram_svc is not None:
                detail_fn = getattr(mram_svc, "get_request_detail", None) or getattr(mram_svc, "get_request", None)
                if callable(detail_fn):
                    try:
                        full_mr = detail_fn(rid)
                        if isinstance(full_mr, dict) and full_mr.get("id"):
                            enriched_reqs.append(full_mr)
                            continue
                    except Exception:
                        pass
            enriched_reqs.append(mr)
        matched_reqs = enriched_reqs

        if matched_reqs:
            snap_req: Dict[str, Any] = {}
            if self.telemetry is not None:
                try:
                    snap_req = dict(self.telemetry.collect_snapshot() or {})
                except Exception:
                    snap_req = {}
            all_incs_req: List[Dict[str, Any]] = []
            if self.incident_engine is not None and hasattr(self.incident_engine, "list_incidents"):
                try:
                    all_incs_req = list(self.incident_engine.list_incidents(limit=50) or [])
                except Exception:
                    all_incs_req = []
            lsvc_req = self.service_context.get("labops_service")
            live_allocs_req: List[Dict[str, Any]] = []
            if lsvc_req is not None and hasattr(lsvc_req, "get_gpu_account_allocations"):
                try:
                    live_allocs_req = list(lsvc_req.get_gpu_account_allocations() or [])
                except Exception:
                    live_allocs_req = []
            support_one = build_ssh_requests_decision_support(
                requests=matched_reqs,
                fleet_snapshot=snap_req,
                active_incidents=all_incs_req,
                gpu_allocations=live_allocs_req,
            )
            req_reply = format_pending_ssh_requests_reply(
                decision_support=support_one,
                detail_level=req_detail,  # type: ignore[arg-type]
                response_style=req_style,  # type: ignore[arg-type]
            )
            req_items = self._extract_presented_items_from_data({"requests": matched_reqs})
            req_members: List[str] = []
            for mr in matched_reqs:
                unm = str(mr.get("username") or "").lstrip("@").strip()
                if unm and unm not in req_members:
                    req_members.append(unm)
        else:
            req_items = []
            req_members = []
            req_reply = empty_reply

        req_ids = [str(r.get("id")) for r in matched_reqs if r.get("id")]
        req_focus = (
            {
                "kind": "SSH_REQUEST",
                "entity_id": req_items[0].entity_id,
                "label": req_items[0].label,
                "actor_or_member": req_items[0].actor_or_member,
                "host_id": req_items[0].host_id,
            }
            if len(req_items) == 1
            else None
        )
        ev_req = build_tool_evidence_v51(
            tool=tool_name,
            source=used_req_src,
            observed_at=now_iso,
            freshness="FRESH",
            status="OK" if matched_reqs else "EMPTY",
            data={**(extra_data or {}), "requests": matched_reqs, "pending_count": pending_count},
        ).to_contract_dict()
        resp_ver = self._persist_working_context(
            principal_id=eff_principal_id,
            channel=channel,
            bot_id=bot_id,
            chat_id=eff_chat_id,
            user_text=raw_admin_text,
            assistant_text=req_reply,
            topic=topic,
            initial_context=loaded_context,
            time_scope=turn_constraints["time_scope"],
            constraint_flags=turn_constraints["constraint_flags"],
            mentioned_members=req_members,
            mentioned_requests=req_ids,
            presented_items=req_items if req_items else None,
            focused_entity=req_focus,
            last_query_domain="ssh_requests",
            update_focus_fields=True,
            evidence_refs=[ev_req["evidence_id"]],
        )
        return self._build_response(
            req_id=req_id,
            now_iso=now_iso,
            reply=req_reply,
            intent=intent_name,
            status="SUCCEEDED",
            goals=[
                TaskGoalV51(
                    goal_id="g1",
                    requested_outcome=requested_outcome,
                    status="READ_OK",
                    evidence_refs=[ev_req["evidence_id"]],
                )
            ],
            runtime_name=runtime_name,
            mode=mode,
            session_id=sess.session_id,
            ai_used=False,
            channel=channel,
            detail_level=req_detail,
            extra={
                "requests": matched_reqs,
                "evidence": [ev_req],
                "evidence_refs": [ev_req["evidence_id"]],
                "response_version": resp_ver,
                "latency_breakdown_ms": latency_breakdown or {"context_load_ms": context_load_ms},
            },
        )

    def _build_response(
        self,
        *,
        req_id: str,
        now_iso: str,
        reply: str,
        intent: str,
        status: str,
        goals: List[TaskGoalV51],
        runtime_name: str,
        mode: str,
        session_id: Optional[str] = None,
        proposal_id: Optional[str] = None,
        execution_id: Optional[str] = None,
        ai_used: bool = False,
        channel: str = "zalo",
        detail_level: str = "L1_CONCISE",
        response_version: Optional[int] = None,
        extra: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        task_result = TaskResultV51(
            request_id=req_id,
            status=status,  # type: ignore[arg-type]
            goals=goals,
            proposal_id=proposal_id,
            execution_id=execution_id,
            observed_at=now_iso,
        ).to_contract_dict()

        clean_reply = scrub_secret_text(reply)
        if str(channel or "zalo").strip().lower() == "zalo":
            clean_reply = sanitize_assistant_reply_for_channel(
                clean_reply,
                detail_level=detail_level,  # type: ignore[arg-type]
                channel=channel,
            )

        payload: Dict[str, Any] = {
            "reply": clean_reply,
            "ai_used": ai_used,
            "route": "v5_1_shadow" if mode == "shadow" else ("v5_1_zeroclaw" if runtime_name == "zeroclaw" else "v5_1_native"),
            "intent": intent,
            "session_id": session_id,
            "mode": mode,
            "runtime_name": runtime_name,
            "detail_level": detail_level,
            "task_result": task_result,
            "proposal_id": proposal_id,
            "dm_notifications": [],
        }
        if response_version is not None:
            payload["response_version"] = response_version
        if extra:
            payload.update(extra)
        return payload
