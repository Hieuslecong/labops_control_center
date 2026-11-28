"""
LabOps V5.1 Unified Operations Router (`specs/01..04`).
Orchestrates both Native V5.1 (Candidate B) and Restricted ZeroClaw (Candidate C) under one deterministic
operations-only policy, persona, daily briefing, context follow-up, immutable plan store, and TaskResultV51 ledger.
"""
from __future__ import annotations

import asyncio
import os
import re
import stat
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from app.db.session import DatabaseManager
from app.services.assistant_v5.contracts import TaskGoalV51, TaskResultV51
from app.services.assistant_v5.mcp.capabilities import MCPCapabilityRegistry
from app.services.assistant_v5.mcp.evidence import build_tool_evidence_v51, scrub_secret_text
from app.services.assistant_v5.mcp.server import LabOpsMCPServer, PrivateMCPServerRunner
from app.services.assistant_v5.runtime.acp_client import StdioACPClient
from app.services.assistant_v5.operations_intel import (
    build_admin_daily_briefing,
    format_v51_capabilities_reply,
    format_v51_identity_reply,
    format_v51_oos_reply,
    normalize_vi_text,
    resolve_followup_reference,
)
from app.services.assistant_v5.plan_and_execution import (
    PlanValidatorV51,
    list_v51_plans,
    reconcile_v51_execution,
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


def _detect_deterministic_intent(norm: str) -> Optional[str]:
    cleaned = re.sub(r"[^a-z0-9\s]", " ", norm).strip()
    if cleaned in _GREETING_EXACT:
        return "GREETING"

    has_live_ops_verb = any(
        p in norm for p in ("kiem tra", "xem ", "tang ", "duyet req", "duyet don", "cap tai khoan", "tao watch", "dat watch", "reboot", "shutdown")
    )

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

    has_explicit_mutation = any(
        p in norm
        for p in (
            "tang quota",
            "tang them",
            "tang han muc",
            "duyet don ssh",
            "duyet req-",
            "duyet sreq-",
            "xoa ",
            "tao watch",
            "dat watch",
            "reboot",
            "shutdown",
        )
    )
    if not has_explicit_mutation and any(
        p in norm
        for p in (
            "hom nay toi co viec",
            "toi co viec gi",
            "co phai lam gi khong",
            "viec can lam",
            "viec can xu ly hom nay",
            "dau viec",
            "admin briefing",
            "tong hop viec",
            "viec van hanh trong ngay",
            "viec van hanh dau ngay",
            "can duyet nhung gi",
            "de xuat nao cho duyet",
            "qua han chua xu ly",
            "can lam hom nay khong",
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

        self.broker = ActiveRunBroker(max_queue=32, default_ttl_seconds=120, lease_manager=lease_mgr)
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

    def effective_mode(self) -> str:
        if hasattr(self.config, "effective_zeroclaw_mode") and getattr(self.config, "agent_runtime", "native") == "zeroclaw":
            return self.config.effective_zeroclaw_mode()
        if bool(getattr(self.config, "v5_shadow_mode", False)):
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
        request_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        req_id = request_id or f"req51-{uuid.uuid4().hex[:12]}"
        now_iso = datetime.now(timezone.utc).isoformat()
        clean = scrub_secret_text(str(text or "")).strip()
        mode = self.effective_mode()
        runtime_name = getattr(self.config, "agent_runtime", "native")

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

        # 2. Server-owned session
        sess = self.broker.get_or_create_session(
            principal=principal,
            channel=channel,
            chat_id=chat_id or principal.zalo_user_id or principal.username,
            mode=mode,
        )

        # 3. Deterministic Zero-LLM Handlers (`SEED-001..004`)
        det_intent = _detect_deterministic_intent(norm)
        if det_intent == "GREETING":
            return self._build_response(
                req_id=req_id,
                now_iso=now_iso,
                reply=(
                    "Dạ em chào Sếp ạ. Em là trợ lý chuyên trách vận hành LabOps. "
                    "Sếp cần em kiểm tra máy chủ, GPU, lưu trữ, sự cố hay tổng hợp việc hôm nay không ạ?"
                ),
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
            briefing = build_admin_daily_briefing(
                db_manager=self.db,
                telemetry_collector=self.telemetry,
                incident_engine=self.incident_engine,
                task_service=self.tasks,
                service_context=self.service_context,
            )
            ev_b = build_tool_evidence_v51(
                tool="get_admin_daily_briefing",
                source="daily_work_center",
                observed_at=briefing["observed_at"],
                freshness="FRESH",
                status="OK",
                data=briefing,
            ).to_contract_dict()
            return self._build_response(
                req_id=req_id,
                now_iso=now_iso,
                reply=briefing["summary_vi"],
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
                extra={"briefing": briefing, "evidence": [ev_b]},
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

        # 6. Plain natural confirmation & ambiguous cancel NEVER mutate (`SEED-019`, `SEED-020`)
        cleaned_confirm = re.sub(r"[^a-z0-9\s]", " ", norm).strip()
        if _is_plain_confirm_phrase(cleaned_confirm):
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

        # 7. Contextual Follow-up & Unknown Operation Reconcile (`SEED-021..023`)
        if "workstation" in norm:
            self.broker.record_entity(sess.session_id, kind="HOST", entity_id="workstation", source="user")
        elif re.search(r"\btrack\b", norm):
            self.broker.record_entity(sess.session_id, kind="HOST", entity_id="track", source="user")
        elif re.search(r"\brack\b", norm):
            self.broker.record_entity(sess.session_id, kind="HOST", entity_id="rack", source="user")
        for m_u in re.findall(r"@([a-z0-9_.-]+)", clean.lower()):
            self.broker.record_entity(sess.session_id, kind="MEMBER", entity_id=m_u, source="user")

        known_hosts: List[str] = ["workstation", "track"]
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
            from app.db.models import V5ExecutionRecord

            with self.db.session_scope() as session:
                unk_ex = session.execute(
                    select(V5ExecutionRecord).where(V5ExecutionRecord.status == "UNKNOWN").order_by(desc(V5ExecutionRecord.claimed_at)).limit(1)
                ).scalar_one_or_none()
                if unk_ex is not None:
                    last_op_status = "UNKNOWN"
                    last_op_id = unk_ex.operation_id

        followup = resolve_followup_reference(
            text=clean,
            recent_entities=sess.recent_entities,
            known_hosts=known_hosts,
            last_operation_status=last_op_status,
        )
        scoped_ctx: Dict[str, Any] = {}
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
            )
        if followup["status"] == "CLARIFY":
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
            )
        if followup["status"] == "RESOLVED":
            if followup.get("kind") == "HOST":
                scoped_ctx["resolved_host"] = followup["target_id"]
            elif followup.get("kind") == "MEMBER":
                scoped_ctx["resolved_member"] = followup["target_id"]

        # 8. Dispatch to Active RuntimeAdapter (Native B or ZeroClaw C)
        adapter = self.active_adapter()
        turn_req = TurnRequest(
            request_id=req_id,
            run_id=f"run-{uuid.uuid4().hex[:10]}",
            principal_id=principal.username or principal.zalo_user_id,
            principal_role=principal.role or "ADMIN",
            channel=channel,
            chat_id=chat_id or principal.zalo_user_id or principal.username,
            session_id=sess.session_id,
            mode=mode,
            text=clean,
            deadline_monotonic=time.monotonic() + 45.0,
            capability_manifest_version=self.registry.manifest_sha256,
            scoped_context=scoped_ctx,
        )

        async def _run() -> Any:
            return await adapter.run_turn(turn_req)

        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None

        if loop is not None and loop.is_running():
            # Should not block running loop unless called synchronously; run in helper thread if needed
            import concurrent.futures

            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as ex:
                turn_res = ex.submit(asyncio.run, _run()).result(timeout=30.0)
        else:
            turn_res = asyncio.run(_run())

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
            )

        if turn_res.status in {"DEGRADED", "TIMEOUT", "ERROR"} and not turn_res.evidence_refs:
            return self._build_response(
                req_id=req_id,
                now_iso=now_iso,
                reply=turn_res.answer_draft,
                intent="RUNTIME_DEGRADED",
                status="FAILED" if turn_res.status == "ERROR" else "UNKNOWN",
                goals=[TaskGoalV51(goal_id="g1", requested_outcome=clean, status="UNKNOWN", blocker=turn_res.status)],
                runtime_name=runtime_name,
                mode=mode,
                session_id=sess.session_id,
                extra={"errors": turn_res.errors},
            )

        # 9. Commit ephemeral draft candidates into immutable DB plan (`PlanValidatorV51`)
        created_plan: Optional[Dict[str, Any]] = None
        reply_text = scrub_secret_text(turn_res.answer_draft)
        if turn_res.plan_candidates and mode != "read_only":
            merged_steps: List[Dict[str, Any]] = []
            reasons: List[str] = []
            for cand in turn_res.plan_candidates:
                merged_steps.extend(list(cand.get("steps") or []))
                if cand.get("reason"):
                    reasons.append(str(cand["reason"]))
            if merged_steps:
                p_res = self.plan_validator.create_immutable_plan(
                    principal=principal,
                    request_id=req_id,
                    raw_steps=merged_steps,
                    impact_summary="; ".join(reasons) or clean,
                    session_id=sess.session_id,
                    chat_id=chat_id,
                    reason="; ".join(reasons) or clean,
                    shadow_preview_only=(mode == "shadow"),
                )
                if p_res.get("status") in {"PENDING_CONFIRMATION", "PREVIEW_ONLY"}:
                    created_plan = p_res
                    if f"`{p_res['plan_id']}`" not in reply_text:
                        reply_text += (
                            f"\n🆔 Mã phương án: `{p_res['plan_id']}`"
                            + (" (Shadow preview)" if mode == "shadow" else " — Mời Sếp bấm Xác nhận 1 lần trên Dashboard để thực thi.")
                        )
                elif p_res.get("status") in {"BLOCKED", "ERROR"}:
                    reply_text = str(p_res.get("message") or reply_text)

        # 10. Validate & return TaskResultV51 contract
        raw_goals = turn_res.goal_ledger or [
            TaskGoalV51(
                goal_id="g1",
                requested_outcome=clean,
                status="PENDING_APPROVAL" if (created_plan and mode != "shadow") else ("PREVIEW_ONLY" if created_plan else "READ_OK"),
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
        elif has_blocked_or_err and has_ok:
            overall_status = "PARTIAL_SUCCESS"
        elif has_blocked_or_err:
            overall_status = "BLOCKED" if all(g.status == "BLOCKED" for g in goals) else ("UNKNOWN" if all(g.status == "UNKNOWN" for g in goals) else "FAILED")
        else:
            overall_status = "SUCCEEDED"

        return self._build_response(
            req_id=req_id,
            now_iso=now_iso,
            reply=reply_text,
            intent="OPERATIONS_TURN",
            status=overall_status,
            goals=goals,
            proposal_id=created_plan["plan_id"] if created_plan else None,
            runtime_name=runtime_name,
            mode=mode,
            session_id=sess.session_id,
            ai_used=bool(
                runtime_name == "zeroclaw"
                or (isinstance(turn_res.usage, dict) and int(turn_res.usage.get("llm_calls") or 0) > 0)
            ),
            extra={
                "plan": created_plan,
                "tool_traces": turn_res.tool_traces,
                "evidence_refs": turn_res.evidence_refs,
                "served_model": turn_res.served_model,
                "usage": turn_res.usage,
                "suppress_outbound": (mode == "shadow"),
                "shadow_only": (mode == "shadow"),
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

        payload: Dict[str, Any] = {
            "reply": scrub_secret_text(reply),
            "ai_used": ai_used,
            "route": "v5_1_shadow" if mode == "shadow" else ("v5_1_zeroclaw" if runtime_name == "zeroclaw" else "v5_1_native"),
            "intent": intent,
            "session_id": session_id,
            "mode": mode,
            "runtime_name": runtime_name,
            "task_result": task_result,
            "proposal_id": proposal_id,
            "dm_notifications": [],
        }
        if extra:
            payload.update(extra)
        return payload
