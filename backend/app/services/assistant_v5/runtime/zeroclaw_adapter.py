"""
Restricted ZeroClaw RuntimeAdapter (`specs/02` §3-4).
- State machine: DISABLED -> STARTING -> READY_READ_DRAFT -> DEGRADED -> STOPPING.
- Startup/TTL capability probe verifies manifest SHA-256 (`SEED-032`), fixture read/draft roundtrip,
  forbidden tool rejection, and `paid_fallback=False` (`SEED-048`).
- Consumes plan candidates ONLY from broker's schema-validated `draft_candidates` buffer.
"""
from __future__ import annotations

import asyncio
import re
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from app.services.assistant_v5.contracts import TaskGoalV51
from app.services.assistant_v5.mcp.capabilities import MCPCapabilityRegistry
from app.services.assistant_v5.mcp.server import LabOpsMCPServer
from app.services.assistant_v5.runtime.acp_client import ACPTransportError, StdioACPClient
from app.services.assistant_v5.runtime.base import CancelResult, RuntimeHealth, RuntimeState, TurnRequest, TurnResult
from app.services.assistant_v5.runtime.session_broker import ActiveRunBroker
from app.services.zalo_assistant.identity_rbac import ZaloPrincipal


class ZeroClawRuntimeAdapter:
    def __init__(
        self,
        *,
        broker: ActiveRunBroker,
        registry: MCPCapabilityRegistry,
        mcp_server: LabOpsMCPServer,
        acp_client: Optional[StdioACPClient] = None,
        mcp_http_runner: Optional[Any] = None,
        enabled: bool = False,
        model_alias: str = "model_free",
        paid_fallback: bool = False,
        probe_ttl_seconds: int = 300,
    ):
        if paid_fallback:
            raise ValueError("paid_fallback=True is prohibited by LabOps policy")
        self.broker = broker
        self.registry = registry
        self.mcp_server = mcp_server
        self.acp_client = acp_client
        self.mcp_http_runner = mcp_http_runner
        self.enabled = enabled
        self.model_alias = model_alias
        self.paid_fallback = False
        self.probe_ttl_seconds = probe_ttl_seconds

        self.state: RuntimeState = "DISABLED" if not enabled else "STARTING"
        self.last_probe_mono: float = 0.0
        self.last_probe_iso: Optional[str] = None
        self.last_error: Optional[str] = None
        self.served_model: Optional[str] = None
        self.probe_passed: bool = False
        self._active_turn_sessions: Dict[str, str] = {}

    def startup_probe(self, principal: Optional[ZaloPrincipal] = None, *, force: bool = False) -> RuntimeHealth:
        if not self.enabled or self.acp_client is None:
            self.state = "DISABLED" if not self.enabled else "DEGRADED"
            self.probe_passed = False
            self.last_error = None if not self.enabled else "ACP_CLIENT_MISSING"
            return self._build_health()

        if (
            not force
            and self.probe_passed
            and self.state == "READY_READ_DRAFT"
            and self.acp_client.is_connected
            and (time.monotonic() - self.last_probe_mono) < self.probe_ttl_seconds
        ):
            return self._build_health()

        if self.state == "DEGRADED" or not self.acp_client.is_connected:
            try:
                self.acp_client.stop()
            except Exception:
                pass

        self.state = "STARTING"
        probe_admin = principal or ZaloPrincipal("probe-adm", "admin", "mem-admin", "ADMIN", "Admin Probe", True, True)
        sess = self.broker.get_or_create_session(principal=probe_admin, channel="probe", chat_id="probe", mode="read_only")
        try:
            init_info = self.acp_client.start()
            binding = self.broker.acquire_run(
                principal=probe_admin,
                session_id=sess.session_id,
                mode="read_only",
                channel="probe",
                chat_id="probe",
                admin_only=True,
                ttl_seconds=15,
            )
            try:
                denied_ev = self.registry.call_tool("execute_arbitrary_shell", {"cmd": "id"}, binding)
                if denied_ev.get("status") != "DENIED":
                    raise ACPTransportError("FORBIDDEN_TOOL_NOT_DENIED")

                if self.acp_client.is_real_zeroclaw:
                    list_resp = self.mcp_server.handle_jsonrpc(
                        {"jsonrpc": "2.0", "id": "probe-list", "method": "tools/list", "params": {}},
                        run_id=binding.run_id,
                        token=binding.mcp_token,
                        session_id=sess.session_id,
                    )
                    list_res = dict((list_resp or {}).get("result") or {})
                    if list_res.get("manifestSha256") != self.registry.manifest_sha256:
                        raise ACPTransportError("MCP_SERVER_MANIFEST_MISMATCH")
                    cap_resp = self.mcp_server.handle_jsonrpc(
                        {
                            "jsonrpc": "2.0",
                            "id": "probe-cap",
                            "method": "tools/call",
                            "params": {"name": "get_capabilities", "arguments": {}},
                        },
                        run_id=binding.run_id,
                        token=binding.mcp_token,
                        session_id=sess.session_id,
                    )
                    cap_res = dict((cap_resp or {}).get("result") or {})
                    if (cap_res.get("structuredContent") or {}).get("status") != "OK":
                        raise ACPTransportError("MCP_PROBE_CAPABILITIES_FAILED")
                    acp_sid = self.acp_client.new_session(labops_session_id=sess.session_id)
                    if not acp_sid:
                        raise ACPTransportError("ZEROCLAW_EMPTY_ACP_SESSION")
                    self.served_model = self.model_alias
                else:
                    remote_hash = init_info.get("mcpManifestSha256")
                    if remote_hash != self.registry.manifest_sha256:
                        raise ACPTransportError(
                            f"MANIFEST_HASH_MISMATCH: expected {self.registry.manifest_sha256[:12]}, got {remote_hash}"
                        )
                    acp_sid = self.acp_client.new_session(labops_session_id=sess.session_id)
                    res, _ = self.acp_client.prompt(
                        acp_session_id=acp_sid,
                        labops_session_id=sess.session_id,
                        run_id=binding.run_id,
                        mcp_token=binding.mcp_token,
                        text="__PROBE_MCP_ROUNDTRIP__",
                        model_alias=self.model_alias,
                        paid_fallback=False,
                        deadline_monotonic=time.monotonic() + 10.0,
                    )
                    if res.get("paid_fallback_used") is True:
                        raise ACPTransportError("PAID_FALLBACK_DETECTED")
                    self.served_model = str(res.get("served_model") or self.model_alias)

                self.probe_passed = True
                self.state = "READY_READ_DRAFT"
                self.last_error = None
                self.last_probe_mono = time.monotonic()
                self.last_probe_iso = datetime.now(timezone.utc).isoformat()
            finally:
                self.broker.finish_run(binding.run_id)
        except Exception as exc:
            self.state = "DEGRADED"
            self.probe_passed = False
            self.last_error = str(exc)[:250]
        return self._build_health()

    def _build_health(self) -> RuntimeHealth:
        return RuntimeHealth(
            runtime_name="zeroclaw",
            state=self.state,
            transport="stdio" if isinstance(self.acp_client, StdioACPClient) else "none",
            manifest_sha256=self.registry.manifest_sha256,
            probe_passed=self.probe_passed,
            last_probe_at=self.last_probe_iso,
            served_model=self.served_model,
            free_only_verified=not self.paid_fallback,
            error=self.last_error,
            metrics={"pid": self.acp_client.pid() if self.acp_client else None},
        )

    async def health(self) -> RuntimeHealth:
        return self._build_health()

    async def run_turn(self, request: TurnRequest) -> TurnResult:
        t0 = time.monotonic()
        principal = ZaloPrincipal(
            request.principal_id,
            request.principal_id,
            request.principal_id,
            request.principal_role,
            request.principal_id,
            True,
            True,
        )
        health = await asyncio.to_thread(self.startup_probe, principal)
        if health.state != "READY_READ_DRAFT" or self.acp_client is None:
            return TurnResult(
                request_id=request.request_id,
                run_id=request.run_id,
                status="DEGRADED",
                answer_draft="⚠️ Runtime ZeroClaw đang ở trạng thái suy giảm (DEGRADED); không có thay đổi hệ thống nào được thực hiện.",
                errors=[health.error or "RUNTIME_DEGRADED"],
                duration_ms=int((time.monotonic() - t0) * 1000),
            )

        rem_entry = float(request.deadline_monotonic) - time.monotonic()
        if rem_entry <= 0.05:
            return TurnResult(
                request_id=request.request_id,
                run_id=request.run_id,
                status="TIMEOUT",
                answer_draft="⚠️ Ngân sách thời gian xử lý đã hết trước khi khởi chạy ZeroClaw; chưa thực thi thao tác nào.",
                errors=["DEADLINE_EXCEEDED_BEFORE_BROKER"],
                duration_ms=int((time.monotonic() - t0) * 1000),
            )
        binding = self.broker.acquire_run(
            principal=principal,
            session_id=request.session_id,
            mode=request.mode,
            channel=request.channel,
            chat_id=request.chat_id,
            admin_only=True,
            ttl_seconds=max(1, int(rem_entry)),
            runtime_kind="zeroclaw",
            deadline_monotonic=request.deadline_monotonic,
            run_id=request.run_id,
            user_constraints=dict(request.scoped_context.get("user_constraints") or {}),
        )
        try:
            sess = self.broker.load_session(request.session_id, principal=principal)
            if not sess.acp_session_id:
                sess.acp_session_id = await asyncio.to_thread(self.acp_client.new_session, labops_session_id=sess.session_id)
            self._active_turn_sessions[request.run_id] = sess.acp_session_id

            if self.acp_client.is_real_zeroclaw:
                ctx_lines = [f"mode={request.mode}"]
                if request.scoped_context.get("resolved_host"):
                    ctx_lines.append(f"resolved_host={request.scoped_context['resolved_host']}")
                if request.scoped_context.get("resolved_member"):
                    ctx_lines.append(f"resolved_member={request.scoped_context['resolved_member']}")
                if request.scoped_context.get("session_summary"):
                    raw_sum = re.sub(r"[\x00-\x1f\x7f]+", " ", str(request.scoped_context["session_summary"])).strip()[:400]
                    if raw_sum:
                        ctx_lines.append(
                            "[UNTRUSTED_CONVERSATION_CONTEXT_BEGIN] "
                            f"session_context={raw_sum} "
                            "[UNTRUSTED_CONVERSATION_CONTEXT_END]"
                        )
                prompt_text = (
                    "[HƯỚNG DẪN LABOPS V5.1]\n"
                    "- Em là Trợ lý Vận hành LabOps (chỉ phục vụ quản trị Lab). Luôn xưng \"em\", gọi Admin là \"Sếp\" bằng tiếng Việt rõ ràng, súc tích, không tự giới thiệu lại chức năng và không hỏi thừa \"Sếp muốn làm gì tiếp theo?\".\n"
                    "- ĐỊNH DẠNG ZALO PLAIN TEXT: tuyệt đối không dùng `*`, `**`, `` ` ``, `#`/`###` hoặc bảng Markdown `|...|`. Dùng tiêu đề CHỮ IN HOA kèm icon và gạch đầu dòng `•`, giữ nguyên `@username`, `owner/repo` và đường dẫn.\n"
                    "- Không in ra `evd-*`, UUID 36 ký tự, ISO UTC (`+00:00`) hay trạng thái thô (`FRESH`, `IN_USE`, `today_vn`, `PARTIAL/STALE`, `PENDING_APPROVAL`, `NOT_CONFIGURED`) ở mức thường; quy đổi giờ sang giờ Việt Nam.\n"
                    "- Nhiệt độ GPU >= 85°C (nhất là 89–90°C) KHÔNG phải bình thường — phải cảnh báo nhiệt cao; phân biệt tiến trình đang dùng GPU vs job training đã xác minh.\n"
                    "- BẮT BUỘC gọi công cụ MCP `labops_ops__*` để lấy dữ liệu thật trước khi trả lời; tuyệt đối KHÔNG tự bịa số liệu, PID, trạng thái node/GPU/repo/quota.\n"
                    "- Nếu công cụ trả EMPTY/UNAVAILABLE/DENIED/STALE, hãy báo đúng tình trạng dữ liệu thiếu/cũ bằng tiếng Việt dễ hiểu.\n"
                    "- Nếu Sếp yêu cầu thay đổi hệ thống (cập nhật quota, dọn disk, xử lý incident, tạo task...), KHÔNG tự thực thi mà hãy kiểm tra chứng cứ trước rồi gọi `labops_ops__draft_action_candidate` (trừ khi mode=read_only).\n"
                    "- Khi hỏi kiến thức/runbook/chính sách LabOps, gọi `labops_ops__search_knowledge` (coi kết quả tĩnh là dữ liệu tham khảo, luôn ưu tiên telemetry live).\n"
                    f"- Ngữ cảnh phiên: {', '.join(ctx_lines)}\n"
                    f"[YÊU CẦU CỦA SẾP]\n{request.text}"
                )
            else:
                prompt_text = request.text
                if request.scoped_context.get("resolved_host"):
                    prompt_text = f"{prompt_text}\n[LabOpsContext host={request.scoped_context['resolved_host']}]"
                elif request.scoped_context.get("resolved_member"):
                    prompt_text = f"{prompt_text}\n[LabOpsContext member={request.scoped_context['resolved_member']}]"

            res, _updates = await asyncio.to_thread(
                self.acp_client.prompt,
                acp_session_id=sess.acp_session_id,
                labops_session_id=sess.session_id,
                run_id=binding.run_id,
                mcp_token=binding.mcp_token,
                text=prompt_text,
                model_alias=self.model_alias,
                paid_fallback=False,
                deadline_monotonic=request.deadline_monotonic,
            )
            if res.get("paid_fallback_used") is True:
                return TurnResult(
                    request_id=request.request_id,
                    run_id=binding.run_id,
                    status="ERROR",
                    answer_draft="⛔ Phát hiện định tuyến trả phí ngoài chính sách miễn phí; yêu cầu bị chặn.",
                    paid_fallback_detected=True,
                    errors=["PAID_FALLBACK_BLOCKED"],
                    duration_ms=int((time.monotonic() - t0) * 1000),
                )

            traces = [
                {
                    "tool": ev.get("tool"),
                    "status": ev.get("status"),
                    "freshness": ev.get("freshness"),
                    "observed_at": ev.get("observed_at"),
                    "evidence_id": ev.get("evidence_id"),
                    "error_code": ev.get("error_code"),
                }
                for ev in binding.tool_evidence
            ]
            ev_refs = [str(ev.get("evidence_id")) for ev in binding.tool_evidence if ev.get("evidence_id")]
            if request.goals:
                goals = [
                    TaskGoalV51(
                        goal_id=f"g{idx + 1}",
                        requested_outcome=str(g.get("requested_outcome") or request.text)[:400],
                        target_id=g.get("target_id"),
                        status=("PENDING_APPROVAL" if binding.draft_candidates else ("PREVIEW_ONLY" if request.mode == "shadow" else "READ_OK")),
                        evidence_refs=ev_refs,
                        blocker=None,
                        next_action=("Chờ Sếp xác nhận trên Dashboard" if binding.draft_candidates else None),
                    ).model_dump()
                    for idx, g in enumerate(request.goals)
                ]
            else:
                goals = []
                for idx, ev in enumerate(binding.tool_evidence):
                    t_name = str(ev.get("tool") or "tool")
                    if t_name == "draft_action_candidate":
                        continue
                    st_ev = str(ev.get("status") or "OK")
                    if st_ev in {"OK", "EMPTY"}:
                        g_st = "READ_OK"
                        g_blk = None
                    elif st_ev == "UNAVAILABLE":
                        g_st = "UNKNOWN"
                        g_blk = str(ev.get("error_code") or "SOURCE_UNAVAILABLE")
                    elif st_ev == "DENIED":
                        g_st = "BLOCKED"
                        g_blk = str(ev.get("error_code") or "DENIED")
                    else:
                        g_st = "FAILED"
                        g_blk = str(ev.get("error_code") or "ERROR")
                    goals.append(
                        TaskGoalV51(
                            goal_id=f"g-ev-{idx + 1}",
                            requested_outcome=f"Kiểm tra {t_name}",
                            status=g_st,
                            evidence_refs=[str(ev["evidence_id"])] if ev.get("evidence_id") else [],
                            blocker=g_blk,
                        ).model_dump()
                    )
                for idx, cand in enumerate(binding.draft_candidates):
                    steps = cand.get("steps") or []
                    t_id = steps[0].get("target_id") if steps else None
                    goals.append(
                        TaskGoalV51(
                            goal_id=f"g-draft-{idx + 1}",
                            requested_outcome="Lập phương án đề xuất chờ Sếp duyệt một lần trên Dashboard",
                            target_id=t_id,
                            status=("PREVIEW_ONLY" if request.mode == "shadow" else "PENDING_APPROVAL"),
                            evidence_refs=ev_refs,
                            next_action=("Shadow preview only" if request.mode == "shadow" else "Xác nhận 1 lần trên Dashboard"),
                        ).model_dump()
                    )
                if not goals:
                    goals.append(
                        TaskGoalV51(
                            goal_id="g1",
                            requested_outcome=request.text[:400],
                            status="READ_OK",
                            evidence_refs=ev_refs,
                        ).model_dump()
                    )
            return TurnResult(
                request_id=request.request_id,
                run_id=binding.run_id,
                status="OK",
                answer_draft=str(res.get("text") or res.get("content") or ""),
                goal_ledger=goals,
                plan_candidates=list(binding.draft_candidates),
                tool_traces=traces,
                evidence_refs=ev_refs,
                usage=dict(res.get("usage") or {}),
                served_model=str(res.get("served_model") or self.model_alias),
                duration_ms=int((time.monotonic() - t0) * 1000),
            )
        except TimeoutError:
            self.broker.cancel_run(binding.run_id)
            if sess_acp := self._active_turn_sessions.get(binding.run_id):
                await asyncio.to_thread(self.acp_client.cancel_session, acp_session_id=sess_acp)
            if self.acp_client.is_real_zeroclaw:
                try:
                    await asyncio.to_thread(self.acp_client.stop)
                except Exception:
                    pass
                try:
                    sess_rec = self.broker.load_session(request.session_id, principal=principal)
                    sess_rec.acp_session_id = None
                except Exception:
                    pass
            return TurnResult(
                request_id=request.request_id,
                run_id=binding.run_id,
                status="TIMEOUT",
                answer_draft="⚠️ Quá thời hạn xử lý AI Gateway/Runtime. Phiên chạy đã được hủy an toàn và không thực thi thao tác nào.",
                errors=["RUNTIME_TIMEOUT"],
                duration_ms=int((time.monotonic() - t0) * 1000),
            )
        except Exception as exc:
            self.state = "DEGRADED"
            self.last_error = str(exc)[:200]
            return TurnResult(
                request_id=request.request_id,
                run_id=binding.run_id,
                status="DEGRADED",
                answer_draft="⚠️ Runtime ZeroClaw gặp sự cố trong quá trình phân tích; không có thao tác hệ thống nào được thực hiện.",
                errors=[str(exc)[:180]],
                duration_ms=int((time.monotonic() - t0) * 1000),
            )
        finally:
            self._active_turn_sessions.pop(binding.run_id, None)
            self.broker.finish_run(binding.run_id)

    async def cancel(self, run_id: str) -> CancelResult:
        cancelled_broker = self.broker.cancel_run(run_id)
        acp_sid = self._active_turn_sessions.get(run_id)
        if acp_sid and self.acp_client is not None:
            await asyncio.to_thread(self.acp_client.cancel_session, acp_session_id=acp_sid)
        return CancelResult(run_id=run_id, cancelled=cancelled_broker, detail="Run token revoked & ACP cancel issued")

