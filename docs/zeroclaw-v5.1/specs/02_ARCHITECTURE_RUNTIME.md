# 02 — Architecture & Runtime Integration

## 1. ADR-001: Restricted external runtime
Accepted for POC only. Giữ LabOps control plane, existing Go Agent, Zalo, Dashboard, DB, event store, scheduler. ZeroClaw là reasoning worker; chỉ đọc và draft plan. Không fork, không multi-agent, không SOP/scheduler/channel mới, không plugin/browser/shell. Native V5 giữ làm comparator; deterministic/read-only fallback, không chạy lại mutations.

```mermaid
flowchart TD
  U[Zalo / Dashboard] --> I[LabOps Auth + Inbox + Session]
  I --> R[Operations Router]
  R --> F[Deterministic handlers]
  R --> A[Runtime adapter]
  A --> Z[Restricted ZeroClaw]
  Z --> M[9router model gateway]
  Z --> T[Private MCP read and draft tools]
  F --> B[LabOps business services]
  T --> B
  A --> V[Plan validation and goal ledger]
  V --> P[Admin approval page]
  P --> E[Durable execution worker]
  E --> B
  B --> N[Go agents and authoritative DB]
  N --> D[Monitoring and event store]
  D --> O[Notification outbox]
  D --> A
  O --> U
```
Read path không đi qua approval. Execution path không gọi LLM. Shadow path tách biệt khỏi P/E/O production.

## 2. Version lock / protocol gate
Candidate ZeroClaw v0.9.0 (release page 27/11/2026, short SHA 6c78ba5). Stable docs xác nhận ACP stdio, gateway WS `/acp`, MCP bundles; không xác nhận schema của đúng tag bằng executable. Trước khi tích hợp: fetch tag/source, full commit, asset architecture/OS, signature hoặc checksum provenance nếu upstream cung cấp; ghi sha256 artifact, SBOM, feature set, vulnerability scan, SDK exact version. Không tải/cài bằng curl|sh, không chạy installer chưa đọc. Nếu không xác minh provenance, không deploy. Xem `templates/version-lock.yaml`.

### ADR-002: Transport decision (POC)
Ưu tiên thử ACP stdio dài sống với một subprocess chuyên trách; không mở gateway nếu không cần. So sánh ACP over WS loopback nếu cần lifecycle, streaming hoặc multiplex. Gateway Chat chỉ thử khi contract rõ ràng và principal/session controls đạt. Một transport active sau gate. Đây là thay đổi so với đề xuất WS mặc định: giảm bề mặt network và auth; WS vẫn là phương án hợp lệ nếu đo thấy lợi ích. Không khởi động process cho mỗi tin nhắn nếu có thể tái sử dụng an toàn. Kiểm tra command flags bằng `--help` của binary lock, không đoán.

ACP JSON-RPC: initialize -> session/new -> session/prompt -> session/update(s) -> response; hỗ trợ cancel theo version. Phải kiểm tra request ID, notification mapping, server-initiated permission requests (deny mặc định; chỉ auto-allow read/draft đã kiểm chứng), malformed JSON, stdout diagnostics, bounded buffer, EOF, cancellation; stdio stderr không được lẫn protocol. WS: Authorization header, loopback, no token query, authenticate before upgrade, max frame, connection timeout, ping, no public reverse proxy. Không expose gateway/MCP qua Pangolin hoặc Dashboard route public.

### MCP contract gate
ZeroClaw là MCP client, LabOps server chỉ expose read/draft. Theo stable docs `mcp_bundles` grant server; ACP cần `agents.<alias>.acp_enable_mcp=true`. Tool names được namespace server__name. Không giả định `initialize.mcpCapabilities` là bằng chứng tools đã load: gọi tool fixture end-to-end. MCP transport HTTP dùng Streamable HTTP nếu version negotiation phù hợp; official Python SDK ASGI mount được, nhưng pin compatible release và kiểm thử lifespan/session management. Phương án mặc định private listener riêng, không mount trên public ASGI listener. Có thể dùng stdio MCP bridge credential hạn chế tới internal business adapter nếu giảm bề mặt. Không cho child process tự đọc production DB credentials.

## 3. Startup probe và state
`DISABLED -> STARTING -> READY_READ_DRAFT -> DEGRADED -> STOPPING`. Probe: binary lock match; protocol init/version; exact tool manifest hash; successful fixture read and provider tool round trip; verify deny forbidden and no sensitive fields; latency; runtime mode. If missing MCP or model tool calling: mark DEGRADED; no generic chat fallback. Liveness process != readiness. Cache capability probe with TTL; rerun on config/model/version change. Probe live data only after read-only authorization. Record sanitized results, served model, paid policy, request count.

## 4. Runtime adapter contract (pseudocode)
```python
class RuntimeAdapter(Protocol):
    async def run_turn(self, request: TurnRequest) -> TurnResult: ...
    async def cancel(self, run_id: str) -> CancelResult: ...
    async def health(self) -> RuntimeHealth: ...
```
TurnRequest created by LabOps, not LLM: request_id, run_id, principal_id, channel, chat_id, session_id, mode, deadline, scoped context, capability manifest version, data policy. Never pass real credential through model prompt. TurnResult: status, answer_draft, goal ledger, typed plan candidate (if any), tool traces/evidence refs, usage, served model, errors. ACP streaming text is presentation only; plans must be obtained from schema-validated draft tool result (not parse markdown). Backend owns association between draft and authenticated originating turn.

## 5. Session/identity isolation
One Admin in first release, no student/teacher access. ZeroClaw principal is constrained service identity, not an Admin account. LabOps authenticates the human via existing RBAC; broker maps inbound authenticated actor to internal run and ACP session. Reject model-supplied `principal_id`, `role`, `admin` as proof. First release: serialize turns (including incident investigations); use one private active run context held by broker and associated with MCP credential/connection, time-bounded; no tool calls accepted outside active run. If chosen runtime cannot reliably bind late MCP requests to active run, use per-run isolated session+credential or subprocess, or disable MCP until verified. Do not infer ownership from only `sessionId`, global active principal or text. End/revoke run context before next run; drain in-flight calls; reject late calls; on disconnect mark UNKNOWN and reconcile; do not replay request automatically. No session listing or loading outside server-side mapping. Restrict cwd to empty private workspace. Stable ZeroClaw auth docs identify incomplete principal scoping for some session methods; gateway never directly accessible to end users. Multi-user future requires separate ADR and independent tests for cross-user isolation.

ACP working history is not ZeroClaw long-term memory. LabOps memory is authoritative; bounded task context injected each run, no duplicate transcript dumps. If using persisted ACP history, do not replay same history twice. Reset/rotate ACP sessions on ownership/policy change, TTL, context limit, rollback. Retention and deletion apply to ACP store as well; avoid storing secrets in the first place. Record session_map without raw token. Never use user memory to authorize action.

## 6. Routing and modes
`IDENTITY`, `GREETING`, `CAPABILITIES`, slash command, confirmation/cancel: deterministic. `ADMIN_BRIEFING` and clear read intent: direct tools. Remaining operations: LLM Agent Path, using scoped capabilities. OOS: polite decline; no GENERAL_CHAT. Followup resolution from task context, not raw regex for mutation. Normalize Vietnamese Unicode and typo hints without silently changing canonical username/ID. Composite requests split goals with dependencies. If scope unclear, retrieve context/read tools, then ask only necessary question. A query containing greeting + task must not drop task.

Modes: `off/native`, `shadow` (zero production drafts/tasks/watch writes/notifications), `read_only`, `proposal_only`, `active_approved` (backend executes), all behind existing flags or additive flags explicitly mapped. Mode enforced at business boundary, not model. Shadow must have isolated state DB/outbox/credentials and fixtures or authorized sanitized reads; never consume active quota or send message. Only one owner per inbound event. Active mode may still be degraded for subset of tools.

## 7. Budgets and resilience
Initial budgets: queue size 32, single AI turn, request <=4 normal and <=6 investigation if within deadline, tool calls <=8 normal/12 incident, max result 16 KiB per tool, total context capped by provider and explicit token budget. 25s simple/90s complex target, hard deadline based on measured provider behavior; use monotonic clock, pass remaining budget to every call, no blocking HTTP in event loop. Configure max token count and no paid fallback at 9router, verify billing metadata if available; unknown billing -> fail closed for free-only policy. Separate alert worker queue and priority; one queued job per incident generation; bounded retry with jitter only for safe reads and before mutation. Circuit breaker with half-open single probe. If provider/tool unavailable, return useful partial/read results and specific failure. Never fallback replay a write or duplicate proposal. No indefinite loop; no-progress detection, cancellation, persistent run ledger.

## 8. Process isolation
One dedicated unprivileged user and service/subprocess, no Docker group, no sudo, no GPU devices, no production files/mounts, no SSH agent, no inherited broad env. Read-only config/identity and binary; writable private runtime dir only; secrets via approved mechanism, 0600 files and redaction. Egress allowlist only approved loopback endpoints (if 9router remote, explicit authorized endpoint); verify process isolation, do not edit host firewall/routing. Same-host loopback alone is not sufficient auth. If egress restriction cannot be proven with current environment, fail POC security gate. Use cgroups/systemd if verified, MemoryHigh/Max, CPUQuota, TasksMax, journal rate/rotation. Never modify current service units without approval. Dedicated staging endpoints port conflict checked. See rollout.
