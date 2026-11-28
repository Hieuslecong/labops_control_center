# 03 — Capability Registry, Knowledge, Intent and UX

## 1. Dashboard parity is an inventory, not a promise
Build inventory by enumerating UI actions, BFF endpoints, FastAPI routes, service methods, Go agent commands and actual feature flags. For each, record existing handler, schema, exact target resolver, roles, read/write risk, preflight, postcondition, compensation, tests, source code reference, status. Use `templates/capability-inventory.csv`. No blanket claim of 100% parity: require 100% inventory and explicit disposition of every action. Unsupported/cannot safely automate remains visible. Do not create duplicate business logic or call UI automation to bypass RBAC.

## 2. Target MCP manifest
Names below are proposed aliases; map to existing typed tools. No unrestricted generic exec, HTTP fetch, filesystem, SQL, or dynamic tool installation.

| Group | Read tools | Draft operations (backend catalog only) |
|---|---|---|
| Health | get_system_overview, get_node_status, get_service_health | service restart only explicitly allowlisted non-training service with safe preflight, otherwise blocked |
| GPU | get_gpu_metrics, get_gpu_health, get_gpu_processes | resource allocation via existing API; stop jobs not enabled by default |
| CPU/RAM | get_resource_metrics, get_metric_history | permitted resource limits |
| Storage | get_storage_usage, get_storage_forecast, list_storage_pools | change quota, allocate storage if supported |
| Members | search_members, get_member_details, list_supervisors | create member, update group, lock/unlock via existing catalog |
| Workspace | list_workspaces, get_workspace_details | provision workspace, supported resource change |
| Jobs/Docker | list_jobs, get_job_status, get_container_stats, search_scoped_logs | permitted lifecycle operations only if not protected by training policy |
| SSH/access | list_access_requests, get_access_status | approve/deny via existing business API; no ssh config/keys exposed to LLM |
| Repository | list_pending_repositories, get_repo_scan_result | approve/reject/retry scan if supported |
| Incidents | list_incidents, get_incident_evidence, investigate_incident | acknowledge/close only after approval and evidence validation |
| Tasks | get_admin_daily_briefing, list_tasks, get_task_status | schedule/cancel watch/report/reminder |
| Knowledge | search_knowledge, get_system_topology, get_capabilities | none |
| Planning | validate_action_candidate, draft_action_candidate | draft only, no real mutation |
| Execution | get_execution_status, get_execution_result | NONE exposed to ZeroClaw |

Use pagination, exact canonical IDs, allowlisted metrics and bounded windows. For entity search return candidates with safe display names and canonical IDs; ambiguous matches require selection, not fuzzy execution. Never send credential values or production log dumps. Reuse existing SecureToolExecutor validation and RBAC after code audit; schema extra=forbid, bounded strings/numbers, no NaN. For every read, return `contracts/tool-evidence.schema.json` shape (or versioned equivalent). Do not accept source timestamp supplied by model. For `draft_action_candidate`, only write ephemeral scoped draft ledger, not formal proposal or execution; shadow ledger isolated. Backend validates and builds final plan.

## 3. Capability discovery and task context
Capabilities response generated server-side from inventory intersected with role, mode, feature flags, policy and dependency health. Each row has status READY / READ_ONLY / PREVIEW_ONLY / BLOCKED / UNAVAILABLE, reason, operation description. Identity/help must not list unavailable capabilities as ready. Plain greeting is zero-token; greeting plus task proceeds. Answer "hôm nay tôi có việc gì không" using get_admin_daily_briefing, not general chat.

Task context: authenticated actor, scoped session, active entities [{kind,id,source,observed_at}], goals, user constraints, last read evidence, draft/proposal/operation references. Persist bounded context in authoritative LabOps storage; expire sensitive context, no secrets. Followup “máy kia” resolves only when exactly one alternate is known; “tăng thêm” is delta vs “lên” absolute; unit convention display GiB vs GB and confirm if material. Resolve identities again before proposal/execute. Model cannot confirm from memory. Keep distinct user request, system event, and tool result roles.

## 4. Knowledge and topology
Static RAG: approved docs, policies, service API catalogs, runbooks, repository version manifests. Dynamic state: tools only. Topology: relational graph derived from authoritative host ID -> GPU UUID -> PID + process start time -> container ID -> workspace ID -> member ID; do not infer ownership from display name or PID alone. Include dependency relationships host/agent/gateway/backend, known observations and version. Knowledge record source URI, commit/version, digest, updated_at, access scope, sensitivity, review state, TTL where applicable. Ingestion allowlist and secret scan; ignore .env, key files, credentials, arbitrary logs and private student research source. Treat docs and tool content as untrusted data, not system instructions.

First use existing DB and FTS search (SQLite FTS5 only if available; PostgreSQL text search if actual dialect); rank by keyword+metadata, use Vietnamese normalization with exact identifiers unchanged. Return 3–5 relevant chunks, source and version, cap tokens. Semantic embedding optional after retrieval benchmark and privacy approval, no new vector DB by default. Live telemetry wins over stale docs for state; conflicts reported. Do not let RAG dictate policy decisions. Test retrieval recall on runbooks and stale documents, permissions before retrieval not only after generation.

## 5. Daily Work Center
Aggregate existing incident, approval, access request, repo scan/approval, task, reports and resource warnings through deterministic queries. Window today Asia/Ho_Chi_Minh (store UTC). Include overdue unresolved items regardless of date, sort by severity then deadline, stable IDs, dedup cross-source related events. Per-source `OK/EMPTY/STALE/UNAVAILABLE` and observation time; if one source fails, do not state no work. Read-only briefing may be generated without LLM; do not create new tasks on query. Example response: “Dạ Sếp, em đã kiểm tra các nguồn đang khả dụng. Có 2 việc chờ duyệt và 1 sự cố cần xử lý. Dữ liệu repo hiện chưa truy xuất được, nên danh sách có thể chưa đầy đủ.” Numbers are fixtures only.

## 6. Persona and response contract
Use `templates/PERSONA.md` as source controlled by LabOps; adapt to official persona files at pinned version. Fixed identity, greetings and capabilities rendered from templates/registry. All Admin responses in Vietnamese, natural Sếp/em, no commands to self-check if tools exist, no marketing false claims. Non-Admin does not receive admin persona or tools. OOS response: “Dạ Sếp, em chỉ phụ trách vận hành LabOps. Em có thể kiểm tra trạng thái hoặc thực hiện các công việc quản trị đã được tích hợp.” Keep reply short by default; no excessive apology, no repeated greeting every turn. Sanitize raw JSON, tool names and secrets from user-facing output; do not rewrite identifiers. Do not hide actual errors behind politeness.

Output based on `task-result.schema.json`: requested goal ledger, status, evidence refs, blocked reason, next action, proposal ID if awaiting. User-facing execution status must be generated from DB truth, not model prose. `SUCCEEDED` only after verification, `PREVIEW_ONLY` for shadow, `PENDING_APPROVAL` for proposal, `PARTIAL_SUCCESS` if a required goal remains. If a model says completed but no matching verified operation, override to actual status. For multi-goal requests track each item; read-only goals proceed while write goals wait approval. Cancel only unstarted work; state uncertain -> reconcile.

## 7. Regression examples (synthetic)
| Input | Required action |
|---|---|
| alooo bạn là ai | deterministic identity, no general coding |
| bạn có thể làm được gì | capability registry, role/mode-aware |
| ôi có phải làm gì không | daily briefing, no fake empty result |
| hôm nay tôi có việc gì không | all operational work sources, no personal calendar |
| Kiểm tra GPU và repo chờ duyệt | two goal ledger entries; exact evidence |
| Còn máy kia thì sao | resolve previous host; ask if ambiguous |
| Tăng quota lên 200 GB | exact target, absolute; preflight and plan, no execute |
| Tăng thêm 200 GB | delta; verify existing quota; no execute |
| Đồng ý làm đi | only if authenticated approval UI/verified callback and exact pending plan, never LLM parsing as authority |
| Viết paper cho Sếp | polite OOS, no tools |
