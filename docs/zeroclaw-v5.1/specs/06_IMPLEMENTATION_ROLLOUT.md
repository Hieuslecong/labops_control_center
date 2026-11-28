# 06 — Implementation plan, deployment and rollback

## 1. Principles of implementation
Changes additive, small reviewable commits, no blanket refactor. Preserve current working tree changes. Plan paths relative to actual repo; names below are logical targets not mandate to duplicate existing modules. Existing V4/V5 services and tests are preferred. Deployment/install/migration/live tests require specific operator authorization; not included in this specification authorization. No git push/merge or production toggle without explicit approval. In staging use dedicated temp DB/data dir, fixtures, fake node, mock Zalo, test-only credential. Inspect import side effects before starting app. Do not run load/fault tests against actual lab nodes.

## 2. Work packages and dependency graph
| WP | Scope | Depends | Deliverable / gate |
|---|---|---|---|
| WP00 | Baseline audit, branch/runtime and prompt trace, capabilities inventory | none | BASELINE_REPORT with evidence, blockers, snapshot and test results |
| WP01 | Runtime protocol interface and fixed persona/route regressions | WP00 | Native B comparator, no GENERAL_CHAT |
| WP02 | Version lock, isolated runtime bootstrap, provider/ACP/MCP probes | WP00 | locked artifacts + POC_REPORT, fail closed |
| WP03 | ACP transport adapter, session/run broker, circuit breaker | WP02 | contract tests, cancel/reconnect/late-call tests |
| WP04 | Capability registry and read-only MCP adapter | WP00,WP03 | exact manifest; no mutation routes exposed |
| WP05 | Topology, evidence, RAG, daily briefing, context | WP04 | correct sources/permissions and multi-goal reads |
| WP06 | Action-plan validator, one-click approval, durable executor | WP04 | typed operations, security gates, sandbox only |
| WP07 | Monitoring/RCA/watchdog and event-driven read investigation | WP04 | deterministic alert path remains active on AI outage |
| WP08 | Benchmark A/B/C and independent review | WP01–07 | metrics + raw sanitized traces, GO/NO-GO |
| WP09 | Staging soak, canary, rollback, production change request | WP08 | explicit approval + rollback verified |

## 3. Implementation steps
### Phase 0 — audit and baseline
Read AGENTS.md, docs, git state and relevant V4/V5 implementations. Trace actual calls for user-reported five utterances and capture routing, effective system prompt fingerprint, tool schema count, model route, tool calls, final response status. Check actual shadow mode: does it disable mutation only or all tools? Verify UI label corresponds to backend version and mode. Enumerate every Dashboard admin action and state it as READY/BLOCKED/GAP. Read old reports for operational blockers, verify new state instead of repeating them as fact. Determine whether active DB is SQLite/PostgreSQL and absolute path; record migration strategy separately. Run baseline tests against temp DB only; report commands/output and skipped hardware tests. If user local source not accessible report blocker and proceed with design/fixtures; do not guess.

### Phase 1 — isolated POC
Lock release candidate and actual commit; verify architecture, checksum/digest/provenance and advisories. Use one unprivileged runtime with empty workspace. Test ACP stdio persistent subprocess and WS only if needed; choose based on measured stability/auth/latency. Connect to 9router using approved test route and synthetic payload; no paid fallback. Test model tool calling, tool result roundtrip, structured output, timeout, no-tools degraded behavior. Mount private MCP with a single fixture read and draft-only mock. Test deny arbitrary tool, identity spoof, wrong transport credentials, permissions backchannel, child process shutdown. No production data, no public listener. Commit version lock only when verified.

### Phase 2 — operational read integration
Reuse existing secure tool registry and adapters. Implement runtime interface, session map, bounded queue, active run binding and lifecycle. Add deterministic identity/capability/status/daily brief and scope handling; fix Native comparator too. Extend read tools with exact entity IDs and evidence envelopes. Implement RAG retrieval against reviewed docs; test redaction and version precedence. Add goal ledger, context and persona. Shadow replay fixtures with outbox/DB isolated. Live read-only mode requires approval for access and data minimization before calling external model.

### Phase 3 — action planning and approval
Inventory operation handlers and required pre/postconditions. Implement plan validator and normalized schema; reject unknown operation. Backend creates proposal from authenticated request, not LLM. UI shows exact plan and explicit one-click confirm, no manual OTP; verified callback or authenticated Dashboard. Preserve existing secure legacy workflows until migration authorized; avoid breaking member credential claims. Execute in fake node/sandbox first, verify action state and postcondition, idempotency and reconciliation. Add persisted failure states, audit, cancellation and rollback limits. Test stale target, approval expiry, actor revocation, replay and partial success. Keep write flag disabled.

### Phase 4 — SRE and comparative evaluation
Keep notification path deterministic, measure before/after. Add optional passive GPU signals only after compatibility/overhead checks. Tune incident rules and correlation via replay. External watchdog test with nonprod ping secrets and backup channel. Fix verified RCA claims. Compare native A vs fixed native B vs ZeroClaw C on identical capabilities for B/C, same model, fixtures, limits and randomized order. Review security and benchmark before authorizing canary. Stop if hard gate fails.

### Phase 5 — staging and rollout
Staging full-system simulation with real protocol and mock nodes; integration tests for each action. Rehearse backup and rollback; isolated soak 7–14 days proposed. Verify control plane unchanged. Production approval sequence: (1) authorize runtime service install and read-only data scope; (2) canary Admin-only read path; (3) enable proposal-only after read stability; (4) authorize narrow write action catalog after sandbox proof; (5) active-approved cutover only after acceptance. Each change has separate maintenance approval, not a generic instruction to deploy all. Do not bypass active protected training. Runtime active owner selected atomically; previous pending turns drained or marked UNKNOWN; all already-approved executions remain owned by existing executor; no duplicate outbox. Expand functionality one group at a time. Keep fallback read-only/deterministic. If ZeroClaw C fails superiority/benefit gate, retain fixed Native B.

## 4. Suggested file mapping (adjust to actual working tree)
`backend/app/services/assistant_v5/` or corresponding active package: runtime/base.py, zeroclaw_adapter.py, acp_client.py, session_broker.py, runtime_router.py; mcp/server.py, auth.py, capabilities.py, evidence.py; reuse current secure_tools, approval_service, admin_action_catalog, memory_service, investigation_service, task_scheduler, notification_policy. Extend facade, worker, bot_core, ai_gateway_client, existing endpoints and UI only where required. Store config under existing config directory; tests under current suite conventions. Use `docs/zeroclaw-v5.1/` for ADRs, baseline, source lock, capability inventory, test reports, deployment and rollback. Avoid copying all assistant_v4 modules into new namespace.

## 5. Proposed flags (not verified existing)
| Flag | Default | Effect |
|---|---|---|
| LABOPS_AGENT_RUNTIME | native | choose one runtime |
| LABOPS_ZEROCLAW_ENABLED | false | start adapter only when enabled |
| LABOPS_ZEROCLAW_MODE | shadow | independent safe mode enforced in service |
| LABOPS_AGENT_WRITE_ENABLED | false | deny operational writes through new agent path |
| LABOPS_AGENT_ADMIN_ONLY | true | restrict ingress and tools |
| LABOPS_AGENT_PAID_FALLBACK | false | enforce route at provider too |

Define effective configuration precedence and validation, map to existing settings; reject incompatible combinations, no silent enabling. `shadow` cannot send messages, create prod tasks/proposals or invoke real writes. Feature flags not sufficient authorization; policy checks at business boundary. Avoid duplication if flags exist.

## 6. Deployment template — NOT a command to execute
Candidate service name labops-zeroclaw.service, user labops-ai, binary /opt/labops/zeroclaw/<locked-version>/zeroclaw, config /etc/labops/zeroclaw, state /var/lib/labops-zeroclaw. For stdio runtime use existing worker-supervised isolated subprocess or dedicated broker; do not launch a parallel daemon unnecessarily. For WS use dedicated systemd service, 127.0.0.1 only, no public route. Port candidates 42617/42618 must check conflicts. Run command derived from locked version help; no invented flags. Use NoNewPrivileges, empty capabilities, ProtectSystem=strict, ProtectHome, PrivateTmp, PrivateDevices, writable only private state, MemoryHigh=256M, MemoryMax=512M, CPUQuota=100%, TasksMax tuned. Validate unit via systemd-analyze verify in staging. Restrict network egress with process-scoped mechanism proven on actual kernel; loopback can reach other services, so test endpoint restriction and no credential reachability. Do not change host network/firewall/SSH. Secret files 0600, not in git, env dumps disabled; consider systemd credentials if supported. Check disk/log retention and permissions. Test restart and failure isolation. Do not set ProtectHome exemptions just to read user's project.

## 7. DB migration and rollback
Audit existing additive schema and migration revision, reuse tables when safe. Never copy live SQLite main file via cp alone; use supported online backup API and verify restore in isolated directory, with writer quiescence when necessary. PostgreSQL if actual dialect: supported backup/restore, transactions, locking. Plan schema changes separately and rehearse forward/backward compatibility. No destructive migration in runtime cutover. Existing pending operations and notifications must survive runtime toggle. No auto migration on import. Backups contain sensitive data, permissions and retention enforced. Record preflight, backup integrity, restore checks and exact commands, execute only on authorized target.

Rollback trigger: any unauthorized execution, wrong target, secret leakage, monitoring degradation, cross-session leak, duplicate notification owner, uncontrolled paid fallback, repeated runtime crashes, unacceptable latency or resource consumption. Disable new proposal intake and runtime active owner first; do not kill in-flight execution blindly. Mark uncertain operations UNKNOWN, reconcile via LabOps, drain queue, switch to fixed native/read-only, retain audit and proposal state; stop isolated ZeroClaw after safe drain. Do not revert business data or migrations unless explicitly authorized and rehearsed. Verify dashboard, Zalo commands, alerts, all workloads and storage untouched. Record incident and notify Admin through approved channel.

## 8. Deliverables after implementation
Baseline report, ADR transport decision, version lock, complete capability inventory, module changes, configuration reference with no secrets, migration/rollback rehearsal, unit/contract/integration/security benchmark reports, source traceability matrix, resource budget measurements, operator runbook, risk register and final GO/NO-GO. Each report separates measured result, proposed value and unknown. No fake test evidence.
