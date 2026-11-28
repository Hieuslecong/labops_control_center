# 11 — Implementation roadmap and file-level work breakdown

**Revision 3.0 | 27/11/2026 | Baseline review:** `1f3228d9de4de6c9ee1de32e4be1158a904bb539`

## Phase discipline
Each phase: pin HEAD, audit functions and call graph, record source evidence, small patch, isolated test, independent self-review of correctness/security, report actual outputs and GO/NO-GO. Do not implement unverified capability or alter unrelated services. First produce PLAN; only implement when operator authorizes implementation; production deployment separate. Names below are existing at baseline or candidate responsibilities, not mandatory new files.

| Phase / gate | Work | Acceptance |
|---|---|---|
| P0 / G0 | Audit all ingress/mutation/read entrypoints, 42-action baseline inventory, actual HEAD, risk/source/side effects, proposal secret flow, DB and flags | traceability, baseline test output or BLOCKED, architecture ADR |
| P1 / G1 | Unified NL routing and strict Admin gate skeleton (read and write), disable unsafe operational paths until supported | all ingress guarded; real LLM first NL; no dispatch before Admin; exact non-consent controls no model; conversational consent through LLM + backend |
| P2 / G2 | Capability registry, entity and knowledge retrieval, evidence contract, read bundle approval | scoped preview, authorized reads only, relevant chunks, stale/authority tests |
| P3 / G3 | Candidate-only planner, Plan Validator, canonical proposal, admin dual identity, secret lane | no approval prompt/DB proposal during loop; single commit; wrong actor/target/replay denied |
| P4 / G4 | Dispatcher gate, per-action verification, task lifecycle, idempotency/fence, unknown/reconcile | complete catalog coverage or disabled; no false success, no blind retry |
| P5 / G5 | DAG workflows, step-level approvals, proactive SRE, approved knowledge lifecycle | no blanket mutation approval, stop dependency failure, no self-healing, alerts independent |
| P6 / G6 | UX, Dashboard, 9Router budgets/observability, migration and rollback | contract/regression, secret-safe UI, isolated migration, owner tests |
| P7 / G7 | Held-out live eval, threat review, shadow/canary plans, release manifest | zero hard-gate violations, benchmark and release evidence; no production activate |

## File map
| Existing path (under backend/app/services unless noted) | Modify/reuse | Key responsibilities |
|---|---|---|
| zalo_assistant/bot_core.py | modify | handle_command, _try_handle_v4_admin_parity, conversational SSH, natural operation, _cmd_ask: unified ingress; exact controls; operational slash → proposal; no NL bypass |
| assistant_v4/facade.py | modify | handle_natural_message, try_handle_admin_action_intent, create_admin_confirmation_proposal, deterministic fallback, watch parsing; one owner and safe result |
| assistant_v4/agent_runtime.py | modify | NativeAgentRuntime.run_turn, IntentRouter, ModelCapabilityProbe; pure candidate and bounded model loop |
| zalo_assistant/ai_gateway_client.py | modify | API deadline, strict native tool protocol, free-only, usage/provider attribution |
| assistant_v4/secure_tools.py | modify | ToolSpecV4 metadata, execute_tool permit checks, candidate handlers, KB delegate, evidence and bounded read pool |
| assistant_v4/admin_action_catalog.py | modify | AdminActionSpec metadata, validate_action_args, inspect_target_preview, build_confirmation_card, dispatch_confirmed_action; separate canonical preview, verifier contract |
| assistant_v4/approval_service.py | modify | propose_action, confirm_zalo_action, confirm_dashboard_action, switch/cancel, _execute_confirmed, reconcile_stuck_executing; admin approval/permit/digest/secret separation |
| assistant_v4/memory_service.py | extend | scoped session/task refs, context isolation, TTL/revocation |
| assistant_v4/skills_and_connectors.py | extend | canonical KnowledgeBaseService, versioned chunk retrieval; retain SafeOutboundGuard |
| assistant_v4/investigation_service.py | extend | verified RCA, approved read plans, reviewed runbooks, evidence and suggestions |
| assistant_v4/config.py + config/assistant_v4.example.yaml | additive | default OFF flags, strict approval invariant, budget and version |
| event_store, inbox_outbox, notification_policy, task_scheduler, retention_service, worker.py | reuse/audit minimal | event independence, durable queue/owner/fence, schedule policy, no unapproved new action |
| backend/app/db/models.py, session.py, alembic | additive if required | durable state and uniqueness, dual dialect |
| backend/app/api/v1/endpoints/ai_assistant.py, src/app/api/labops/_lib.ts | extend | auth and compatible DTO/API |
| src/features/ai-assistant/components/{assistant-v4-panel,ai-sre-control-view}.tsx | extend | V5 control center and approval UX |
| core domain service(s) | targeted only if needed | verified action result, idempotency/fence, actual postcondition; do not change host config |

Audit actual locations and functions; no gratuitous new modules. Suggested pure helpers for capability view, semantic/evidence contracts, plan validation, approval unit and safe composer may live in existing modules if maintainable. Never implement two execution registries.

## Per-phase deliverables
Audit finding, file/function/line range, reproduction, fix, side effects, tests, migration/compatibility, rollback, actual test output. Update requirements traceability and action matrix. No hidden skip or weakened test. If unsupported verifier, disable Agent action, mark reason. If a blocker prevents safe progress, stop that phase and document. All release gates require verified results, not generated narrative.

## Core implementation order for gate
Define operation classification and permit check before routing changes; write negative tests first (no approval, non-admin, stale, wrong scope). Separate model-safe candidate/DTO before exposing tool schemas. Build read-only approval unit end-to-end before expanding live read. Then mutation commit/dispatch and verification. Only then workflow/proactive/dashboard. Prevent temporary development branch bypasses from reaching production.

## Required implementation delta for ADM-04
- `bot_core.py` / `facade.py`: route authenticated conversational replies with pending context into LLM consent interpreter; distinguish cancellation, modification, new request; remove ordinary OTP UX and legacy semantic bypass; preserve exact non-consent controls.
- `agent_runtime.py` / `ai_gateway_client.py`: dedicated schema-bound consent inference, no tools, bounded latency, sanitized preview, failure stays pending.
- `approval_service.py`: canonical prompt delivery binding, event dedupe, eligibility/risk check, CAS approval/claim, separate Dashboard Step-Up. No sentinel session bypass; no direct model grant. Keep legacy code isolated until cutover.
- `admin_action_catalog.py` / `inbox_outbox.py` / `worker.py`: deterministic mandatory fields and question; persist delivery association, never dispatch on uncertain/unbound reply; no default OTP generation. Audit actual upstream message correlation support.
- `models.py` / migration / API / BFF / frontend: additive consent state and audit fields; migration and rollback per 10. Add tests C07–C14 and evaluate real LLM consent errors before enabling.
