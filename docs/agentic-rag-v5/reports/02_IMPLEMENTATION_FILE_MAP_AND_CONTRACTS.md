# 02 — Implementation File Map & Data Contracts (LabOps Personal AI V5)

## 1. Modified and Added Repository Files (Relative to `1f3228d9de4de6c9ee1de32e4be1158a904bb539`)

| Layer | File | Responsibility Implemented |
|---|---|---|
| Config | `backend/app/services/assistant_v4/config.py`, `config/assistant_v4.example.yaml` | Added `ExecutionOwnershipState`, `ConsentBudgetConfig`, V5 rollout flags (all `False` / `LEGACY_ACTIVE` by default), fail-closed `enforce_v5_ownership_policy()`, `paid_fallback=False` invariant |
| ORM & Migration | `backend/app/db/models.py`, `backend/alembic/versions/0006_labops_personal_ai_v5.py` | Added 17 governance columns to `v4_action_proposals` (`nullable` `nonce_hash` for OTP-free V5 units) + 6 V5 tables (`v5_agent_tasks`, `v5_workflow_steps`, `v5_execution_records`, `v5_evidence_records`, `v5_knowledge_chunks`, `v5_admin_decision_audits`); dual SQLite/PostgreSQL DDL |
| LLM Gateway | `backend/app/services/zalo_assistant/ai_gateway_client.py` | Added `ModelCapabilityProbe` (`tool_calls` support verification) and tool-less `classify_natural_consent()` (`paid_fallback=False`) |
| RAG & Memory | `backend/app/services/assistant_v4/skills_and_connectors.py`, `backend/app/services/assistant_v4/memory_service.py` | Canonical chunked `KnowledgeBaseService` with ACL filtering before ranking, Vietnamese diacritic normalization, version revocation, and `exclude_tool_history` isolation for `GENERAL_CHAT` |
| Runtime & Tools | `backend/app/services/assistant_v4/agent_runtime.py`, `backend/app/services/assistant_v4/secure_tools.py` | Unified single-runtime V5 turn (`candidate_only_mode`, `strict_read_gate`), `ModelSafeProposalDTO` (`extra="forbid"`), `ConsentInterpretationV5`, `ExecutionPermitV5`, `EvidenceDTOV5`, `get_derived_capability_view()`, `execute_approved_read_bundle()` |
| Action Catalog & Verifiers | `backend/app/services/assistant_v4/admin_action_catalog.py` | `V5_STEP_UP_ACTIONS`, `SENSITIVE_DYNAMIC_RISK_ACTIONS` (9 actions), `evaluate_dynamic_risk()`, `redact_v5_secret_lane()`, natural Vietnamese renderers, `ACTION_VERIFICATION_CONTRACTS` (42/42 actions), `verify_action_postconditions()` |
| Approval & Workflow Engine | `backend/app/services/assistant_v4/approval_service.py` | `commit_v5_approval_unit()`, `record_proposal_presentation()`, `try_handle_conversational_reply_v5()`, single-use `V5ExecutionRecord` fencing, CAS cancel/reconcile, `approve_v5_dashboard_unit()`, `WorkflowEngineV5` (`<=8` DAG steps, cycle check, fail-stop) |
| Facade, SRE, Bot, Worker | `backend/app/services/assistant_v4/facade.py`, `investigation_service.py`, `backend/app/services/zalo_assistant/bot_core.py`, `worker.py` | Unified V5 NL ingress, `V5_SHADOW` observation mode, `snapshot_only=True` proactive SRE in V5, slash/control separation, `/cancel` watch gating, `SENT` receipt honesty & inbound metadata forwarding |
| FastAPI & Next.js UI/BFF | `backend/app/api/v1/endpoints/ai_assistant.py`, `src/app/api/labops/_lib.ts`, `src/features/ai-assistant/components/assistant-v4-panel.tsx` | Added `/api/v1/ai-assistant/v5/*` endpoints (`202`/`403`/`409`/`422`), extended Dashboard Step-Up to `R3`/`R4`/`DASHBOARD_STEP_UP` + `typed_confirmation`, added V5 panel controls without breaking V4 |
| Evaluation & Tests | `backend/scripts/eval_v5_live_9router.py`, `backend/tests/fixtures/synthetic_lab_v1.py`, `backend/tests/test_assistant_v5_p1..p7*.py`, plus Alembic head allowlist updates in `backend/scripts/repair_testacc_and_migrate.py`, `test_ai_sre_agent_v2.py`, `test_assistant_v4_phase1_events_queues.py`, `test_milestone4_integration_and_ops.py`, `test_member_username_reuse_and_consistency.py` | Full P1–P7 automated test suite covering 67 Test IDs and 102 synthetic seed cases |

---

## 2. Control Plane HTTP API Contracts (`/api/v1/ai-assistant/v5/*`)

| Endpoint | Method | RBAC / Auth | Status & Contract Behavior |
|---|---|---|---|
| `/v5/status` | `GET` | Any authenticated user | Returns `ownership`, V5 flags, `allows_operational_dispatch`, health, and `knowledge_index` stats |
| `/v5/capabilities` | `GET` | Any authenticated user | Dynamically derived capability view per requester role & feature flags |
| `/v5/knowledge/health` | `GET` | Admin only (`403` non-admin) | Returns canonical KB document/chunk/revocation counts |
| `/v5/approvals` | `GET` | Authenticated user (scoped) | Pending/recent approval units with **zero** `nonce_hash` or OTP fields |
| `/v5/approvals/{action_id}/approve` | `POST` | Admin + Step-Up for `R3`/`R4`/`DASHBOARD_STEP_UP` + typed phrase for `R4` | `200` (`VERIFIED_SUCCEEDED`), `202` (`ACCEPTED`), `403` (RBAC/Step-Up/phrase), `409` (`VERSION_CONFLICT`/invalid state), `422` (validation) |
| `/v5/approvals/{action_id}/reject` | `POST` | Requester/Admin (`403` otherwise) | Cancels pending unit via CAS; returns `409` if `already_executing` |
| `/v5/executions` | `GET` | Admin only (`403` non-admin) | Redacted `v5_execution_records` history and verification results |
| `/v5/audits` | `GET` | Admin only (`403` non-admin) | Redacted `v5_admin_decision_audits` trail (event ID, unit version, digest, decision, model route) |
| `/v5/workflows/{task_id}` & `/cancel` | `GET`/`POST` | Owner or Admin (`403` otherwise) | Returns DAG steps/revisions; `/cancel` invalidates unexecuted steps atomically |
