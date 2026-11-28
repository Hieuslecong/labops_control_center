# 01 — Baseline Audit & Architectural Call Graphs (LabOps Personal AI V5)

**Revision:** 3.0 Implementation Verification  
**Baseline Commit SHA Verified:** `1f3228d9de4de6c9ee1de32e4be1158a904bb539`  
**Branch:** `feature/labops-ai-sre-agent-v2`

---

## 1. Repository Baseline & Findings Reconciliation

Audit against `HEAD` (`1f3228d9de4de6c9ee1de32e4be1158a904bb539`) confirmed an existing working LabOps V2/V4 stack across FastAPI backend (`backend/app`), Go host/repo agents (`go/`), Next.js dashboard + BFF (`src/`), and `python-zalo-bot 0.1.9` worker (`backend/app/services/zalo_assistant/worker.py`).

Key V4 architectural gaps closed during V5 in-place upgrade (Phases P0–P6):

1. **Unapproved Operational Reads & Legacy NL Fallbacks (ADM-01 / INT-01):** V4 allowed live host/GPU/job read tools and deterministic regex shortcuts (`/ask` fallback, NL watch parsing) to query live telemetry without Admin approval. V5 unifies ingress through `ExecutionOwnershipState` (`LEGACY_ACTIVE`, `V5_SHADOW`, `V5_ACTIVE`, `MIGRATION_IN_PROGRESS`, `EMERGENCY_DISABLED`, `ROLLBACK_RESTRICTED`) and enforces `strict_read_gate` via `ExecutionPermitV5` before any operational read tool dispatches.
2. **Legacy OTP / `/confirm` UX Replaced by Bounded LLM Natural Confirmation (ADM-04):** V4 relied on 6-character OTP codes (`act4-*` + `/confirm`), causing high mobile friction in Zalo. V5 eliminates ordinary OTP codes and `/confirm` syntax in `V5_ACTIVE`, using a dedicated tool-less 9Router `ConsentInterpretationV5` classifier (`paid_fallback=False`) paired with strict backend deterministic binding (identity, DM 1-1 channel, `inbound_event_id`, `presented_message_ref`, `canonical_digest`, `policy_revision`, TTL, CAS `version`).
3. **Zalo Transport Capabilities (`python-zalo-bot 0.1.9`):** Audited installed package types (`Update.message` guarantees `message_id`, `date`, `chat`, `from_user`, `text`; optional quote/reply metadata sits in `api_kwargs`; outbound `send_message` returns API acceptance `message_id` only and provides no `DELIVERED` or `READ` receipts). Accordingly, `record_proposal_presentation` records `"SENT"`, never fabricated `"DELIVERED"`/`"READ"` receipts, and requires `== 1` active pending unit + `inbound.date >= presented_at` when `reply_to_message_id` is absent.
4. **Postcondition Verification & Async Honesty (EXE-02):** Expanded per-action postcondition contracts across all **42** catalog actions (`ACTION_VERIFICATION_CONTRACTS` in `admin_action_catalog.py`), distinguishing `VERIFIED_SUCCEEDED`, `ACCEPTED` (async provisioning/jobs returning HTTP `202` rather than false `SUCCEEDED`), `PARTIAL`, `UNKNOWN`, and `FAILED`.
5. **Fail-Closed Rollback Boundary (MIG-01):** Post-cutover disable (`v5_ever_activated=True`, `v5_enabled=False`) transitions to `ROLLBACK_RESTRICTED` instead of silently restoring permissive V2/V4 bypass paths (`enforce_v5_ownership_policy` in `config.py`).

---

## 2. Target V5 Governed Architecture & Call Graphs

### 2.1 Unified Ingress, Planning & Pre-Approval Read Boundary

```
Inbound Event (Zalo poll/webhook or Dashboard /v5/* or /v4/*)
  └─> DurableMessageInbox (dedup inbound_event_id; single ingress mode lock)
  └─> ZaloBotEngine.handle_command(...)
        ├─ Control cmds (/help, /start, /link, HỦY, CHI TIẾT, pending /cancel <id>)
        │    └─ Deterministic Control Plane (no LLM, no operational dispatch)
        ├─ Legacy /confirm in V5_ACTIVE -> Rejected (`LEGACY_CONFIRM_DISABLED_IN_V5`)
        ├─ Ownership in {EMERGENCY_DISABLED, ROLLBACK_RESTRICTED, MIGRATION_IN_PROGRESS}
        │    └─ Fail-closed (`OWNERSHIP_FAIL_CLOSED`); independent P0/P1 monitoring stays ON
        ├─ Ownership == V5_SHADOW
        │    └─ Shadow evaluation only (`shadow_only=True`, 0 proposals/OTPs/sends/mutations)
        └─ Ownership == V5_ACTIVE
             ├─ Pending proposal present? -> ActionProposalService.try_handle_conversational_reply_v5(...)
             │    └─ 9Router ConsentInterpretationV5 (tool-less, sanitized canonical_preview)
             │    └─ Backend checks: Admin RBAC + DM 1-1 + event dedup + SENT binding + TTL + CAS
             ├─ Operational slash cmd -> Create bounded V5 Approval Unit (READ or MUTATION)
             └─ NL / /ask -> AssistantV4Facade.handle_natural_message_v5(...)
                  └─ General Chat isolated (`GENERAL_CHAT`: allowed_tools=[], exclude_tool_history)
                  └─ Planning/RAG (`KnowledgeBaseService` ACL-filtered + `MemoryService` scoped)
                  └─ `NativeAgentRuntime` (`candidate_only_mode=True`, `strict_read_gate=True`)
                       └─ Blocked live reads/mutations emit `_candidate` DTOs -> `PlanValidator`
                       └─ `commit_v5_approval_unit(...)` -> `ModelSafeProposalDTO` + Natural Prompt
```

### 2.2 Governed Dispatch, Verification & Recovery

```
Approved Unit (via Natural DM Consent OR Dashboard Step-Up POST /v5/approvals/{id}/approve)
  ├─ OPERATIONAL_READ -> `execute_approved_read_bundle(permit=ExecutionPermitV5, steps=...)`
  │    └─ Bounded parallel read execution -> `EvidenceDTOV5` -> Grounded VN Synthesis
  └─ MUTATION -> `_execute_v5_mutation_with_permit`
       └─ Single-use claim in `v5_execution_records` (unique `approval_unit_id`, `owner_fence`)
       └─ `dispatch_confirmed_action(...)`
       └─ `verify_action_postconditions(...)` across all 42 `ACTION_VERIFICATION_CONTRACTS`
       └─ Outcome persisted (`VERIFIED_SUCCEEDED` | `ACCEPTED` (HTTP 202) | `PARTIAL` | `UNKNOWN` | `FAILED`)
       └─ `reconcile_stuck_executing(...)` reconciles UNKNOWN/crash without blind retry
```
