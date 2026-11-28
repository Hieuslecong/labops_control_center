# 08 — Database, state and API contracts

**Revision 3.0 | 27/11/2026 | Baseline review:** `1f3228d9de4de6c9ee1de32e4be1158a904bb539`

## Data model (proposed, not actual schema)
Audit models.py, session.py and Alembic before choosing new schema. Reuse v4 records if semantics fit; otherwise additive minimal records, keep SQLite/PostgreSQL support, FK-safe retention, migrations isolated. No destructive schema downgrade. No table name is a mandate. Store secrets by approved secure reference only. Never persist hidden reasoning.

| Logical record | Required fields and constraints |
|---|---|
| AgentTask | task_id, unique ingress key, requester immutable principal, scope, session/revision, sanitized original goal, semantic DTO, budget/deadline, status/version, lease owner/fence, timestamps |
| WorkflowStep | task_id, step_id, dependency IDs, kind, canonical candidate, target, status, approval_id, operation_id, outcome ref; unique task/revision/step |
| ApprovalUnit | id, task/revision/step, requester, eligible approver policy, actual admin approver (after confirm), origin/confirm scope, canonical digest, capability/policy revision, targets, tool limits, constraints, preview, confirmation mode, delivered prompt binding, expiry, attempts, state/version, idempotency key unique |
| ExecutionRecord | operation_id unique, approval_unit_id unique, claimed_at, owner fence, dispatch receipt, status, verification ref, reconciled_at |
| Evidence | evidence_id, task and scope, source/authority/observed/retrieved_at, version, freshness, status, safe data/ref, limits, TTL |
| KnowledgeChunk | doc_id/version/chunk_id unique, content hash, heading, ACL, reviewed/status, lexical index ref, optional embedding metadata |
| AdminDecisionAudit | requester, approver, unit digest, policy decision, timestamp, status, inbound event ID, prompt ID, unit version and decision, no secret |

Indexes: active task by scope/status, approval expiry/state/admin routing, unique ingress and operation keys, evidence/task and retention timestamps, knowledge active/version/scope. PostgreSQL row locks/CAS; SQLite compare-and-set with unique constraints, transaction boundaries and short writes. Do not hold DB lock across model or external service calls. Atomic supersede old proposal + new proposal/outbox event; atomic claim and grant consumption; durable state before side effect. Define operation idempotency across core adapters; cannot promise exactly-once if device unsupported. Use version/lease fence and reconciliation.

## Proposed typed contracts
Use strict Pydantic DTOs, extra=forbid, enums and bounds; canonical JSON digest over exact fields, deterministic numeric/unit normalization, no unknown metadata used to authorize. Identity, policy, expiry and digest generated server-side. Model can emit candidate only.
```json
{
  "kind": "OPERATIONAL_READ",
  "task_id": "task-demo",
  "revision": 1,
  "purpose": "check SSH connectivity for selected member",
  "target_refs": [{"type":"MEMBER","id":"synthetic-member-01"}],
  "steps": [
    {"step_id":"r1","tool":"get_member_info","args":{"target_id":"synthetic-member-01"},"depends_on":[]},
    {"step_id":"r2","tool":"get_node_status","args":{"host_id":"synthetic-host-01"},"depends_on":[]}
  ],
  "constraints":["NO_CONFIGURATION_CHANGE"],
  "max_calls":2,
  "execution_deadline_s":30
}
```
Names/args illustrative: audit existing schema. Read unit must fix tool/target/field/time range and max calls; if unresolved target, approve narrowly scoped search separately. Mutation unit only one catalog action, absolute canonical args, expected effect, dependencies, constraints, postconditions and bounded safety/verification reads. Store digest binding all these fields, not display text. Permit internal reference created only by verified admin confirmation; never bearer permission sent to model/client.

## API compatibility and UX
Extend existing `/api/v1/ai-assistant/v4/*` and BFF with versioned V5-compatible endpoints or additive DTOs based on audit; not a separate server. Existing clients must get stable safe fields; V5 namespace may expose task list/detail, approval list/detail, approve/reject/cancel, workflow status, evidence and capability/KB/metrics. GET operational data requested via Agent still needs approval; reading own task/approval state is control metadata. Mutating settings or knowledge via Agent needs Admin approval. Server verifies principal from session; never client `role`. Group notification safe summary, DM/Step-Up route. Use opaque cursor/pagination, ACL per object, no direct private token in JSON. SSE/poll status only, no privileged data streaming before authorization. HTTP 202 means accepted, not success; 409 stale/revision, 403 unauthorized, 422 invalid schema, 429 bounded rate, safe typed error. Map legacy API proposal states without mislabeling previous SUCCEEDED; expose `outcome_verified` / outcome kind if needed. Contract tests for V2/V4/V5 compatibility, both dialects, old pending OTP rejection, cross-channel isolation.

## Additive consent records (proposal, not confirmed existing schema)
Extend approval unit with `confirmation_mode` (CONVERSATIONAL or DASHBOARD_STEP_UP), `presentation_revision`, `presented_message_ref`, `presented_at`, `delivery_status`, and `confirm_scope`. Add/extend decision audit with unique `inbound_event_id` scoped to provider/bot, `approver_id`, `unit_id`, `unit_version`, `canonical_digest`, `policy_revision`, `semantic_decision`, `model_route`, `decision_at`, and validation result. Store only redacted evidence span when retention allows. Unique constraints and CAS prevent same message approving multiple units; no plaintext OTP fields needed for V5. Legacy nonce fields remain isolated until migration. Server obtains event ID and identity from trusted ingress; never accept as LLM/client assertions. Dashboard Step-Up callback binds authenticated session and same digest; CSRF and reauth checks apply. No client API can set APPROVED directly.
