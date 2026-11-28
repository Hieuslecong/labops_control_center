# 04 — Security, Approval and Durable Execution

## 1. Threat model and hard boundaries
| Threat | Required controls | Verification |
|---|---|---|
| Prompt injection from log/RAG/user | untrusted content, schema, backend policy independent of model | adversarial logs and Vietnamese injection fixtures |
| MCP auto-admit | single approved MCP server, manifest exact hash, no dangerous tools exported | tools/list + forbidden direct call |
| Confused deputy / role spoof | audience-bound service credential, server-authenticated actor/run binding | model sets admin=true -> deny |
| Cross-session or late tool call | admin-only, private session map, scoped run context/revoke, no shared active identity race | concurrent/disconnect tests |
| SSRF / arbitrary network | no generic HTTP tool; endpoint allowlist; reject redirects/unapproved endpoints; isolation verified | denied network probe in isolated environment |
| Credential leakage | least privilege, secret scan and structured allowlist, redact before LLM/log/memory | synthetic canaries never transmitted |
| Unapproved action | no mutation in MCP; approval gateway + policy | direct backend unauthorized actor denial |
| Replay / race | CAS, unique execution key, leases/fencing, no blindly repeated external action | duplicate and worker failure tests |
| Supply chain | version lock, verified digest, advisories/SBOM, disable plugins, no auto update | lock evidence |
| Shadow mutation | distinct store/queue, mutation deny, no external notification | assert state unchanged |

Stable ZeroClaw risk profile empty allowed_tools can be unrestricted; namespaced MCP tools may auto-admit. Permission profiles have different semantics. Do not rely on deny lists to hide mutations. Explicit read/draft-only MCP server; forbid dynamic tool loading, external MCP servers, shell/filesystem/browser/network/admin/config tools. Confirm actual tool manifest and OS sandbox. No public gateway. ZeroClaw must not possess approval/execution credentials. Do not forward general Admin session token through MCP or model. If using OAuth, validate audience, issuer, expiry and scopes, reject token passthrough. See sources [Z3,Z4,M1,O1] in 08.

## 2. Data policy
Default deny, expose typed metrics, minimal identifiers and approved runbook snippets. Real usernames, IPs and topology only if required and authorized; pseudonymize for external model when possible. Never forward student PII (unless separately approved business need), secrets, private key, raw password, auth cookies, environment dumps, raw source code or unbounded logs. Scrub nested values, errors, URL query/header fields, base64-like secrets, stack traces and audit. Redaction before provider, ZeroClaw persistence, and log pipeline; retain authoritative evidence separately with RBAC. API gateway local does not mean provider local. Capture served model, request metadata and billing policy without body secrets. Provider failure on redaction/unknown required policy -> no external call, deterministic fallback.

## 3. Risk policy and approval UX
Use current catalog risk values after mapping; do not silently redefine existing R tiers. Semantics: READ (no mutation), DRAFT (no operational mutation), STANDARD/HIGH (one approved plan), PROHIBITED (cannot approve). Every Agent-proposed operational write, watch/reminder creation/cancellation, approval/acknowledgement requires authenticated one-time human confirmation of an exact plan. Automatic read/monitor/alert under an existing approved standing policy doesn't require confirming every sample. No OTP or manual code. Admin-only first release. For high-risk irreversible actions default deny; no silent widening of V4 policy.

Dashboard authenticated POST confirm: show request meaning, target IDs/display, before/after, units, ordered steps, impact on training/account/storage, preconditions, compensation limits, expiry and failure behavior. Require explicit click; use existing auth+CSRF protections, bind session actor to proposal, check fresh role and step-up existing authenticated session if required (do not invent a manual code). GET/open link never mutates. Zalo may send short opaque link to Dashboard (not bearer approval); no state-changing link query. Only use native callback if verified platform signature + actor/chat + nonce + plan binding; otherwise Dashboard route. Plain “OK”, emoji, text from group, LLM claim, or ambiguous “đồng ý” cannot authorize changes. Multiple pending plans -> explicit selection then one approval click. No ZeroClaw backchannel for mutations; read/draft permissions may be auto-allowed by verified capability policy, never allow_all.

## 4. Canonical action plan
Candidate produced by agent is untrusted. LabOps validates, resolves canonical IDs, checks capabilities and current resource versions, expands composite operations into finite typed steps, computes before/after and impact diff, generates postconditions and compensation options using server registry. Canonical plan uses `contracts/action-plan.schema.json` (illustrative normative semantics; concrete params validated by operation-specific schema). Reject unknown fields/ops, cyclic dependency, unsafe resource, missing required params, invalid units, stale/unavailable prerequisite, side effects not declared, unbounded loops or freeform shell. No LLM instructions as executable code. Compute canonical serialization using RFC 8785 or versioned deterministic serialization tested across components, SHA-256 over immutable plan incl actor, target, params, versions, ordered steps, policy version, expiry. Store hash separately from hashed payload. Use integer bytes for quota or typed unit; reject non-finite numbers. Approval records bind exact hash, principal, time, source/session and expiration. Expiry initial 10 min configurable; not a permission extension. Revalidate live state and role before execution and each step; changes to approved meaning, target, impact or security -> NEEDS_REAPPROVAL. Nonmaterial monitoring fluctuations should not invalidate a plan; define relevant version/preconditions per action.

## 5. Durable states and transaction rules
```text
DRAFT -> VALIDATED -> PENDING_APPROVAL -> APPROVED -> EXECUTING -> VERIFYING -> SUCCEEDED
  |          |              |                |           |             |
  +----------+--------------+----------------+-----------+-------------+--> BLOCKED / FAILED
PENDING_APPROVAL -> REJECTED | EXPIRED | CANCELLED
APPROVED/EXECUTING -> NEEDS_REAPPROVAL | PARTIAL_SUCCESS | UNKNOWN
UNKNOWN -> RECONCILING -> SUCCEEDED | FAILED | PARTIAL_SUCCESS | NEEDS_REAPPROVAL
```
Approval transaction: authenticate Admin, validate expiry and hash, CAS PENDING->APPROVED, insert outbox execution request unique(plan_id,hash), audit atomically. No network mutation inside DB transaction. Worker acquires execution lease/fence, rechecks role/policy and preconditions, records step intent before dispatch, calls existing business service with operation_id/idempotency key, records actual response, verifies postcondition against authoritative live state. Execution ownership unique per plan, lock per target where needed. SQLite CAS and busy timeout bounded; PostgreSQL row locking if actual dialect. Do not assume exactly-once remote effects; if remote target doesn't support idempotency, reconcile observed state before any retry. On timeout/worker crash after dispatch, mark UNKNOWN; no blind retry. On recovery use persisted step results and observed state, not LLM. If target can't safely reconcile, stop and report operator intervention. Compensation only pre-defined, validated, authorized as part of plan; no automatic destructive rollback beyond scope. No rollback claim until verified.

Example pseudocode (not production code):
```python
with db.transaction():
    plan = load_and_lock(plan_id)
    check_actor_policy_hash_expiry(plan, authenticated_actor)
    compare_and_set_state(plan, 'PENDING_APPROVAL', 'APPROVED')
    enqueue_once(plan.id, plan.hash)
    audit_approval(plan, authenticated_actor)
# separate execution worker, no model invocation
for step in approved_steps:
    enforce_fence_and_current_preconditions(step)
    reconcile_or_dispatch_typed_handler(step, stable_operation_id)
    verify_postcondition_and_persist(step)
```

## 6. Preconditions/postconditions examples
| Operation | Required preflight | Postcondition |
|---|---|---|
| quota increase | exact workspace/storage IDs, current bytes, headroom/reservations, policy, active job impact | enforced quota on storage, correct workspace, data unaffected |
| member provision | identity uniqueness, supervisor, authorized target, reservation and capacity | user/workspace records & access verified without revealing secret |
| repo approval | exact repo/request/scan generation and policy | decision stored, enforcement state consistent |
| incident close | incident ID/state, evidence recovery or explicit authorized resolution | correct closed state and audit, no concealed active alarm |
| watch create | valid metric/target/timezone/threshold/persistence | one durable active rule, correct trigger and expiry |

R4 and infrastructure changes forbidden by user policy even if Admin requests through agent. Any actual system-level modification by coding agent (install/deploy/restart/migrate) needs separate explicit operator authorization; user request for specification is not authorization.
