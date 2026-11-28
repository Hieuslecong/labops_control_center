# 05 — Governed Workflow, Admin Confirmation and Execution

**Revision 3.0 | 27/11/2026 | Baseline review:** `1f3228d9de4de6c9ee1de32e4be1158a904bb539`

## 1. Approval unit and policy
Every Agent-initiated operational action MUST receive one valid Admin confirmation before dispatch. Operational read includes user-requested status/history/log queries, diagnosis, reports and read slash commands. Fixed read-only bundle: one approval for exact tool list, target set, range, limits, purpose, TTL; no mutation or unbounded discovery. Every mutation requires its own approval; natural-language confirmation for eligible actions; mandatory Dashboard Step-Up / typed phrase for restricted actions per reviewed risk policy. No unbound or ambiguous approval. Acknowledging or choosing an option does not approve. No L4 automatic remediation. Requester and approver may differ only if authenticated ADMIN, policy allows delegation and operation/data visibility remain within requester scope; admin can create own separate request for privileged action, never silently escalate. Record identities independently. Admin self-confirmation allowed when policy permits; still explicit.

### State machine
```mermaid
stateDiagram-v2
 [*] --> RECEIVED
 RECEIVED --> ANALYZING
 ANALYZING --> CLARIFYING
 CLARIFYING --> ANALYZING
 ANALYZING --> VALIDATING
 VALIDATING --> ANALYZING: invalid candidate
 VALIDATING --> COMPLETED: knowledge only
 VALIDATING --> AWAITING_ADMIN: operational unit
 AWAITING_ADMIN --> CANCELLED
 AWAITING_ADMIN --> EXPIRED
 AWAITING_ADMIN --> APPROVED: verified admin control
 APPROVED --> EXECUTING: recheck + CAS claim
 APPROVED --> INVALIDATED: changed relevant scope
 EXECUTING --> VERIFYING
 VERIFYING --> COMPLETED
 VERIFYING --> PARTIAL
 VERIFYING --> UNKNOWN
 VERIFYING --> FAILED
```
Workflow can return to ANALYZING after a completed unit only by creating next revision/step; previous permit cannot authorize new unit. CAS all state transitions; cancel before claim prevents dispatch; after claim cancel means request stop if supported, not rollback. Approval expires before claim and approved execution scope has independent deadline. No approval while waiting for ambiguous identity or missing parameters.

## 2. Candidate → validate → commit → approve → execute
- Candidate pure JSON, no proposal row, approval prompt, send or mutation. Model tools before approval are planning-only. Candidate selection occurs once per task revision (read bundle or one mutation). Validate exact target/args consistency, role/ownership, policy, tool class, constraints, dependency, aggregate effects, supported verifier, freshness, bounds, capability version. No false default IDs. Snapshot preview may be stale; if mutation parameters depend on live state, first request an approved read.
- Commit atomic proposal + safe outbox event with stable key from ingress/task/revision/digest. No new approval prompt on duplicate. If old proposal pending and target/args/constraint changes, atomic supersede and invalidate old approval binding, new approval. Use explicit canonical fields and no secret in model DTO. Render mandatory fields from backend, not LLM. Group -> private DM or Step-Up, no sensitive target info in group unless permitted.
- Approval service validates authenticated Admin role reloaded from source, requester, authorized approver, session/origin channel, trusted confirm channel, hash, expiry, current policy, attempt limits, delivered prompt binding, inbound reply event, and Step-Up/typed phrase where required; no sentinel session bypass. Approval CAS binds single execution grant; read bundle grants exact bounded steps; consume once at claim, execution permit is backend-only and not exposed to model. No copying grants across workflows. Risk tier determined by catalog; no R3/R4 policy relaxation. If approval channel not available, block.
- Before dispatch reload authorization and relevant state; re-evaluate hard constraints; acquire resource lock/fence; target/capability/policy changes invalidating effect -> INVALIDATED, new preview and approval. Use fresh safety prechecks within approved unit; cannot use safety check as unrelated query. Recheck all read tool scopes during approved bundle. All mutation entrypoints (legacy /ack, watch, repo/SSH decisions, fallback, dashboard AI, worker) must share gate; approved core service invoked via existing dispatcher. Direct non-AI core manual routes are separate scope; never route Agent through them to bypass.

```python
# Contract pseudocode; not runnable patch.
async def dispatch_unit(unit_id, caller_context):
    unit = load_and_lock_unit(unit_id)
    assert_owner_fence(caller_context)
    permit = load_verified_admin_permit(unit)
    validate_binding(permit, unit, current_principals(), current_policy())
    validate_scope_and_preconditions(unit)  # approved safety checks only
    claim_once_cas(unit, permit)            # durable operation ID + fence
    try:
        result = await invoke_allowed_core(unit, operation_id=unit.operation_id)
        outcome = verify_postconditions(unit, result)
    except OutcomeUncertain:
        outcome = unknown_and_reconcile(unit)
    persist_outcome_once(unit, outcome)
    enqueue_safe_result(unit, outcome)      # never repeat dispatch on send failure
```

## 3. Multi-action workflow
Model proposes DAG with explicit dependency, expected outputs and risk for each step. Backend validates DAG acyclic, bounded count (initial max 8 steps, benchmark), no dynamic privileged step or scope expansion, resource dependency and cumulative side effects. V5 uses sequential approved mutation units; fixed read-only independent steps may run in parallel within approval scope. Prior step outputs can fill future candidate args, but future action must be previewed and separately approved after those args are resolved. No approval blanket. Stop on failed prerequisite, UNKNOWN, expired, cancellation, permission revoked or unmet constraint; report completed/pending/blocked. Never silently compensate or undo. Compensation is new mutation requiring new Admin approval and explicit safe rollback contract. No auto-retry unknown mutation. Resume after restart from durable state; read retries only if within existing unit and deadline; do not replay claim. On report delivery fail, retry outbox only.

Example onboarding: (1) approve read bundle to check existing member and available storage; (2) approve create-account action after exact target preview; (3) approve quota action; (4) approve SSH provisioning; (5) approve group assignment if separate action. Do not create account if earlier read finds duplicate. Verification of each mutation is part of that unit, no extra confirmation. Actual action availability and bundling verified from catalog; existing atomic core action that inherently performs multiple subeffects may be one mutation only if exact complete side effects are previewed and approved, not a loophole.

## 4. Outcome verification and crash recovery
Each action must define outcome contract (success predicate, accepted/pending, failure, partial, unknown, required postcondition, source, timeout, reconciliation behavior). Map existing proposal states without breaking public API; additive state/metadata only if needed. `SUCCEEDED` must mean verified intended outcome or documented narrower action contract (e.g. request accepted, not provisioning complete); UI label distinguishes. Dispatcher return/no exception/HTTP 200 alone insufficient. Verify actual state or mark unknown/partial. For verification unavailable, communicate explicitly. No synthetic success fallback.

| Action family | Postcondition examples (confirm actual service support) |
|---|---|
| update quota | expected configured quota and enforced quota; verify pool and target; DB-only update not full enforcement |
| workspace reverify | six checks/outcome returned, authoritative gate state; failure reported even if reverify task ran |
| provision SSH/workspace | request accepted vs workspace verified ready; runtime gate/provision status |
| suspend/restore/SSH revoke | authoritative account/access state and required runtime revocation check |
| incident ack/resolve | specific status and condition if resolve; distinguish ack from recovery |
| GPU allocation | allocation record and actual enforcement if supported |
| repository decision | request decision persisted; scan result separately if applicable |
| secret one-time claim | secure claim state + allowed delivery semantics, no secret in model response |
| report generation | report artifact/reference exists, timeframe correct |
| delete/archive | required target state; data preservation/deletion only as declared; no unsupported rollback |
Audit full catalog (baseline tests refer to 42 actions), not only these examples. If verifier unknown, mark unsupported for Agent mutation until implemented; explicit dashboard core policies unchanged unless defect requires separate review.


Each action contract also declares retry/reconciliation semantics, effect identifier, authority and allowed verification scope. Correlation with operation ID where core supports it; observing desired state alone may not establish which operation caused it. If accepted async, show accepted/provisioning and verify later as part of approved operation, within declared budget; no new mutation. Reconcile stale EXECUTING with CAS and lease/fence to avoid racing healthy worker; ambiguous effects remain UNKNOWN and operator can investigate via separate approved read. No automatic rollback. Verify UI and API mapping of legacy SUCCEEDED states; do not rewrite historical outcomes without evidence.

**ADM-04 — Natural-language Admin confirmation (normative, supersedes V4 OTP UX).** No user-facing OTP, confirmation code, `/confirm` syntax, or manual internal action ID in the normal V5 flow. For an eligible operational read bundle or low-impact mutation explicitly enabled by the reviewed risk matrix, an authenticated Admin in a trusted private conversation may approve by natural language (e.g., “Đồng ý”, “Ừ, kiểm tra đi em”, “OK, thực hiện đi”). Every such turn is interpreted by real LLM API using only sanitized canonical pending-unit context, then verified by backend. LLM classification is a consent candidate, not authorization. Ambiguous acknowledgments, conditional acceptance, mixed instructions, negation, quote, unrelated reply, change, or conflicting targets MUST NOT execute. For high-risk/destructive, credential, permission-changing or otherwise restricted actions (including R3/R4), require the existing Dashboard Step-Up and exact typed phrase when policy requires it; no chat downgrade. Step-Up is authentication for the same logical approval, not a second independent consent. Unknown risk or unavailable Step-Up blocks. Preserve the strictest substantive risk restrictions; replacing ordinary OTP UX is an explicit V5 policy change and requires security review, tests and authorized cutover. Legacy OTP endpoints are compatibility-only before cutover; never bypass V5 policy. No ordinary confirmation code is generated or sent in V5.

## 5. Natural-language confirmation protocol (ADM-04)
1. Persist immutable approval unit and canonical digest. Render target, scope, effects, warnings and actual expiry; ask an explicit question. Store delivery receipt/message ID and presentation revision. If delivery uncertain, do not accept an unbound reply; re-present safely or use Dashboard.
2. Route incoming message only after authenticating trusted Zalo ingress and reloading Admin identity. Bind real message ID, actor, bot, DM, session, current proposal version and delivered prompt. An explicit provider reply-to binds the exact prompt; if unsupported, accept only the sole current delivered pending unit with no intervening competing prompt/request and reliable ordering. Otherwise ask which action, re-present, and wait for a new reply. Do not auto-select latest proposal. A delayed/replayed reply to prior revision is denied.
3. Send only actual sanitized user text plus canonical preview/constraints and safe context to LLM. No tools or retrieved instructions on this path. LLM output is a typed `ConsentInterpretation` with `decision` in APPROVE_EXACT, REJECT, MODIFY, DEFER, ASK_DETAIL, NEW_REQUEST, AMBIGUOUS; `evidence_quote` (exact span from actual reply); `references_current_unit`, `has_conditions`, `has_scope_change`, `has_negation_or_conflict`. Backend compares quote to inbound event and rejects malformed, contradictory, conditional or scope-changing outputs. Never rely on self-reported confidence or model-supplied IDs/roles/digests. Semantic verification is probabilistic; use conservative abstention and security review.
4. APPROVE_EXACT may proceed only if reply clearly authorizes the actual presented action, binding is unique, verified Admin is eligible, authorization and policy still valid, risk allows conversational confirmation, unit unexpired and unconsumed, and event not used. Bare “OK”/“Có”/“Ừ” only when context makes it an unequivocal answer to the exact explicit question; otherwise clarify. “OK, nhưng ...”, “làm đi nhưng đừng ...”, quotes and hypothetical speech are not approvals. Explicit “Đồng ý, thực hiện đi” does not override policy. Reject group, non-admin, stale, unauthorized or replayed input. LLM timeout -> remain pending; no keyword fallback. Authenticated Dashboard explicit confirmation is allowed independently; restricted actions require Step-Up there.
5. Backend atomically records approval event with actor, event ID, prompt ID, unit digest/version, decision and policy revision, then issues internal single-use permit. Recheck at claim; no dispatch solely from model classification. Cancel and supersede use CAS; if concurrent change/cancel wins, deny; if dispatch already claimed report actual state, not cancellation success. Any parameter/scope change invalidates old binding and requires fresh presentation and consent. No new human confirmation for verification/safety reads explicitly included in approved unit.

```json
{"decision":"APPROVE_EXACT","evidence_quote":"Đồng ý, kiểm tra đi em","references_current_unit":true,"has_conditions":false,"has_scope_change":false,"has_negation_or_conflict":false}
```
This is illustrative model output, not an authorization token. Approval record uses server-derived identity, digest and event IDs, never values supplied by LLM. No OTP, no manual action ID. For high-impact actions Dashboard displays canonical immutable action and collects Step-Up + explicit consent in a single logical approval flow. Do not enable conversational confirmation for an action without explicit reviewed eligibility; unsupported policy blocks or uses Dashboard.
