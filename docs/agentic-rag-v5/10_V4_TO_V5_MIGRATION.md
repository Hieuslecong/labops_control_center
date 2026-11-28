# 10 — V4 to V5 migration, compatibility and cutover

**Revision 3.0 | 27/11/2026 | Baseline review:** `1f3228d9de4de6c9ee1de32e4be1158a904bb539`

## Inventory and preflight (read-only audit)
Pin HEAD and compare baseline; review working tree and local modifications without reset. Discover effective database URL dialect/revision and path without printing credentials. V4 reports from 25/11 indicate production SQLite at earlier revision and additive 0005, conditional activation; do not assume still true. Inspect migration heads, ORM drift, FK constraints, active writers, worker ownership, pending proposals, schedules, notification quotas, existing session scope, connector/watchdog state. Read production metadata only with authorized access; no live changes.

| Legacy object | Migration handling |
|---|---|
| sessions/messages | preserve safe history, scoped context; do not migrate untrusted raw text into authority; redact legacy secrets per policy |
| pending V4 proposals | inventory; drain only under explicitly authorized pre-cutover policy or cancel/invalidate with audit; never silently reuse old OTP or infer V5 Admin approval; cancel/re-present under the new conversational policy, preserve historical audit |
| EXECUTING / UNKNOWN | fence admissions, reconcile operation outcome; no re-dispatch; operator handles ambiguity |
| tasks/watch rules | retain existing deterministic authorized schedules; audit scope; new discretionary Agent action requires V5 permit |
| KB | preserve approved versions, incremental index rebuild in isolation, ACL/status validation |
| event/outbox/audit | preserve records, dedup keys, retention, notification owner; no data deletion |
| API/slash | explicit compatibility routing, operational commands now create V5 proposal; no legacy direct action bypass |
| configs | additive flags default OFF, fail closed; no new paid route |

## Migration sequence
1. Isolated database snapshot: SQLite online backup API including WAL, verify integrity/FK/content invariants and restore; PG approved isolated dump/restore method. Do not copy live WAL blindly. No production data to external LLM.
2. Additive Alembic revision if required, current head verified, indexes/uniqueness and default state safe. Dry-run/check on representative synthetic fixtures for both dialects, verify previous tables untouched, rehearsal restore; test upgrade from actual supported previous revisions, not only fresh DB.
3. Feature flags OFF, build isolated slots. Shadow V5 runs analysis on approved safe input only; never issue OTP or real confirmation prompts, actual live probes, mutation, real notification or duplicate execution. Compare candidate decisions with baseline offline; do not put raw production data through shadow model.
4. Before authorized cutover, stop new admissions at old owner, drain/reconcile active tasks, invalidate remaining legacy pending proposals with explicit operator policy, record owner fence and expected revision. Preserve deterministic monitoring. No dual execution owner.
5. Switch routing atomically/with verified fencing to one V5 owner; enable strict Admin gate for operational read and write before accepting any V5 requests. Canary users/actions; audit every dispatch and approval.
6. Rollback: stop V5 admissions, fence old grants, reconcile in-flight effects, disable unsafe AI operational routes if prior owner cannot enforce new policy, preserve monitoring/read-only control metadata. Do not return to permissive V4 natural action or direct operational slash bypass. Resume old execution only with explicit authorization AND compatible Admin gate. Preserve additive schema; destructive downgrade separate approved operation. Never wipe data, reset working tree, reboot or change networking.

## Acceptance evidence
Migration report: SHA, dialect/revision before/after, backup verification, row counts/checksums of protected tables (no data values), FK/integrity, restore success, compatibility test, active owner, pending handling, exact rollback rehearsal, remaining blockers. Production authorization separate from implementation. Use existing `docs/assistant-v4/production-preflight.md`, `production-activation-plan.md`, `notification-cutover-protocol.md`, adapt to V5 policy, not blindly execute historical commands.

## Confirmation cutover
Feature-gate conversational confirmation OFF until policy eligibility, ingress binding, delivery correlation and replay tests pass. During shadow no consent execution. At authorized cutover invalidate or drain legacy proposals per explicit operator decision; never translate an old OTP into V5 consent. Disable legacy NL and `/confirm` write paths for V5-owned traffic. If rollback cannot enforce equivalent mandatory Admin approval, pause AI dispatch; never silently restore bypass. Dashboard Step-Up remains available for restricted actions. Keep legacy OTP storage only for historical/compatibility retention; no schema-destructive migration.
