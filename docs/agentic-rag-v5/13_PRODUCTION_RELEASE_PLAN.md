# 13 — V5 release management and production acceptance

**Revision 3.0 | 27/11/2026 | Baseline review:** `1f3228d9de4de6c9ee1de32e4be1158a904bb539`

## Release stages
| Release | Required gates | Authority |
|---|---|---|
| Alpha | G0–G2; isolated LLM-first, capability/retrieval, Admin gate for read | implementation authorization |
| Beta 1 | G3–G4; mutation integrity, verifier, durable execution | isolated tests only |
| Beta 2 | G5; workflow and proactive advice, strict per-step approval | isolated tests only |
| RC | G6–G7; migration/recovery, complete tests, live synthetic model eval, threat review | no production activation |
| Stable | authorized operational acceptance and cutover, all blockers resolved | explicit operator authorization separately |

## Release manifest and GO/NO-GO
Deliver HEAD SHA/tag proposed, changed files, dependency lock changes, migrations, API version, flags default OFF, action/capability matrix (all actual catalog actions plus reads), requester/approver policy and test evidence, known unsupported actions, regression report, evaluation report, migration backup/restore proof, rollback rehearsal, security finding status and owner. Include requirement traceability CSV updated to actual evidence; no assertion of PASS without tool output. P0 unresolved -> NO-GO; unsupported capabilities disabled. No silent fallback or rollout of L4. Manual approval of release is separate from per-action Admin approval.

## Operational gates
Check actual DB dialect/revision/drift and migration requirement; backup/restore and active writer plan; watchdog availability; Zalo real platform soak and quota/at-least-once behavior; 9Router live capability, billing/free-only, latency, model acceptance; admin DM/Step-Up acceptance; owner fencing, pending proposal migration and notification cutover. Reports dated 25/11/2026 show CONDITIONAL at that time; verify current state. No production access/change without authorization.

## Canary plan (not executed)
Stage A: isolated shadow with synthetic/reviewed sanitized inputs; no real actions, confirmation prompts or messages. Stage B: authorized narrow Admin canary, approval required even for operational reads; verify no old bypass. Stage C: selected low-risk mutations with verifier and per-action approval; monitor errors, duplicate effects, approval coverage, secret egress, queue and P0/P1 alert latency. Stage D: broader workflows and permitted users only after explicit gate, no R3/R4 policy relaxation. Stop criteria: any unapproved dispatch, wrong target, false success, duplicate mutation, data leakage, owner conflict, paid fallback violation or degraded critical alerts. Pause admissions immediately, preserve records, reconcile in-flight, rollback safely under 10.

## Operator runbook
Before any production command provide exact command, intended effect, affected service, backup, maintenance window, expected result, abort and rollback steps. Operator approves separately. Do not print secrets, change protected network/storage/accounts, reboot, overwrite live frontend slots or reset repository. Monitor health, owner, pending/unknown, queue, delivery and cost. Post-cutover verify all operational dispatch audit records have bound Admin approval. Stable verdict includes unresolved risks, metrics and evidence. Rollback must preserve strict gate or disable Agent operations; existing independent monitoring must continue.

## Additional release gate: natural confirmation
Do not enable conversational consent until reviewed per-action eligibility, trusted ingress/delivery binding, all C07–C14 tests, held-out live consent benchmark and migration/rollback rehearsal pass. Stop on any false acceptance, replay, unauthorized approval or missing Step-Up. Record the explicit policy change from V4 OTP UX; do not silently remove controls in production.
