# 06 — Proactive SRE, events, reports and operational learning

**Revision 3.0 | 27/11/2026 | Baseline review:** `1f3228d9de4de6c9ee1de32e4be1158a904bb539`

## Independence and authority
Reuse Event Store, Incident Engine, InvestigationService, REVIEWED_RUNBOOKS, Notification Policy, Quota Governor, Scheduler, durable inbox/outbox, Watchdog and Retention. Existing deterministic monitoring/alerts run exactly as configured without LLM or new approval per tick. No changes to thresholds, subscriptions, scheduling, watch rules or remediation without Admin confirmation. Existing scheduled behavior is not a new Agent action; audit its original scope and owner. No creation of recurring arbitrary mutation or L4 self-healing. If legacy schedule cannot prove authorized scope, isolate it from V5 and request Admin review. Proactive inference from already available authorized event snapshot may generate advice only; new runtime probes, requested data queries, report generation/sending or state changes require approval. Critical alerts must not wait for AI or approval of unrelated task.

| Event | Deterministic trigger | AI contribution | Next operational action |
|---|---|---|---|
| GPU thermal P1 | Existing threshold + duration | Analyze available evidence, correlation, impact | Admin approves bounded diagnostics; separate approval to stop job |
| Host offline | Heartbeat policy | Correlate affected resources; no stale READY assertion | Admin approves probes; no reboot/SSH host changes |
| Storage near capacity | Existing utilization rule | Explain trend from supplied snapshot | Admin approves history read and separate quota change |
| SSH request overdue | Existing SLA | Prioritize pending requests | Admin confirms each decision/provisioning |
| Repo scan failed | Existing repository event | Explain known failure or missing data | Admin approves diagnostic or rescan if supported |
| Incident old/recovered | Incident policy | Consolidate age, recurrence and evidence | Ack/resolve only after Admin approval, distinguish recovery |

## Episode lifecycle
Stable event correlation key: incident/entity/type/episode/version. Coalesce duplicate events and related dependencies; avoid new proposal per sample. Existing notification suppression, critical reserve, cooldown, P0/P1 intervals and weekly digest precedence preserved. Use deterministic rules for alerting and only invoke LLM on meaningful episode transition or explicit request. Proactive suggestion may appear in authorized review inbox; no unsolicited confirmation-prompt flood, no automatic dispatch. If Admin chooses suggestion, create exact candidate and approve. Stale suggestion must be revalidated; suppress recovery if unverified. When 9Router fails, send existing deterministic alerts; proactive enrichment optional and clearly labeled unavailable.

## Report and watch contracts
Requested report: scope, time range/timezone Asia/Bangkok, recipients, data sources, delivery effects, inclusion policy, format. Operational read approved even if only retrieving history; generating/storing/sending report is mutation if side effects. Existing routine digest preserved, new schedule requires one Admin approval for schedule definition (fixed scope, recipients, cadence, expiry); deterministic recurring execution within that scope only, no discretionary mutation. New Agent live investigation spawned from watch must get own approval. Do not use schedule as bypass. Cancel/modify schedule uses new Admin approval. Control-plane pending cancellation is not schedule cancellation.

## Verified learning
Investigation output separates observed facts, inferred causes, missing evidence, runbook references, recommendation and verification outcome. Save safe episode record; proposed lesson only reviewed after verified results, Admin approval to publish/revoke knowledge; no model self-training. Track false alarms, stale findings, duplicate notifications, time-to-diagnosis, actionable suggestion rate, Admin acceptance and quota impact. No autonomous execution metric interpreted as required. Test monitoring with model down and queue saturated.
