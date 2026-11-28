# 05 — Proactive Monitoring, Early Warning, RCA and Notifications

## 1. Two independent paths
Go Agent -> existing collector/rules -> event store -> incident -> deterministic notification outbox. Critical alert not blocked by LLM, ZeroClaw, provider queue or RCA. Parallel optional AI investigation worker receives incident event after durable record, reads tools, drafts evidence-based report. No mutation without approval. Monitor the monitor via independent external watchdog. Do not add full monitoring stack unless evidence current collector insufficient.

## 2. Signals and proposed sampling
| Signal | Collection | Starting interval/trigger | Notes |
|---|---|---|---|
| host heartbeat / agent freshness | existing heartbeat | 5–10s, alert after 3 missed samples (tune) | missing telemetry != physical power loss |
| GPU temperature/margin/power/util/VRAM | NVML/existing agent, optional DCGM passive | 5–10s | device-specific thresholds, active training normal high util |
| XID/ECC/throttle | passive driver/DCGM events if available | event or 5–15s | unsupported fields explicitly unknown; no intrusive diagnostics on active GPU |
| CPU/load/memory pressure/swap | existing agent | 10–15s | sustained saturation not single spike |
| Docker exit/OOM/restarts | event stream or bounded poll | event-driven | correlate with job and container generation |
| disk bytes/inode | existing collector | 30–60s | exact mount ID, reservations, growth |
| SMART/IO errors | existing permitted read collector | ~5min | avoid spin-up/stress/permission broadening |
| network/service/gateway | existing checks | 10–30s | scope timeout, differentiate agent vs host vs control-plane |
| DB lock/write/queue health | existing service | 30s | measure backlog and oldest message |
| backup freshness | job result | configured schedule | external watchdog for missing backup |

Intervals are proposed starting targets; baseline actual polling, overhead, false positives first. Do not change live rules without Admin approval. Freshness TTL tied to sample interval + jitter, per source. Missing samples stale/unknown, do not fill with zeros or mark recovery. Alert latency: t_observed -> t_rule_firing -> t_outbox -> t_provider_accept -> t_delivery_if_known; report separately. Target enqueue p95<=2s after firing only, not guarantee actual delivery.

## 3. Early warning statistics
Start with rolling median/robust MAD baseline, EWMA (configurable alpha), sustained threshold and hysteresis. Use per GPU/device/service and workload regime; require minimum sample count and coverage; do not predict from stale/incomplete series. Disk forecast estimated free bytes / robust positive growth rate over windows (24h/7d where available); if rate nonpositive/unstable or sample insufficient report UNKNOWN, no fabricated ETA. Thermal early warning combines margin to vendor limit, sustained rising trend, power/load and throttle signals; no hardcoded 85/90 universally. Forecast record window, sample count, rate, assumptions, uncertainty, observed_at. Evaluate time-to-warning vs false alarms and missed incidents on replay and fixtures before enabling. No deep model or GPU for initial forecasting. 

## 4. Incident lifecycle
Stable fingerprint = canonical event class + resource ID + scope (not timestamp). Generation increases on confirmed new occurrence. `OPEN -> ACKNOWLEDGED -> RECOVERING -> RESOLVED`; missing telemetry cannot prove recovery. System auto transitions by approved monitoring policy; manual state changes require confirmation. Inhibit dependent notification when parent incident explains missing telemetry; preserve child evidence, do not silence independent security/high impact issue. Example: rack agent offline and GPU metrics stale group under connectivity; no claim host powered off. Reopen if recovery threshold fails; cooldown, hysteresis, maintenance silence with owner and expiry. Incident severity from rules and impact, not LLM. AI may propose escalation but not overwrite rule severity without valid policy.

## 5. Notification ownership, quota and retries
One production outbox owner; shadow never send. Existing V2/V4 ownership cutover preserved and tested. Stable dedupe key incident_id+generation+transition+channel. Provider may be at-least-once; lost acknowledgement leads to UNKNOWN delivery; do not guarantee exactly once. Bound retry, reconcile provider status if supported; quarantine repeated errors. Maintain delivery attempts and budget. User target 3,000 messages/month verify actual cap/reset; reserve critical headroom, aggregate low severity, never silently drop critical alerts; use independent approved backup channel if quota exhausted. Initial policy P0 first immediate, repeat 15–60min while unacknowledged; P1 first after persistence, repeat 6–24h; P2 digest 24–72h; P3 digest; recovery one transition. Escalate on materially worsened severity immediately. Reminder settings approved and tunable. Daily brief 08:00 Asia/Ho_Chi_Minh if existing schedule authorized, no duplicate scheduler. No claim Zalo delivered if only accepted/enqueued.

## 6. Evidence-first investigation
For each incident build bounded context, select reviewed runbook, collect evidence, generate multiple hypotheses, check supportive and contradictory facts, list missing data. Status OBSERVED/SUSPECTED/SUPPORTED/VERIFIED/UNKNOWN. GPU hot + high util + job proves association not root cause; require thermal/power/airflow/cooling evidence and correct device/job association; never stop training automatically. Node heartbeat loss may be agent, network, controller overload or power; no verified power failure without independent evidence. OOM event indicates limit-related kill if source confirms, not necessarily underlying application cause. RCA result: incident_id, observed facts/time, hypotheses with supporting/contrary evidence IDs, confidence rationale, missing info, suggested read-only checks and potential plan candidates. Persist with runbook version; avoid duplicate investigation per generation; rerun on significant new evidence. Do not modify policy based on unreviewed model output.

## 7. External watchdog
Use external dead-man switch (Healthchecks or equivalent approved independent service). Each host/critical worker sends minimal heartbeat only after functional health check, not unconditional process alive. External notification not dependent on same Zalo worker or site power/network. Separate host and control plane check, private ping URL secret, no metadata/PII. Start with period 60s + grace 60–120s if provider supports; confirm available minimum and cost. Ping loss signals missing heartbeat, not cause. Test simulated missed ping on nonprod and recovery, channel failure. Do not expose admin interface to internet or change firewall for watchdog.
