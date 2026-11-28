# 07 — Security, Admin policy and threat model

**Revision 3.0 | 27/11/2026 | Baseline review:** `1f3228d9de4de6c9ee1de32e4be1158a904bb539`

## Non-negotiable policy
ADM-01–03 are global for AI Assistant: all operational actions including read and mutation require Admin confirmation once per immutable unit, regardless requester role or channel. Existing stricter approval conditions remain. Policy is enforced at tool gateway and dispatch boundary; no model-provided role, hash, approval, risk or success trusted. Admin approval is necessary, never sufficient by itself. User must have requested or be authorized for the operation and read disclosure; approval does not elevate user. Separate approval for each mutation and each expanded read bundle; no bypass for high confidence, “em tự xử lý”, P0, emergency, retry, slash, scheduled NL, fallback, legacy parity or rollback. No autonomous remediation in V5.

| Principal / channel | Planning knowledge | Operational proposal | Confirmation | Dispatch |
|---|---|---|---|---|
| Admin DM | authorized scope | yes | bound natural-language consent if eligible; Dashboard Step-Up if restricted | backend only |
| Admin group | public-safe scope only | policy-filtered | never group; private or Dashboard | backend only |
| Researcher/Student | own authorized scope | only authorized request capability | never approve; Admin review if permitted | backend verifies both identities |
| Unauthorized/revoked | deny | deny | deny | deny |
| Model / service callback | sanitized data only | candidate or authorized system event | never | cannot mint permit |

R0 read requires Admin gate for operational read (new V5 policy); R1–R4 substantive risk restrictions preserved, no auto-enable. Conversational consent requires LLM interpretation and server binding; exact non-consent controls remain deterministic. Unbound or ambiguous yes is denied. Group notice must not leak credentials or privileged details. Approver chosen from verified admin identities, not requester text. Handle no eligible Admin and rejection explicitly. Approval attempts rate limit and lock per proposal; rate-limit interpretation and repeated approval attempts. View pending safe status via control plane with ACL. Cancellation of pending requires authenticated owner/admin within scope, never cancels already dispatched effect.

## Threat and mitigation register
| Threat | Control and required proof |
|---|---|
| Prompt injection in KB/log/repo | typed data/authority separation; no instruction execution; adversarial tests |
| Unauthorized read/side effect | RBAC before retrieval, Admin permit before operational dispatch, object ACL |
| Wrong target / units / negation | canonical ID, exact args, constraints, deterministic arithmetic, preview |
| OTP leak via raw propose return | explicit allowlist DTO, secret lane, sentinel checks every model/log/audit/memory path |
| Credential at rest | vault reference, no plaintext in agent records; audit existing encrypted/secure delivery path |
| Group to DM replay | trusted origin and confirm association, actor/session binding, no sentinel exemption |
| Legacy route or fallback bypass | all entrypoints gate, one active owner, flags fail closed |
| Stale approval/TOCTOU | revisions, fresh authorized safety checks, locks/fences, invalidate changed scope |
| Concurrent replay/crash | unique operation IDs, CAS, idempotency, reconcile unknown |
| Timeout late effect | candidate-only loop, bounded pool, fence, no blind retry |
| SSRF/exfiltration | SafeOutboundGuard, allowlist, no arbitrary web/SQL/shell, minimize data egress |
| Paid fallback | verified route policy, actual model attribution, deny unknown route when policy cannot be enforced |
| DoS/notification flood | per-principal/global budgets, event coalescing, protected alert quota |
| False success | action verifier, truthful accepted/partial/unknown status |

## Secret lane
Legacy OTP/typed secrets recognized before LLM and redacted from memory/history/trace. Backend builds secret delivery only for verified destination; model never receives raw proposal dict, confirmation_code, card containing code, private key, password, token or vault output. Ensure error strings/exception telemetry cannot leak. Use allowlist model DTO (deny unknown fields), not regex redaction as primary defense. Secret delivery outbox must follow existing protected policy; audit encryption/retention, no plaintext expansion. If secure secret-delivery path unavailable do not issue/send secrets; no V5 ordinary confirmation code. Do not claim exactly-once Zalo send. Re-present on authorized request only, invalidate stale prompt binding, rate-limit. Legacy OTP handling remains only for migration compatibility; V5 ordinary confirmation generates no code. Audit both requester and approver with digest and decision, no secret. No raw user secrets in benchmark. Test sentinel throughout egress, logs, group, audit, DB and frontend. LLM prompt is not a security boundary.

## Production guardrail
No changes to rack/workstation IP, NetworkManager, DNS/gateway/routing, SSH, WireGuard/VPN, firewall/MikroTik/Pangolin, GPU allocation, storage mounts, quotas, accounts, Docker workspace, production DB, systemd, live slots or `.env.local` during development. No reboot/shutdown. No real Zalo notifications, paid calls, live migrations or production flags without explicit separate authorization. This protects existing platform irrespective of V5 confirmation semantics.

**ADM-04 — Natural-language Admin confirmation (normative, supersedes V4 OTP UX).** No user-facing OTP, confirmation code, `/confirm` syntax, or manual internal action ID in the normal V5 flow. For an eligible operational read bundle or low-impact mutation explicitly enabled by the reviewed risk matrix, an authenticated Admin in a trusted private conversation may approve by natural language (e.g., “Đồng ý”, “Ừ, kiểm tra đi em”, “OK, thực hiện đi”). Every such turn is interpreted by real LLM API using only sanitized canonical pending-unit context, then verified by backend. LLM classification is a consent candidate, not authorization. Ambiguous acknowledgments, conditional acceptance, mixed instructions, negation, quote, unrelated reply, change, or conflicting targets MUST NOT execute. For high-risk/destructive, credential, permission-changing or otherwise restricted actions (including R3/R4), require the existing Dashboard Step-Up and exact typed phrase when policy requires it; no chat downgrade. Step-Up is authentication for the same logical approval, not a second independent consent. Unknown risk or unavailable Step-Up blocks. Preserve the strictest substantive risk restrictions; replacing ordinary OTP UX is an explicit V5 policy change and requires security review, tests and authorized cutover. Legacy OTP endpoints are compatibility-only before cutover; never bypass V5 policy. No ordinary confirmation code is generated or sent in V5.

## Additional threat controls for conversational consent
| Attack/failure | Required mitigation |
|---|---|
| LLM falsely interprets agreement | dedicated constrained schema, exact quote, independent context/binding checks, conservative abstention; high risk Dashboard |
| Fake Admin or group reply | trusted ingress identity reload, DM binding, no user/model role claims |
| Reply to old prompt / late delivery | explicit reply-to or sole current delivered prompt with reliable event ordering; invalidate superseded revision; reject ambiguous order |
| Duplicate/replayed reply | unique consumed inbound event ID, CAS unit version and permit claim |
| Quote/injection/conditional consent | no tool access in classifier, reject mixed/ambiguous decisions; tests for negatives and quoted commands |
| Downgrade of high-risk policy | capability-specific eligibility default deny, preserve Step-Up and typed phrase; approved migration only |
