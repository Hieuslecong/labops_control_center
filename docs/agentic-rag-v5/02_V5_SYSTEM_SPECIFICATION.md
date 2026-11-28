# 02 — V5 System Specification (normative)

**Revision 3.0 | 27/11/2026 | Baseline review:** `1f3228d9de4de6c9ee1de32e4be1158a904bb539`

## 1. Mục tiêu và phạm vi
V5 nâng cấp toàn diện AI Assistant V4: hiểu hệ thống và người dùng qua LLM API 9Router; adaptive retrieval; planning; Admin-approved workflows; evidence verification; proactive intelligence; knowledge lifecycle; Dashboard; migration và release acceptance. Một NativeAgentRuntime, không Agent V5 song song. Không mặc định thêm service, framework, queue, vector DB, GPU model hoặc chuyển DB. Giữ SQLite và PostgreSQL. Zalo/Dashboard AI dùng chung policy.

MUST = bắt buộc; SHOULD = mặc định; MAY = có điều kiện. Các contract là thiết kế, không khẳng định implementation hiện có. Giữ hạn chế rủi ro chặt hơn; OTP thông thường thay đổi theo ADM-04 và cutover được phê duyệt. ADM-01 là invariant cao nhất.

## 2. Architecture
```mermaid
flowchart TD
 U[Zalo / Dashboard] --> I[Authenticated ingress + dedup]
 I --> C{Exact control?}
 C -->|Exact cancel / Dashboard callback| G[Deterministic control handler]
 C -->|Natural reply to pending prompt| H[LLM consent interpretation]
 H --> G
 C -->|NL or explicit operation| L[LLM-first for NL / typed explicit command]
 L --> K[Scoped knowledge + cached preview metadata]
 K --> L
 L --> D{Decision}
 D -->|Knowledge answer / clarify| R[Grounded response]
 D -->|Operational read or mutation| P[Candidate + Plan Validator]
 P --> A[Immutable approval unit]
 A --> Q[Deliver immutable preview and ask Admin]
 Q -->|New authenticated reply| I
 G -->|Valid Admin permit| X[Secure execution gateway]
 X --> V[Evidence / action postcondition]
 V --> R
 V -->|New scope or remediation needed| L
 R --> O[Durable outbox / Dashboard]
 E[Existing event-driven monitoring] --> S[Proactive suggestion only]
 S --> L
```

Six logical subsystems: Cognitive Engine, System Intelligence, Agentic RAG, Governed Workflow, Proactive SRE, Agent Management/Evaluation. Three trust planes: intelligence proposes; governance authorizes/executes; reliability/data authoritative. No separate infrastructure by default. Tool runtime cannot access mutation executor without backend-issued permit.

## 3. Approval taxonomy (ADM-01)
| Category | Examples | Approval |
|---|---|---|
| Planning/internal | LLM, approved KB/memory, tool schema, minimal cached metadata/preview | No new Admin confirmation; scoped ACL, no refresh or effects |
| Operational read | live metrics, current quota, log search, report data, runtime diagnosis, requested history | Admin approval before any operation; one bounded fixed read bundle allowed |
| Mutation | quota, account, provision, reverify that writes, incident ack, watch/reminder, config, repo decision, generate/send report with side effects | Admin approval per immutable mutation step; natural-language confirmation if eligible; Dashboard Step-Up for restricted actions |
| Control | natural-language consent interpretation, exact cancel, select bound option, view safe pending status | LLM for conversational consent; deterministic validation and exact controls; no recursive approval; choice is not authorization |
| Existing reliability | existing heartbeat/monitoring, event store, notification policy, scheduler under prior configuration | Continue independently; no new Agent-initiated operational action without approval |
| Unknown | undocumented probe/side effect | Deny until classified |

Requested live data is NOT a preflight exception. Cached state only supports preview, must be timestamped; cannot answer live as if current. Postcondition verification and safety checks that are explicitly part of an approved unit do not require extra confirmation. Follow-up beyond approved tool/target/time/data scope or new mutation needs fresh proposal. Model may plan freely within budget but never acquire permit by itself. No L4 autonomous remediation in stable. Admin consent never grants requester extra data or operation authority.

## 4. Requirements
| ID | Mandatory contract |
|---|---|
| ADM-01 | Every V5 operational dispatch has a valid Admin approval, including reads and explicit commands |
| ADM-02 | One logical approval per immutable unit; exact target, digest, risk, requester/approver/session, expiry |
| ADM-03 | New or changed scope, new mutation, stale relevant preconditions require new approval; no unbound or ambiguous OK |
| ADM-04 | Natural-language Admin approval through LLM; bound event and policy validation; no ordinary OTP; restricted Dashboard Step-Up |
| SYS-01 | Dynamic capability registry from code/flags/authorization/readiness; exact entity resolution |
| INT-01 | Real LLM first for natural language, no legacy semantic bypass; general isolation |
| INT-02 | Preserve goals, negation, constraints, conditions, units and multi-turn references |
| RAG-01 | Canonical authorized knowledge/live/relational retrieval, evidence freshness and provenance |
| RAG-02 | Adaptive bounded loop, invalid tool args fail closed, verified model capability |
| EXE-01 | Candidate pure, deterministic validator, single proposal commit, permit gate |
| EXE-02 | Durable idempotency/CAS/fencing, per-action postconditions, unknown/reconcile |
| WFL-01 | DAG workflow, fixed read units, sequential mutations with step approvals, no silent rollback |
| MEM-01 | Scoped session/task/approved operational knowledge, retention, no private reasoning |
| SRE-01 | Proactive suggestions from existing events, no unapproved probes/remediation, notification quotas |
| SEC-01 | Per-tool ACL, secret isolation, prompt injection controls, no paid fallback |
| UX-01 | Natural Vietnamese confirmation with backend canonical fields, safe delivery, trace |
| MIG-01 | Additive dual dialect, legacy pending isolation, no dual owner, fail-closed rollback |
| OPS-01 | Critical monitoring independent, bounded worker/API load, observable errors |
| EVAL-01 | Existing regressions + hard gates + synthetic real LLM eval, held-out corpus |
| REL-01 | No production mutation/deployment without separate operator authorization and readiness gates |

## 5. Availability and degraded behavior
If LLM unavailable: exact control processing, existing reliability plane and already approved units may continue under valid scope and current permissions. No new NL action from keyword fallback. Explicit deterministic command may create a typed proposal, not dispatch. If model cannot select a tool or policy service down, stop and explain. Unknown target, stale evidence, inaccessible resource, unclear effect or unsupported verifier must not produce executable action. Do not confuse an accepted request with completed provisioning.

## 6. Definition of V5
Alpha: LLM-first + System Awareness + retrieval with approval gate even for live reads. Beta 1: mutation approval/verification/durable state. Beta 2: governed workflows and proactive SRE. RC: UX, migration, full action inventory, tests, live benchmark and release evidence. Stable only after authorized staged operational acceptance (file 13). L4 excluded, not a hidden flag enabled by default.

All constraints and contracts in 03–09 are normative where referenced; 10–13 are execution/acceptance specifications. Do not implement unknown capabilities as fabricated results.

**ADM-04 — Natural-language Admin confirmation (normative, supersedes V4 OTP UX).** No user-facing OTP, confirmation code, `/confirm` syntax, or manual internal action ID in the normal V5 flow. For an eligible operational read bundle or low-impact mutation explicitly enabled by the reviewed risk matrix, an authenticated Admin in a trusted private conversation may approve by natural language (e.g., “Đồng ý”, “Ừ, kiểm tra đi em”, “OK, thực hiện đi”). Every such turn is interpreted by real LLM API using only sanitized canonical pending-unit context, then verified by backend. LLM classification is a consent candidate, not authorization. Ambiguous acknowledgments, conditional acceptance, mixed instructions, negation, quote, unrelated reply, change, or conflicting targets MUST NOT execute. For high-risk/destructive, credential, permission-changing or otherwise restricted actions (including R3/R4), require the existing Dashboard Step-Up and exact typed phrase when policy requires it; no chat downgrade. Step-Up is authentication for the same logical approval, not a second independent consent. Unknown risk or unavailable Step-Up blocks. Preserve the strictest substantive risk restrictions; replacing ordinary OTP UX is an explicit V5 policy change and requires security review, tests and authorized cutover. Legacy OTP endpoints are compatibility-only before cutover; never bypass V5 policy. No ordinary confirmation code is generated or sent in V5.
