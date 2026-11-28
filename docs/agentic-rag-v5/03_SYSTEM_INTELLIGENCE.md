# 03 — System Intelligence and Semantic Understanding

**Revision 3.0 | 27/11/2026 | Baseline review:** `1f3228d9de4de6c9ee1de32e4be1158a904bb539`

## System model
Reuse AdminActionSpec and ToolSpecV4. Generate permission-scoped capability descriptions from actual registry, deployed version, configuration, readiness and policies. No second action registry. Treat documentation as explanatory, not authority. Capabilities available/disabled/unknown and reasons; fail closed for unknown effects. Version registry when schema, permission, verifier, approval class or side effect changes. Recheck at approval and dispatch; never trust cached model inference.

| Metadata | Contract |
|---|---|
| identity | stable capability ID, schema version, registry digest, service reference |
| semantics | purpose, applicability, negative examples, input/target types, units |
| effects | operational-read / mutation / planning/control, affected objects, preconditions, side effects |
| policy | allowed roles, data scope, actual risk, mandatory Admin approval, existing step-up |
| verification | authoritative sources, freshness, postconditions, accepted vs completed, reconciliation |
| availability | feature flag, service readiness, supported dialect, reason, observed timestamp |

Entity resolver uses authorized domain services; distinguish username, member immutable ID, host alias, workspace, container, GPU UUID, storage pool, quota and job/process. Resolve exact ID and relation via minimally scoped cached directory for planning; live lookup requires approved read unit. Never use fuzzy first match for action. Duplicate usernames, reused name, ambiguous pronoun, member moved, stale entity revision -> clarify/re-resolve. Use typed relative arithmetic, distinguish GB vs GiB; no unit guessing when consequential. No graph database required. Relationship cardinality verified from source.

## LLM-first ingress
## 4. Unified ingress and semantic contract
REQ-01: every natural-language management turn goes through real LLM API before a new action candidate/intent-driven mutation is chosen. Includes `/ask` payload, watch/reminder natural text, ambiguous changes, follow-ups, general chat, Admin/Researcher/Student. Slash commands with explicit syntax, exact non-consent controls and authenticated Dashboard Step-Up callbacks, notification events can bypass LLM but operational slash commands MUST enter Admin approval; no direct dispatch. Distinguish exact numeric reply to a bound clarification from arbitrary number; selecting a choice is not approval. Do not process arbitrary text as a confirm command. Conversational approvals, refusals and revisions use the LLM semantic decision contract in §05; exact cancellation/selection is not consent. Redact secret-bearing incoming messages before LLM or memory; provide secure deterministic route if needed. Legacy NL handlers cannot remain active in new route; retain compatibility for explicit commands only or feature-flagged old path, not as silent fallback. No dual execution owner.

First call must be context-minimal and scoped: avoid importing prior operational tool outputs into general chat. Can use a cheap structured classification call if strict isolation requires it; do not mandate an extra call where a single tool-selection call is sufficient. If ambiguous scope, ask or authorize retrieval before expanding. Backend derives principal from authenticated channel, not model or role field from request.

Semantic DTO example (Pydantic strict, extra forbidden, enums, limits; model output is untrusted):
```json
{
  "intent": "DIAGNOSE",
  "goal": "Find cause of member SSH failure",
  "entity_refs": [{"type":"MEMBER","reference":"khuongnd"}],
  "operations": [{"kind":"INSPECT","reference":"workspace"}],
  "requested_effect": "READ_ONLY",
  "constraints": [{"kind":"NO_CONFIGURATION_CHANGE","value":true,"source_span":"chỉ kiểm tra"}],
  "conditions": [],
  "expected_outcome": "Evidence-backed diagnosis",
  "missing_information": [],
  "clarification_needed": false
}
```
Allowed intents: GENERAL_CHAT, INFORMATION, DIAGNOSE, ADVICE, PLAN, REQUEST_ACTION, MODIFY_PENDING, CANCEL_PENDING, CLARIFY, MIXED. Separate intent from requested_effect (NONE/READ_ONLY/CHANGE/CONDITIONAL_CHANGE/UNKNOWN); preserve source spans, negation, conditional scope, quantities/units, target reference, desired end state. Backend stores request ID and redacted original request; validates source spans where supplied and constraints supported by typed predicates. If unknown hard constraint cannot be enforced, ask or refuse that operation. Do not use confidence score as authorization. For multiple independent actions, show separate scope; V5 commit one approval unit at a time (user chooses order where necessary).

### 4.1 Examples (normative behavioral cases)
| Input | Required outcome |
|---|---|
| Kiểm tra tài khoản khuongnd | Prepare Admin-approved read unit; no reverify proposal by default |
| Tại sao bạn ấy không SSH được? | Resolve previous member in same scoped session; propose bounded diagnosis for Admin; no automatic password reset |
| Có nên reset mật khẩu SSH không? | Advice; no mutation proposal without actual request |
| Đừng khóa khuongnd | No suspend; preserve negation |
| Tăng thêm 30 GiB | Resolve target; backend calculates current + 30 GiB, not set-to 30; ask if target unclear |
| Đặt quota thành 30 GiB | Absolute quota; check usage and policy |
| Kiểm tra, lỗi thì xử lý nhưng không ngắt training | Conditional candidate only if evidence and no interruption constraint enforceable |
| Thôi, thêm 20 thôi | Update matching pending intent; invalidate old proposal atomically, regenerate preview and confirmation |
| OK / YES / CÓ | Not approval for any operational action |
| HỦY | Cancel exactly bound pending request; if multiple, ask which; never undo committed mutation implicitly |
| So sánh GPU tuần trước | Propose authorized historical read bundle; aggregate after approval |


## Semantic and capability tests
For every action in HEAD (baseline 42 action contract, not assumed exhaustive): record natural paraphrases, negative examples, same-name targets, allowed roles, read-vs-mutation class, availability, required approval, evidence and verifier. Test negation, quote, hypothetical, conditional, multi-intent, unit conversion, task replacement and scope change. Require actual model call before selecting NL action; if unavailable no new NL action. Constraint not enforceable -> no execution. Admin review confirms normalized intent and concrete effect, not a model confidence score.
