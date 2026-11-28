# 03 — Security, Dynamic Risk & Natural Confirmation Review (ADM-01 .. ADM-04)

## 1. Non-Negotiable Security Invariants Verified

1. **Mandatory Pre-Execution Confirmation (`ADM-01`):** Operational reads (live metrics/status/logs/history) and all 42 mutations cannot dispatch from `NativeAgentRuntime` (`strict_read_gate=True`) without a validated `ExecutionPermitV5` bound to a committed `V4ActionProposalRecord` (`state == "APPROVED"`).
2. **Identity Linking & High-Risk Step-Up Override (`ADM-02` / Condition §1):**
   - `V5_STEP_UP_ACTIONS = {"bind_zalo_identity", "create_zalo_link_code"}` is unconditionally classified into `DASHBOARD_STEP_UP`.
   - All `R3` and `R4` actions require Dashboard Step-Up (`issue_step_up_token` / `verify_step_up_token`); `R4` (`delete_member_permanent`) additionally requires exact `CONFIRM DELETE <username>` (`C06`). Chat cannot downgrade Step-Up actions.
3. **Monotonic Dynamic Risk Classification (Condition §2):** Nine sensitive actions (`stop_job`, `stop_process`, `release_gpu_reservation`, `reload_v4_config`, `run_v4_retention`, `toggle_vpn_device`, `allocate_gpu`, `decide_repository_request`, `decide_security_scan`) pass through `evaluate_dynamic_risk()`:
   - Active GPU/training jobs, production/ownership config edits, destructive `dry_run=False` retention, security scan overrides over high/critical findings, or unknown target impact elevate `CONVERSATIONAL` -> `DASHBOARD_STEP_UP` or request clarification, and NEVER downgrade catalog risk.
4. **Secret Lane & Prompt Injection Isolation (`SEC-01` / `A13` / `C01` / `R04`):**
   - `ModelSafeProposalDTO` uses `ConfigDict(extra="forbid")` excluding `nonce_hash`, `confirmation_code`, passwords, private keys, and tokens from model context.
   - `redact_v5_secret_lane()` scrubs secret tokens before memory writes, trace logs, group cards, and API responses (`/v5/approvals`, `/v5/executions`, `/v5/audits`).

---

## 2. Natural-Language Confirmation Binding (`ADM-04`)

### 2.1 Why LLM Classification Is Only a Candidate Signal
The 9Router tool-less classifier (`ConsentInterpretationV5`) sees only the sanitized `canonical_preview` and the user reply, outputting one of `APPROVE_EXACT | REJECT | MODIFY | DEFER | ASK_DETAIL | NEW_REQUEST | AMBIGUOUS` along with `evidence_quote`, `references_current_unit`, `has_conditions`, `has_scope_change`, and `has_negation_or_conflict`.

Backend `try_handle_conversational_reply_v5()` rejects execution on ANY of:
- Unrecognized/non-Admin sender, unlinked/revoked principal, or wrong chat/bot/session (`A02`, `C02`, `C12`).
- Group chats (`channel != "zalo"` / `chat_id != approver_chat_id`, `C03`).
- Ambiguous delivery (`delivery_status` not in `{"SENT", "DELIVERED"}` when `reply_to_message_id` is absent, multiple pending units, `inbound.date < presented_at`, or stale/superseded unit, `C08`, `C10`, `C14`).
- Verbatim `evidence_quote` mismatch against user reply, any `has_conditions`, `has_scope_change`, `has_negation_or_conflict`, or semantic decision != `"APPROVE_EXACT"` (`C09`, `C11`).
- Duplicate `inbound_event_id` on `v5_admin_decision_audits` unique key `(provider, bot_id, inbound_event_id)` (`C10`).
- Action requiring `DASHBOARD_STEP_UP` (`C13`).

### 2.2 Explicit Security Tradeoff Disclosure (Natural Chat Consent vs MFA)
Replacing V4's OTP factor with natural-language confirmation (`ADM-04`) improves mobile readability and removes `/confirm` friction for eligible `OPERATIONAL_READ`, `R1`, and un-elevated `R2` units, but **explicitly relaxes factor independence**: conversational consent relies on Zalo DM 1-1 possession + Admin identity binding rather than an independent Web password Step-Up factor. Therefore:
- Conversational consent is NEVER equivalent to Dashboard Step-Up MFA.
- All `R3`, `R4`, `bind_zalo_identity`, `create_zalo_link_code`, and dynamically elevated sensitive actions remain strictly gated behind Dashboard Step-Up.
- Production activation of `v5_natural_confirmation` remains **blocked (`OFF`)** until live free-only 9Router held-out consent accuracy/FAR benchmark passes and the operator explicitly signs off on cutover.
