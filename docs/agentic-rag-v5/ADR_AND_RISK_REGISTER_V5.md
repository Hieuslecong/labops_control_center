# ADR and Risk Register — LabOps Personal AI V5 (Revision 3.0)

**Baseline Commit Verified:** `1f3228d9de4de6c9ee1de32e4be1158a904bb539` (`feature/labops-ai-sre-agent-v2`, working tree clean prior to V5 docs/dev work)  
**Target Upgrade:** System-Aware Governed Agentic RAG & Natural-Language Admin Confirmation (In-Place Upgrade over V4)

---

## 1. Architectural Decision Records (Updated for Approved Conditions)

### ADR-00: Mandatory Admin Gate for Every Operational Action (ADM-01)
- **Decision:** Every Agent-initiated operational action — including live status/metrics reads, telemetry probes, log queries, history/audit lookups, requested reports/watches, and ALL mutations — MUST obtain valid Admin approval before execution.
- **Exception Boundary:** Pure LLM planning, authorized Knowledge Base retrieval, scoped conversation memory, pre-existing cached snapshot metadata for preview (never live probe/refresh), pure control-plane commands (`HỦY`, `CHI TIẾT`, option selection, `/help`, `/link`), and independently configured deterministic monitoring/alerts/schedulers are NOT new operational actions. Unknown side effects fail closed.

### ADR-01: Single Execution Owner & Fail-Closed Ownership State Machine
- **Decision:** Upgrade `backend/app/services/assistant_v4` + `zalo_assistant` in place with ONE `NativeAgentRuntime` and ONE active execution owner. No parallel V5 runtime, microservice, or separate vector DB.
- **Ownership States (`ExecutionOwnershipState`):**
  - `LEGACY_ACTIVE` (pre-cutover V4 default before V5 takeover)
  - `V5_SHADOW` (isolated analysis only; zero OTP, zero confirmation prompts, zero live probes/mutations, zero real Zalo sends)
  - `V5_ACTIVE` (V5 owns routing, LLM-first NL, strict read/mutation gates, ADM-04)
  - `MIGRATION_IN_PROGRESS` (admissions fenced while draining/reconciling)
  - `EMERGENCY_DISABLED` (all AI-triggered operational reads & mutations blocked; independent telemetry/P0-P1 alerts continue)
  - `ROLLBACK_RESTRICTED` (post-cutover fallback state; disabling V5 MUST NEVER silently re-enable V2/V4 permissive NL bypass or unapproved operational reads)
- **Invariant:** If ownership state cannot be resolved cleanly or is `EMERGENCY_DISABLED` / `ROLLBACK_RESTRICTED` / `MIGRATION_IN_PROGRESS`, AI-triggered operational actions FAIL CLOSED.

### ADR-02: Natural-Language Confirmation via LLM + Deterministic Binding (ADM-04)
- **Decision:** Supersede V4 OTP UX for eligible operational reads and approved low/moderate-impact mutations. Zero OTP codes, internal `act4-*` IDs, or `/confirm` syntax in normal V5 Zalo UX.
- **Security Separation:**
  - Dedicated tool-less `ConsentInterpretationV5` LLM call via 9Router interprets Admin reply semantics (`APPROVE_EXACT`, `REJECT`, `MODIFY`, `DEFER`, `ASK_DETAIL`, `NEW_REQUEST`, `AMBIGUOUS`) with mandatory verbatim `evidence_quote`, condition, negation, and scope-change flags.
  - **LLM classification is NEVER authorization.** Backend deterministically binds and verifies:
    1. Authenticated Admin reloaded from authoritative RBAC (`ADMIN` role)
    2. Inbound event identity (`provider`, `bot_id`, unique `inbound_event_id`)
    3. Trusted private DM 1-1 channel & conversation/session
    4. Delivered/sent proposal ID & `presentation_revision` (`presented_message_ref`)
    5. `canonical_digest`, `target_version`, `policy_revision`
    6. Unexpired TTL & valid execution scope
  - Ambiguity, conditions, negation, multiple pending proposals, uncertainty in prompt delivery, or 9Router unavailability → remain pending and clarify in natural language or offer Dashboard (NEVER ask for OTP to disambiguate, NEVER fallback to regex keywords).

### ADR-03: Verified Zalo Transport Capabilities (`python-zalo-bot 0.1.9` Audit)
- **Audit Evidence (`backend/.venv/lib/python3.13/site-packages/zalo_bot/_message.py`, `_bot.py`):**
  - Inbound `Update.message` guarantees: `message_id: str`, `date: datetime`, `chat: Chat(id, chat_type)`, `from_user: User(id, display_name, ...)`, `text: Optional[str]`, plus raw payload in `api_kwargs`.
  - Inbound `Message` does **NOT** expose a top-level `reply_to_message` slot; quoted/reply metadata, if supplied by Zalo Bot API, arrives inside `api_kwargs` (`reply_to_message_id` / `reply_to_message` / `quote`).
  - Outbound `bot.send_message(...)` returns a `Message` (with `message_id`) when Zalo Bot API accepts the request, and `python-zalo-bot` provides **NO delivery or read receipt events** (`no delivered/seen callback`).
- **Contract Implication:**
  - Outbound `provider_msg_ids` proves **Zalo API acceptance (`SENT`)**, NOT user device `DELIVERED` or `READ`.
  - Therefore `delivery_status` explicitly distinguishes `SENT` vs `DELIVERED` (reserved only if an explicit receipt exists) vs `UNKNOWN`/`FAILED`.
  - If explicit `reply_to_message_id` is absent in inbound `api_kwargs`, conversational consent may bind ONLY when there is strictly **one (`== 1`)** active pending unit with `delivery_status in {"SENT", "DELIVERED"}` and non-empty `presented_message_ref` in that trusted DM 1-1 chat, AND no newer outbound prompt/intervening request superseded it (`message.date >= presented_at`). Otherwise reject automatic binding and ask Admin in natural language to clarify target/action or confirm via Dashboard.

### ADR-04: Conservative Policy & Monotonic Dynamic Risk Classification
- **Identity Linking Reclassification:** `bind_zalo_identity` and `create_zalo_link_code` modify identity/access bindings and are classified as `DASHBOARD_STEP_UP` (no chat downgrade).
- **Dynamic Risk Elevation (Monotonic Only):** Catalog risk/confirmation mode is the floor and can NEVER be lowered dynamically. Nine sensitive actions (`stop_job`, `stop_process`, `release_gpu_reservation`, `reload_v4_config`, `run_v4_retention`, `toggle_vpn_device`, `allocate_gpu`, `decide_repository_request`, `decide_security_scan`) undergo runtime context inspection (`evaluate_dynamic_risk`): if target involves active training, privileged/production config, non-dry-run data deletion, security override, or unknown state/impact → clarify scope or elevate to `DASHBOARD_STEP_UP`.

### ADR-05: Pre-Approval Retrieval Boundary vs Operational Retrieval
- **Planning Retrieval (Allowed Pre-Approval):** Approved Knowledge Base chunks (ACL-filtered before ranking), scoped session/task memory (no raw secrets/CoT), dynamic capability metadata, minimal cached preview snapshots (explicitly timestamped, never presented as live).
- **Operational Retrieval (Requires Valid `OPERATIONAL_READ` ExecutionPermit):** All 25+ live/relational/log/history read tools and diagnostic probes. Fixed bundle confirmed once; expanding scope/target/time range requires new approval.

### ADR-06: Secret Lane & Zero-Leakage Isolation
- **Decision:** Model NEVER sees raw OTPs, `confirmation_code`, passwords, private keys, passphrases, WireGuard `.conf` contents, claim tokens, or raw `propose_action` dicts. Model receives only allowlisted `ModelSafeProposalDTO`. Inbound messages containing secret patterns are redacted before LLM, memory, logs, and audit records.

---

## 2. Updated Risk Register

| Risk ID | Threat / Failure Mode | Likelihood | Impact | Mitigation & Gate Control |
|---|---|---|---|---|
| **RSK-01** | False acceptance by LLM Consent Classifier on conditional/ambiguous Vietnamese reply (*"OK nhưng..."*, quoted text, sarcasm) | Medium | High | Tool-less isolated classifier + verbatim `evidence_quote` substring match + boolean hazard flags + conservative abstention + held-out benchmark C07–C14; R3/R4 kept on Dashboard Step-Up. |
| **RSK-02** | Transport lacks `reply_to_message_id` or outbound message arrived after Admin typed reply | Medium | High | Honest `SENT` status + strict single-pending + timestamp (`inbound.date >= presented_at`) + `presented_session_seq` invariant; ambiguous/multi-pending asks clarification cleanly. |
| **RSK-03** | False success on async provisioning (`SUCCEEDED` reported before container/SSH ready) | High | High | Split `OutcomeKind` into `VERIFIED_SUCCEEDED`, `ACCEPTED`, `PARTIAL`, `UNKNOWN`, `FAILED`; enforce per-action postcondition verifier across all 42 actions. |
| **RSK-04** | Bypass via legacy V4 regex handlers, operational slash commands, Dashboard AI, or rollback | High (in V4) | Critical | Unified ingress gate in `bot_core.py` & `facade.py`; operational slash converted to V5 proposals; `ROLLBACK_RESTRICTED` fails closed. |
| **RSK-05** | Disabling V5 accidentally restores V2/V4 unapproved read/write execution | Medium | Critical | Explicit `ExecutionOwnershipState` transition rule: post-takeover disable transitions to `ROLLBACK_RESTRICTED` / `EMERGENCY_DISABLED`, never `LEGACY_ACTIVE`. |
| **RSK-06** | SQLite vs PostgreSQL concurrency mismatch on CAS/approval consume | Medium | High | Dialect-neutral atomic `UPDATE ... WHERE version=:ver AND state=:expected` checking `rowcount == 1` + `UNIQUE` constraints on `inbound_event_id` and `operation_id`; short transactions only (no DB lock across LLM/network I/O). |
| **RSK-07** | 9Router free-only rate limits (429), downtime, or paid route accidental fallback | Medium | Medium | Enforce `paid_fallback=False` fail-closed; separate Planning vs Consent budgets; independent Reliability Plane ensures P0/P1 alerts never stall. |
| **RSK-08** | Secret sentinel leakage into model prompt, chat memory, audit table, or group chat | Medium | Critical | Recursive redaction + strict `ModelSafeProposalDTO` allowlist + canary sentinel tests (`A13`, `C01`) across all persistence/egress boundaries. |
