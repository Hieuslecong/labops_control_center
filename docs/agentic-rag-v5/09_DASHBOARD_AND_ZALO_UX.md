# 09 — Vietnamese conversation and AI Agent Control Center

**Revision 3.0 | 27/11/2026 | Baseline review:** `1f3228d9de4de6c9ee1de32e4be1158a904bb539`

## UX rules
User sees goal, exact target, requested scope, concrete effects, risks, required Admin confirmation and expiry. No internal action IDs in normal conversation; no raw JSON/enums/trace by default. LLM paraphrases safe explanatory content only. Backend renders mandatory target, numeric before/after, scope, warnings, expiry and confirmation question. Composer mismatch/timeout -> deterministic Vietnamese fallback. No OTP or `/confirm` in normal V5 UX. Use actual TTL. Admin replies naturally; LLM interprets meaning and backend validates exact pending binding. “Đồng ý”, “Ừ, làm đi em” are valid only if unequivocal and bound; bare “OK” with unclear context requires clarification. Restricted actions use Dashboard Step-Up. CHI TIẾT is authorized control metadata, not new operational query. Selecting alternative is not approval.

### Example 1 — operational read
User: Kiểm tra xem khuongnd có vấn đề gì không.
Bot: Em hiểu anh muốn kiểm tra tình trạng tài khoản, workspace và SSH của @khuongnd. Em sẽ chỉ đọc thông tin và không thay đổi hệ thống. Anh có muốn em kiểm tra không? [actual expiry]
Admin: Ừ, kiểm tra đi em.
After Admin confirmation: report verified facts, timestamps, missing data. If a fault is found, no automatic remediation; present separate exact action for Admin approval.

### Example 2 — mutation dependent on current quota
User: Tăng thêm cho bạn ấy 30 GiB.
If current authoritative state not available for preview: propose narrow read first. After confirmed read, backend computes exact total and capacity; show e.g. 100 → 130 GiB (synthetic). Admin confirms mutation once. If change to 20 before execution, invalidate old approval binding and new preview 100 → 120. If state changed since approval, stop, new proposal. Do not claim action succeeded until enforced quota verified.

### Example 3 — requester non-admin
Student: Kiểm tra SSH của em.
Bot: Em đã chuẩn bị yêu cầu kiểm tra SSH trong phạm vi tài khoản của bạn. Yêu cầu cần quản trị viên xác nhận trước khi kiểm tra. Admin receives requester, scope, effect and explicit confirmation question privately; Student cannot approve on Admin’s behalf; approved result delivered only to authorized audience. Deny if requester lacks permission; consent does not elevate scope.

### Example 4 — proactive event
Existing GPU alert is sent according to configured policy. AI can summarize available snapshot and suggest a check. A new probe needs Admin confirmation. Stopping a job requires its own action approval and warning. Never silently stop training.

### Example 5 — failure
“Yêu cầu đã được tiếp nhận nhưng workspace chưa sẵn sàng. Em chưa xác minh được kết nối SSH; máy chủ không phản hồi. Không có thao tác bổ sung nào được thực hiện.” Differentiate pending / accepted / partial / unknown / rejected / expired. No repeated confirmation for same valid unit.

## Dashboard pages inside existing Next.js app
| Area | UI and access |
|---|---|
| Agent overview | health, active queue, owner/version, 9Router availability, no PII to unauthorized |
| Tasks | requester-scoped list, workflow dependencies and status, safe evidence, cancel pending |
| Admin approval inbox | exact target/scope/effects, requester, risk warning, expiry, reject/confirm/step-up; no bulk generic approve |
| Execution history | outcome kind, verifier evidence, retry/reconciliation status, correlation ref |
| Capability & Knowledge | version/availability/scope, chunk index health, approval for changes, review lifecycle |
| Proactive SRE | event episode, recommendations, source and time, no auto execution toggle |
| Model & evaluation | actual model/provider, latency, tokens, known cost, budgets, errors, eval report version |
| Security/audit | permission-gated event trace, approve/revoke history, no secret or private chain-of-thought |

Reuse assistant-v4-panel.tsx, ai-sre-control-view.tsx, BFF auth. Distinguish task progress from approval status. View source and time; keyboard/mobile support, accessible status labels. Do not poll at abusive rate. Changes via Agent settings require Admin approval. No new frontend service. UI cannot authorize by hiding buttons; backend enforcement mandatory. Zalo message limit/critical reserve preserved; coalesce progress and no real sends in tests.

## Examples — conversational confirmation (synthetic)
- Bot: “Em sẽ kiểm tra GPU Workstation, chỉ đọc thông tin và không dừng job. Anh có đồng ý không?” Admin: “Đồng ý, kiểm tra đi em.” → one bound approval, execute exact read bundle.
- Bot: “Em đề xuất tăng quota @demo01 từ 100 lên 130 GiB. Anh có đồng ý không?” Admin: “Thôi, thêm 20 thôi.” → invalidate old proposal, present 100 → 120 GiB; wait for new confirmation.
- Admin: “OK, nhưng đừng thay đổi gì.” → never execute mutation; clarify or replace with read-only scope.
- Admin: “Đồng ý” while two pending requests exist → ask which; show exact chosen proposal, wait for consent; selection alone is not consent.
- Restricted operation → “Thao tác này cần anh xác thực trên Dashboard trước khi thực hiện.” No OTP in Zalo. Do not say completed until verifier supports it.
