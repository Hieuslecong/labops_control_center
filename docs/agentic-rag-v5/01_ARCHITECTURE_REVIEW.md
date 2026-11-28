# 01 — Review nhiều vòng và quyết định kiến trúc

**Revision 3.0 | 27/11/2026 | Baseline review:** `1f3228d9de4de6c9ee1de32e4be1158a904bb539`

## Phạm vi và phương pháp
Review thiết kế dựa trên hồ sơ V4 và những đoạn source đã khảo sát ở baseline trên; không phải full-repo audit, pentest, benchmark mới hoặc kiểm tra production. Mỗi vòng đặt câu hỏi phản biện, sửa thiết kế rồi đối chiếu với các vòng trước. Không gán PASS cho implementation chưa chạy.

| Vòng | Phản biện | Quyết định sau hiệu chỉnh | Bằng chứng nghiệm thu cần có |
|---|---|---|---|
| R01 | V4 đã có runtime, approval, queue; V5 mới gây trùng | Một owner, mở rộng V4, version V5 là release contract | Call graph, owner cutover test |
| R02 | Registry thủ công lỗi thời | Derived capability view, version, flags, readiness, RBAC | Drift / disabled capability test |
| R03 | NL rule bypass và nhầm phủ định | LLM-first, typed semantic contract, no keyword mutation fallback | Spy model + adversarial corpus |
| R04 | RAG đọc quá nhiều và lấy dữ liệu cũ | Canonical retrieval, ACL, chunk, authority, freshness | Labeled retrieval and conflict tests |
| R05 | User yêu cầu mọi action được Admin xác nhận | Gate cho operational read và mutation; candidate-only trước gate; không tự khắc phục | Zero dispatch before approval, all ingress |
| R06 | Một workflow có nhiều side effects | Immutable read bundle; mỗi mutation một approval, dependency + stop | Step-level approval, no inherited authorization |
| R07 | OTP, group, session, requester ≠ approver | Natural confirmation with backend binding; secret lane, strict Admin, requester/approver dual binding | Sentinel, non-admin, replay, revocation |
| R08 | Timeout/late effect/crash, false success | CAS/fencing, unknown, per-action verification, no blind retry | Fault injection, postcondition test |
| R09 | Proactive AI dễ spam và tự sửa | Event-driven suggestion, approved diagnostic/action only, coalescing | 9Router down, quota, no auto-action |
| R10 | UX xác nhận rườm rà, thao tác đọc phải thêm lượt | One approval for fixed read bundle; backend renders exact fields | Vietnamese UX and approved scope tests |
| R11 | DB/rollout drift, pending legacy OTP | Additive, dual dialect, fence, drain/invalidate, no silent legacy bypass | Migration and rollback rehearsal |
| R12 | Accuracy/latency giả do mock | Held-out live synthetic eval; hard security gates | Reports with real results or BLOCKED |

## Quyết định ưu tiên cao nhất (ADR-00)
Mọi hành động vận hành do V5 khởi tạo, kể cả đọc trạng thái live, truy vấn vận hành, probe, chẩn đoán, tạo report/watch, hoặc mutation, MUST có một lần xác nhận hợp lệ của Admin trước dispatch. Không phải mỗi tool nội bộ một lần xác nhận: một gói read-only có danh sách tool, đối tượng, phạm vi dữ liệu, giới hạn và mục tiêu cố định được phê duyệt một lần. Mỗi mutation riêng được xác nhận một lần; không có batch mutation tự do. Không phê duyệt trước hành động chưa biết, không tự động chữa lỗi. L4 disabled, không nằm trong V5 Stable. Chi phí UX tăng là quyết định có chủ đích theo yêu cầu. Không đồng nhất RBAC và consent.

Ngoại lệ phân định rõ: phân tích LLM, đọc knowledge/memory được phép, metadata/snapshot tối thiểu có sẵn phục vụ preview (không probe/refresh), thao tác điều khiển xác nhận/hủy phiếu, xử lý kỹ thuật nội bộ như audit/inbox/outbox, và monitoring/scheduler/alerts đã được cấu hình độc lập không phải hành động vận hành mới do Agent khởi tạo. Thay đổi cấu hình/watch/schedule, probe mới và gửi báo cáo theo yêu cầu là action mới cần Admin. Mọi hành vi nằm ngoài classification rõ ràng phải fail closed. Không dùng tên read/diagnose để che side effect. Chi tiết normative tại 02, 05, 07.

## 2. Evidence ledger (source, không phải runtime)
Các đường dẫn dưới đây gắn với commit baseline; prefix URL: `https://github.com/Hieuslecong/labops_control_center/blob/1f3228d9de4de6c9ee1de32e4be1158a904bb539/`. Một số đoạn trước đó được đọc theo branch; khi implementation phải xác nhận lại line range tại HEAD. Ký hiệu S = quan sát source; R = rủi ro cần tái hiện; D = documented, chưa xác minh lại.

| ID | Priority | Evidence | Finding / tác động | Fix + kiểm thử bắt buộc |
|---|---|---|---|---|
| F01 | P0 | S: `backend/app/services/zalo_assistant/bot_core.py:535–598`; `assistant_v4/facade.py:200–355,1434–1565`; `agent_runtime.py:521–575` | Natural text đi qua legacy admin/SSH/operational handlers và regex trước LLM; facade cũng có early return. Nguy cơ hiểu sai câu hỏi/phủ định | Unified NL entry; exact controls only bypass LLM; operational explicit commands still require Admin; spy chứng minh cả Zalo/Dashboard NL tạo candidate sau model decision |
| F02 | P0 | S: `assistant_v4/secure_tools.py:998–1042` | `_make_catalog_proposal_handler` gọi `propose_action` trực tiếp; model loop có thể tạo nhiều pending proposal/OTP | Candidate tool pure (không DB proposal, notification, approval prompt); commit một lần sau validation và Admin gate trước dispatch; test vòng lặp/replay |
| F03 | P0 | S/R: `approval_service.py:360–482`; `secure_tools.py:311–331,998–1042`; `agent_runtime.py:311–331` | `propose_action` trả confirmation_code, DM card; proposal được wrap qua redact_payload rồi đưa vào model. Chưa kiểm chứng mọi đường redact, đặc biệt OTP nằm trong prose | Allowlist model-safe DTO, không truyền raw proposal; test sentinel OTP/secret trên request, response, logs, memory, trace, group |
| F04 | P0 | S/R: `approval_service.py:907–1010`; `admin_action_catalog.py:1800–1817` | Sau dispatcher không ném exception, proposal được ghi SUCCEEDED, summary mặc định “đã thực thi”; chưa thấy verifier theo từng action ở boundary này. Có thể core service đã verify một phần | Inventory outcome contracts toàn bộ catalog; accepted/partial/unknown tách verified success; test false-success với service trả lỗi không raise |
| F05 | P0 | S: `secure_tools.py:405–437` | ThreadPoolExecutor timeout không thể dừng thread đã chạy; tác dụng phụ trễ sau timeout nếu handler ghi state | Cooperative deadline/read isolation; proposal commit ngoài pool; timeout mutation → UNKNOWN, reconcile; test late completion |
| F06 | P1 | S: `secure_tools.py:1020–1042`; `approval_service.py:605–700`; `facade.py:1679–1729` | `tool-proposal`/`nl-admin` sentinel session; confirm có ngoại lệ sentinel. Cần audit group→DM binding và session revocation | Durable origin session + trusted DM binding, no blanket bypass; migration policy cho pending cũ; test replay session |
| F07 | P1 | S: `skills_and_connectors.py:254–311`; `secure_tools.py:808–839` | Hai KB search, load toàn bộ ACTIVE, split substring, snippet đầu tài liệu | Canonical chunk retrieval, scoped DB query, Vietnamese normalization, rank/evidence; test relevant passage và ACL |
| F08 | P1 | S: `agent_runtime.py:264–345` | Malformed arguments → `{}`, raw JSON cắt 12k chars; sequential tools, deadline chỉ được kiểm tra giữa bước | Strict parse, error envelope, bounded structured result, deadline xuyên suốt, parallel read nếu an toàn |
| F09 | P1 | S: `agent_runtime.py:578–604` | Capability probe chấp nhận plain text là tool support | Synthetic tool call + schema + ID round-trip; test invalid response/empty tools |
| F10 | P1 | S/R: `approval_service.py:1047–1123` | Crash reconciliation chỉ xét incident/SSH request; APPROVED/PROVISIONING có thể chỉ là accepted tùy action | Per-action verifier + operation correlation; unknown nếu không có bằng chứng; không retry tự động |
| F11 | P0 | S/R: `approval_service.py:278–359`; `facade.py:1679–1729` | target_id riêng với payload; cần xác minh mismatch không thể khiến preview/authorization/execution khác đối tượng. Default random idempotency key không đủ dedup request khi replay | Exact canonical target consistency, stable ingress/task/operation key, schema validation; test mismatch và concurrent duplicate |
| F12 | P1 | S: `admin_action_catalog.py:1243–1338` | Card hard-code lộ tên hàm, IDs, enum, alternatives cố định. Không thể sửa chỉ bằng system prompt | Canonical payload + structured natural composer + deterministic mandatory fields and natural confirmation binding |
| F13 | P1 | R: `approval_service.py:278–359`, comment về password trong canonical_args_json; `admin_action_catalog.py:1535–1570` secret delivery | Cần audit secret-at-rest, incoming history/audit, ephemeral outbound, provider egress | Không lưu raw secrets trong agent records; sử dụng vault refs/secure flow; canary secrets test |
| F14 | P1 | D: `docs/assistant-v4/live-model-acceptance.md`, `final-readiness-report.md` | Mock benchmark 100/100 không chứng minh semantic understanding; report live 6.9–20.3s, free-only; production conditional tại ngày 25/11 | Baseline mới, synthetic live eval, verify operational gates; không dùng số report cũ như test mới |

Đường dẫn `assistant_v4/*` trong bảng nằm dưới `backend/app/services/`. F03/F04/F06/F10/F11/F13 cần trace xuyên suốt và test, không kết luận đã có exploit hoặc sai trạng thái production chỉ từ đoạn code.


## Findings bổ sung cần kiểm định
| ID | Mức | Vấn đề | Yêu cầu |
|---|---|---|---|
| F15 | P0 | Existing V4 read tools được gọi tự do theo RBAC; không đáp ứng policy mới | Gate per execution unit, bypass test cả slash, Dashboard, fallback, scheduler |
| F16 | P0 | User requester khác admin approver; actor binding hiện có có thể chỉ hỗ trợ self-approval | Tách requester/approver/subject và authorization intersection; không cấp quyền thay requester, không mạo danh |
| F17 | P0 | Legacy proposal hoặc rollback V4 có thể cho phép dispatch ngoài V5 policy | Drain/invalidate, fail-closed rollback, single owner |
| F18 | P0 | Approval của read plan hoặc step trước có thể bị dùng cho mutation tiếp theo | Typed permit, digest, audience, operation class, scope and expiry; reject cross-use |
| F19 | P1 | Agent chủ động phân tích có nguy cơ tạo nhiều phiếu | Coalesce event episode, cooldown, quota; proposal on explicit request hoặc review inbox theo policy |

## Trade-offs và giới hạn còn lại
- Không bảo đảm model hiểu đúng tuyệt đối. Giảm rủi ro bằng candidate, constraint, preview và explicit Admin approval; benchmark chưa đo.
- Read approval thêm tương tác; ưu tiên bundle nhỏ, không yêu cầu xác nhận từng tool hoặc bắt Admin xác nhận lại cùng scope khi retry read hợp lệ. Nếu cần phạm vi mới, phải có phiếu mới.
- Không giả định exactly-once external mutation; unknown/reconcile nếu chưa hỗ trợ idempotency tại core. Rollback không được giảm policy.
- Snapshot preflight có thể stale: hiển thị timestamp, không khẳng định live. Không đủ dữ liệu để xác định thay đổi tuyệt đối thì phê duyệt bước đọc trước.
- Không thêm framework/database chỉ vì tên Agentic RAG; optional semantic retrieval được benchmark và kiểm tra free-only.
- Các report cũ ghi CONDITIONAL, 49 V4 tests / 315 backend tests, mock 100/100 và live ~7–20s. Không phải số đo hiện tại; audit HEAD và runtime riêng.

**Verdict:** GO thiết kế và implementation cô lập theo gates; NO-GO production cho tới khi qua kiểm thử, migration, owner, real-model và approval policy acceptance. Không có code được sửa trong lần review này.

## Revision 3.0 — additional review passes (design only)
- R13 Consent semantics: LLM must distinguish genuine approval from acknowledgment, refusal, condition, quote, sarcasm and revision. No generic keyword trigger. Backend checks real event and immutable scope; if ambiguous, clarify without dispatch.
- R14 Authorization downgrade: ordinary OTP removed only for explicitly eligible capabilities after threat review. High-risk/destructive, credentials, access changes and R3/R4 remain Dashboard Step-Up; missing authentication assurance fails closed. No LLM-issued grant.
- R15 Race/replay: bind delivered prompt message and actual reply event to proposal version, actor, channel and digest. Reject delayed reply to replaced proposal, ambiguous pending and duplicate ingress. Cross-channel handoff requires a new authorized binding.
- R16 Contract consistency: update schema, UX, migration, tests and benchmark labels together. Existing source findings about legacy OTP stay historical; no claim that V5 is implemented or tests have run.
