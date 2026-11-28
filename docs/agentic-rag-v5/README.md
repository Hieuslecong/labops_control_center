# LabOps Personal AI V5 — Bộ đặc tả phát hành đầy đủ

**Revision 3.0 | 27/11/2026 | Baseline review:** `1f3228d9de4de6c9ee1de32e4be1158a904bb539`

**System-Aware Governed Agentic RAG & AIOps**

Repository: https://github.com/Hieuslecong/labops_control_center/tree/feature/labops-ai-sre-agent-v2

## Quy tắc không thể thương lượng
**Mọi hành động vận hành do Agent thực hiện phải được Admin xác nhận trước đúng một lần cho mỗi phạm vi bất biến.** Bao gồm read/diagnosis/report/watch theo yêu cầu và mutation; gói read-only cố định có thể xác nhận một lần; từng mutation xác nhận riêng. Không cho model tự duyệt; không bypass qua slash, fallback, Dashboard AI, proactive hoặc scheduler. Xác nhận hội thoại tự nhiên qua LLM là mặc định; không nhập OTP hay `/confirm`. Giữ Dashboard Step-Up cho thao tác đặc biệt nguy hiểm theo ma trận rủi ro. Không triển khai tự khắc phục không cần xác nhận.

Planning thuần túy, truy xuất tri thức/memory đã được phép, snapshot tối thiểu có sẵn cho preview, control-plane xử lý phiếu và reliability plane đã cấu hình không phải action mới. Nếu chưa rõ side effect, coi là action cần approval. Tất cả nguồn vẫn phải qua RBAC. Phạm vi là AI Assistant V5, không tự ý thay policy của thao tác thủ công độc lập ngoài AI; audit mọi đường AI sử dụng service chung.

## Thứ tự đọc và sử dụng
| File | Vai trò |
|---|---|
| 01_ARCHITECTURE_REVIEW.md | 16 vòng review thiết kế, evidence, ADR, residual risk |
| 02_V5_SYSTEM_SPECIFICATION.md | Contract tổng thể, precedence |
| 03_SYSTEM_INTELLIGENCE.md | Registry, entity, semantics |
| 04_AGENTIC_RAG_ENGINE.md | LLM, retrieval, memory, evidence |
| 05_GOVERNED_WORKFLOW_ENGINE.md | Admin gate, execution, workflow, recovery |
| 06_PROACTIVE_SRE_ENGINE.md | Event-driven investigation, watch, reporting |
| 07_SECURITY_AND_POLICY.md | Threat model, policy matrix, secret boundary |
| 08_DATABASE_AND_API_CONTRACTS.md | DTO, storage, state, API compatibility |
| 09_DASHBOARD_AND_ZALO_UX.md | UX và trace |
| 10_V4_TO_V5_MIGRATION.md | Migration, cutover, rollback |
| 11_IMPLEMENTATION_ROADMAP.md | Work breakdown, mapping, gates |
| 12_TEST_AND_BENCHMARK.md | Test matrix, corpus, acceptance |
| 13_PRODUCTION_RELEASE_PLAN.md | Release gates, runbook, rollback |
| 14_MASTER_EXECUTION_PROMPT.md | Prompt dùng /plan rồi implementation |
| 15_REQUIREMENTS_TRACEABILITY.csv | Requirement → file → test → gate |
| evaluation/seed_cases.jsonl | Synthetic seed, chưa chạy, không phải benchmark report |
| evaluation/README.md | Annotation/evaluation protocol |

Đặt cả thư mục vào `docs/agentic-rag-v5/`. Dùng file 14 trong coding agent. Precedence: yêu cầu Admin confirmation và bảo vệ production > 02/05/07 normative > contracts 08 > các tài liệu còn lại. Khi xung đột, dừng và ghi ADR, không tự hạ security. Source thực tế quyết định capability có tồn tại; không tự coi tài liệu là quyền thực thi.

Bộ này thay thế toàn bộ Revision 2.0 và hồ sơ 5 file Revision 1.0. Không có patch, migration, test suite, live model test hoặc deployment đã chạy. Các tên DTO, endpoint, flag, threshold là đề xuất cần đối chiếu HEAD. Không in secret hay dùng production data. V5 Stable là release target, không phải trạng thái hiện tại.

**ADM-04 — Natural-language Admin confirmation (normative, supersedes V4 OTP UX).** No user-facing OTP, confirmation code, `/confirm` syntax, or manual internal action ID in the normal V5 flow. For an eligible operational read bundle or low-impact mutation explicitly enabled by the reviewed risk matrix, an authenticated Admin in a trusted private conversation may approve by natural language (e.g., “Đồng ý”, “Ừ, kiểm tra đi em”, “OK, thực hiện đi”). Every such turn is interpreted by real LLM API using only sanitized canonical pending-unit context, then verified by backend. LLM classification is a consent candidate, not authorization. Ambiguous acknowledgments, conditional acceptance, mixed instructions, negation, quote, unrelated reply, change, or conflicting targets MUST NOT execute. For high-risk/destructive, credential, permission-changing or otherwise restricted actions (including R3/R4), require the existing Dashboard Step-Up and exact typed phrase when policy requires it; no chat downgrade. Step-Up is authentication for the same logical approval, not a second independent consent. Unknown risk or unavailable Step-Up blocks. Preserve the strictest substantive risk restrictions; replacing ordinary OTP UX is an explicit V5 policy change and requires security review, tests and authorized cutover. Legacy OTP endpoints are compatibility-only before cutover; never bypass V5 policy. No ordinary confirmation code is generated or sent in V5.
