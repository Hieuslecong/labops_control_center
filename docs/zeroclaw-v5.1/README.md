# LabOps V5.1 — Restricted ZeroClaw Operations Agent

**Bản đặc tả 1.0 | 27/11/2026 | Trạng thái: CONDITIONAL GO cho POC, NO-GO cho production khi chưa qua gates**

## Mục tiêu
LabOps AI chỉ chuyên vận hành hệ thống Lab AIoT. Giao tiếp tiếng Việt lịch sự, gọi Admin là “Sếp”, tự xưng “em”; hiểu câu lệnh tự nhiên, tự thu thập dữ liệu, điều tra, chuẩn bị và thực hiện công việc đã được xác nhận. Không làm chatbot code/CUDA/paper. Không chuyển quyền quản trị sang ZeroClaw.

## Cách sử dụng
1. Copy thư mục này vào `docs/zeroclaw-v5.1/` trong working tree LabOps (vị trí đề xuất). Không ghi đè tài liệu hoặc code đang có.
2. Đọc `IMPLEMENTATION_PROMPT.md` và toàn bộ `specs/`; đưa prompt cho coding agent đang truy cập repository và môi trường staging.
3. Thực hiện Phase 0 trước; không chạy lệnh thay đổi production nếu chưa có phê duyệt riêng của Admin. Mọi thay đổi nghiệp vụ do AI đề xuất cần một lần xác nhận, không nhập OTP.
4. Hoàn thành các bằng chứng nghiệm thu, quyết định GO/NO-GO; không triển khai ZeroClaw chỉ vì khởi động thành công.

## Danh mục
| File | Nội dung |
|---|---|
| `specs/01_BASELINE_REQUIREMENTS.md` | Phạm vi, baseline, yêu cầu và constraints |
| `specs/02_ARCHITECTURE_RUNTIME.md` | ADR, ACP/stdio, adapter, session, budget, version lock |
| `specs/03_CAPABILITIES_KNOWLEDGE_UX.md` | Tools, dashboard parity, RAG, topology, persona, task completion |
| `specs/04_SECURITY_APPROVAL_EXECUTION.md` | Threat model, authorization, immutable plan, worker, recovery |
| `specs/05_MONITORING_SRE.md` | Giám sát, cảnh báo sớm, RCA, watchdog, notifications |
| `specs/06_IMPLEMENTATION_ROLLOUT.md` | Work packages, migration, staging, canary, rollback |
| `specs/07_TEST_ACCEPTANCE.md` | A/B/C benchmark, fault injection, hard gates, traceability |
| `specs/08_REVIEW_AND_SOURCES.md` | 8 vòng review thiết kế, rủi ro, nguồn chính thức |
| `contracts/action-plan.schema.json` | JSON Schema của kế hoạch sau chuẩn hóa (tham chiếu) |
| `contracts/tool-evidence.schema.json` | JSON Schema bằng chứng |
| `contracts/task-result.schema.json` | JSON Schema kết quả toàn bộ yêu cầu |
| `tests/acceptance_seed.jsonl` | Các ca regression/acceptance mẫu, không phải bộ benchmark 500 ca đã chạy |
| `templates/` | Persona, capability inventory và version lock template |
| `IMPLEMENTATION_PROMPT.md` | Prompt thực hiện toàn diện, standalone khi kèm tài liệu |

## Quyết định không thương lượng
- ZeroClaw chỉ đọc và đề xuất; không root/sudo/SSH/shell tùy ý/Docker socket/raw SQL. Không tiếp cận secrets, không quản lý trực tiếp host.
- LabOps là nguồn sự thật duy nhất về quyền hạn, tài nguyên, kế hoạch, execution và incidents. Monitoring/Zalo alerts không chờ LLM.
- Một runtime xử lý yêu cầu active; shadow chỉ trên dữ liệu tách biệt hoặc read-only được cấp quyền, không tạo side effects production.
- Không thay IP rack/workstation, NetworkManager, route, DNS, gateway, WireGuard, firewall/MikroTik, SSH; không reboot/shutdown; không gián đoạn training, không đổi mount/quota/account cũ ngoài phạm vi hành động được duyệt.
- Không thay database, không cài monitoring stack mới, vector DB mới, Redis hay multi-agent nếu không có ADR và benchmark chứng minh cần.

## Điều đã biết và chưa biết
Branch GitHub `feature/labops-ai-sre-agent-v2` đã được kiểm tra ở lượt trước: có assistant_v4, native agent, secure tools, approval, investigation, event/notification/scheduler. Báo cáo 25/11 mô tả SQLite WAL production tại thời điểm đó và V4 CONDITIONAL. V5 thực tế đang hiển thị Shadow theo hội thoại người dùng; chưa xác minh working tree đang chạy, không suy diễn V5 giống V4. ZeroClaw v0.9.0 là ứng viên release (short commit 6c78ba5), stable docs có thể không đúng tag; cần lock full SHA, digest, SDK version và probe trên binary. Không có benchmark hoặc integration test đã chạy trong gói này. Schema và cấu hình là hợp đồng thiết kế, không phải implementation đã deploy.
