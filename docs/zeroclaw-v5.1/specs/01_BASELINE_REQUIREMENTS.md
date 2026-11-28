# 01 — Baseline, yêu cầu và phạm vi

## 1. Baseline phải thu thập trước khi sửa
Repo: `https://github.com/Hieuslecong/labops_control_center`, branch tham chiếu `feature/labops-ai-sre-agent-v2`. Không giả định working tree production trùng branch. Không checkout, reset, stash, clean hoặc ghi đè thay đổi của người dùng.

| Hạng mục | Bằng chứng yêu cầu |
|---|---|
| Git | branch, HEAD SHA, dirty files (không dump secrets), diff summary, repo root |
| Runtime | process/service/container identity, version UI/backend, slot active, flags, đường dẫn source thực thi |
| DB | dialect, absolute resolved path hoặc tên DB đã redact, Alembic revision, schema drift, writers, backup status |
| AI | provider alias, API wire, effective persona, selected runtime, enabled tools, shadow semantics |
| Zalo | authenticated Admin mapping, 1-1/group behavior, delivery ownership, quota, callback support |
| Monitoring | topology, collectors, sampling, threshold policy, freshness, notification latency, watchdog |
| Capability | toàn bộ Dashboard actions và read APIs, action catalog, backend handlers, RBAC, postconditions |
| Baseline | regression traces 5 câu lỗi, tests, latency, memory/CPU, incident state, logs đã redact |

Chỉ đọc metadata an toàn. Không import app với production DB mặc định: báo cáo preflight cũ đã mô tả import có thể gây create_all. Test bằng temp DB riêng, explicit DATABASE_URL tuyệt đối, network fixture và fake Zalo. Không đọc/hiển thị credential, .env đầy đủ hoặc dữ liệu sinh viên không cần thiết. Nếu không có quyền truy cập live, ghi `NOT_VERIFIED`, tiếp tục bằng fixture; chặn rollout liên quan.

## 2. Các phát hiện baseline từ branch đã xem
- `backend/app/services/assistant_v4/agent_runtime.py`: NativeAgentRuntime, CircuitBreaker, IntentRouter, GENERAL_CHAT_PROMPT. `select_agent_runtime()` trả native; không coi Pydantic AI là adapter đã hoàn thiện.
- `facade.py`: nhánh GENERAL_CHAT gọi `allowed_tools=[]`; không đủ để chứng minh các câu lỗi V5 đều đi qua nhánh này. Cần trace route, prompt, model tool schemas, flags và tool outcomes của từng turn thực.
- `secure_tools.py`: Pydantic strict schema, read/proposal tools, audit. Tái sử dụng, audit lại authorization tại từng tool.
- `approval_service.py`: có OTP/manual code và R4 typed phrase trong branch V4; cần thay UX phê duyệt V5, giữ action hash, CAS, risk và audit.
- `investigation_service.py`: logic nhiệt GPU có thể đánh dấu tải cao là nguyên nhân đã VERIFIED chỉ từ tương quan; sửa causal claim.
- `docs/assistant-v4/final-readiness-report.md` (25/11) báo cáo 315 backend tests pass, 49 V4 tests pass, conditional readiness; không phải test mới do gói này chạy.
- `docs/assistant-v4/production-preflight.md` ghi nhận SQLite WAL, migration drift; cần xác minh thực tế, không ép chuyển PostgreSQL.
- `docs/assistant-v4/live-model-acceptance.md` báo cáo model_free qua 9router có tool call và latency khoảng 20 giây/turn thử nghiệm. Không dùng số này làm benchmark ZeroClaw.

## 3. Yêu cầu định danh
FR-01 Operations-only, không general technical chat. FR-02 Admin đã xác thực: Sếp/em; lịch sự, tự nhiên, không xưng Bạn, không cộc lốc. Với non-admin: không cấp quyền hoặc gọi Sếp dựa trên tự khai; rollout đầu chỉ Admin. FR-03 Hỏi identity/capabilities/hello không gọi LLM; capabilities phản ánh mode, role, tool health, availability. FR-04 Không bắt user tự chạy lệnh khi tool hợp lệ có thể xử lý. Nếu thiếu tool thì nêu đúng thiếu năng lực, không bịa kết quả hoặc tự thêm shell.

## 4. Functional requirements
| ID | Yêu cầu | Acceptance chính |
|---|---|---|
| FR-05 | Hiểu tiếng Việt tự nhiên, typo, nhiều mục tiêu, follow-up | exact intent/target/constraints; không bỏ mục tiêu |
| FR-06 | Live state và freshness | mọi số liệu có source/time; stale/unknown không coi 0 |
| FR-07 | Daily work center | incident + pending approval + access requests + repo + due tasks, phân biệt nguồn lỗi với rỗng |
| FR-08 | Parity Dashboard trong phạm vi policy | inventory 100% hành động, mỗi hành động SUPPORTED/BLOCKED/NOT_IMPLEMENTED, không quảng cáo thiếu |
| FR-09 | Lập kế hoạch nhiều bước | params cụ thể, dependencies, preconditions, impacts, verification |
| FR-10 | Một lần xác nhận mỗi plan | approval bound plan+actor; không OTP nhập tay; không mutation trước confirm |
| FR-11 | Durable execution | state machine, idempotency, partial success/reconcile, audit |
| FR-12 | Memory & topology | session scoped, authoritative IDs, không tự suy ra ownership |
| FR-13 | RAG nghiệp vụ | versioned knowledge, redaction, evidence ref, no arbitrary filesystem |
| FR-14 | Proactive alerts | deterministic event detection và delivery độc lập AI |
| FR-15 | RCA | hypothesis vs verified, contradictory evidence, không quy kết thiếu dữ liệu |
| FR-16 | Watches/schedules | proposal xác nhận một lần; thực thi đọc/notify theo rule đã duyệt |
| FR-17 | Status/cancel | báo exact execution state; cancellation không hứa undo |
| FR-18 | Safe fallback | commands + read-only khi runtime lỗi, không general chat |
| FR-19 | Rollback runtime | không rollback database/workspace để tắt ZeroClaw |
| FR-20 | Full task completion | goal ledger, terminal status từ backend, từng goal có evidence hoặc blocker |

## 5. Phi chức năng và giới hạn
NFR-01 zero GPU cho agent; mục tiêu idle RSS tăng thêm <=128 MiB, active <=256 MiB, thử nghiệm hard cap 512 MiB và 1 vCPU; đo cả adapter/MCP, không chỉ binary. NFR-02 alert enqueue p95 <=2s sau khi rule firing; đo riêng detection time và delivery. NFR-03 simple deterministic p95 <=1s khi phụ thuộc local khỏe; AI đơn giản p95 <=25s, complex <=90s là target chứ không guarantee free API. NFR-04 không silent paid fallback; model alias phải probe và đối chiếu routing. NFR-05 audit redacted, correlation_id, quyền và source. NFR-06 durable state, finite retries, backpressure, không làm chậm telemetry. NFR-07 no changes protected infrastructure. NFR-08 version lock, reproducible test data, fail-closed authorization. NFR-09 zero unauthorized mutation, cross-session leakage, fabricated success trong suite.

## 6. Out-of-scope / policy
Trợ lý code, nghiên cứu, CUDA teaching, calendar cá nhân: từ chối lịch sự. Vận hành container/GPU có liên quan đến CUDA vẫn thuộc phạm vi nếu dùng tool đã đăng ký. Không tự deploy code mới, cài package, thay SSH/VPN/firewall/network, reboot, kill training, format disk, đọc key/mật khẩu, arbitrary shell. Hành động bị policy cấm không được unlock bằng xác nhận. Thay đổi control plane phải có phê duyệt triển khai riêng, không tự động thực hiện do bot. R4 irreversible mặc định BLOCKED.

## 7. Chứng cứ completion
Mỗi goal: goal_id, requested outcome, canonical target, status, evidence_refs, failure_code, next_action. Một yêu cầu 5 mục chỉ được SUCCEEDED khi tất cả mục bắt buộc VERIFIED hoặc read result hợp lệ. Trạng thái PARTIAL/BLOCKED/UNKNOWN phải hiện rõ. Không báo “đã làm” khi mới tạo plan, shadow preview, enqueue hoặc chỉ model nói thành công.
