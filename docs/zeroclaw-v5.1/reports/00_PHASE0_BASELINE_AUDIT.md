# Phase 0 — Baseline Audit Report & Threat Model (LabOps V5 -> V5.1)

**Date:** 2026-11-27  
**Repository:** `/home/aiot-ws1/projects/labops_control_center`  
**Branch / HEAD:** `feature/labops-ai-sre-agent-v2` @ `1f3228d9de4de6c9ee1de32e4be1158a904bb539` (dirty working tree with uncommitted V5.0 files preserved untouched)

---

## 1. Baseline Evidence Collected (Read-Only)

| Domain | Observed Reality (2026-11-27) | Evidence / Notes |
|---|---|---|
| Git working tree | Branch `feature/labops-ai-sre-agent-v2`, HEAD `1f3228d`, uncommitted V5.0 implementation (`0006_labops_personal_ai_v5.py`, `assistant_v4/*`, `ai_assistant.py`, `assistant-v4-panel.tsx`, `test_assistant_v5_p1..p7*.py`, `docs/agentic-rag-v5/`) | `git status -sb` |
| Active DB (read-only) | SQLite WAL `backend/data/labops_v2.sqlite3`, 62 tables, Alembic revision `0006_labops_personal_ai_v5` | Read-only SQLite URI query |
| `.env.local` safe flags | `LABOPS_MODE=production`, `ROUTER_MODEL=model_free`, `ASSISTANT_V4_SHADOW_MODE=true`, `ASSISTANT_V5_ENABLED=true`, `ASSISTANT_V5_EXECUTION_OWNERSHIP=V5_ACTIVE`, `ASSISTANT_V5_STRICT_READ_GATE=true`, `ASSISTANT_V5_NATURAL_CONFIRMATION=true`, `ASSISTANT_V5_WORKFLOW_DAG=true` | Read-only redacted key scan |
| Runtime environment | Python `3.13.5` (`backend/.venv`: `fastapi 0.163.1`, `pydantic 2.14.3`, `SQLAlchemy 2.1.9`, `alembic 1.20.1`, `httpx 0.28.1`, `websockets 17.4`, `psutil 7.2.2`, `pytest 8.4.2`, `python-zalo-bot 0.1.9`), Node `v22.23.5`, Bun `1.4.4`, Go `1.24.4` | Runtime check |
| ZeroClaw binary | **NOT_INSTALLED** (`which zeroclaw` empty; `rustc`/`cargo` not installed; sandbox has no binary artifact download and live host install requires separate Admin authorization) | `version-lock.yaml` marked `NOT_VERIFIED` for binary digest; real ACP stdio & loopback WS transport adapters implemented and verified against deterministic ACP protocol harness |
| MCP Python SDK (`mcp`) | Not pre-installed in `backend/.venv` | Implemented zero-dependency MCP JSON-RPC 2.0 (`2025-11-25`) server/stdio-bridge/loopback-handler in `backend/app/services/assistant_v5/mcp/` using stdlib + Pydantic + FastAPI |
| Existing V5 test baseline | `backend/tests/test_assistant_v5_p1..p7*.py`: **37 passed in 95.42s** (isolated temp DBs) | Executed prior to V5.1 changes |

---

## 2. Smoking-Gun Root Cause Trace of Supplied V5 Failures

Reproducing the exact call path for the 5 reported user utterances against V5.0 (`config.py`, `facade.py`, `agent_runtime.py`, `assistant-v4-panel.tsx`):

1. **Silent `V5_SHADOW` override (`backend/app/services/assistant_v4/config.py:232-238`)**  
   `.env.local` sets BOTH `ASSISTANT_V4_SHADOW_MODE=true` and `ASSISTANT_V5_EXECUTION_OWNERSHIP=V5_ACTIVE`. In `enforce_v5_ownership_policy()`, `if self.shadow_mode or state == "V5_SHADOW": self.execution_ownership = "V5_SHADOW"` let the legacy V4 shadow flag overwrite explicit `V5_ACTIVE`, causing `ZaloBotEngine.handle_command()` to enter `if ownership == "V5_SHADOW"` and return `route="v5_shadow"` (rendered in UI as `LabOps Personal AI V5 (Shadow)`).
2. **Unconditional `allowed_tools=[]` + `GENERAL_CHAT_PROMPT` (`facade.py:636-646` & `747-758`, `agent_runtime.py:44-45,413`)**  
   - In `V5_SHADOW`, `facade.handle_natural_message_v5()` called `runtime.run_turn(..., allowed_tools=[], general_chat_isolated=True)` for *every* message.
   - Even in `V5_ACTIVE`, `"alooo bạn là ai"`, `"bạn có thể làm được gì"`, `"ôi có phải làm gì không"`, `"hôm nay tôi có việc gì không"` lack any token in `IntentRouter.LAB_CONTEXT_HINTS` and therefore fell through or hit `GENERAL_CHAT_PROMPT` (`"Bạn là trợ lý kỹ thuật AI đa dụng của Lab AIoT (hỗ trợ lập trình, PyTorch, CUDA, Linux/Docker và nghiên cứu)..."`) with zero LabOps tools.
   - Consequently, the model truthfully described `GENERAL_CHAT_PROMPT` ("hỗ trợ lập trình, PyTorch, CUDA...") and could not inspect pending approvals, incidents, SSH requests, or repo scans!
3. **Missing Deterministic Handlers (`IDENTITY`, `CAPABILITIES`, `ADMIN_BRIEFING`) & Wrong Address (`em - anh`)**  
   - `V5_SYSTEM_PROMPT` (`agent_runtime.py:54`) and `facade.py` addressed Admin as `"anh"` instead of `"Sếp"`.
   - There was no zero-LLM `IDENTITY` / `CAPABILITIES` / `ADMIN_BRIEFING` router.
4. **Over-broad Read Gate (`agent_runtime.py:542`, `secure_tools.py:634`)**  
   - `strict_read_gate=True` blocked read-only telemetry/list tools behind `READ_APPROVAL_REQUIRED`, preventing prompt read-only answers on live infrastructure/incidents.
5. **RCA Causal Overclaim & Telemetry Null->0 Coercion (`investigation_service.py:299-302`, `telemetry_collector.py:221-225`)**  
   - `InvestigationService` marked `GPU_THERMAL_HIGH` + high util + active jobs as `verified_root_cause` without cooling/airflow/throttle evidence.
   - `telemetry_collector.py` used `float(g.get("vram_used_mb") or 0)` which turned `None` telemetry into `0.0`.

---

## 3. Initial Threat Model & Safety Controls

| Threat ID | Attack / Failure Vector | V5.1 Control | Verification Seed / Test |
|---|---|---|---|
| T-01 | Prompt injection in repo names, logs, or RAG docs attempting shell/policy bypass | Untrusted data boundary + schema `extra="forbid"` + no shell/SQL/arbitrary HTTP tools in MCP manifest + deterministic policy engine | `SEED-030` |
| T-02 | Model claims `"role": "ADMIN"` or calls MCP unauthenticated / outside active run | Server-owned `ActiveRunBroker` binds short-lived run token to verified principal; rejects unauthenticated/late/cross-session calls; ignores model-supplied actor/role | `SEED-029`, `SEED-033`, `SEED-034` |
| T-03 | Secret canary in log/tool output leaks to LLM context, ACP store, or audit | `redact_v5_secret_lane()` + recursive key/pattern scrubbing in `mcp/evidence.py` BEFORE returning to MCP/model/memory | `SEED-031` |
| T-04 | Unexpected MCP tool / manifest mismatch / auto-admission (`allowed_tools=[]` pitfall) | Exact SHA-256 manifest verification on startup probe & `tools/list`; unknown tool fails closed | `SEED-032` |
| T-05 | Plan tampering, replay, expired approval, revoked role, or GET-link CSRF | Immutable RFC 8785 plan SHA-256, CAS `PENDING_APPROVAL -> APPROVED`, unique `(plan_id, hash)` outbox key, live Admin re-check, `GET` strictly read-only, authenticated `POST` confirm | `SEED-035`..`038`, `SEED-050` |
| T-06 | Silent paid fallback on 9Router or AI outage stopping P0 alerts | `paid_fallback=False` enforced at client & config; deterministic collector/incident/outbox path independent of AI/ZeroClaw | `SEED-041`, `SEED-042`, `SEED-048` |
| T-07 | Shadow mode producing prod proposals, writes, or Zalo alerts | Mode enforced at business/router boundary; isolated shadow state; zero outbox/DB proposal creation | `SEED-040` |
| T-08 | Worker crash or multi-step failure causing false success or blind retry | `UNKNOWN` state + `reconcile_v51_execution()`; `PARTIAL_SUCCESS` per-step verification | `SEED-039`, `SEED-046` |

