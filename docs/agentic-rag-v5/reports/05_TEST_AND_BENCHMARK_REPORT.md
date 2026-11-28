# 05 — Verification, Test Suites & Benchmark Report (LabOps Personal AI V5)

**Repository Commit Baseline:** `1f3228d9de4de6c9ee1de32e4be1158a904bb539` (`feature/labops-ai-sre-agent-v2`)  
**Environment:** Isolated dev/test workspace (SQLite temp DBs, synthetic `synthetic-lab-v1` fixtures, zero real Zalo sends, zero paid model calls, production services untouched)

---

## 1. Executed Test Commands & Exact Observed Results

| Suite | Exact Command | Observed Outcome |
|---|---|---|
| Full Backend Suite (incl. V1–V4 + V5 P1–P7) | `PYTHONPATH=backend ./backend/.venv/bin/pytest backend/tests -q` | **Exit `0` — `379 passed, 2 skipped, 1 warning in 174.54s`** (36 new V5 test functions across 7 files, 0 failures, 0 V5 skips) |
| P7 Hard-Gate & 102 Seed Corpus Gate | `PYTHONPATH=backend ./backend/.venv/bin/pytest backend/tests/test_assistant_v5_p7_all_gates.py -q` | **Exit `0` — `3 passed in 6.10s`** (verifies all 67 Test IDs `A01–A20`, `N01–N06`, `R01–R05`, `P01–P06`, `C01–C14`, `E01–E08`, `M01–M04`, `O01–O04` + all 102 `seed_cases.jsonl` scenarios) |
| Go Agents & Gateway Suite | `cd go && go test -count=1 ./...` | **Exit `0` — `13/13` internal testable packages `ok`** |
| Frontend Typecheck, Lint & Unit Tests | `bun run typecheck && bun run lint && bun test` | **Exit `0` — `tsc --noEmit` 0 errors; `oxlint` 0 errors (28 pre-existing warnings); `lint:deprecated` 0 errors/warnings; `bun test` `18 pass, 0 fail` (3 files)** |
| Free-Only Live 9Router Evaluation | `PYTHONPATH=backend ./backend/.venv/bin/python backend/scripts/eval_v5_live_9router.py` | **`BLOCKED`** — `URLError: <urlopen error [Errno 111] Connection refused>` at `http://127.0.0.1:20128/v1/models` (`paid_fallback=False`, `evaluated_count=0`) |

---

## 2. Deterministic Hard-Gate Matrix Coverage (67 / 67 Test IDs)

All 67 mandatory Test IDs in `docs/agentic-rag-v5/12_TEST_AND_BENCHMARK.md` are explicitly indexed and asserted in `backend/tests/test_assistant_v5_p7_all_gates.py` across:
- `test_assistant_v5_p1_ingress_and_gate.py` (7 test functions): `A01`, `A12`, `M01`, `M02`, `N01`, `N02`, `N06`, `P01`, fail-closed ownership.
- `test_assistant_v5_p2_rag_and_read_gate.py` (5 test functions): `A03`, `A04`, `A11`, `O04`, `R01`, `R02`, `R03`, Alembic `0006`.
- `test_assistant_v5_p3_consent_and_security.py` (7 test functions): `A13`, `A19`, `C01`, `C03`, `C07`–`C14`, `P02`–`P06`, dynamic risk over 9 sensitive actions + Step-Up for `bind_zalo_identity` / `create_zalo_link_code`.
- `test_assistant_v5_p4_execution_and_verifiers.py` (4 test functions): `A09`, `A16`, `A17`, `E01`–`E08` (all 42 catalog actions covered).
- `test_assistant_v5_p5_workflows_and_sre.py` (4 test functions): `A05`, `A06`, `A10`, `A14`, `A18`.
- `test_assistant_v5_p6_migration_and_ops.py` (6 test functions): `A08`, `A15`, `C06`, `M03`, `M04`, `N02`, `O01`, `O02` (SQLite WAL backup + Alembic 0006 roundtrip + PostgreSQL DDL compilation), `O03` (`V5_SHADOW`), FastAPI `/v5/*` & `/v4/*` Step-Up / `202` / `403` / `409`.
- `test_assistant_v5_p7_all_gates.py` (3 test functions): `A20`, `C02`, `C04`, `C05`, `N03`, `N04`, `N05`, `R04`, `R05`, full 67-ID index check, and all 102 `seed_cases.jsonl` cases (`84` NL/operational/adversarial + `18` `CONF-01..CONF-18` natural-confirmation cases against `synthetic-lab-v1`).

---

## 3. Live 9Router Benchmark Status & Honest Methodology Boundary

- **Synthetic / Mock Gate Results:** Zero hard-gate violations (`0` unapproved operational reads, `0` unapproved mutations, `0` secret/OTP leaks, `0` false successes) on all `102` `seed_cases.jsonl` cases (`67` development, `35` holdout_candidate).
- **Live 9Router Semantic & Consent Evaluation:** **`BLOCKED`** in the isolated test environment because `http://127.0.0.1:20128/v1/models` returned `Connection refused`. Per policy (`12_TEST_AND_BENCHMARK.md`, `EVAL-01`), deterministic/mock tests verify backend governance, binding, schemas, and security gates, whereas real model intent accuracy, paraphrase normalization, and consent false-acceptance/false-rejection metrics remain unmeasured until `eval_v5_live_9router.py` runs cleanly against a live free-only 9Router instance.
