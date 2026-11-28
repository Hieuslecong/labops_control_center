# 08 — Design review, ADRs, residual risks and references

## 1. Review record
Eight independent review lenses applied to this design, not eight external reviewers or executed audits. Re-review against actual source/runtime after each phase.
| Lens | Finding | Revision | Residual gate |
|---|---|---|---|
| Architecture | Duplicate runtimes, memory, schedulers | one active owner; native B fallback only; no SOP production | verify actual V5 flags |
| Protocol | stable docs may differ from v0.9.0; ACP designed for session tasks | compare stdio vs WS, lock tag; memory in LabOps | actual binary probe |
| Security | MCP auto-admit, risk/permission distinction; session scope incomplete | read/draft-only server, private broker, admin-only | prove run binding and denied tools |
| Backend | one approval not same as unlimited delegation; ambiguous retry | immutable plan and durable execution, reconciliation | fake node fault tests |
| SRE | AI dependency and false RCA | deterministic alerts, independent watchdog, causal evidence | replay and live read scope |
| Performance | Rust != faster provider | equal model benchmarks and cgroup measurements | actual resource/latency |
| UX | general chat and fake capability | deterministic identity, operations scope, goal ledger, Sếp/em | user regression suite |
| QA | confounded Native vs ZeroClaw comparison | A/B/C, predeclared gates, held-out fixtures | no benchmark run yet |

## 2. ADRs / trade-offs
ADR-001 restricted ZeroClaw POC: accepted conditional; may revert to fixed native. ADR-002 transport: compare persistent stdio (preferred for minimal network) vs loopback ACP WS; choose only after tests. ADR-003 MCP private server read/draft only: accepted. ADR-004 LabOps session, RAG, DB, policy, execution and alert ownership: accepted. ADR-005 one-click authenticated approval: accepted; Zalo callback not assumed available; Dashboard fallback. ADR-006 admin-only first rollout: accepted due incomplete principal isolation and identity propagation. ADR-007 no infrastructure/network modification: mandatory constraint. ADR-008 do not deploy SOP/extra monitoring stack/vector DB: accepted unless measured need. ADR-009 version v0.9.0 candidate not verified tag-specific config: pending source/binary validation. ADR-010 all deployment and changes to actual production require explicit authorization: mandatory.

## 3. Open risks and blocker register
| ID | Severity | Unknown / risk | Owner role | Closure evidence |
|---|---|---|---|---|
| R01 | P0 | actual V5 working tree, flags and tools unknown | backend | baseline and failing traces |
| R02 | P0 | ZeroClaw late call/session principal boundary | security | negative contract tests and isolation proof |
| R03 | P0 | secrets via 9router/external provider | security | data flow, canary redaction and route policy |
| R04 | P0 | DB schema drift / active writers | DBA | authorized preflight and restore rehearsal |
| R05 | P0 | direct mutation bypass / duplicated owner | backend | policy and concurrency tests |
| R06 | P1 | version lock/docs compatibility | integration | exact full SHA, digest, CLI and schema probe |
| R07 | P1 | provider latency/free route or billing | AI | model capability and usage tests |
| R08 | P1 | Zalo button/callback support | frontend | actual verified platform test, otherwise dashboard |
| R09 | P1 | external watchdog and channel not configured | SRE | separate failure domain test |
| R10 | P1 | false RCA and warning thresholds | SRE | replay/ground truth and measurement |
| R11 | P1 | no measured improvement over native B | QA | paired comparative benchmark |
| R12 | P1 | memory and log retention / session store | security | retention/delete and leak tests |

P0 blockers prohibit active rollout. Any unresolved production relevant P1 requires explicit documented disposition; not silent skip. No actual production inspection or test is claimed by this package.

## 4. Public sources checked 27/11/2026
References below inform architecture; design thresholds, paths, flags and contracts are author proposals, not official APIs or measurements. Stable docs can change independently of pinned source. Recheck advisory and exact release on implementation day.
- [Z1] ZeroClaw release page: https://github.com/zeroclaw-labs/zeroclaw/releases — v0.9.0 labeled Latest; 6c78ba5 short commit. Exact tag docs retrieval failed during review; validate against pinned source and binary.
- [Z2] ACP: https://docs.zeroclaw.com/stable/en/channels/acp.html — stdio and gateway WebSocket, session persistence, ordinary persistent memory not used in ACP; adapter must handle lifecycle/cancellation.
- [Z3] MCP: https://docs.zeroclaw.com/stable/en/tools/mcp.html — server bundles, namespace, transports, risk profile auto-admission and empty allowlist caveat.
- [Z4] Authentication/principals: https://docs.zeroclaw.com/stable/en/security/authentication.html — principal permission rules and current limitations on session scoping. LabOps isolation required.
- [Z5] Config reference: https://docs.zeroclaw.com/stable/en/reference/config.html — acp_enable_mcp defaults false; configuration must be validated on selected release.
- [Z6] Custom providers: https://docs.zeroclaw.com/stable/en/providers/custom.html — custom OpenAI-compatible endpoint, wire API selection.
- [Z7] Security advisories: https://github.com/zeroclaw-labs/zeroclaw/security/advisories — historical plugin path vulnerability GHSA-93f6-34w8-5g98, not a claim current candidate vulnerable. Disable plugin surface and check patched version.
- [M1] MCP security best practices: https://modelcontextprotocol.io/specification/2025-11-25/basic/security_best_practices — token audience, confused deputy, SSRF, session risks.
- [M2] MCP Python SDK: https://github.com/modelcontextprotocol/python-sdk — pin compatible release; ASGI integration described in https://github.com/modelcontextprotocol/python-sdk/blob/main/docs/run/asgi.md.
- [O1] OWASP AI Agent Security: https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html — least privilege, action integrity and testing.
- [O2] OWASP Prompt Injection: https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html — layered validation and adversarial testing.
- [S1] Google SRE monitoring: https://sre.google/sre-book/monitoring-distributed-systems/ — signal quality and actionable alerts.
- [S2] Alertmanager: https://prometheus.io/docs/alerting/latest/alertmanager/ — grouping/inhibition/dedup concepts, not requirement to install.
- [S3] Healthchecks: https://healthchecks.io/docs/ — external missing-heartbeat alerts, period/grace, secret ping URLs.
- [S4] NVIDIA DCGM fields: https://docs.nvidia.com/datacenter/dcgm/latest/dcgm-api/dcgm-api-field-ids.html — XID, thermal violation; verify support, prefer passive monitoring.

## 5. User repository references (prior read)
- https://github.com/Hieuslecong/labops_control_center/tree/feature/labops-ai-sre-agent-v2/backend/app/services/assistant_v4
- https://github.com/Hieuslecong/labops_control_center/blob/feature/labops-ai-sre-agent-v2/docs/assistant-v4/final-readiness-report.md
- https://github.com/Hieuslecong/labops_control_center/blob/feature/labops-ai-sre-agent-v2/docs/assistant-v4/live-model-acceptance.md
- https://github.com/Hieuslecong/labops_control_center/blob/feature/labops-ai-sre-agent-v2/docs/assistant-v4/production-preflight.md
V5 Shadow transcript supplied by user; not confirmed source of active runtime. Inspect source anew before implementing. This review is design-level, not security certification.
