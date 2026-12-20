# Roadmap build log (overnight autonomous session)

Honest, running log of what got built, what is tested, and what is a documented
seam (interface + local provider, needs external infra/your decision to be
"production"). See `roadmap-design.md` for the decisions behind each piece.

Legend: ✅ done & tested offline · 🧩 seam (works locally, prod adapter documented)
· ⏭️ not attempted.

---

## Phase 2 — ✅ complete, tested

| Piece | State | Evidence |
|---|---|---|
| Coverage with expiry | ✅ | `aidversary/coverage.py`, `tests/test_coverage.py` (5 tests) |
| ~30 procedures | ✅ | 27 new YAMLs → **32 total**, all load, all reachable from seeds |
| Continuous orchestration | ✅ | `aidversary/orchestrator.py`, `tests/test_orchestrator.py` (5 tests); ran a 2-cycle simulated campaign (32 runs/cycle) |
| Dashboard v1 | ✅ | `aidversary/dashboard.py`, `tests/test_dashboard.py` (3 tests); generated a 15 KB self-contained HTML (no network) |
| Design graph | ✅ | `aidversary/graph.py`, `tests/test_graph.py` (5 tests); DOT + Mermaid, reachability/paths |
| CLI wiring | ✅ | `graph export`, `coverage show`, `report html`, `campaign run` |

Tests after phase 2: **70 passing** (was 52). Phase-1 gate untouched (new
techniques are outside the phase-1 scope, so the 5-result run is unchanged).

Note: `campaign run` picks `allowed_hosts[0]`; because the scope's canonical form
sorts hosts, that is `evildc1` (pre-existing scope-dump behavior). Pass `--host`
to override. Not a regression from this work.

---

## Phase 3 — ✅ working locally, LLM/OpenBao are documented seams

| Piece | State | Evidence |
|---|---|---|
| Per-scope / per-agent kill switch | ✅ | `killswitch.py` (`engage_scope`, `is_engaged_for`, listeners); global still wins |
| Runner supervisor (lifetime + heartbeat) | ✅ | `supervisor.py`; kills over-age / stale, engages the scope's fine kill |
| Ephemeral credentials | ✅ | `secrets.py` `EphemeralSecretsProvider` (TTL, revoke, revoke-on-kill) |
| OpenBao provider | 🧩 | `secrets.py` `OpenBaoProvider` — interface documented, raises until a bao server/token is wired |
| Detection agent (deterministic) | ✅ | `agents/detection.py` — proposes marker-free SPL for coverage gaps; `agent detect` |
| Analyst agent (deterministic) | ✅ | `agents/analyst.py` — deterministic coverage narrative; `agent narrative` |
| LLM agent | 🧩 | `agents/base.py` `LLMAgent` — same interface, raises until a model client is injected (no key, no AI in core) |

Tests after phase 3: **84 passing** (+14). `tests/test_phase3.py`. Agents only
*propose*; nothing is deployed or scope-widened without the guardrail + approval.

---

## Phase 4 — ✅ complete, tested

| Piece | State | Evidence |
|---|---|---|
| Deconfliction | ✅ | `deconflict.py` — no two actions per host, no repeated in-flight technique; `tests/test_phase4.py` |
| Adversary profiles | ✅ | `profiles.py` + `catalog/profiles/G0016_apt29.yaml`; load + order/filter; `profile list` |
| Correlation into incidents | ✅ | `correlate.py` — group by host + time window, chain of techniques, severity, TTD |
| SOC agent (deterministic) | ✅ | `agents/soc.py` — flags silent incidents, triages detected; `agent soc` |
| Campaign report (Markdown) | ✅ | `report.py` — analyst + SOC + proposed rules in one doc; `report campaign` |

Tests after phase 4: **94 passing** (+10). `Store.correlation_events` feeds the SOC.

---

## Phase 5 — ✅ relay (incl. real Rust) + 2nd SIEM + multi-tenant; prod infra documented

| Piece | State | Evidence |
|---|---|---|
| Executor relay protocol | ✅ | `executors/relay.py` (`RelayExecutor`, JSON-line protocol, injectable transport) |
| Python reference relay | ✅ | `executors/relay_reference.py`; real subprocess end-to-end test (benign echo) |
| **Rust relay** | ✅ built & verified | `rust/aidv-relay/` compiles `--release`; the Python `RelayExecutor` drives the Rust binary (cross-language test, skips if not built) |
| Second SIEM (Elastic) | ✅ | `siem/elastic.py` implements `SiemConnector` against the ES `_search` DSL; tested with a faked HTTP transport (no live ES) |
| Multi-tenant | ✅ | `tenant` column on `runs` (= scope.client) with a non-destructive migration; `Store.tenants()` / `exercises_for_tenant()` |

Tests after phase 5: **106 passing** (+12). `tests/test_phase5.py`.

### Honest seams (need your infra/keys, not validated against live services)
- Elastic connector tested against mocked HTTP only — point it at a real
  Elasticsearch to validate end to end.
- Rust relay is a working skeleton (compiles, speaks the protocol); it is not a
  hardened, authenticated production relay — add auth/TLS before deploying.
- The connectors are constructor-injected by design; wiring `--executor relay` /
  `--siem elastic` into the CLI is a thin follow-up when you pick the infra.

---

## Summary

Phases 2, 3, 4 and 5 built overnight, each committed separately. Test suite grew
**52 → 106**. Phase-1 gate untouched. Nothing was run against the live lab (no
destructive/outward action without you); everything above is validated in
simulation and by unit/integration tests, as phase 1's core was before you ran
it against the lab.
