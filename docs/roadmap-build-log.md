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

## Follow-up -- ✅ public detection reuse (Sigma/ESCU)

Decided with you awake: instead of an LLM inventing SPL, reuse public material
deterministically. The detection agent used to derive the rule from our own
telemetry (circular); now there is a path that brings in external knowledge.

| Piece | State | Evidence |
|---|---|---|
| Parser for a subset of Sigma | ✅ | `aidversary/detections/sigma.py`; techniques from the `attack.tXXXX` tags |
| Profile-aware Sigma -> SPL converter | ✅ | `detections/convert.py`; `and/or/not/()/N of sel*` grammar; fails clearly on the unsupported |
| Field profile | ✅ | `detections/fieldmap.py`: `rawtext` (lab, degrades fields to full text over `wineventlog`) and `cim` (seam toward the Sysmon/pySigma TA) |
| Library indexed by technique + coverage | ✅ | `detections/library.py`; crosses the catalog with the public rules |
| Integration with the detection agent | ✅ | `agents/detection.py` prefers the imported public rule (with provenance) over the self-derived one |
| CLI | ✅ | `detections import`, `detections coverage` |
| Directory + synthetic examples | ✅ | `catalog/detections/` (README + 2 own-authored examples) |

Tests after the follow-up: **118 passing** (+12). `tests/test_detections.py`.

Why the profile is the core of the value: in the lab Sysmon arrives as generic
`XmlWinEventLog` (no TA), so the fields (`Image`, `CommandLine`) do not exist and a
public Sigma rule would not match as-is. `rawtext` degrades it to full-text terms
(`search index=wineventlog EventCode=1 "tasklist.exe"`), which is what does match
here. `cim` is ready for the day you install the TA.

Honest: tested against synthetic examples and the catalog (coverage 2/32); the real
public rules (Sigma/ESCU, under their licenses) you drop into
`catalog/detections/`. It has not been validated against live Splunk.

---

## Live Phase-2 validation + closed loop (2026-12-20, with Ray awake)

First REAL validation against the lab (not simulated). Access fixed (`t_emul` reset
by the DA, groups on evildev, `requests-credssp`) -- see memory `lab-access-winrm`.

| Piece | State | Evidence |
|---|---|---|
| Phase 2 R1 live (17 techniques) | ✅ | marker->Splunk->scoring 100%; `reports/fase2_r1_cobertura.html` |
| Catalog fix (3 procs `&` cmd in powershell) | ✅ | T1070.004/T1555/T1552.001; commit 10795d6 |
| Honest method-vs-behavior scoring | ✅ | `scoring.py` + `catalog/method_rules.yaml` + `method_rules.py`; `tests/test_scoring_honest.py` |
| Rule deployment to Splunk | ✅ (code) | `detections/deploy.py` + `SplunkConnector.deploy_rule` + `detections deploy [--dry-run]`; `docs/closed-loop.md` |
| Closed loop over T1016 | ✅ DEMONSTRATED | before=`logged` (gap) -> public rule deployed to Splunk -> re-emulated -> after=`alerted` by the **behavior** rule "Network Configuration Discovery" (TTD 89s). Real +1 delta, certified by the scorer |

Honest finding: "11/17 alerted" was misleading -- 9 alerted only on the method rule
*AIDV PowerShell Encoded Scriptblock Execution*. See `docs/scoring-honest.md`.

Honest baseline (re-emulated with method-vs-behavior scoring and a 75s wait):
**5/17 alerted by behavior** = 3 pre-existing (T1087.002, T1069.002, T1018) + 2
closed by the loop today (T1016, T1057). The other 12 are real gaps.

Measurement finding (key): the per-technique wait must be **>= the scheduled rule's
period** (cron 60s). With `--wait-min 25` the measurement was flaky in both
directions: it overcounted (9 wrapper false positives) and undercounted (T1018 has a
real rule but its scheduled search had not run yet -> it came out `logged`). With
`--wait-min 75` T1018 moved to `alerted` (TTD 50). Use >= 70s in real runs.

Tests: **118 -> 124**. Nothing destructive; R2/R3 (persistence, credentials, LSASS,
Kerberoasting, lateral) NOT executed -- awaiting Ray's decision.

### Dashboard v2 -- continuous (evolution, not a snapshot)

| Deliverable | State | Detail |
|---|---|---|
| Pure history model | ✅ | `aidversary/history.py` (no sqlite/HTML): `snapshots`, `transitions`, `closures`, `to_review`; `tests/test_history.py` (9) |
| Reading history from the store | ✅ | `Store.measurements(exercise)` -- the whole dated series, not just the latest |
| Dashboard v2 HTML | ✅ | `aidversary/dashboard_v2.py` + `report dashboard [--exercise ...]`; self-contained HTML, SVG burndown with no JS |
| Honest transition classification | ✅ | closure / review / repaired -- a change for the worse is NOT asserted as a regression; see `docs/dashboard-v2.md` |

Generated over real store data (5 exercises, 59 measurements): **4 loop closures**
(T1016 TTD 75s, T1018 50s, T1057 32s+116s) and **7 flagged "to review"** -- all
`alerted->logged`, which are the timing artifact (wait 25s -> 75s), not regressions.
The dashboard exposes them without lying. Global KPIs: 27 measured cells, 10
covered, 17 gaps, 37% current, median TTD 66s.

Tests: **124 -> 133**.

---

## Summary

Phases 2, 3, 4 and 5 built overnight, each committed separately. Test suite grew
**52 → 106**, then **-> 118** with the public-detection reuse follow-up.
Phase-1 gate untouched. Nothing was run against the live lab (no
destructive/outward action without you); everything above is validated in
simulation and by unit/integration tests, as phase 1's core was before you ran
it against the lab.
