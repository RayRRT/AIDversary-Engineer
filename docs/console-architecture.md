# Console architecture (`aidversary/console/`)

The operator console was a single `webconsole.py`. As it grew (observability,
authoring, simulated runs, campaigns, agents, LLM), it was split into one module
per concern. This document is the map and the rules that keep it modular.

## Module map

| Module | Responsibility |
|--------|----------------|
| `settings.py` | paths, content types, production/simulation store resolution (`SCOPES_DIR`, `sim_db_path`, `resolve_db`) |
| `measurement.py` | shared store reads: `tenant_exercises`, `technique_status`, tactic vocabulary (`TACTIC_LABELS`, `tactic_label`), `COVERED_RESULTS` |
| `history_views.py` | `exercise_state` (burndown) + `alerts` (regression transitions) |
| `attack.py` | `adversaries` (kill-chain board), `matrix` (ATT&CK heatmap), `technique_detail` (drill-down) |
| `catalog_view.py` | `profiles`, `scopes`, `catalog_tactics`, `client_names` |
| `authoring.py` | `write_draft_scope` — writes an **unsigned** draft scope from the Build form |
| `runner.py` | `run_simulated`, `run_simulated_campaign`, campaign `schedule_/advance_/reset_`, `preflight_real` (authorize/plan a real run — never fires) |
| `campaigns.py` | `campaigns` register listing |
| `activity.py` | `activity` — the hash-chained trace as a who/what/when feed |
| `report.py` | `report_html` — downloadable dashboard_v2 |
| `agent_api.py` | propose-only agents (`agent_narrative/detect/soc/nextscope`), `agent_llm`, `llm_state` |
| `usage.py` | Claude usage ledger (JSONL) + `usage_summary` for the Usage dashboard |
| `alerting.py` | optional outbound webhook (off by default): `send`, `notify_regressions`, `alerting_state` |
| `state.py` | `build_state` — the single JSON the SPA fetches |
| `server.py` | HTTP routing, static files, `serve()`, `make_handler()` |
| `__init__.py` | public facade: `serve`, `make_handler`, `build_state` |

## Dependency direction (no cycles)

```
server → state → {attack, history_views, catalog_view, activity, campaigns, agent_api}
                      │
                      └→ measurement → store/History (core)
authoring / runner / report → settings + core
```

Leaf view modules never import `state` or `server`. `settings` and `measurement`
have no console-internal dependencies beyond each other/core.

## Conventions (so it never becomes a monolith again)

1. **One concern per module.** A new tab/feature is a new view module (or an
   extension of the closest one), wired into `state.build_state` and routed in
   `server.py`. Don't grow a module past its concern.
2. **Config/paths live in `settings.py`** and are read through the module
   (`settings.SCOPES_DIR`), giving one override/patch point (tests patch there).
3. **Reads go through `measurement.py` or the store API**, not ad-hoc SQL in a
   view.
4. **No live-lab action from the browser.** The console writes *unsigned* drafts
   and runs only *simulated* backends (to a separate simulation store). Real
   emulation/deploys stay in the CLI behind a signed scope + confirmation.
5. **LLM only in `agent_api.py`**, always grounded on deterministic output and
   always a proposal. The core must import and run with no API key.
6. **HTTP stays thin.** `server.py` parses/routes/guards and delegates; business
   logic lives in the view modules, which are unit-testable without HTTP.

## Front-end (`aidversary/web/`)

The SPA was a single `app.js`. It was split the same way the backend was: one
script per view, loaded in order by `index.html`. These are **classic scripts
(not ES modules)** sharing one global scope, so load order is the contract.

| File | Responsibility |
|------|----------------|
| `js/base.js` | shared state (`STATE`, `SOURCE`, …), helpers (`$`, `esc`, `kpi`, `fmtTtd`, `resultChip`, `attackUrl`, `prettyExercise`), `load`/`render`, sidebar, `switchView`. **Loaded first.** |
| `js/assess.js` | **New assessment** wizard (default landing tab): guided 5-step flow (client → rules → techniques → review/create → try) with CSS hover tips; reuses `/api/engagement` + `/api/run` |
| `js/overview.js` | Overview tab: KPIs, exercise cards, gap burndown SVG |
| `js/adversary.js` | Adversary kill-chain board (lanes = tactics, cards = techniques) |
| `js/matrix.js` | ATT&CK heatmap + per-technique drill-down |
| `js/build.js` | Build tab: author an unsigned draft scope + simulated run |
| `js/agents.js` | propose-only agents + model picker |
| `js/campaigns.js` | campaigns table + simulated-campaign launcher |
| `js/activity.js` | audit-trace feed + filters |
| `js/control.js` | lab readiness, profiles, scopes, ready-to-run CLI commands |
| `js/trace.js` | raw hash-chained trace |
| `js/boot.js` | event wiring + the initial `load()`. **Loaded last.** |

Rules that keep it split:

1. **`base.js` first, `boot.js` last.** Every view script in between only
   *declares* functions; the only top-level execution is in `boot.js`.
2. **`render()` (in `base.js`) calls one `render<View>()` per tab.** A new tab =
   a new `js/<view>.js` + a call in `render()` + a `<script>` tag before
   `boot.js` in `index.html`.
3. **Shared state/helpers live in `base.js` only** — no top-level `const`/`let`
   redeclared in another file (they share one global lexical scope and would
   throw). Cross-view helpers (`kpi`, `attackUrl`, `prettyExercise`) go in
   `base.js`, not a view.
4. **Verify after editing:** `node --check` each file, and `node --check` the
   files concatenated in load order (same global scope the browser builds).

## Testing

`tests/test_console.py` imports the modules directly (not through HTTP) and
patches `console.settings.SCOPES_DIR`. The LLM client is tested with an injected
fake transport — no network, no spend. Keep new view logic pure enough to test
the same way.
