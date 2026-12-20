# Roadmap design (phases 2–5) — brainstorm & decisions

> Written as an async design doc. The guiding principle of phase 1 holds through
> every phase: **the AI decides *what* and explains *why*; the code decides *how*
> and judges *whether*.** Everything added here is deterministic, testable
> offline, and keeps the phase-1 gate intact. Where a phase needs external
> infrastructure (Temporal, OpenBao, a second SIEM instance, a Rust toolchain in
> production, an LLM endpoint), we build the **seam** (interface + a local
> dev/reference provider + tests) and document the real adapter, rather than
> pretending the external piece is wired.

## Design rules we hold to

1. **Never break the phase-1 gate.** The five phase-1 techniques keep exactly one
   procedure each; new procedures use *new* technique ids, so scoped runs and the
   52 existing tests are unaffected.
2. **Determinism stays.** Anything time- or sleep-dependent takes an injected
   clock/sleeper so tests are instant and reproducible.
3. **Derive, don't store.** Coverage, graphs and reports are derived from runs and
   the catalog, never hand-maintained.
4. **Seams over stubs.** External dependencies get a real interface and a working
   local implementation; the production adapter is documented and marked.

---

## Phase 2 — continuous, coverage-with-expiry, ~30 procedures, dashboard v1, design graph

| Piece | Decision | Module |
|---|---|---|
| Coverage with expiry | A cell counts as *covered* only if its latest result is `alerted`/`blocked` **and** fresh (age ≤ TTL). Stale cells are `expired` → must be re-tested. Pure function over the store's latest-result rows. | `aidversary/coverage.py` |
| ~30 procedures | Expand the catalog across tactics (discovery, persistence, cred-access, lateral, defense-evasion, collection, exfil, priv-esc). Each has telemetry + expected detections + requires/provides + cleanup (R2+). New technique ids only. A `fase2_amplia` scope exercises the breadth. | `catalog/procedures/*.yaml` |
| Continuous orchestration | Don't stand up Temporal. Build a durable `Orchestrator` interface + an in-process `ContinuousScheduler` (SQLite-backed campaign state, intervals, max cycles, resume, injected clock). A `TemporalOrchestrator` adapter is the documented drop-in. | `aidversary/orchestrator.py` |
| Dashboard v1 | A self-contained **static HTML** report (no server, no external deps) rendered from the store: coverage grid, recent runs, TTD, trace integrity. Robust + testable. A Flask `serve` is optional later. | `aidversary/dashboard.py` |
| Design graph | Build the fact→procedure→fact DAG from the catalog. Reachability from seeded facts, attack-path finding, export to Graphviz DOT and Mermaid. | `aidversary/graph.py` |

## Phase 3 — per-agent sandbox harness, lifetime/heartbeat, ephemeral creds, per-agent kill, analyst & detection agents

| Piece | Decision | Module |
|---|---|---|
| Per-scope / per-agent kill | Extend the kill switch with scoped engagement (the `engaged_scopes` hook named in phase 1). Global still wins. | `aidversary/killswitch.py` |
| Runner supervisor | Max lifetime + heartbeat per agent/runner; a stale or over-age runner is killed (its scope engaged). Injected clock. | `aidversary/supervisor.py` |
| Ephemeral credentials | `SecretsProvider` interface: `issue(lease)`, `revoke`, TTL, revoke-on-kill. A working in-memory `EphemeralSecretsProvider`; an `OpenBaoProvider` adapter documented (needs a bao server). | `aidversary/secrets.py` |
| Analyst & detection agents | Define the `Agent` seam. Ship **deterministic, no-LLM** agents: a detection agent that proposes SPL for under-covered techniques; an analyst agent that writes a deterministic campaign narrative. The LLM adapter is a documented seam — no key is wired. | `aidversary/agents/` |

## Phase 4 — SOC agent, correlation/deconfliction, adversary profiles, reports

| Piece | Decision | Module |
|---|---|---|
| Deconfliction | Deterministic: never run two procedures on the same host at once, nor repeat an in-flight technique; ordering is stable. | `aidversary/deconflict.py` |
| Adversary profiles | Load profiles (ATT&CK group → ordered procedures) from YAML; a profile-driven planner mode. One sample profile built from catalog procedures. | `aidversary/profiles.py` + `catalog/profiles/` |
| Correlation / SOC | Deterministic correlation of alerts/runs into incidents (by host, technique chain, time); a SOC summary. | `aidversary/correlate.py` |
| Reports | Campaign report in Markdown (+ reuse the HTML dashboard). | `aidversary/report.py` |

## Phase 5 — Rust executor/relay, second SIEM, multi-tenant (commercial seams)

| Piece | Decision | Module |
|---|---|---|
| Executor relay protocol | Define a documented JSON-line relay protocol; a `RelayExecutor` (Python) that speaks it, a Python reference relay for tests, and a **real Rust relay skeleton** (cargo is present, so it builds). | `aidversary/executors/relay.py` + `rust/aidv-relay/` |
| Second SIEM | An **Elastic** connector implementing `SiemConnector` against the ES query DSL, tested against a faked HTTP layer (no live ES). Proves the SIEM abstraction. | `aidversary/siem/elastic.py` |
| Multi-tenant | A `tenant` dimension threaded through scope/store; exercises already namespace. Minimal schema + documented path to Postgres/RLS. | store + scope |

---

## Honest limits (what stays "seam", not "validated in production")

- **Temporal / OpenBao / live Elastic / LLM agents**: interfaces + local providers + tests ship; the production adapters are documented and need their servers/keys and your go-ahead. They are **not** validated against the real services in this build.
- **Rust relay**: the skeleton compiles and speaks the protocol; it is not a hardened production relay.
- Nothing here was run against the live lab overnight (no destructive or
  outward-facing action without you) — phase-2+ is validated in simulation and by
  unit tests, exactly as phase 1's core was before you ran it against the lab.
