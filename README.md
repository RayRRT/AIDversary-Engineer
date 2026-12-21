<div align="center">

# AIDversary Engineer

[![CI](https://github.com/RayRRT/AIDversary-Engineer/actions/workflows/ci.yml/badge.svg)](https://github.com/RayRRT/AIDversary-Engineer/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Tests](https://img.shields.io/badge/tests-184%20passing-brightgreen)
![LLM in core](https://img.shields.io/badge/LLM%20in%20core-none-5a2d82)

**Measured, continuous purple teaming.**
Run a MITRE ATT&CK technique in an authorized lab, ask the SIEM what it saw and
what it alerted on, score the outcome against a fixed rubric, and leave a
tamper-evident trail of every decision.

</div>

> **Guiding principle** — the AI decides *what* to test and explains *why*; the
> **code** decides *how* it runs and judges *whether* it was detected.
> The execution-and-judgement core is **deterministic — there is no LLM in the
> loop** — so every measurement is reproducible and auditable. LLMs live only in
> a *propose* layer, and every proposal still passes the same guardrail.

AIDversary answers one question honestly: **where is your detection blind, and is
it getting better?** It is a measurement instrument, not a C2 — no evasion, no
obfuscation.

---

## Highlights

- **Guided operator console** — a web UI with a step-by-step *New assessment*
  wizard (client → scope → techniques → review → run), coverage dashboards, an
  ATT&CK kill-chain board and heatmap, and propose-only agents.
- **Deterministic core** — signed scope, policy-as-code guardrail, state-based
  planner, honest scoring rubric, and an append-only hash-chained trace.
- **SaaS-ready** — a cloud control plane with multi-user auth + tenant RBAC, and
  lightweight **runners** inside each client that keep the client's secrets local
  and sync signed results upstream.
- **Closed detection loop** — emulate → measure → propose a rule → deploy to the
  SIEM → re-measure, with the delta proven by the deterministic scorer.
- **Safe by construction** — a signed scope authorizes every action; a fail-closed
  kill switch halts everything; real runs never fire from the browser.

---

## Architecture

```mermaid
flowchart TB
    OP["Operator"] --> UI["Web console  /  CLI"]
    UI --> PROP["<b>Propose layer</b><br/>deterministic agents · optional Claude<br/><i>decides WHAT &amp; WHY</i>"]
    PROP --> CORE

    subgraph CORE["Deterministic core — decides HOW &amp; judges WHETHER (no LLM)"]
      direction TB
      S["Signed scope (HMAC)"] --> G["Guardrail — policy as code"]
      G --> P["State-based planner"]
      P --> L["8-step emulation loop"]
      L --> SC["Scoring rubric"]
      SC --> ST["Store + hash-chained trace"]
    end

    L --> EX["WinRM executor<br/>agentless"]
    L --> SI["SIEM connector<br/>Splunk · Elastic"]
    EX --> TGT["Target hosts"]
    SI --> TGT
```

The core never calls an LLM. The propose layer may, but only to prioritize and
explain the deterministic output — it can never invent a technique or widen the
scope.

---

## The measurement loop

Eight deterministic steps (`aidversary/loop.py`). A pre-flight denial is recorded
and the planner simply moves on; the kill switch is checked before every step.

```mermaid
flowchart TD
    A["1 · Select procedure<br/>planner: preconditions hold"] --> B{"2 · Pre-flight<br/>guardrail vs signed scope"}
    B -- denied --> X["record denial"]
    B -- allowed --> C["3 · Execute via WinRM<br/>inject run_id marker"]
    C --> D["4 · Clean up"]
    D --> E["5 · Wait<br/>adaptive, tracks ingest lag"]
    E --> F["6 · Query SIEM<br/>telemetry? alert?"]
    F --> G2["7 · Score<br/>rubric + time-to-detect"]
    G2 --> H["8 · Decide &amp; record"]
    H --> A
    X --> A
```

**Scoring rubric** (fixed, versioned): `blocked › alerted › detected › logged ›
not_logged`, plus `error` / `not_measured` which do not count toward coverage.
Coverage is **never stored by hand** — it is derived from the latest result per
technique × host × SIEM.

---

## Operator console

```
python -m aidversary.cli console serve --host 0.0.0.0 --port 8008
```

A guided wizard to build an assessment, then dashboards to see where detection is
blind — all driven by the deterministic core.

| Guided *New assessment* wizard | Visual technique picker |
|---|---|
| ![wizard](docs/images/console-wizard.png) | ![techniques](docs/images/console-techniques.png) |

| Coverage dashboard (tenant view) | Sign-in (optional auth) |
|---|---|
| ![overview](docs/images/console-overview.png) | ![login](docs/images/console-login.png) |

Tabs: **New assessment · Overview · Adversary · Matrix · Build · Agents · Usage ·
Campaigns · Activity · Control · Trace**. Real-lab actions are shown as
ready-to-run commands and a *preflight* check — the browser never fires them.

---

## SaaS deployment model

Deploy the **control plane in your cloud** and a lightweight **runner inside each
client**. The runner executes the full loop locally — the client's credentials
never leave their network — and syncs *signed* results upstream.

```mermaid
flowchart LR
    subgraph CLOUD["Your cloud — control plane"]
      direction TB
      CON["Console<br/>multi-tenant · auth / RBAC"]
      API["Runner API<br/>ingest · scope-pull"]
      CDB["Central store"]
      CON --- CDB
      API --- CDB
    end

    subgraph CLIENT["Client network"]
      direction TB
      RUN["Runner<br/>full loop · secrets stay local"]
      TGT["Targets — WinRM"]
      CS["Client SIEM"]
      RUN --> TGT
      RUN --> CS
    end

    RUN -- "pull signed scope" --> API
    RUN -- "push signed results" --> API
```

The runner **dials out** (no inbound ports at the client); a per-runner token maps
to a tenant, and the cloud verifies the bundle signature before ingesting. Full
steps and hardening in [`docs/deployment.md`](docs/deployment.md) and
[`docs/saas-architecture.md`](docs/saas-architecture.md).

---

## Quickstart (no lab, simulated)

Requires Python 3.10+.

```bash
pip install -r requirements.txt
export AIDVERSARY_SCOPE_SIGNING_KEY="any-dev-key"

# sign the example scope, list the catalog, run one simulated pass
python -m aidversary.cli scope sign scopes/example_scope.yaml -o scopes/my_scope.yaml
python -m aidversary.cli catalog list
python -m aidversary.cli run --scope scopes/my_scope.yaml

# show the kill switch, then verify the trace is intact
python -m aidversary.cli run --scope scopes/my_scope.yaml --kill-after 2
python -m aidversary.cli trace verify traces/audit.trace.jsonl
```

The simulated path (demo + tests) needs only the standard library plus PyYAML;
`requests`, `pywinrm` and `requests-credssp` are for the real connectors.
Prefer the **console** (`console serve`) for an end-to-end flow without the CLI.

```bash
pip install pytest && pytest      # 184 tests
```

---

## Point it at a real lab

**No credentials in the repo.** Copy `.env.example` to `.env` (gitignored) and
fill it in. See [`docs/lab-setup.md`](docs/lab-setup.md) for the Splunk service
account, WinRM/CredSSP and the AD DNS gotcha.

| Variable | Purpose |
|---|---|
| `AIDVERSARY_SCOPE_SIGNING_KEY` | HMAC key to sign/verify the scope |
| `AIDVERSARY_SPLUNK_HOST` / `_PORT` / `_TOKEN` | Splunk management API (8089) + read-only token |
| `AIDVERSARY_SPLUNK_INDEX_SYSMON` / `_SECURITY` / `_ALERTS` | Deployment indexes + alert summary index |
| `AIDVERSARY_WINRM_USER` / `_PASSWORD` / `_TRANSPORT` | WinRM execution credential + transport (`ntlm`/`credssp`) |
| `AIDVERSARY_CONSOLE_USERS` | Console logins, e.g. `boss:<sha256>:*, acme:<sha256>:acme-corp` |
| `AIDVERSARY_RUNNER_TOKENS` | SaaS runner tokens → tenant, e.g. `tok:acme-corp` |
| `AIDVERSARY_DB_PATH` / `_TRACE_PATH` | Where results and trace are stored |

```bash
# real run — raise the wait floor so per-minute detection rules can fire
python -m aidversary.cli run --scope scopes/my_scope.signed.yaml --real --host evildev --wait-min 135
```

> **Safety** — a real run requires a valid, in-window, HMAC-signed scope; the
> guardrail rejects anything outside it and records the denial; the kill switch
> stops everything, fail-closed.

---

## Closed detection loop

Turn a public detection rule into coverage, deterministically (no LLM):

```bash
python -m aidversary.cli agent detect --exercise <name>                 # propose rules for gaps
python -m aidversary.cli detections deploy --technique T1016 --dry-run  # deploy to Splunk
# re-emulate -> the scorer proves the coverage delta
```

Scoring is honest about method-vs-behavior detections (catching the *delivery*
does not count as covering the *technique*) — see
[`docs/scoring-honest.md`](docs/scoring-honest.md) and
[`docs/closed-loop.md`](docs/closed-loop.md).

---

## Repository layout

```
aidversary/
  scope.py · guardrail.py · killswitch.py · trace.py   authorization + safety backbone
  catalog/ · planner.py · loop.py                       catalog, state planner, 8-step loop
  executors/   WinRM (real) · relay (JSON protocol) · simulated
  siem/        SiemConnector interface · Splunk · Elastic · simulated
  scoring.py · coverage.py · history.py · store.py      honest scoring + coverage-over-time
  orchestrator.py                                       continuous campaigns (durable state)
  agents/                                               deterministic propose agents (+ LLM seam)
  llm.py · sync.py                                      optional Claude client · runner↔cloud sync
  console/     modular web console (auth, state, server, views, runner API)
  web/         single-page console UI (js/ per-view, theme.css)
  cli.py                                                command-line entrypoint
catalog/procedures/   ~32 ATT&CK procedures      catalog/profiles/   adversary groups (e.g. G0016)
scopes/   example + phase scopes (no creds)      rust/aidv-relay/    execution relay (Rust)
docs/     architecture, SaaS, deployment, lab setup, validation, roadmap
tests/    core + console + sync + auth suites (184 passing)
```

---

## Documentation

| Doc | What it covers |
|---|---|
| [`docs/architecture.md`](docs/architecture.md) | The 8-step loop, components, data model, correlation |
| [`docs/console-architecture.md`](docs/console-architecture.md) | Console package + front-end module map |
| [`docs/saas-architecture.md`](docs/saas-architecture.md) | Cloud control plane + client runners, sync protocol, phases |
| [`docs/deployment.md`](docs/deployment.md) | Build, run (cloud + runner), TLS, hardening checklist |
| [`docs/continuous-purple-team-framework.md`](docs/continuous-purple-team-framework.md) | Capability map + roadmap |
| [`docs/lab-setup.md`](docs/lab-setup.md) · [`docs/validation.md`](docs/validation.md) | Real-lab setup and the phase-1 validation results |
| [`docs/scoring-honest.md`](docs/scoring-honest.md) · [`docs/closed-loop.md`](docs/closed-loop.md) | Honest scoring and the closed detection loop |

---

## Status

**Phase 1 is validated end to end against a real lab** (five techniques including
Kerberoasting via agentless WinRM, ingested by Splunk, scored up to `alerted`,
evidence cross-checked, trace intact — see [`docs/validation.md`](docs/validation.md)).
The continuous framework, operator console and SaaS control plane are built and
covered by **184 passing tests**; pieces that need external infrastructure (a
production Rust relay, PostgreSQL, live Elastic) ship as seams. Nothing beyond
phase 1 has been run against the live lab.

Standalone tool — no shared code with any other project.
