# AIDversary Engineer

**Measured** continuous purple teaming: run an ATT&CK procedure in a lab, ask the
SIEM what it saw and what it alerted on, score the outcome, and leave a verifiable
trail of everything. This repository is **milestone 1 (phase 1)**: the
deterministic skeleton of the loop, end to end, safe from day one.

> **Guiding principle:** the AI decides *what* and explains *why*; the code decides
> *how* and judges *whether*. The core stays **deterministic**: there is still **no
> LLM** in the loop (phase-3 agents are deterministic stand-ins behind an LLM
> seam), so every result is reproducible and auditable. A read-only dashboard
> arrived in phase 2; the control path remains console-driven.

Standalone tool (no shared code with any other project).

**Status — phase 1 validated end to end against a real lab.** The full chain of
five techniques (including Kerberoasting) runs via agentless WinRM, is ingested by
Splunk, triggers detection rules, and is scored up to `alerted`, with evidence
cross-checked in Splunk and an intact hash-chained trace. See
[`docs/validation.md`](docs/validation.md).

**Phases 2–5 — deterministic skeletons built and tested in simulation** (coverage
with expiry, ~32 procedures, continuous orchestration, dashboard, design graph,
fine-grained kill switch, ephemeral credentials, supervisor, deterministic
agents, correlation/SOC, adversary profiles, a JSON-protocol execution relay with
a working Rust binary, an Elastic connector, and multi-tenant storage). The test
suite is **106 passing**. Pieces that need external infrastructure (Temporal,
OpenBao, a live Elastic, an LLM) ship as an interface plus a local provider and
are marked as seams — see [`docs/roadmap-build-log.md`](docs/roadmap-build-log.md)
and [`docs/roadmap-design.md`](docs/roadmap-design.md). Nothing in phases 2–5 was
run against the live lab.

---

## What this phase contains

The path, start to finish:

1. **Signed scope** (`aidversary/scope.py`) — a structured, immutable object signed
   with HMAC. Not free text. Every run and every decision stores its hash. It
   expires when its window closes.
2. **Deterministic guardrail** (`aidversary/guardrail.py`) — validates every action
   against the scope (host, technique, risk, port, window, preconditions) and
   rejects it *before* it runs. Invoked twice: when proposing (action proxy) and
   just before launch (re-check in the executor). It never widens the scope.
3. **Technique catalog** (`catalog/procedures/*.yaml`) — each procedure with its
   ATT&CK technique, preconditions/effects, risk level (R0–R4), cleanup, telemetry
   expectations and expected detections. Versioned and content-hashed.
4. **State-based planner** (`aidversary/planner.py`) — only offers procedures whose
   preconditions hold; chains them with a fixed formula.
5. **WinRM execution** (`aidversary/executors/`) — runs the procedure on the host
   **without installing anything**, injects the `run_id` as a marker, and records
   the evidence. It is not a C2: no evasion, no obfuscation — the goal is to
   measure.
6. **Splunk connector** (`aidversary/siem/`) — talks to the **REST API on
   management port 8089**, maps to the CIM, and answers the loop's two questions:
   did the telemetry arrive? and did an alert fire? It is a plugin behind a common
   interface.
7. **Scoring** (`aidversary/scoring.py`) — a fixed, versioned rubric:
   Blocked › Alerted › Detected › Logged › Not logged, plus Error / Not measured
   (which do not count toward coverage).
8. **Append-only trace** (`aidversary/trace.py`) — every action hash-chained;
   altering or deleting an entry breaks the chain and `trace verify` detects it.
   Secrets are redacted.
9. **Kill switch** (`aidversary/killswitch.py`) — out-of-band global stop,
   fail-closed: the loop checks it before every step.

The eight-step loop (Select → Pre-flight → Execute → Clean up → Wait → Query →
Score → Decide) lives in `aidversary/loop.py`.

### Techniques

A small, logical assumed-breach chain in Active Directory:

| Technique | ATT&CK | Risk | Role in the chain |
|---|---|---|---|
| PowerShell execution | T1059.001 | R1 | Vehicle: opens the chain (`execution`) |
| Domain account discovery | T1087.002 | R1 | Discovery |
| Domain group discovery | T1069.002 | R1 | Discovery |
| Remote system discovery | T1018 | R1 | Discovery (locate the DC, via `nltest`) |
| Kerberoasting | T1558.003 | R3 | Credential access |

Kerberoasting **requires** accounts to have been enumerated first: the planner
does not offer it until that precondition is met.

---

## Install

Requires Python 3.10+.

```bash
pip install -r requirements.txt
```

The **simulated path** (demo and tests, no lab) works with only the standard
library plus PyYAML; `requests`, `pywinrm` and `requests-credssp` are only needed
for the real connectors.

---

## Try it without a lab (simulated)

The whole loop runs against a **simulated** executor and Splunk.

```bash
export AIDVERSARY_SCOPE_SIGNING_KEY="any-dev-key"

# 1. Sign the example scope
python -m aidversary.cli scope sign scopes/example_scope.yaml -o scopes/my_scope.yaml

# 2. List the catalog
python -m aidversary.cli catalog list

# 3. Run one loop pass (simulated by default)
python -m aidversary.cli run --scope scopes/my_scope.yaml

# 4. Demonstrate the kill switch (stops after 2 executions)
python -m aidversary.cli run --scope scopes/my_scope.yaml --kill-after 2

# 5. Verify trace integrity
python -m aidversary.cli trace verify traces/audit.trace.jsonl
```

The demo exercises the full rubric scale reproducibly. Tests:

```bash
pip install pytest
pytest
```

---

## Point it at a real lab

**No credentials in the repository.** Copy `.env.example` to `.env` and fill it in
(`.env` is in `.gitignore`).

### Lab-side prerequisites (before `--real`)

- Sysmon + a forwarder on the hosts (e.g. `evildev`, `evildc1`), with NTP.
- Splunk reachable on the **management port 8089** from wherever the orchestrator
  runs.
- A Splunk **service account** with its own read-only role (search on the
  Windows/Sysmon indexes and the alerts/`notable` index) and its **token**. Do not
  use `admin` for the connector.
- WinRM enabled (5985/5986). Techniques that query the DC (domain enumeration,
  Kerberoasting) need **credential delegation** across the WinRM→DC hop — use
  `AIDVERSARY_WINRM_TRANSPORT=credssp` (`Enable-WSManCredSSP -Role Server` on the
  host, `pip install requests-credssp`). Plain NTLM is enough for host-local
  techniques but the DC will reject delegated queries.
- For live alerting, the detection rules and the summary index described in
  [`docs/lab-setup.md`](docs/lab-setup.md).

### Environment variables (`.env`)

| Variable | Purpose |
|---|---|
| `AIDVERSARY_SCOPE_SIGNING_KEY` | HMAC key used to sign/verify the scope |
| `AIDVERSARY_SPLUNK_HOST` / `_PORT` | Splunk management host and port (8089) |
| `AIDVERSARY_SPLUNK_TOKEN` | Service-account token (read-only) |
| `AIDVERSARY_SPLUNK_VERIFY` | `true`, `false`, or a path to a CA bundle |
| `AIDVERSARY_SPLUNK_INDEX_SYSMON` / `_SECURITY` | Deployment indexes for Sysmon / Windows Security (default `wineventlog`) |
| `AIDVERSARY_SPLUNK_INDEX_ALERTS` | Summary index the detection rules write to (default `aidversary_alerts`) |
| `AIDVERSARY_WINRM_USER` / `_PASSWORD` | WinRM credential for execution |
| `AIDVERSARY_WINRM_TRANSPORT` / `_PORT` / `_SCHEME` | Transport (`ntlm`/`credssp`…), port, http/https |
| `AIDVERSARY_DB_PATH` / `_TRACE_PATH` | Where results and trace are stored |

### Adjust the scope

Edit a scope YAML (e.g. `scopes/fase1_completa.yaml`) with **your** ranges, hosts,
ports, window and maximum risk, then sign it with `scope sign`. The scope is
authoritative: the guardrail rejects anything outside it.

### Run against the lab

```bash
python -m aidversary.cli run --scope scopes/my_scope.signed.yaml --real --host evildev

# Give the scheduled detection rules time to fire before scoring alerts:
python -m aidversary.cli run --scope scopes/my_scope.signed.yaml --real --host evildev --wait-min 135
```

`--wait-min <seconds>` raises the floor of the adaptive wait so per-minute
detection rules have time to fire; without it the loop queries the SIEM almost
immediately and typically scores `logged` instead of `alerted`.

> **Phase-1 gate:** the five-result table matches what Splunk shows and reproduces;
> an out-of-scope action is rejected and recorded in the trace; the kill switch
> stops everything in under 5 seconds. All met — see
> [`docs/validation.md`](docs/validation.md).

---

## Documentation

- [`docs/architecture.md`](docs/architecture.md) — the eight-step loop, components,
  data model, scoring rubric, and how correlation avoids false positives/negatives.
- [`docs/lab-setup.md`](docs/lab-setup.md) — pointing at a real lab end to end:
  Splunk service account and token, WinRM/CredSSP, the AD DNS gotcha, index
  configuration, and the detection rules for live alerting.
- [`docs/validation.md`](docs/validation.md) — the phase-1 gate and the real-lab
  validation results, with Splunk cross-checks.

---

## Storage

SQLite in phase 1 (no infrastructure). PostgreSQL with JSONB arrives with
continuous execution or multiple users. **Coverage is not stored by hand**: it is
derived from the runs (latest result per technique × host × SIEM).

## Layout

```
aidversary/            Control plane (deterministic core)
  scope.py             Signed, immutable scope
  guardrail.py         Deterministic guardrail (policy as code)
  killswitch.py        Global fail-closed kill switch
  trace.py             Append-only hash-chained trace
  catalog/             Catalog loading and validation (YAML)
  planner.py           State-based planner (preconditions/effects)
  executors/           WinRM (real) and simulated
  siem/                SiemConnector interface; Splunk (real) and simulated
  scoring.py           Result rubric
  store.py             SQLite persistence + coverage view (+ multi-tenant)
  loop.py              8-step emulation loop
  coverage.py          Coverage with expiry (phase 2)
  orchestrator.py      Continuous campaigns, durable state (phase 2)
  graph.py             Design graph: fact→procedure→fact DAG (phase 2)
  dashboard.py         Static HTML dashboard v1 (phase 2, per-exercise snapshot)
  dashboard_v2.py      Continuous dashboard v2 (all exercises: burndown + loop closures)
  history.py           Pure history model (snapshots, honest transition classification)
  supervisor.py        Runner lifetime + heartbeat (phase 3)
  secrets.py           Ephemeral credentials (phase 3; OpenBao seam)
  deconflict.py        Deconfliction (phase 4)
  correlate.py         Alert/run correlation into incidents (phase 4)
  profiles.py          Adversary profiles (phase 4)
  report.py            Campaign report assembler (phase 4)
  agents/              Deterministic detection/analyst/SOC agents; LLM seam
  cli.py               Console
catalog/procedures/    32 procedures (5 phase-1 + phase-2 breadth)
catalog/profiles/      Adversary profiles (e.g. G0016)
scopes/                Example + phase scopes (no credentials)
rust/aidv-relay/       Execution relay in Rust (phase 5)
tests/                 Core + per-phase suites (106 tests)
docs/                  Architecture, lab setup, validation, roadmap
```

## Phase status

Phase 1 is validated against the real lab. Phases 2–5 are built as deterministic
skeletons, validated in simulation and by the test suite; external-infra pieces
are seams (interface + local provider).

| Phase | Scope | State |
|---|---|---|
| 2 | coverage-with-expiry, ~32 procedures, continuous orchestration, dashboard v1, design graph | ✅ built & tested |
| 3 | fine-grained kill switch, lifetime/heartbeat supervisor, ephemeral credentials, detection & analyst agents | ✅ built & tested · OpenBao/LLM are seams |
| 4 | deconfliction, adversary profiles, correlation, SOC agent, campaign reports | ✅ built & tested |
| 5 | execution relay (Python + **Rust**), second SIEM (Elastic), multi-tenant | ✅ built & tested · live Elastic / hardened relay are seams |

Details and honest limits: [`docs/roadmap-build-log.md`](docs/roadmap-build-log.md).

### Phase 2–5 commands

```bash
python -m aidversary.cli campaign run --scope <signed> --campaign-id c1 --cycles 3
python -m aidversary.cli coverage show --exercise <name> --ttl 14
python -m aidversary.cli report html --exercise <name> -o dashboard.html
python -m aidversary.cli report dashboard -o dashboard-v2.html   # continuous: all exercises, gap burndown + loop closures
python -m aidversary.cli report campaign --exercise <name> -o campaign.md
python -m aidversary.cli graph export --format mermaid --scope <signed> -o graph.mmd
python -m aidversary.cli agent detect   --exercise <name>   # propose rules for gaps
python -m aidversary.cli agent narrative --exercise <name>  # coverage narrative
python -m aidversary.cli agent soc       --exercise <name>  # incident triage
python -m aidversary.cli profile list

# Reuse public detection content (Sigma/ESCU) deterministically, no LLM:
python -m aidversary.cli detections import   --dir catalog/detections --profile rawtext
python -m aidversary.cli detections coverage --dir catalog/detections
python -m aidversary.cli detections deploy   --technique T1016 --dry-run   # closed loop
```

**Closed detection loop** (emulate → measure → propose → deploy → re-measure):
`detections deploy` turns a public rule into a scheduled Splunk saved search that
writes to `aidversary_alerts`; re-emulate and the deterministic scorer proves the
coverage delta. See [`docs/closed-loop.md`](docs/closed-loop.md). Scoring is
honest about method-vs-behavior detections (a rule that catches the *delivery*
mechanism does not count as covering the *technique*) — see
[`docs/scoring-honesto.md`](docs/scoring-honesto.md).

`detections` converts public Sigma rules into SPL for *this* lab. The `rawtext`
profile degrades field selectors to full-text terms over `wineventlog` (Sysmon
is indexed as generic `XmlWinEventLog` with no TA, so CIM fields do not exist);
the `cim` profile is the seam toward a TA/pySigma setup. Drop your own Sigma/ESCU
rules (under their licenses) into `catalog/detections/`.
