# AIDversary Engineer

**Measured** continuous purple teaming: run an ATT&CK procedure in a lab, ask the
SIEM what it saw and what it alerted on, score the outcome, and leave a verifiable
trail of everything. This repository is **milestone 1 (phase 1)**: the
deterministic skeleton of the loop, end to end, safe from day one.

> **Guiding principle:** the AI decides *what* and explains *why*; the code decides
> *how* and judges *whether*. In this phase there is **no AI and no dashboard**:
> the whole path is deterministic and console-driven, so the core is reproducible
> and auditable.

Standalone tool (no shared code with any other project).

**Status — phase 1 validated end to end against a real lab.** The full chain of
five techniques (including Kerberoasting) runs via agentless WinRM, is ingested by
Splunk, triggers detection rules, and is scored up to `alerted`, with evidence
cross-checked in Splunk and an intact hash-chained trace. See
[`docs/validation.md`](docs/validation.md).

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
  store.py             SQLite persistence + coverage view
  loop.py              8-step emulation loop
  cli.py               Console
catalog/procedures/    The 5 phase-1 procedures
scopes/                Example scope (no credentials)
tests/                 Core and full-loop (simulated) tests
docs/                  Architecture, lab setup, validation
```

## What comes next (phase plan)

- **Phase 2:** continuous on Temporal, coverage with expiry, ~30 procedures,
  dashboard v1, design graph.
- **Phase 3:** per-agent sandbox harness, max lifetime and heartbeat, ephemeral
  credentials (OpenBao), per-agent kill switch, analyst and detection agents.
- **Phase 4:** SOC agent, correlation/deconfliction, adversary profiles, reports.
- **Phase 5:** commercial mode (Rust executor/relay, second SIEM, multi-tenant).
