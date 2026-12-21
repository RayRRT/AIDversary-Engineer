# Architecture (phase 1)

AIDversary Engineer measures how well a SIEM sees and alerts on adversary
behaviour. Phase 1 is the deterministic core: no AI, no dashboard — a reproducible
console loop with a verifiable audit trail.

## The eight-step loop

`aidversary/loop.py` drives each run through eight steps. Every transition is
written to the trace, so a mid-run failure never loses evidence.

1. **Select** — the planner picks the next in-scope procedure whose preconditions
   hold.
2. **Pre-flight** — the guardrail re-validates the action against the signed scope
   (host, technique, risk, port, window, preconditions). Denied actions are traced
   and never executed.
3. **Execute** — the executor runs the procedure on the host and records evidence:
   `run_id`, exact command, user, exit code, stdout hash, host timestamps.
4. **Clean up** — runs the procedure's cleanup step. If it fails, the host is
   marked dirty.
5. **Wait** — adaptive wait calibrated by the measured ingest lag, floored by
   `--wait-min` and capped by `wait_max`.
6. **Query** — two questions to the SIEM: did the expected telemetry arrive? did an
   alert fire?
7. **Score** — the rubric turns observations into one result.
8. **Decide** — update the deterministic state (facts gained/lost) for the next
   selection.

## Components

| Component | File | Responsibility |
|---|---|---|
| Scope | `scope.py` | Immutable, HMAC-signed authorization object; expires with its window |
| Guardrail | `guardrail.py` | Rejects any action outside the scope, before it runs |
| Catalog | `catalog/` | Loads/validates YAML procedures; content-hashes each |
| Planner | `planner.py` | Offers only procedures whose preconditions hold; chains by a fixed formula |
| Executor | `executors/` | Runs procedures (WinRM real / simulated); records evidence |
| SIEM connector | `siem/` | Plugin behind `SiemConnector`; Splunk (real) / simulated |
| Scoring | `scoring.py` | Fixed, versioned rubric |
| Store | `store.py` | SQLite persistence + derived coverage view |
| Trace | `trace.py` | Append-only, hash-chained audit log |
| Kill switch | `killswitch.py` | Global fail-closed stop, checked before each step |

## Data model

`aidversary/models.py` defines the deterministic, serializable entities:
`Technique`, `Procedure` (with `TelemetryExpectation` and `ExpectedDetection`),
`Run`, `Observation`, `DetectionHit`, `Score`, plus planner `Fact`s and
`RiskLevel` (R0–R4).

## Scoring rubric

`aidversary/scoring.py`, versioned, best-to-worst:

| Result | Meaning |
|---|---|
| `blocked` | A control (EDR/AppLocker) stopped execution |
| `alerted` | An alert/notable fired in the run's window |
| `detected` | A known rule matches when tested, but did not alert |
| `logged` | Expected telemetry arrived; no rule covers it |
| `not_logged` | Expected telemetry did not arrive |
| `error` | Execution failed; not counted for coverage |
| `not_measured` | SIEM could not answer; not counted for coverage |

The scorer returns the best applicable tier. `error`/`not_measured` are honest
non-results: they never masquerade as coverage.

## Correlation design — avoiding false positives and negatives

The hardest part of measuring detection is tying SIEM events back to *our* run
without missing them (false negatives) or claiming unrelated activity (false
positives). Phase 1 does this without depending on any Splunk add-on's field
extractions, so it works across environments.

- **Marker on the command line.** The executor relaunches each technique in a child
  PowerShell whose command line literally contains `aidversary-run:<run_id>` (the
  technique body travels as base64, preserving its own quoting). Sysmon records the
  marker in `CommandLine`; child processes inherit it in `ParentCommandLine`.
- **Full-text term queries.** Telemetry is correlated by searching the marker as a
  term, not by `field=value`, because without the Sysmon TA the XML is indexed as
  raw text and field extractions (`Image`, `CommandLine`, …) may not exist. The
  marker is a unique UUID, so precision is high.
- **Deployment-resolved indexes.** The catalog names a *logsource* (`sysmon`,
  `security`); the deployment maps it to a real index (`{index}` placeholder). The
  same procedure ports across labs with different index names.
- **FQDN-tolerant host match**, so events are not missed when `host` is indexed
  short or as an FQDN.
- **Window + source-IP correlation for marker-less events.** Some telemetry (e.g.
  Kerberos 4769) carries no marker. Those queries drop the marker and correlate by
  a narrow time window plus the requesting host's IP (`{host_ip}`), which the 4769
  event records. Telemetry uses a narrow forward window; alerts use a wide one.
- **No fabricated `detected`.** `test_detection` resolves the real detection rule
  (a saved search) by name and tests it against our marked run; if it cannot be
  resolved, it returns zero — the loop never invents a detection from the telemetry
  query.

## Live alerting (ALERTED)

Detection rules are Splunk scheduled saved searches that detect each technique by
behaviour, carry our marker (or the 4769 source IP), and write their hits to a
summary index. The connector's `fetch_alerts` reads that index (and `notable` if
Enterprise Security is present), correlates by marker or source IP, deduplicates in
Python, and reports time-to-detection from the rule's write time (`_indextime`).
See [`lab-setup.md`](lab-setup.md).

## Layers above the core (added later)

The core above has no dependency on the console or any LLM. Two layers sit on top,
each keeping the "AI proposes, code judges" boundary explicit:

```
  console/ (HTTP + views) · web/ (SPA)   thin, read-only; no live-lab actions
        │ reads only
  agents/ + llm.py                        PROPOSE only; AI lives here, never core
        │ proposals pass the guardrail
  core (loop, guardrail, scope, store…)   deterministic, reproducible
```

### Propose-only agent layer
`agents/` holds deterministic analyst / detection / SOC agents. `llm.py` is an
optional Claude client (stdlib, cost-guarded) used **only** to reformat a
deterministic agent's output — grounded on it, inventing nothing. The core stays
importable and runnable with no API key; an agent never deploys or widens scope.

### The console package (`aidversary/console/`)
Refactored from a single `webconsole.py` into one module per concern so it stays
maintainable as it grows — see [`console-architecture.md`](console-architecture.md)
for the module map and the conventions that keep it from becoming a monolith again
(one concern per module; paths in `settings.py`; reads via `measurement.py`/the
store; no live-lab action from the browser; LLM only in `agent_api.py`).
