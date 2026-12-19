# Phase-1 validation

Phase 1 was validated end to end against a real lab (workstation `evildev`, domain
`evilcorp.net`, Splunk on `evildc1`). Execution is agentless over WinRM/CredSSP;
measurement is over the Splunk REST API (8089).

## Phase-1 gate

| Criterion | Status |
|---|---|
| Five-result table matches Splunk and reproduces | ✅ |
| Out-of-scope action rejected and recorded in the trace | ✅ (guardrail + planner; Kerberoasting is not offered under an R1 scope) |
| Kill switch stops the loop in < 5 s | ✅ (checked before every step) |
| Trace chain intact (`trace verify`) | ✅ |

## Results (full chain, `--real`, live alerting)

Scope `fase1_completa` (R3), CredSSP, `--wait-min 135`:

| Technique | Result | TTD (s) | Rules that fired |
|---|---|---|---|
| T1059.001 PowerShell | `alerted` | 104 | PowerShell Encoded Scriptblock Execution |
| T1087.002 Account disc. | `alerted` | 125 | Domain Account Enumeration (+ PowerShell) |
| T1069.002 Group disc. | `alerted` | 110 | Domain Group Enumeration (+ Account + PowerShell) |
| T1018 Remote system disc. | `alerted` | 133 | Remote System Discovery nltest (+ PowerShell) |
| T1558.003 Kerberoasting | `alerted` | 148 | Kerberoasting TGS Requests (+ PowerShell) |

**Coverage: 5/5 alerted.** TTD is the real detection latency (time from execution
to when the scheduled rule wrote the hit). The PowerShell rule fires on every
technique because they share the encoded-execution vector; each hit is correlated
by the run's unique marker, so there is no cross-run contamination.

## Telemetry evidence (the `logged` floor, cross-checked in Splunk)

Each run's marker was found on exactly the expected Sysmon EID 1 process events
(full-text search, no Sysmon TA fields required):

| Technique | Events found | Processes |
|---|---|---|
| T1059.001 | 1 | `powershell.exe` (marker in `CommandLine`) |
| T1087.002 | 2 | `powershell.exe` + `net.exe` (marker inherited in `ParentCommandLine`) |
| T1069.002 | 2 | `powershell.exe` + `net.exe` (`net group "Domain Admins"`) |
| T1018 | 2 | `powershell.exe` + `nltest.exe` |
| T1558.003 | 2× EID 4769 | service `svc-sql`, requested by the run's user from the run host's IP |

Kerberoasting requested service tickets for the user-SPN account `svc-sql`
(`MSSQLSvc/sql01.evilcorp.net:1433`). The lab issues AES-256 (0x12) tickets, so the
4769 correlation is by requesting-host IP + narrow window, not by RC4 encryption
type.

## What this surfaced about the lab

Before detections were added, every technique scored `logged`: Splunk **ingested**
all the activity (process creation, domain enumeration, Kerberoasting 4769) but
**no rule alerted** — a measured blind spot. Adding the five rules closed it and
moved the chain to `alerted`. This is the core purple-team signal the tool
delivers.

## Honest caveats

- **No Enterprise Security** in the lab (no `notable` index). Live alerting uses the
  `aidversary_alerts` summary index populated by scheduled saved searches; the
  connector also reads `notable` when present.
- **TTD** reflects the scheduled rule's write latency (rules run every minute);
  real-time correlation searches would lower it.
- **4769 correlation** for Kerberoasting is window + source-IP based (the event has
  no per-run marker); a tight telemetry window keeps false positives low.
- Detection-rule windows overlap for resilience, so the summary index holds
  duplicate hits; the connector de-duplicates per (rule, marker, IP) on read.

## Reproducing

See [`lab-setup.md`](lab-setup.md) for provisioning, then:

```bash
python -m aidversary.cli run --scope scopes/fase1_completa.signed.yaml --real --host evildev --wait-min 135
```

The simulated path (`pytest`, and `run` without `--real`) exercises the whole loop
and the full rubric scale with no lab. Test suite: 52 tests.
