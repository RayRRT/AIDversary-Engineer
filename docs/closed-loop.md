# Closed detection loop (emulate -> measure -> propose -> deploy -> re-measure)

AIDversary's world-class value is not "more agents": it is a **closed loop you can
trust**, with the deterministic scorer as the sole judge. This document describes
the loop and the pieces that make it possible.

## The loop

1. **Emulate** a technique (WinRM, marker on the command line).
2. **Measure** in the SIEM: did the telemetry arrive? did an alert fire? -> rubric
   result (`scoring.py`), with time-to-detection.
3. **Propose** detection for the gaps (`agents/detection.py`), preferring a
   **public rule** imported from Sigma/ESCU (`detections/`) over one derived from
   our own telemetry (which is circular).
4. **Deploy** the proposed rule as a Splunk saved search -- `detections deploy` --
   after human approval. An agent never deploys it.
5. **Re-emulate** and **re-measure**: prove with a **coverage delta** that the gap
   closed. The deterministic scorer is the witness; it is not a claim.

## Honest measurement (a prerequisite)

An agentic system that automates unreliable measurements only produces noise
faster. Hence:

- **Correlation by unique marker** (UUID on the command line): no false positives.
  The deployed rule correlates by the SAME marker as the run (see
  `detections/deploy.py`), not by a separate heuristic.
- **Method vs. behavior rules.** A rule that detects the *delivery mechanism*
  (e.g. "encoded PowerShell") is not detection of the *technique*: if only that one
  fires, the technique stays uncovered. The scorer distinguishes them so coverage
  does not lie (see `docs/scoring-honest.md`).

## Rule deployment (`detections deploy`)

`detections/deploy.py` turns the matching SPL (from the Sigma->SPL converter or the
agent) into a scheduled saved search identical in format to the lab's AIDV rules:
it extracts `aidv_marker` and `src_ip` with `rex`, sets `rule_name`/`severity`/
`technique` with `eval`, and writes to the `aidversary_alerts` summary index that
`SplunkConnector.fetch_alerts` reads.

```bash
# View the saved search without deploying (no admin needed)
python -m aidversary.cli detections deploy --technique T1016 --dry-run

# Actually deploy (requires Splunk admin credentials)
python -m aidversary.cli detections deploy --technique T1016
```

### Admin credentials

The normal token (`svc_aidversary`, role `aidversary_ro`) is **read-only on
purpose**. Deploying requires write access, so it goes through a separate
credential that the operator provides via the environment and that is never written
to the repo:

```
AIDVERSARY_SPLUNK_ADMIN_TOKEN=...        # or
AIDVERSARY_SPLUNK_ADMIN_USER=...
AIDVERSARY_SPLUNK_ADMIN_PASSWORD=...
```

`deploy_rule` is idempotent: if the saved search already exists, it updates it.

## Proof of concept: T1016

Baseline (live R1 batch, 2026-12-20): **T1016 = `logged`** -- the telemetry
(`ipconfig`/`nltest`) reaches Splunk but no rule turns it into an alert. It is a
clean gap (no AIDV rule exists for T1016, unlike T1018).

Loop: `detections deploy --technique T1016` deploys the public rule (`rawtext`
profile) -> T1016 is re-emulated -> it must move to `alerted` by a specific
behavior rule, with a **real** +1 coverage delta (not from the wrapper). That is
the demonstration that the loop works.

Result (2026-12-20): **T1016 `logged`->`alerted`** (rule "Network Configuration
Discovery", TTD 89s) and **T1057 `logged`->`alerted`** (rule "Process Discovery via
tasklist", TTD 116s). Two gaps closed, certified by the scorer.

## Rule-authoring lesson (correlation by marker)

Correlation ties the alert to the run by the **marker** (UUID). The marker travels
on the command line of the executor's PowerShell, so it appears in that process's
event and in the `ParentCommandLine` of its **direct children** (e.g. `cmd.exe`),
but **not** in the grandchildren. So a behavior rule must match the event that
carries the marker:

- match the direct child's **command term** (`"ipconfig /all"`, `"tasklist"`):
  that event has the marker in its `ParentCommandLine`.
- do NOT match the grandchild's `Image` (`"tasklist.exe"`): that event does not
  carry the marker -> the alert does not correlate and the gap does not close.

The first attempt at the T1057 rule caught `tasklist.exe` (grandchild) and stayed
`logged` ("only a method rule alerted"); corrected to `tasklist` (the child's
cmdline) it closed the gap. The loop itself surfaced the bug -- that is the mark of
a reliable system.
