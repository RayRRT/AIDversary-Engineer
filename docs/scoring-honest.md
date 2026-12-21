# Honest scoring: method vs. behavior

## The problem the live validation surfaced

In the Phase 2 R1 batch (evildev, 2026-12-20) the run gave **11/17 "alerted"**. It
was misleading: **9 of those 11 alerted on a single rule**, *AIDV PowerShell Encoded
Scriptblock Execution*. That rule fires because the executor delivers **every**
technique as an encoded PowerShell scriptblock -- that is, the SIEM was detecting
the **harness's delivery mechanism**, not the technique. Real behavior coverage:
**2/17** (domain account and group enumeration).

A system that reports 11/17 there is not reliable. And an agentic system that
automates that measurement only produces false numbers faster.

## The distinction

A **method rule** detects *how* the action was delivered (encoded PowerShell, WMI, a
specific runner). A **behavior rule** detects *the technique* (domain account
enumeration, Kerberoasting, LSASS dumping...).

Rule: **if only a method rule fires in a run, the technique is NOT covered.** Any
technique delivered by that mechanism would fire it the same way, so it says
nothing about detection of the specific technique.

## How it is implemented (deterministic)

- `catalog/method_rules.yaml` lists the names of the method rules.
  `aidversary/method_rules.py` loads it; the loop passes it to the scorer.
- `scoring.py` separates `behavior_alerts` from the method ones:
  - there is a **behavior** alert -> `alerted` (TTD of the behavior one);
  - only a **method** one -> `logged`, with the explanation *"only a method rule
    alerted (X); the technique itself is not covered"*;
  - everything else as before.
- Empty set => behavior identical to before (full compatibility; the existing tests
  do not change).

## Effect on the R1 coverage snapshot

With the method list populated, the 9 techniques that "alerted" only because of the
wrapper move to `logged` (real gaps). The honest coverage of Phase 2 R1 settles at
**2/17 by behavior** -- which is the truth and the correct starting point for the
closed loop (`docs/closed-loop.md`).

## The other half of the fix (pending, bigger)

Labeling the method rule makes the *measurement* honest. The *realism* improvement
is to **diversify the executor's delivery** (not always `-EncodedCommand`), so the
SIEM has to detect the technique and not the wrapper. That is a deeper change in
`executors/` and is left as the next step.
