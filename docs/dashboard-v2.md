# Dashboard v2 -- the evolution, not just the snapshot

The **v1 dashboard** (`report html`, `aidversary/dashboard.py`) answers *"where do I
stand now in this exercise?"*: a fixed snapshot of an exercise's coverage.

The **v2 dashboard** (`report dashboard`, `aidversary/dashboard_v2.py`) answers
*"how did I get here, across everything?"*. It aggregates **all** the exercises in
the store and shows the **movie**:

- **Global KPIs**: measured cells, behavior-covered, real gaps, current coverage,
  median TTD, and number of loop closures.
- **Loop closures**: the unambiguous `gap -> covered` transitions, with their
  before/after and TTD. It is the proof of the `emulate -> measure -> deploy ->
  re-measure` loop working.
- **To review**: the changes for the worse (`covered -> uncovered`), flagged for a
  human -- never asserted as a regression (see below).
- **Burndown per exercise**: how many techniques were covered / in a gap at each
  measurement instant (SVG, no JS).

```
python -m aidversary.cli report dashboard -o reports/dashboard_v2.html
# or limit:  --exercise lab-phase2-r1 --exercise lab-phase2-smoke-t1057
```

## Where the data comes from

Everything is derived from the store, **nothing is written by hand**. Each scored
run is a dated measurement (`runs.ended_at`) with its result and TTD.
`Store.measurements()` returns that full history; `history.History` turns it into a
pure model (no sqlite, no HTML) that yields `snapshots()`, `transitions()`,
`closures()` and `current_cells()`. The renderer only draws.

Same contract as v1: a single self-contained HTML, inline CSS, no server, no
network, no JS, no dependencies. Deterministic except for the generation timestamp.

## The honest part: do not lie about transitions

The real history revealed three kinds of change, and mixing them would be lying:

| Before -> After         | Kind         | Meaning |
|-------------------------|--------------|---------|
| `logged -> alerted`     | **CLOSURE**  | Gap closed (rule deployed, or enough wait). The win. |
| `alerted -> logged`     | **REVIEW**   | Coverage lost. Real regression or **measurement correction**? The system does not know. |
| `error -> logged/...`   | **REPAIRED** | Execution used to fail; now it is measurable. |
| `alerted/... -> error`  | **REVIEW**   | The measurement broke. |

The critical case is `alerted -> logged`. In the real baseline, six techniques
(T1007, T1012, T1033, T1049, T1082, T1135) show it -- **they are not regressions**:
the first measurement used `--wait-min 25` and counted wrapper false positives as
"alerted"; the honest re-baseline (`--wait-min 75`) corrected them to `logged`. A
naive burndown would show "coverage is getting worse" and would lie.

That is why the system **classifies, does not assert**: a change for the worse goes
to "To review" with an explicit note that it may be a measurement correction, and a
human decides. It is the same discipline as the rest of the project: *the code
judges what it can verify; the ambiguous is exposed, not invented.*

### A note on the burndown

The burndown is **operational**: it does not apply expiry (TTL). Every measurement
was current when it was taken; expiry is a matter of the **current** state (v1 and
the "current coverage" KPIs cover that), not of history.

## What it is not yet

With few snapshots per exercise, the burndown is a "before/after", not a long
curve. It grows on its own: each campaign or re-baseline adds a real point. There
is no synthetic or filler data.
