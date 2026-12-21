"""History model (dashboard v2): the evolution of coverage over time.

Dashboard v1 (``dashboard.py``) is a still photo of ONE exercise. This module
reconstructs the MOVIE from the real store: each scored run is a
dated measurement (``runs.ended_at``) with its result and TTD. From that sequence
the following are derived, deterministically and with nothing written by hand:

  * **Burndown**: how many techniques were covered / in a gap at each instant.
  * **Transitions**: changes in a cell's result between measurements,
    classified honestly (see ``TransitionKind``).

Honesty above all: the system does NOT claim that an ``alerted -> logged`` is
a detection regression. It may be, or it may be a measurement CORRECTION
(e.g. a longer wait that stops counting false positives from the wrapper).
The code cannot know on its own, so it marks it ``REVIEW`` and leaves it to the human
instead of lying. It only asserts what is unequivocal: a closure (gap -> covered).

Pure: it touches no sqlite and generates no HTML. It is fed flat dicts (what
``Store.measurements`` returns) so it can be tested in isolation.
"""
from __future__ import annotations

import enum
from dataclasses import dataclass
from datetime import datetime, timezone

from .models import Result

# A result "covers" if there is an alert or the control blocked. It must match
# coverage._COVERED_RESULTS so that v1 and v2 count the same thing.
_COVERED = {Result.ALERTED, Result.BLOCKED}
# Does not count toward coverage (neither success nor failure): execution failure / unmeasured.
_NON_COUNTING = {Result.ERROR, Result.NOT_MEASURED}


def _is_covered(r: Result) -> bool:
    return r in _COVERED


def _counts(r: Result) -> bool:
    return r not in _NON_COUNTING


def _parse_at(value: object) -> datetime | None:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, str) and value:
        try:
            dt = datetime.fromisoformat(value)
        except ValueError:
            return None
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    return None


def _as_result(value: object) -> Result:
    return value if isinstance(value, Result) else Result(value)


class TransitionKind(enum.Enum):
    """Type of change of a cell between two consecutive measurements."""

    CLOSURE = "closure"       # gap (or uncovered telemetry) -> covered. The win.
    REVIEW = "review"     # covered -> not covered. Regression or correction? Human.
    REPAIRED = "repaired"   # error/unmeasured -> now measurable (counts). It got unblocked.
    MEASURABLE_REGRESSION = "measurable_regression"  # measurable -> error/unmeasured. It broke.
    OTHER = "other"           # change between non-covered ones (e.g. logged<->not_logged).


def _classify(before: Result, after: Result) -> TransitionKind:
    b_cov, a_cov = _is_covered(before), _is_covered(after)
    b_cnt, a_cnt = _counts(before), _counts(after)
    if not b_cov and a_cov:
        return TransitionKind.CLOSURE
    if b_cov and not a_cov:
        return TransitionKind.REVIEW
    if not b_cnt and a_cnt:
        return TransitionKind.REPAIRED
    if b_cnt and not a_cnt:
        return TransitionKind.MEASURABLE_REGRESSION
    return TransitionKind.OTHER


@dataclass(frozen=True)
class MeasurementEvent:
    """A dated measurement of a cell (technique x host x SIEM)."""

    exercise: str
    technique_id: str
    host: str
    siem: str
    result: Result
    ttd: float | None
    at: datetime | None

    @property
    def key(self) -> tuple[str, str, str, str]:
        return (self.exercise, self.technique_id, self.host, self.siem)

    @property
    def covered(self) -> bool:
        return _is_covered(self.result)

    @property
    def counts(self) -> bool:
        return _counts(self.result)


@dataclass(frozen=True)
class Transition:
    """A change in a cell's result between two consecutive measurements."""

    exercise: str
    technique_id: str
    host: str
    siem: str
    before: Result
    after: Result
    at: datetime | None
    ttd: float | None
    kind: TransitionKind


@dataclass(frozen=True)
class SnapshotPoint:
    """Accumulated state after applying all measurements up to ``at``.

    ``total`` is the known measured cells up to that instant that count
    (neither error nor unmeasured). It is an operational burndown: it does NOT apply expiry (TTL),
    because every measurement was valid when it was made; expiry is a matter
    of the CURRENT state, not of the history.
    """

    at: datetime | None
    total: int
    covered: int
    gaps: int

    @property
    def ratio(self) -> float:
        return self.covered / self.total if self.total else 0.0


def events_from_rows(exercise: str, rows: list[dict]) -> list[MeasurementEvent]:
    """Convert the rows from ``Store.measurements`` into typed events."""
    events = [
        MeasurementEvent(
            exercise=exercise,
            technique_id=row["technique_id"],
            host=row["host"],
            siem=row["siem"],
            result=_as_result(row["result"]),
            ttd=row.get("ttd"),
            at=_parse_at(row.get("at")),
        )
        for row in rows
    ]
    # Stable order by time; those without a date go first (old measurements).
    events.sort(key=lambda e: (e.at or datetime.min.replace(tzinfo=timezone.utc),
                               e.technique_id, e.host, e.siem))
    return events


@dataclass(frozen=True)
class History:
    """The history of an exercise: ordered events and their derivatives."""

    exercise: str
    events: tuple[MeasurementEvent, ...]

    @classmethod
    def from_rows(cls, exercise: str, rows: list[dict]) -> "History":
        return cls(exercise=exercise, events=tuple(events_from_rows(exercise, rows)))

    def current_cells(self) -> list[MeasurementEvent]:
        """Last measurement per cell (the truth of the current state)."""
        latest: dict[tuple, MeasurementEvent] = {}
        for e in self.events:
            latest[e.key] = e  # events already ordered: the last one wins
        return sorted(latest.values(),
                      key=lambda e: (e.technique_id, e.host, e.siem))

    def transitions(self) -> list[Transition]:
        """All cell-by-cell result changes, in temporal order."""
        last: dict[tuple, MeasurementEvent] = {}
        out: list[Transition] = []
        for e in self.events:
            prev = last.get(e.key)
            if prev is not None and prev.result != e.result:
                out.append(Transition(
                    exercise=e.exercise, technique_id=e.technique_id,
                    host=e.host, siem=e.siem,
                    before=prev.result, after=e.result,
                    at=e.at, ttd=e.ttd, kind=_classify(prev.result, e.result),
                ))
            last[e.key] = e
        return out

    def closures(self) -> list[Transition]:
        """Only the unequivocal loop closures: gap -> covered."""
        return [t for t in self.transitions() if t.kind is TransitionKind.CLOSURE]

    def to_review(self) -> list[Transition]:
        """Changes for the worse that a human must look at (regression or correction?)."""
        return [t for t in self.transitions()
                if t.kind in (TransitionKind.REVIEW, TransitionKind.MEASURABLE_REGRESSION)]

    def snapshots(self) -> list[SnapshotPoint]:
        """Burndown: one point per distinct measurement instant, cumulative."""
        latest: dict[tuple, MeasurementEvent] = {}
        points: list[SnapshotPoint] = []
        # Group by instant so as not to emit intermediate points within a run.
        order: list[datetime | None] = []
        by_time: dict[object, list[MeasurementEvent]] = {}
        for e in self.events:
            bucket = e.at
            if bucket not in by_time:
                by_time[bucket] = []
                order.append(bucket)
            by_time[bucket].append(e)
        for t in order:
            for e in by_time[t]:
                latest[e.key] = e
            counting = [c for c in latest.values() if c.counts]
            covered = sum(1 for c in counting if c.covered)
            total = len(counting)
            points.append(SnapshotPoint(
                at=t, total=total, covered=covered, gaps=total - covered))
        return points
