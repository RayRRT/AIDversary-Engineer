"""Coverage with expiry (phase 2).

Coverage is NOT stored by hand: it is derived from the runs (latest result per
technique x host x SIEM). The novelty of phase 2 is *expiry*: a detection from
weeks ago does not prove you are covered today (a rule, a TA or an index may
have changed...). A cell only counts as covered if its latest result is good
(`alertado`/`bloqueado`) **and** recent (age <= TTL). As it ages, it becomes
`expirado` and the planner treats it as pending re-test.

Everything is a pure function over rows already gathered from the store, so it
can be tested without a database or a real clock (``now`` is injected).
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from .models import Result
from .scoring import SCALE

# Results that, when fresh, count as "cubierto".
_COVERED_RESULTS = {Result.ALERTED, Result.BLOCKED}

# Default TTL for a coverage cell (days). Configurable per exercise.
DEFAULT_TTL_DAYS = 14


@dataclass(frozen=True)
class CoverageCell:
    """Coverage state of a technique on a host as seen by a SIEM."""

    technique_id: str
    host: str
    siem: str
    result: Result
    last_tested: datetime | None
    age_days: float | None
    ttl_days: int
    time_to_detection_seconds: float | None = None

    @property
    def fresh(self) -> bool:
        """Is the measurement still valid (has it not exceeded the TTL)?"""
        if self.age_days is None:
            return False
        return self.age_days <= self.ttl_days

    @property
    def counts(self) -> bool:
        """Does the result count toward coverage (not 'error'/'not measured')?"""
        return self.result in set(SCALE)

    @property
    def covered(self) -> bool:
        """Covered = good result AND fresh. Old does not cover."""
        return self.result in _COVERED_RESULTS and self.fresh

    @property
    def expired(self) -> bool:
        """It was a good result but has expired: it must be re-tested."""
        return self.result in _COVERED_RESULTS and not self.fresh

    @property
    def status(self) -> str:
        if self.covered:
            return "cubierto"
        if self.expired:
            return "expirado"
        if not self.counts:
            return "no_medido"
        return "descubierto"   # measured but no detection (real gap)


@dataclass(frozen=True)
class CoverageReport:
    """Coverage summary of an exercise at a given instant."""

    exercise: str
    generated_at: datetime
    ttl_days: int
    cells: tuple[CoverageCell, ...]

    @property
    def total(self) -> int:
        return len(self.cells)

    @property
    def covered(self) -> int:
        return sum(1 for c in self.cells if c.covered)

    @property
    def expired(self) -> int:
        return sum(1 for c in self.cells if c.expired)

    @property
    def gaps(self) -> int:
        """Measured cells that are not covered (real gap, not expiry)."""
        return sum(1 for c in self.cells if c.status == "descubierto")

    @property
    def coverage_ratio(self) -> float:
        measured = [c for c in self.cells if c.counts]
        if not measured:
            return 0.0
        return sum(1 for c in measured if c.covered) / len(measured)

    def stale_cells(self) -> list[CoverageCell]:
        """Cells to re-test: expired first, then uncovered."""
        order = {"expirado": 0, "descubierto": 1}
        return sorted(
            (c for c in self.cells if c.status in order),
            key=lambda c: (order[c.status], c.technique_id, c.host),
        )

    def by_technique(self) -> dict[str, list[CoverageCell]]:
        out: dict[str, list[CoverageCell]] = {}
        for c in self.cells:
            out.setdefault(c.technique_id, []).append(c)
        return out


def _age_days(last_tested: datetime | None, now: datetime) -> float | None:
    if last_tested is None:
        return None
    if last_tested.tzinfo is None:
        last_tested = last_tested.replace(tzinfo=timezone.utc)
    return max((now - last_tested).total_seconds() / 86400.0, 0.0)


def build_report(
    rows: list[dict],
    *,
    exercise: str,
    now: datetime | None = None,
    ttl_days: int = DEFAULT_TTL_DAYS,
) -> CoverageReport:
    """Build the coverage report from the 'latest result' rows.

    ``rows`` is what ``Store.latest_results`` returns: a dict per cell with
    ``technique_id, host, siem, result, last_tested, time_to_detection_seconds``.
    """
    now = now or datetime.now(timezone.utc)
    cells: list[CoverageCell] = []
    for row in rows:
        last = row.get("last_tested")
        if isinstance(last, str) and last:
            last = datetime.fromisoformat(last)
        elif not isinstance(last, datetime):
            last = None
        cells.append(CoverageCell(
            technique_id=row["technique_id"],
            host=row["host"],
            siem=row["siem"],
            result=Result(row["result"]) if not isinstance(row["result"], Result) else row["result"],
            last_tested=last,
            age_days=_age_days(last, now),
            ttl_days=ttl_days,
            time_to_detection_seconds=row.get("time_to_detection_seconds"),
        ))
    cells.sort(key=lambda c: (c.technique_id, c.host, c.siem))
    return CoverageReport(
        exercise=exercise, generated_at=now, ttl_days=ttl_days, cells=tuple(cells),
    )
