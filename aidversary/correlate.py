"""Correlation and deconfliction of alerts into incidents (phase 4).

The SOC agent needs to see the forest, not the trees: many loose runs are
grouped into *incidents* when they happen on the same host, chained in time.
This is deterministic (grouping by host + time window), not a model's judgment.

An incident summarizes: host, chain of techniques in order, whether any alerted,
the maximum severity and the time to the first detection. The SOC agent
(``agents/soc.py``) turns it into a readable triage.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta

_SEVERITY_RANK = {"": 0, "info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}


@dataclass(frozen=True)
class CorrelationEvent:
    """An event to correlate (derived from a run + its score)."""

    host: str
    technique_id: str
    time: datetime
    result: str
    alerted: bool = False
    rule: str = ""
    severity: str = ""
    time_to_detection_seconds: float | None = None


@dataclass
class Incident:
    incident_id: str
    host: str
    techniques: list[str] = field(default_factory=list)
    started_at: datetime | None = None
    ended_at: datetime | None = None
    alerted: bool = False
    severity: str = ""
    rules: list[str] = field(default_factory=list)
    first_ttd_seconds: float | None = None
    event_count: int = 0

    @property
    def undetected_techniques(self) -> list[str]:
        return self._undetected

    def __post_init__(self):
        self._undetected: list[str] = []


def correlate(
    events: list[CorrelationEvent], *, gap_seconds: float = 900.0,
) -> list[Incident]:
    """Group events on the same host separated by <= ``gap_seconds`` into an
    incident. Deterministic: ordered by (host, time). The chain of techniques
    preserves the time order."""
    incidents: list[Incident] = []
    by_host: dict[str, list[CorrelationEvent]] = {}
    for ev in events:
        by_host.setdefault(ev.host, []).append(ev)

    seq = 0
    for host in sorted(by_host):
        evs = sorted(by_host[host], key=lambda e: e.time)
        current: Incident | None = None
        last_time: datetime | None = None
        for ev in evs:
            if (current is None or last_time is None
                    or (ev.time - last_time) > timedelta(seconds=gap_seconds)):
                seq += 1
                current = Incident(incident_id=f"INC-{seq:04d}", host=host,
                                   started_at=ev.time)
                incidents.append(current)
            current.techniques.append(ev.technique_id)
            current.ended_at = ev.time
            current.event_count += 1
            if ev.alerted:
                current.alerted = True
                if ev.rule and ev.rule not in current.rules:
                    current.rules.append(ev.rule)
                if _SEVERITY_RANK.get(ev.severity, 0) > _SEVERITY_RANK.get(current.severity, 0):
                    current.severity = ev.severity
                if ev.time_to_detection_seconds is not None and (
                    current.first_ttd_seconds is None
                    or ev.time_to_detection_seconds < current.first_ttd_seconds
                ):
                    current.first_ttd_seconds = ev.time_to_detection_seconds
            else:
                current._undetected.append(ev.technique_id)
            last_time = ev.time
    return incidents
