"""Deterministic deconfliction (phase 4).

When several runners/campaigns may act at once, we must avoid stepping on each
other: do not launch two procedures on the SAME host simultaneously (the
telemetry would mix and the marker would lose reliability) nor repeat a
technique already in flight. This is not a model's judgment: it is a fixed,
reproducible rule.

``Deconflictor`` keeps the record of what is in flight and admits candidates
respecting the rules, in a stable order. Selecting WHAT to do is still done by
the planner; here we only decide WHAT can start NOW without a collision.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Action:
    """A candidate action: a procedure on a host."""

    procedure_ref: str
    technique_id: str
    host: str


def select_admissible(
    candidates: list[Action], in_flight: set[Action],
) -> list[Action]:
    """Pure function: from ``candidates``, the ones that can start given what is
    already in flight. Rules: a busy host admits no other action; a technique in
    flight is not repeated. Within a single batch, two of the same host or
    technique are not admitted either (the first in stable order is taken)."""
    busy_hosts = {a.host for a in in_flight}
    busy_techs = {a.technique_id for a in in_flight}
    admitted: list[Action] = []
    for cand in sorted(candidates, key=lambda a: (a.host, a.technique_id, a.procedure_ref)):
        if cand.host in busy_hosts:
            continue
        if cand.technique_id in busy_techs:
            continue
        admitted.append(cand)
        busy_hosts.add(cand.host)
        busy_techs.add(cand.technique_id)
    return admitted


class Deconflictor:
    """Stateful record of actions in flight."""

    def __init__(self) -> None:
        self._in_flight: set[Action] = set()

    @property
    def in_flight(self) -> set[Action]:
        return set(self._in_flight)

    def admit(self, candidates: list[Action]) -> list[Action]:
        """Admit and mark as in flight the candidates that do not collide."""
        ok = select_admissible(candidates, self._in_flight)
        self._in_flight.update(ok)
        return ok

    def start(self, action: Action) -> bool:
        """Start an action if it does not collide. True if it was admitted."""
        if select_admissible([action], self._in_flight):
            self._in_flight.add(action)
            return True
        return False

    def finish(self, action: Action) -> None:
        self._in_flight.discard(action)
