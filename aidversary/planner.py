"""Deterministic state-based planner.

Chaining relies on a state model (classical planning / attack graphs). The
exercise state is the set of achieved facts. A fact is only added with
deterministic evidence, never because an agent claims it.

The planner only offers procedures from the exercise catalog whose
preconditions are met and that the scope allows. If a step fails, the state does
not change. In phase 1 there is no AI: it chooses with a fixed priority formula.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable

from .models import Fact, Procedure, RiskLevel
from .scope import Scope


@dataclass
class PlannerState:
    """Set of achieved facts plus bookkeeping of what has already run."""

    facts: set[Fact] = field(default_factory=set)
    executed: set[str] = field(default_factory=set)   # refs of procedures already run successfully
    failed: dict[str, int] = field(default_factory=dict)  # ref -> number of failures
    # technique_id -> covered? (alerted/blocked). Feeds conditional plans.
    outcomes: dict[str, bool] = field(default_factory=dict)

    @classmethod
    def from_scope(cls, scope: Scope) -> "PlannerState":
        # Assumed breach: the engineer may seed initial facts in the scope.
        return cls(facts=set(scope.seeded_facts))

    def frozen(self) -> frozenset[Fact]:
        return frozenset(self.facts)

    def satisfies(self, proc: Procedure) -> bool:
        return all(f in self.facts for f in proc.requires)

    def record_success(self, proc: Procedure) -> list[Fact]:
        """Add the procedure's effects to the state. Returns the new facts
        (the ones that were not already present)."""
        new = [f for f in proc.provides if f not in self.facts]
        self.facts.update(proc.provides)
        self.executed.add(proc.ref)
        return new

    def record_failure(self, proc: Procedure) -> None:
        # The state does not change; only counted so we do not retry endlessly.
        self.failed[proc.ref] = self.failed.get(proc.ref, 0) + 1

    def record_outcome(self, technique_id: str, covered: bool) -> None:
        """Remember whether a technique was detected (alerted/blocked). Used by
        conditional plans to branch on coverage."""
        self.outcomes[technique_id] = bool(covered)

    def conditions_met(self, proc: Procedure) -> bool:
        """True if every conditional gate holds. A gate on a technique that has
        not been measured yet does NOT hold (the branch waits for its dependency)."""
        for c in proc.conditions:
            measured = self.outcomes.get(c.technique_id)
            if measured is None:
                return False
            if c.kind == "alerted" and not measured:
                return False
            if c.kind == "not_alerted" and measured:
                return False
        return True


def _priority(proc: Procedure, state: PlannerState) -> tuple:
    """Phase 1 priority formula (deterministic, no AI).

    Order: first by phase/tactic (lower tactic index first), then by ascending
    risk (benign first), then by id for a stable tie-break. Reproducible: same
    inputs, same order.
    """
    tactic_rank = _TACTIC_ORDER.get(proc.tactics[0] if proc.tactics else "", 99)
    return (tactic_rank, int(proc.risk), proc.id)


# ATT&CK tactic order for the loop sequence in phase 1.
_TACTIC_ORDER = {
    "reconnaissance": 0,
    "resource-development": 1,
    "initial-access": 2,
    "execution": 3,
    "persistence": 4,
    "privilege-escalation": 5,
    "defense-evasion": 6,
    "credential-access": 7,
    "discovery": 8,
    "lateral-movement": 9,
    "collection": 10,
    "command-and-control": 11,
    "exfiltration": 12,
    "impact": 13,
}


class Planner:
    """Offers and selects procedures within the exercise 'box'."""

    def __init__(self, catalog: Iterable[Procedure], scope: Scope, *, max_retries: int = 1) -> None:
        self.scope = scope
        self.max_retries = max_retries
        # The 'box': only procedures the scope allows by technique and by id.
        self.catalog: list[Procedure] = [
            p
            for p in catalog
            if scope.allows_technique(p.technique_id) and scope.allows_procedure(p.id)
        ]

    def available(self, state: PlannerState) -> list[Procedure]:
        """Procedures runnable now: preconditions met, not already run
        successfully, retries not exhausted, and risk within scope. An
        escalation without prior access does not appear."""
        options = []
        for proc in self.catalog:
            if proc.ref in state.executed:
                continue
            if state.failed.get(proc.ref, 0) > self.max_retries:
                continue
            if not self.scope.allows_risk(proc.risk):
                continue
            if not state.satisfies(proc):
                continue
            if not state.conditions_met(proc):   # conditional plan: gate on detection outcomes
                continue
            options.append(proc)
        return sorted(options, key=lambda p: _priority(p, state))

    def select_next(self, state: PlannerState) -> Procedure | None:
        """Choose the next procedure, or None if nothing runnable remains."""
        options = self.available(state)
        return options[0] if options else None
