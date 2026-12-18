"""Planificador determinista por estado.

El encadenado se apoya en un modelo de estados (planificacion clasica / grafos
de ataque). El estado del ejercicio es el conjunto de hechos logrados. Un hecho
solo se anade con evidencia determinista, nunca porque un agente lo afirme.

El planificador solo ofrece los procedimientos del catalogo del ejercicio cuyas
precondiciones se cumplen y que el alcance permite. Si un paso falla, el estado
no cambia. En fase 1 no hay IA: elige con una formula fija de prioridad.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable

from .models import Fact, Procedure, RiskLevel
from .scope import Scope


@dataclass
class PlannerState:
    """Conjunto de hechos logrados mas contabilidad de lo ya ejecutado."""

    facts: set[Fact] = field(default_factory=set)
    executed: set[str] = field(default_factory=set)   # refs de procedimiento ya corridos con exito
    failed: dict[str, int] = field(default_factory=dict)  # ref -> nº de fallos

    @classmethod
    def from_scope(cls, scope: Scope) -> "PlannerState":
        # Brecha asumida: el ingeniero puede sembrar hechos iniciales en el alcance.
        return cls(facts=set(scope.seeded_facts))

    def frozen(self) -> frozenset[Fact]:
        return frozenset(self.facts)

    def satisfies(self, proc: Procedure) -> bool:
        return all(f in self.facts for f in proc.requires)

    def record_success(self, proc: Procedure) -> list[Fact]:
        """Anade los efectos del procedimiento al estado. Devuelve los hechos
        nuevos (los que no estaban ya)."""
        new = [f for f in proc.provides if f not in self.facts]
        self.facts.update(proc.provides)
        self.executed.add(proc.ref)
        return new

    def record_failure(self, proc: Procedure) -> None:
        # El estado no cambia; solo se contabiliza para no reintentar sin fin.
        self.failed[proc.ref] = self.failed.get(proc.ref, 0) + 1


def _priority(proc: Procedure, state: PlannerState) -> tuple:
    """Formula de prioridad de fase 1 (determinista, sin IA).

    Orden: primero por fase/tactica (menor indice de tactica antes), luego por
    riesgo ascendente (lo benigno primero), luego por id para desempatar de
    forma estable. Reproducible: mismas entradas, mismo orden.
    """
    tactic_rank = _TACTIC_ORDER.get(proc.tactics[0] if proc.tactics else "", 99)
    return (tactic_rank, int(proc.risk), proc.id)


# Orden de tacticas de ATT&CK para la secuencia del bucle en fase 1.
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
    """Ofrece y selecciona procedimientos dentro de la 'caja' del ejercicio."""

    def __init__(self, catalog: Iterable[Procedure], scope: Scope, *, max_retries: int = 1) -> None:
        self.scope = scope
        self.max_retries = max_retries
        # La 'caja': solo procedimientos que el alcance permite por tecnica y por id.
        self.catalog: list[Procedure] = [
            p
            for p in catalog
            if scope.allows_technique(p.technique_id) and scope.allows_procedure(p.id)
        ]

    def available(self, state: PlannerState) -> list[Procedure]:
        """Procedimientos ejecutables ahora: precondiciones cumplidas, no
        ejecutados ya con exito, sin agotar reintentos, y riesgo dentro del
        alcance. Una escalada sin acceso previo no aparece."""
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
            options.append(proc)
        return sorted(options, key=lambda p: _priority(p, state))

    def select_next(self, state: PlannerState) -> Procedure | None:
        """Elige el siguiente procedimiento, o None si no queda nada ejecutable."""
        options = self.available(state)
        return options[0] if options else None
