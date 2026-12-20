"""Deconfliccion determinista (fase 4).

Cuando varios runners/campanas pueden actuar a la vez, hay que evitar pisarse:
no lanzar dos procedimientos en el MISMO host simultaneamente (la telemetria se
mezclaria y el marcador perderia fiabilidad) ni repetir una tecnica que ya esta
en vuelo. Esto no es criterio de un modelo: es una regla fija, reproducible.

``Deconflictor`` lleva el registro de lo que esta en vuelo y admite candidatos
respetando las reglas, en orden estable. La seleccion de QUE hacer la sigue
haciendo el planificador; aqui solo se decide QUE puede empezar AHORA sin
colision.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Action:
    """Una accion candidata: un procedimiento sobre un host."""

    procedure_ref: str
    technique_id: str
    host: str


def select_admissible(
    candidates: list[Action], in_flight: set[Action],
) -> list[Action]:
    """Funcion pura: de ``candidates``, los que pueden empezar dado lo que ya
    esta en vuelo. Reglas: un host ocupado no admite otra accion; una tecnica en
    vuelo no se repite. Dentro de una misma tanda tampoco se admiten dos del
    mismo host o tecnica (se toma el primero en orden estable)."""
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
    """Registro con estado de acciones en vuelo."""

    def __init__(self) -> None:
        self._in_flight: set[Action] = set()

    @property
    def in_flight(self) -> set[Action]:
        return set(self._in_flight)

    def admit(self, candidates: list[Action]) -> list[Action]:
        """Admite y marca como en vuelo los candidatos que no colisionan."""
        ok = select_admissible(candidates, self._in_flight)
        self._in_flight.update(ok)
        return ok

    def start(self, action: Action) -> bool:
        """Arranca una accion si no colisiona. True si se admitio."""
        if select_admissible([action], self._in_flight):
            self._in_flight.add(action)
            return True
        return False

    def finish(self, action: Action) -> None:
        self._in_flight.discard(action)
