"""Modelo de historia (dashboard v2): evolucion de la cobertura en el tiempo.

El dashboard v1 (``dashboard.py``) es una foto fija de UN ejercicio. Este modulo
reconstruye la PELICULA a partir del almacen real: cada run puntuado es una
medicion fechada (``runs.ended_at``) con su resultado y TTD. De esa secuencia
se derivan, de forma determinista y sin nada escrito a mano:

  * **Burndown**: cuantas tecnicas estaban cubiertas / en gap en cada instante.
  * **Transiciones**: cambios de resultado de una celda entre mediciones,
    clasificados con honestidad (ver ``TransitionKind``).

Honestidad ante todo: el sistema NO afirma que un ``alertado -> registrado`` sea
una regresion de deteccion. Puede serlo, o puede ser una CORRECCION de medicion
(p.ej. una espera mas larga que deja de contar falsos positivos del wrapper).
El codigo no puede saberlo solo, asi que lo marca ``REVISAR`` y lo deja al humano
en vez de mentir. Solo afirma lo que es inequivoco: un cierre (gap -> cubierto).

Puro: no toca sqlite ni genera HTML. Se alimenta de dicts planos (lo que
``Store.measurements`` devuelve) para poder probarse en aislamiento.
"""
from __future__ import annotations

import enum
from dataclasses import dataclass
from datetime import datetime, timezone

from .models import Result

# Un resultado "cubre" si hay alerta o el control bloqueo. Debe coincidir con
# coverage._COVERED_RESULTS para que v1 y v2 cuenten lo mismo.
_COVERED = {Result.ALERTED, Result.BLOCKED}
# No cuenta para cobertura (ni exito ni fallo): fallo de ejecucion / sin medir.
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
    """Tipo de cambio de una celda entre dos mediciones consecutivas."""

    CIERRE = "cierre"       # gap (o telemetria sin cubrir) -> cubierto. El win.
    REVISAR = "revisar"     # cubierto -> no cubierto. ¿Regresion o correccion? Humano.
    REPARADO = "reparado"   # error/no medido -> ya medible (cuenta). Se desbloqueo.
    REGRESION_MEDIBLE = "regresion_medible"  # medible -> error/no medido. Se rompio.
    OTRO = "otro"           # cambio entre no-cubiertos (p.ej. registrado<->no_registrado).


def _classify(before: Result, after: Result) -> TransitionKind:
    b_cov, a_cov = _is_covered(before), _is_covered(after)
    b_cnt, a_cnt = _counts(before), _counts(after)
    if not b_cov and a_cov:
        return TransitionKind.CIERRE
    if b_cov and not a_cov:
        return TransitionKind.REVISAR
    if not b_cnt and a_cnt:
        return TransitionKind.REPARADO
    if b_cnt and not a_cnt:
        return TransitionKind.REGRESION_MEDIBLE
    return TransitionKind.OTRO


@dataclass(frozen=True)
class MeasurementEvent:
    """Una medicion fechada de una celda (tecnica x host x SIEM)."""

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
    """Un cambio de resultado de una celda entre dos mediciones consecutivas."""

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
    """Estado acumulado tras aplicar todas las mediciones hasta ``at``.

    ``total`` son las celdas medidas conocidas hasta ese instante que cuentan
    (ni error ni sin medir). Es un burndown operativo: NO aplica caducidad (TTL),
    porque toda medicion estaba vigente cuando se hizo; la caducidad es un asunto
    del estado ACTUAL, no de la historia.
    """

    at: datetime | None
    total: int
    covered: int
    gaps: int

    @property
    def ratio(self) -> float:
        return self.covered / self.total if self.total else 0.0


def events_from_rows(exercise: str, rows: list[dict]) -> list[MeasurementEvent]:
    """Convierte las filas de ``Store.measurements`` en eventos tipados."""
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
    # Orden estable por tiempo; los sin fecha van al principio (mediciones viejas).
    events.sort(key=lambda e: (e.at or datetime.min.replace(tzinfo=timezone.utc),
                               e.technique_id, e.host, e.siem))
    return events


@dataclass(frozen=True)
class History:
    """La historia de un ejercicio: eventos ordenados y sus derivadas."""

    exercise: str
    events: tuple[MeasurementEvent, ...]

    @classmethod
    def from_rows(cls, exercise: str, rows: list[dict]) -> "History":
        return cls(exercise=exercise, events=tuple(events_from_rows(exercise, rows)))

    def current_cells(self) -> list[MeasurementEvent]:
        """Ultima medicion por celda (la verdad del estado actual)."""
        latest: dict[tuple, MeasurementEvent] = {}
        for e in self.events:
            latest[e.key] = e  # eventos ya ordenados: el ultimo gana
        return sorted(latest.values(),
                      key=lambda e: (e.technique_id, e.host, e.siem))

    def transitions(self) -> list[Transition]:
        """Todos los cambios de resultado celda a celda, en orden temporal."""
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
        """Solo los cierres inequivocos del bucle: gap -> cubierto."""
        return [t for t in self.transitions() if t.kind is TransitionKind.CIERRE]

    def to_review(self) -> list[Transition]:
        """Cambios a peor que un humano debe mirar (¿regresion o correccion?)."""
        return [t for t in self.transitions()
                if t.kind in (TransitionKind.REVISAR, TransitionKind.REGRESION_MEDIBLE)]

    def snapshots(self) -> list[SnapshotPoint]:
        """Burndown: un punto por instante de medicion distinto, acumulativo."""
        latest: dict[tuple, MeasurementEvent] = {}
        points: list[SnapshotPoint] = []
        # Agrupa por instante para no emitir puntos intermedios dentro de un run.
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
