"""Cobertura con caducidad (fase 2).

La cobertura NO se guarda a mano: se deriva de los runs (ultimo resultado por
tecnica x host x SIEM). La novedad de fase 2 es la *caducidad*: una deteccion de
hace semanas no demuestra que hoy estes cubierto (cambio una regla, un TA, un
indice...). Una celda solo cuenta como cubierta si su ultimo resultado es bueno
(`alertado`/`bloqueado`) **y** es reciente (edad <= TTL). Si envejece, pasa a
`expirado` y el planificador la trata como pendiente de re-probar.

Todo es una funcion pura sobre filas ya recogidas del almacen, para poder
probarlo sin base de datos ni reloj real (se inyecta ``now``).
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from .models import Result
from .scoring import SCALE

# Resultados que, estando frescos, cuentan como "cubierto".
_COVERED_RESULTS = {Result.ALERTED, Result.BLOCKED}

# TTL por defecto de una celda de cobertura (dias). Configurable por ejercicio.
DEFAULT_TTL_DAYS = 14


@dataclass(frozen=True)
class CoverageCell:
    """Estado de cobertura de una tecnica en un host visto por un SIEM."""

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
        """¿La medicion sigue vigente (no ha superado el TTL)?"""
        if self.age_days is None:
            return False
        return self.age_days <= self.ttl_days

    @property
    def counts(self) -> bool:
        """¿El resultado cuenta para cobertura (no 'error'/'no medido')?"""
        return self.result in set(SCALE)

    @property
    def covered(self) -> bool:
        """Cubierto = buen resultado Y fresco. Lo viejo no cubre."""
        return self.result in _COVERED_RESULTS and self.fresh

    @property
    def expired(self) -> bool:
        """Fue buen resultado pero ha caducado: hay que re-probar."""
        return self.result in _COVERED_RESULTS and not self.fresh

    @property
    def status(self) -> str:
        if self.covered:
            return "cubierto"
        if self.expired:
            return "expirado"
        if not self.counts:
            return "no_medido"
        return "descubierto"   # se midio pero no hay deteccion (gap real)


@dataclass(frozen=True)
class CoverageReport:
    """Resumen de cobertura de un ejercicio en un instante dado."""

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
        """Celdas medidas que no estan cubiertas (gap real, no caducidad)."""
        return sum(1 for c in self.cells if c.status == "descubierto")

    @property
    def coverage_ratio(self) -> float:
        measured = [c for c in self.cells if c.counts]
        if not measured:
            return 0.0
        return sum(1 for c in measured if c.covered) / len(measured)

    def stale_cells(self) -> list[CoverageCell]:
        """Celdas que hay que re-probar: expiradas primero, luego descubiertas."""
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
    """Construye el informe de cobertura a partir de las filas 'ultimo resultado'.

    ``rows`` es lo que devuelve ``Store.latest_results``: un dict por celda con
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
