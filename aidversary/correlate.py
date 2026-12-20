"""Correlacion y deconfliccion de alertas en incidentes (fase 4).

El agente SOC necesita ver bosque, no arboles: muchos runs sueltos se agrupan en
*incidentes* cuando ocurren en el mismo host, encadenados en el tiempo. Esto es
determinista (agrupacion por host + ventana temporal), no criterio de un modelo.

Un incidente resume: host, cadena de tecnicas en orden, si alguna alerto, la
severidad maxima y el tiempo hasta la primera deteccion. El agente SOC
(``agents/soc.py``) lo convierte en un triaje legible.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta

_SEVERITY_RANK = {"": 0, "info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}


@dataclass(frozen=True)
class CorrelationEvent:
    """Un evento a correlacionar (derivado de un run + su puntuacion)."""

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
    """Agrupa eventos del mismo host separados por <= ``gap_seconds`` en un
    incidente. Determinista: ordena por (host, tiempo). La cadena de tecnicas
    conserva el orden temporal."""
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
