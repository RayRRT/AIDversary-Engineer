"""SIEM simulado en memoria.

Implementa ``SiemConnector`` de forma determinista para poder recorrer el bucle
sin laboratorio. El ejecutor simulado le "emite" telemetria y alertas (actua de
``EventSink``), y aqui se consultan por marcador, host y ventana, igual que haria
el conector real contra Splunk.

El emparejamiento por marcador (el run_id en el evento) es la correlacion de
nivel 1, la mas fiable, descrita en la arquitectura.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from ..models import DetectionHit, TelemetryExpectation
from .base import (
    DetectionRule,
    HealthStatus,
    SiemCapabilities,
    SiemConnector,
    TelemetryEvent,
    TimeWindow,
)


class SimulatedSiem(SiemConnector):
    name = "simulated"
    capabilities = SiemCapabilities(
        supports_alerts=True, supports_rule_test=True, supports_deploy=False
    )

    def __init__(self, ingest_lag_seconds: float = 0.0,
                 rules: list[DetectionRule] | None = None) -> None:
        self._telemetry: list[TelemetryEvent] = []
        self._alerts: list[DetectionHit] = []
        self._ingest_lag = ingest_lag_seconds
        self._event_seq = 0
        self._rules = rules or []

    # ---- EventSink (lo usa el ejecutor simulado) -------------------------

    def emit_telemetry(self, host: str, marker: str, logsource: str,
                      event_id: int | None, fields: dict, event_time: datetime) -> str:
        self._event_seq += 1
        eid = f"sim-ev-{self._event_seq}"
        self._telemetry.append(TelemetryEvent(
            event_id=eid, time=event_time, host=host, source=logsource,
            fields={**fields, "EventID": event_id}, marker=marker,
        ))
        return eid

    def emit_alert(self, host: str, marker: str, rule: str, severity: str,
                  event_time: datetime, alert_time: datetime) -> None:
        self._alerts.append(DetectionHit(
            run_id=marker, siem=self.name, rule=rule, severity=severity,
            event_time=event_time, alert_time=alert_time, host=host,
        ))

    # ---- SiemConnector ---------------------------------------------------

    def health(self) -> HealthStatus:
        return HealthStatus(ok=True, version="sim-1.0", capabilities=self.capabilities,
                           detail="SIEM simulado en memoria")

    def ingest_lag(self, index: str) -> float:
        return self._ingest_lag

    def _in_window(self, t: datetime | None, window: TimeWindow) -> bool:
        if t is None:
            return False
        return window.earliest <= t <= window.latest

    def search_telemetry(self, expectation: TelemetryExpectation, window: TimeWindow,
                        host: str, marker: str) -> list[TelemetryEvent]:
        out = []
        for ev in self._telemetry:
            if ev.marker != marker or ev.host != host:
                continue
            if not self._in_window(ev.time, window):
                continue
            if expectation.logsource and ev.source != expectation.logsource:
                continue
            if expectation.event_id is not None and ev.fields.get("EventID") != expectation.event_id:
                continue
            out.append(ev)
        return out

    def fetch_alerts(self, window: TimeWindow, host: str, marker: str) -> list[DetectionHit]:
        out = []
        for hit in self._alerts:
            if hit.host != host:
                continue
            # Correlacion nivel 1: marcador exacto. (nivel 2 por contexto iria aqui)
            if hit.run_id != marker:
                continue
            if not self._in_window(hit.alert_time, window):
                continue
            out.append(hit)
        return out

    def list_rules(self) -> list[DetectionRule]:
        return list(self._rules)

    def test_rule(self, query: str, window: TimeWindow) -> int:
        # Simulacion simple: cuenta eventos cuyo marcador aparece en la consulta.
        return sum(1 for ev in self._telemetry if ev.marker and ev.marker in query)

    def test_detection(self, rule_name: str, window: TimeWindow,
                       host: str, marker: str) -> int:
        """Simulacion: una regla "coincide" si se emitio una alerta con ese
        nombre para este marcador (reglas registradas via ``rules``). No fabrica
        coincidencias a partir de la telemetria."""
        names = {r.name for r in self._rules if r.enabled}
        if rule_name not in names:
            return 0
        return sum(1 for a in self._alerts if a.run_id == marker and a.rule == rule_name)
