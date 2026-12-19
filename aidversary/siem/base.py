"""Capa de abstraccion de SIEM.

El nucleo solo conoce esta interfaz y unos modelos normalizados; cada SIEM es un
plugin que la implementa. Splunk es el primero; anadir Elastic, Sentinel o
QRadar no deberia tocar el bucle ni la puntuacion.

El bucle consulta las *capacidades* declaradas (``supports_alerts``,
``supports_rule_test``, ``supports_deploy``) en lugar de preguntar que SIEM es.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime

from ..models import DetectionHit, TelemetryExpectation


@dataclass(frozen=True)
class TimeWindow:
    earliest: datetime
    latest: datetime


@dataclass
class TelemetryEvent:
    """Evento normalizado (campos en CIM: dest, user, process, parent_process)."""

    event_id: str
    time: datetime
    host: str
    source: str
    fields: dict
    marker: str = ""


@dataclass
class DetectionRule:
    name: str
    techniques: tuple[str, ...]
    query: str
    enabled: bool = True


@dataclass(frozen=True)
class SiemCapabilities:
    supports_alerts: bool = True
    supports_rule_test: bool = False
    supports_deploy: bool = False


@dataclass
class HealthStatus:
    ok: bool
    version: str
    capabilities: SiemCapabilities
    detail: str = ""


class SiemConnector(ABC):
    """Interfaz minima que el bucle usa. Cada conector declara sus capacidades."""

    name: str = "base"
    capabilities: SiemCapabilities = SiemCapabilities()

    @abstractmethod
    def health(self) -> HealthStatus:
        """Estado, version y capacidades. Usado en pre-vuelo y arranque."""

    @abstractmethod
    def ingest_lag(self, index: str) -> float:
        """Segundos de retraso de indexacion medidos, para calibrar la espera."""

    @abstractmethod
    def search_telemetry(
        self, expectation: TelemetryExpectation, window: TimeWindow, host: str, marker: str
    ) -> list[TelemetryEvent]:
        """Paso Consultar, pregunta 1: ¿llego la telemetria esperada?"""

    @abstractmethod
    def fetch_alerts(self, window: TimeWindow, host: str, marker: str) -> list[DetectionHit]:
        """Paso Consultar, pregunta 2: ¿salto alguna deteccion/alerta?"""

    def list_rules(self) -> list[DetectionRule]:
        """Reglas con tecnicas mapeadas (cobertura teorica). Opcional."""
        return []

    def test_rule(self, query: str, window: TimeWindow) -> int:
        """Numero de coincidencias de una consulta sin desplegarla. Opcional."""
        raise NotImplementedError("este conector no soporta test_rule")

    def test_detection(self, rule_name: str, window: TimeWindow,
                       host: str, marker: str) -> int:
        """¿Coincidiria la regla conocida ``rule_name`` con nuestra actividad?

        Devuelve el numero de coincidencias de la regla real sobre la ventana,
        acotadas a nuestro run. 0 si la regla no se puede resolver: no se fabrica
        un 'detectado'. Opcional.
        """
        raise NotImplementedError("este conector no soporta test_detection")

    def deploy_rule(self, rule: DetectionRule) -> str:
        """Despliega una regla (fase tardia, solo con aprobacion). Opcional."""
        raise NotImplementedError("este conector no soporta deploy_rule")
