"""SIEM abstraction layer.

The core only knows this interface and a few normalized models; each SIEM is a
plugin that implements it. Splunk is the first; adding Elastic, Sentinel or
QRadar should not touch the loop or the scoring.

The loop queries the declared *capabilities* (``supports_alerts``,
``supports_rule_test``, ``supports_deploy``) instead of asking which SIEM it is.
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
    """Normalized event (CIM fields: dest, user, process, parent_process)."""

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
    """Minimal interface the loop uses. Each connector declares its capabilities."""

    name: str = "base"
    capabilities: SiemCapabilities = SiemCapabilities()

    @abstractmethod
    def health(self) -> HealthStatus:
        """Status, version and capabilities. Used in preflight and startup."""

    @abstractmethod
    def ingest_lag(self, index: str) -> float:
        """Measured indexing lag in seconds, to calibrate the wait."""

    @abstractmethod
    def search_telemetry(
        self, expectation: TelemetryExpectation, window: TimeWindow, host: str, marker: str
    ) -> list[TelemetryEvent]:
        """Query step, question 1: did the expected telemetry arrive?"""

    @abstractmethod
    def fetch_alerts(self, window: TimeWindow, host: str, marker: str) -> list[DetectionHit]:
        """Query step, question 2: did any detection/alert fire?"""

    def list_rules(self) -> list[DetectionRule]:
        """Rules with mapped techniques (theoretical coverage). Optional."""
        return []

    def test_rule(self, query: str, window: TimeWindow) -> int:
        """Number of matches for a query without deploying it. Optional."""
        raise NotImplementedError("this connector does not support test_rule")

    def test_detection(self, rule_name: str, window: TimeWindow,
                       host: str, marker: str) -> int:
        """Would the known rule ``rule_name`` match our activity?

        Returns the number of matches for the real rule over the window,
        scoped to our run. 0 if the rule cannot be resolved: a 'detectado' is
        not fabricated. Optional.
        """
        raise NotImplementedError("this connector does not support test_detection")

    def deploy_rule(self, rule: DetectionRule) -> str:
        """Deploys a rule (late phase, only with approval). Optional."""
        raise NotImplementedError("this connector does not support deploy_rule")
