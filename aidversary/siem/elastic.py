"""Elastic connector (phase 5): the second SIEM.

Demonstrates that the abstraction layer holds up with another SIEM without
touching the loop or the scoring: it implements ``SiemConnector`` against the
Elasticsearch search DSL (``_search``). Correlation follows the same principle
as Splunk: level 1 by marker (the literal run_id in the event), window by time
and host.

The HTTP transport is injectable (``transport(method, path, body) -> dict``) so
it can be tested with simulated responses, without a live Elastic. The default
transport uses ``requests`` against the REST API.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Callable

from ..models import DetectionHit, TelemetryExpectation
from .base import (
    HealthStatus,
    SiemCapabilities,
    SiemConnector,
    TelemetryEvent,
    TimeWindow,
)

Transport = Callable[[str, str, dict | None], dict]


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat()


def build_telemetry_query(exp: TelemetryExpectation, window: TimeWindow,
                          host: str, marker: str) -> dict:
    """Elasticsearch DSL for the expected telemetry. Level 1 correlation:
    the marker as a full-text term; scoped by host and window."""
    must: list[dict] = [
        {"query_string": {"query": f"\"{marker}\""}},
        {"range": {"@timestamp": {"gte": _iso(window.earliest),
                                  "lte": _iso(window.latest)}}},
    ]
    if host:
        # host.name OR host (depending on ECS/dataset); multi_match tolerates both.
        must.append({"multi_match": {"query": host,
                                     "fields": ["host.name", "host", "host.hostname"]}})
    if exp.event_id is not None:
        must.append({"multi_match": {"query": exp.event_id,
                                     "fields": ["event.code", "winlog.event_id"]}})
    return {"size": 200, "query": {"bool": {"must": must}}}


def build_alerts_query(window: TimeWindow, host: str, marker: str) -> dict:
    """DSL for alerts: Elastic Security detections index (.alerts-*).
    Correlates by marker or by host within the window."""
    return {
        "size": 200,
        "query": {"bool": {"must": [
            {"range": {"@timestamp": {"gte": _iso(window.earliest),
                                      "lte": _iso(window.latest)}}},
        ], "should": [
            {"query_string": {"query": f"\"{marker}\""}},
            {"multi_match": {"query": host,
                             "fields": ["host.name", "host", "host.hostname"]}},
        ], "minimum_should_match": 1}},
    }


class ElasticConnector(SiemConnector):
    name = "elastic"
    capabilities = SiemCapabilities(
        supports_alerts=True, supports_rule_test=False, supports_deploy=False
    )

    def __init__(
        self,
        *,
        transport: Transport,
        telemetry_index: str = "logs-*",
        alerts_index: str = ".alerts-security.alerts-*",
        ingest_lag_seconds: float = 5.0,
    ) -> None:
        self._transport = transport
        self.telemetry_index = telemetry_index
        self.alerts_index = alerts_index
        self._ingest_lag = ingest_lag_seconds

    def health(self) -> HealthStatus:
        try:
            info = self._transport("GET", "/", None)
            version = (info.get("version", {}) or {}).get("number", "?")
            return HealthStatus(ok=True, version=f"elastic-{version}",
                                capabilities=self.capabilities)
        except Exception as exc:
            return HealthStatus(ok=False, version="?", capabilities=self.capabilities,
                                detail=str(exc)[:200])

    def ingest_lag(self, index: str) -> float:
        return self._ingest_lag

    def search_telemetry(self, expectation: TelemetryExpectation, window: TimeWindow,
                         host: str, marker: str) -> list[TelemetryEvent]:
        body = build_telemetry_query(expectation, window, host, marker)
        resp = self._transport("POST", f"/{self.telemetry_index}/_search", body)
        out: list[TelemetryEvent] = []
        for hit in _hits(resp):
            src = hit.get("_source", {})
            out.append(TelemetryEvent(
                event_id=str(hit.get("_id", "")),
                time=_hit_time(src),
                host=_hit_host(src) or host,
                source=expectation.logsource,
                fields=src, marker=marker,
            ))
        return out

    def fetch_alerts(self, window: TimeWindow, host: str, marker: str) -> list[DetectionHit]:
        body = build_alerts_query(window, host, marker)
        resp = self._transport("POST", f"/{self.alerts_index}/_search", body)
        # Dedupe in Python by (rule, host, approximate marker): same criterion
        # as the Splunk connector, to avoid depending on SIEM aggregations.
        seen: set[tuple] = set()
        out: list[DetectionHit] = []
        for hit in _hits(resp):
            src = hit.get("_source", {})
            rule = (_nested(src, "kibana.alert.rule.name")
                    or _nested(src, "signal.rule.name") or "unnamed rule")
            sev = (_nested(src, "kibana.alert.severity")
                   or _nested(src, "signal.rule.severity") or "")
            key = (rule, _hit_host(src) or host)
            if key in seen:
                continue
            seen.add(key)
            out.append(DetectionHit(
                run_id=marker, siem=self.name, rule=rule, severity=str(sev),
                event_time=_hit_time(src), alert_time=_hit_time(src),
                host=_hit_host(src) or host,
            ))
        return out


# ---- ES response parsing helpers ------------------------------------------

def _hits(resp: dict) -> list[dict]:
    return (((resp or {}).get("hits", {}) or {}).get("hits", []) or [])


def _hit_time(src: dict) -> datetime | None:
    ts = src.get("@timestamp")
    if isinstance(ts, str):
        try:
            d = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
        except ValueError:
            return None
    return None


def _hit_host(src: dict) -> str:
    host = src.get("host")
    if isinstance(host, dict):
        return host.get("name") or host.get("hostname") or ""
    return host or ""


def _nested(src: dict, dotted: str):
    cur = src
    for part in dotted.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur
