"""Conector Splunk por su API REST (puerto de gestion 8089).

Detalles segun la propuesta (seccion "Detalles de la implementacion Splunk"):

- La API REST va por 8089, no por el 8000 de la web.
- Busquedas con /services/search/jobs/export (streaming) acotadas por
  earliest_time/latest_time del run.
- Alertas: /services/alerts/fired_alerts; con Enterprise Security, las notables
  viven en el indice ``notable``.
- Autenticacion con un TOKEN de una cuenta de servicio con rol propio de solo
  lectura, no con admin.
- Normalizacion al CIM (dest, user, process, parent_process) antes de devolver
  ``TelemetryEvent``, para que el nucleo no conozca campos de Sysmon o 4688.

``requests`` se importa de forma perezosa. Este conector NO se ejercita contra
el laboratorio todavia (Ray no esta en casa); el camino simulado cubre el bucle.
La ruta de red a 192.168.1.0/24 no se toca desde aqui.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from ..config import SplunkConfig
from ..models import DetectionHit, TelemetryExpectation
from .base import (
    DetectionRule,
    HealthStatus,
    SiemCapabilities,
    SiemConnector,
    TelemetryEvent,
    TimeWindow,
)

# Mapeo minimo de campos de Sysmon/4688 al CIM de Splunk.
_CIM_MAP = {
    "Computer": "dest",
    "host": "dest",
    "User": "user",
    "Image": "process",
    "ParentImage": "parent_process",
    "CommandLine": "process",
    "New_Process_Name": "process",
    "Account_Name": "user",
}


class SplunkConnector(SiemConnector):
    name = "splunk"
    capabilities = SiemCapabilities(
        supports_alerts=True, supports_rule_test=True, supports_deploy=False
    )

    def __init__(self, config: SplunkConfig, timeout: float = 30.0) -> None:
        if not config.configured:
            raise ValueError(
                "Splunk no configurado: define AIDVERSARY_SPLUNK_HOST y _TOKEN en .env"
            )
        self.config = config
        self.timeout = timeout
        self._base = f"https://{config.host}:{config.port}"

    def _session(self):
        import requests  # import perezoso

        s = requests.Session()
        s.headers.update({"Authorization": f"Bearer {self.config.token}"})
        s.verify = self.config.verify
        return s

    @staticmethod
    def _spl_time(dt: datetime) -> str:
        # Splunk acepta epoch; usamos segundos UTC.
        return str(int(dt.astimezone(timezone.utc).timestamp()))

    def _export_search(self, spl: str, window: TimeWindow) -> list[dict[str, Any]]:
        """Lanza una busqueda en streaming y devuelve los resultados crudos."""
        s = self._session()
        resp = s.post(
            f"{self._base}/services/search/jobs/export",
            data={
                "search": spl if spl.strip().startswith("search") or "|" in spl else f"search {spl}",
                "earliest_time": self._spl_time(window.earliest),
                "latest_time": self._spl_time(window.latest),
                "output_mode": "json",
            },
            timeout=self.timeout,
            stream=True,
        )
        resp.raise_for_status()
        import json

        rows: list[dict[str, Any]] = []
        for line in resp.iter_lines():
            if not line:
                continue
            obj = json.loads(line)
            if "result" in obj:
                rows.append(obj["result"])
        return rows

    @staticmethod
    def _to_cim(raw: dict[str, Any]) -> dict[str, Any]:
        out = dict(raw)
        for src, dst in _CIM_MAP.items():
            if src in raw and dst not in out:
                out[dst] = raw[src]
        return out

    # ---- SiemConnector ---------------------------------------------------

    def health(self) -> HealthStatus:
        try:
            s = self._session()
            resp = s.get(f"{self._base}/services/server/info",
                         params={"output_mode": "json"}, timeout=self.timeout)
            resp.raise_for_status()
            version = ""
            try:
                version = resp.json()["entry"][0]["content"].get("version", "")
            except Exception:
                pass
            return HealthStatus(ok=True, version=version, capabilities=self.capabilities)
        except Exception as exc:  # pragma: no cover - requiere lab
            return HealthStatus(ok=False, version="", capabilities=self.capabilities,
                               detail=f"no accesible: {exc}")

    def ingest_lag(self, index: str) -> float:
        """Mide el retraso real de indexacion: mediana de (_indextime - _time)."""
        spl = (f"search index={index} | eval lag=_indextime-_time "
               f"| stats median(lag) as lag")
        now = datetime.now(timezone.utc)
        window = TimeWindow(earliest=now.replace(minute=0, second=0, microsecond=0), latest=now)
        try:
            rows = self._export_search(spl, window)
            return float(rows[0].get("lag", 0.0)) if rows else 0.0
        except Exception:  # pragma: no cover
            return 0.0

    def search_telemetry(self, expectation: TelemetryExpectation, window: TimeWindow,
                        host: str, marker: str) -> list[TelemetryEvent]:
        # La consulta nativa del catalogo tiene prioridad sobre la generica.
        native = expectation.native_query.get("splunk")
        if native:
            spl = native.replace("{marker}", marker).replace("{host}", host)
        else:
            parts = [f'host={host}', f'"{marker}"']
            if expectation.event_id is not None:
                parts.append(f"EventCode={expectation.event_id}")
            spl = "search " + " ".join(parts)
        rows = self._export_search(spl, window)
        events = []
        for i, raw in enumerate(rows):
            cim = self._to_cim(raw)
            t = _parse_time(raw.get("_time")) or window.latest
            events.append(TelemetryEvent(
                event_id=str(raw.get("_cd", f"splunk-{i}")), time=t, host=host,
                source=expectation.logsource, fields=cim, marker=marker,
            ))
        return events

    def fetch_alerts(self, window: TimeWindow, host: str, marker: str) -> list[DetectionHit]:
        # Notables (Enterprise Security) correlacionadas por marcador y host.
        spl = (f'search index=notable host={host} "{marker}" '
               f'| fields _time, rule_name, severity, host, user')
        try:
            rows = self._export_search(spl, window)
        except Exception:  # pragma: no cover
            rows = []
        hits = []
        for raw in rows:
            hits.append(DetectionHit(
                run_id=marker, siem=self.name,
                rule=raw.get("rule_name", raw.get("source", "notable")),
                severity=str(raw.get("severity", "")),
                event_time=_parse_time(raw.get("_time")),
                alert_time=_parse_time(raw.get("_time")),
                host=host, user=raw.get("user", ""),
            ))
        return hits

    def test_rule(self, query: str, window: TimeWindow) -> int:
        return len(self._export_search(query, window))


def _parse_time(value: Any) -> datetime | None:
    if value is None:
        return None
    try:
        return datetime.fromtimestamp(float(value), tz=timezone.utc)
    except (ValueError, TypeError):
        try:
            return datetime.fromisoformat(str(value))
        except ValueError:
            return None
