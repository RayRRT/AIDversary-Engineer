"""Conector Splunk por su API REST (puerto de gestion 8089).

Detalles segun la propuesta (seccion "Detalles de la implementacion Splunk"):

- La API REST va por 8089, no por el 8000 de la web.
- Busquedas con /services/search/jobs/export (streaming) acotadas por
  earliest_time/latest_time del run.
- Alertas: notables de Enterprise Security en el indice ``notable``; si ES no
  esta instalado, el indice no existe y la consulta devuelve 0 sin error.
- Autenticacion con un TOKEN de una cuenta de servicio con rol propio de solo
  lectura, no con admin.
- Normalizacion al CIM (dest, user, process, parent_process) antes de devolver
  ``TelemetryEvent``, para que el nucleo no conozca campos de Sysmon o 4688.

Diseno de consultas (para minimizar falsos positivos y negativos en cualquier
entorno)
------------------------------------------------------------------------------
- **Correlacion por marcador = texto pleno, no campos.** El marcador viaja
  literal en la linea de comandos (ver ``winrm_executor``). Se busca como
  TERMINO, no como ``CommandLine=...``, porque sin la TA de Sysmon el XML se
  indexa como texto crudo y las extracciones de campo (``Image``,
  ``CommandLine``, ``ParentCommandLine``) no existen. El termino pleno encuentra
  el marcador este donde este (CommandLine del proceso o ParentCommandLine de
  sus hijos). Como el marcador es un UUID unico, no hay falsos positivos.
- **Host tolerante a FQDN.** ``host`` puede indexarse corto (``evildev``) o como
  FQDN (``evildev.evilcorp.net``); se aceptan ambos para no perder eventos.
- **Indice del despliegue, no fijado en el catalogo.** El catalogo dice el
  *logsource*; el despliegue mapea logsource->indice en la config. Asi el mismo
  procedimiento vale en labs con indices distintos.
- **Telemetria sin marcador (p. ej. 4769) = correlacion por ventana.** Algunos
  eventos (Security 4769 de Kerberos) no llevan el marcador; esas consultas no
  usan ``{marker}`` y se acotan por ventana ESTRECHA + atributos. El bucle pasa
  una ventana estrecha a la telemetria y una amplia a las alertas.

``requests`` se importa de forma perezosa.
"""
from __future__ import annotations

import ipaddress
import socket
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote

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


# ---------------------------------------------------------------------------
# Helpers puros (sin red): se prueban en unidad para blindar la logica de
# correlacion contra falsos positivos / negativos.
# ---------------------------------------------------------------------------

def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def host_clause(host: str) -> str:
    """Clausula SPL que casa un host tanto por nombre corto como por FQDN.

    Una IP se casa exacta. Un nombre ``evildev`` casa ``evildev`` y
    ``evildev.<dominio>`` (no ``evildevtest``), para tolerar como se indexe el
    campo ``host`` sin abrir la puerta a otros equipos.
    """
    if not host:
        return ""
    if _is_ip(host):
        return f'host="{host}"'
    return f'(host="{host}" OR host="{host}.*")'


def build_alerts_spl(alerts_index: str, host: str, host_ip: str, marker: str) -> str:
    """SPL para leer alertas en vivo correlacionadas con nuestro run.

    Lee el indice resumen de reglas y, si existe, ``notable`` (Enterprise
    Security). Correlaciona por marcador (reglas de proceso, que lo arrastran)
    O por IP origen (reglas de red/Kerberos 4769, que no llevan marcador pero si
    la IP del solicitante). El marcador es unico; la IP acota al host del run.
    """
    corr = f'"{marker}"'
    if host_ip:
        corr = f'({corr} OR "{host_ip}")'
    # alert_epoch = _indextime: cuando la regla ESCRIBIO el acierto (latencia real
    # de deteccion), frente a _time que es la hora del evento original. La
    # deduplicacion por (regla, marcador, ip) se hace en Python (fetch_alerts), NO
    # con `| dedup`: su tratamiento de nulos descartaria las alertas de proceso
    # (sin src_ip) o la de 4769 (sin marcador). Los duplicados no afectan a la
    # puntuacion (basta 1 alerta -> alertado; el TTD usa el minimo).
    return (f"search (index=notable OR index={alerts_index}) {corr} "
            f"| eval alert_epoch=_indextime "
            f"| fields _time alert_epoch rule_name severity host user "
            f"aidv_marker src_ip source")


def resolve_ip(host: str) -> str:
    """Resuelve el host a su IPv4 (o lo devuelve si ya es IP). '' si no resuelve.

    Se usa para correlacionar eventos de red/seguridad que no llevan marcador
    pero si la IP del solicitante (p. ej. 4769 de Kerberos trae IpAddress)."""
    if not host:
        return ""
    if _is_ip(host):
        return host
    try:
        return socket.gethostbyname(host)
    except OSError:
        return ""


def ensure_search_prefix(spl: str) -> str:
    """Antepone ``search`` salvo que la SPL ya empiece por comando o tuberia."""
    s = spl.strip()
    if s.startswith("search ") or s.startswith("|") or s.startswith("search\n"):
        return spl
    return f"search {spl}"


def build_telemetry_spl(native: str | None, index: str, host: str, marker: str,
                        event_id: int | None = None, host_ip: str = "") -> str:
    """Construye la SPL de telemetria.

    La consulta nativa del catalogo manda (con placeholders {index} {host}
    {host_ip} {marker}); si no hay, se genera una generica por termino pleno. Si
    la consulta no contiene {marker}, la correlacion es por ventana (eventos sin
    marcador, p. ej. 4769) y, si usa {host_ip}, por la IP del solicitante.
    """
    hc = host_clause(host)
    if native:
        spl = (native.replace("{index}", index)
                     .replace("{host_ip}", host_ip)
                     .replace("{host}", hc)
                     .replace("{marker}", marker))
    else:
        parts = [f"index={index}"]
        if hc:
            parts.append(hc)
        if event_id is not None:
            parts.append(f"EventCode={event_id}")
        parts.append(f'"{marker}"')
        spl = "search " + " ".join(parts)
    return ensure_search_prefix(spl)


class SplunkConnector(SiemConnector):
    name = "splunk"
    capabilities = SiemCapabilities(
        supports_alerts=True, supports_rule_test=True, supports_deploy=True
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

    def _admin_session(self):
        """Sesion con credenciales de ADMIN, solo para desplegar reglas.

        El token normal es de solo lectura a proposito. Desplegar exige escritura,
        asi que se usa ``admin_token`` (Bearer) o ``admin_user``/``admin_password``
        (basic), que el operador provee por entorno. Si no hay ninguno, falla claro.
        """
        import requests  # import perezoso

        if not self.config.can_deploy:
            raise RuntimeError(
                "Splunk sin credenciales de admin: define "
                "AIDVERSARY_SPLUNK_ADMIN_TOKEN o _ADMIN_USER + _ADMIN_PASSWORD. "
                "El token normal es de solo lectura y no puede desplegar reglas."
            )
        s = requests.Session()
        s.verify = self.config.verify
        if self.config.admin_token:
            s.headers.update({"Authorization": f"Bearer {self.config.admin_token}"})
        else:
            s.auth = (self.config.admin_user, self.config.admin_password)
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
                "search": ensure_search_prefix(spl),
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
            # Informa que indices reales se van a usar y si existe ES (notable).
            detail = (f"indices sysmon={self.config.index_sysmon} "
                      f"security={self.config.index_security}; "
                      f"enterprise_security={'si' if self._has_notable_index(s) else 'no'}")
            return HealthStatus(ok=True, version=version, capabilities=self.capabilities,
                               detail=detail)
        except Exception as exc:  # pragma: no cover - requiere lab
            return HealthStatus(ok=False, version="", capabilities=self.capabilities,
                               detail=f"no accesible: {exc}")

    def _has_notable_index(self, session=None) -> bool:  # pragma: no cover - requiere lab
        """True si existe el indice ``notable`` (indicador de Enterprise Security)."""
        s = session or self._session()
        try:
            resp = s.get(f"{self._base}/services/data/indexes/notable",
                         params={"output_mode": "json"}, timeout=self.timeout)
            return resp.status_code == 200
        except Exception:
            return False

    def ingest_lag(self, source: str) -> float:
        """Mide el retraso real de indexacion: mediana de (_indextime - _time).

        ``source`` es el *logsource* del catalogo (p. ej. "sysmon"); se resuelve
        al indice real del despliegue. Antes se usaba el logsource como nombre de
        indice y la consulta no casaba nada (devolvia 0).
        """
        index = self.config.index_for(source) if source else self.config.index_sysmon
        spl = (f"search index={index} | eval lag=_indextime-_time "
               f"| stats median(lag) as lag")
        now = datetime.now(timezone.utc)
        window = TimeWindow(earliest=now.replace(minute=0, second=0, microsecond=0), latest=now)
        try:
            rows = self._export_search(spl, window)
            return float(rows[0].get("lag", 0.0)) if rows and rows[0].get("lag") else 0.0
        except Exception:  # pragma: no cover
            return 0.0

    def search_telemetry(self, expectation: TelemetryExpectation, window: TimeWindow,
                        host: str, marker: str) -> list[TelemetryEvent]:
        index = self.config.index_for(expectation.logsource)
        native = expectation.native_query.get("splunk")
        host_ip = resolve_ip(host) if (native and "{host_ip}" in native) else ""
        spl = build_telemetry_spl(
            native, index, host, marker, expectation.event_id, host_ip=host_ip,
        )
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
        # Alertas en vivo: reglas programadas que escriben al indice resumen, mas
        # notables de ES si las hay. Correlacion por marcador o IP origen. Si un
        # indice no existe, la busqueda lo ignora sin error.
        host_ip = resolve_ip(host)
        spl = build_alerts_spl(self.config.index_alerts, host, host_ip, marker)
        try:
            rows = self._export_search(spl, window)
        except Exception:  # pragma: no cover
            rows = []
        hits = []
        seen: set[tuple[str, str, str]] = set()
        for raw in rows:
            # Dedupe por (regla, marcador, ip): las reglas escriben filas repetidas
            # por el solape de su ventana; basta una por acierto.
            key = (raw.get("rule_name", ""), raw.get("aidv_marker", ""),
                   raw.get("src_ip", ""))
            if key in seen:
                continue
            seen.add(key)
            # event_time = hora del evento original; alert_time = cuando la regla
            # escribio el acierto (_indextime) -> da el tiempo-hasta-deteccion real.
            hits.append(DetectionHit(
                run_id=marker, siem=self.name,
                rule=raw.get("rule_name", raw.get("source", "notable")),
                severity=str(raw.get("severity", "")),
                event_time=_parse_time(raw.get("_time")),
                alert_time=_parse_time(raw.get("alert_epoch")) or _parse_time(raw.get("_time")),
                host=host, user=raw.get("user", ""),
            ))
        return hits

    def _saved_search_spl(self, rule_name: str) -> str | None:  # pragma: no cover - requiere lab
        """SPL de una saved search / correlation search por nombre, o None."""
        if not rule_name:
            return None
        try:
            s = self._session()
            resp = s.get(
                f"{self._base}/services/saved/searches/{quote(rule_name, safe='')}",
                params={"output_mode": "json"}, timeout=self.timeout,
            )
            if resp.status_code != 200:
                return None
            content = resp.json()["entry"][0]["content"]
            spl = content.get("search") or ""
            return spl or None
        except Exception:
            return None

    def test_detection(self, rule_name: str, window: TimeWindow,
                       host: str, marker: str) -> int:
        """¿Coincidiria una regla CONOCIDA con NUESTRA actividad?

        Resuelve la SPL real de la saved search por nombre y la ejecuta sobre la
        ventana, filtrando al final por nuestro marcador. Si la regla no existe o
        su SPL transforma y pierde el marcador, devuelve 0: nunca se fabrica un
        'detectado'. Asi se evita el falso positivo de dar por detectada una
        tecnica cuando solo habia telemetria.
        """
        spl = self._saved_search_spl(rule_name)  # pragma: no cover - requiere lab
        if not spl:
            return 0
        constrained = f"{ensure_search_prefix(spl)} | search \"{marker}\""
        try:
            return len(self._export_search(constrained, window))
        except Exception:
            return 0

    def test_rule(self, query: str, window: TimeWindow) -> int:
        return len(self._export_search(query, window))

    def deploy_rule(self, rule: DetectionRule) -> str:
        """Despliega (o actualiza) una regla como saved search programada.

        Requiere credenciales de admin. ``rule.query`` es la SPL de coincidencia;
        se envuelve con el pipeline estandar (marcador + summary_index) para que
        escriba en ``aidversary_alerts``. Idempotente: si ya existe, la actualiza.
        Solo con aprobacion humana (lo invoca el operador, nunca un agente).
        """
        from ..detections.deploy import build_saved_search
        from urllib.parse import quote

        technique = rule.techniques[0] if rule.techniques else ""
        params = build_saved_search(
            match_spl=rule.query, rule_name=rule.name, technique=technique,
        )
        s = self._admin_session()
        # Crear; si ya existe (409), actualizar la entidad (sin reenviar 'name').
        resp = s.post(f"{self._base}/services/saved/searches",
                      data={**params, "output_mode": "json"}, timeout=self.timeout)
        if resp.status_code == 409:
            update = {k: v for k, v in params.items() if k != "name"}
            resp = s.post(
                f"{self._base}/services/saved/searches/{quote(rule.name, safe='')}",
                data={**update, "output_mode": "json"}, timeout=self.timeout)
        resp.raise_for_status()
        return rule.name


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
