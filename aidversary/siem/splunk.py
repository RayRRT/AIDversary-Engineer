"""Splunk connector via its REST API (management port 8089).

Details per the proposal (section "Splunk implementation details"):

- The REST API runs on 8089, not the web's 8000.
- Searches via /services/search/jobs/export (streaming) scoped by the run's
  earliest_time/latest_time.
- Alerts: Enterprise Security notables in the ``notable`` index; if ES is not
  installed, the index does not exist and the query returns 0 without error.
- Authentication with a TOKEN from a service account with its own read-only
  role, not with admin.
- Normalization to CIM (dest, user, process, parent_process) before returning
  ``TelemetryEvent``, so the core does not know about Sysmon or 4688 fields.

Query design (to minimize false positives and negatives in any
environment)
------------------------------------------------------------------------------
- **Correlation by marker = full text, not fields.** The marker travels
  literally in the command line (see ``winrm_executor``). It is searched as a
  TERM, not as ``CommandLine=...``, because without the Sysmon TA the XML is
  indexed as raw text and the field extractions (``Image``,
  ``CommandLine``, ``ParentCommandLine``) do not exist. The full term finds the
  marker wherever it is (process CommandLine or ParentCommandLine of its
  children). Since the marker is a unique UUID, there are no false positives.
- **FQDN-tolerant host.** ``host`` may be indexed short (``evildev``) or as an
  FQDN (``evildev.evilcorp.net``); both are accepted so events are not lost.
- **Deployment index, not fixed in the catalog.** The catalog states the
  *logsource*; the deployment maps logsource->index in the config. This way the
  same procedure works in labs with different indexes.
- **Markerless telemetry (e.g. 4769) = correlation by window.** Some events
  (Kerberos Security 4769) do not carry the marker; those queries do not use
  ``{marker}`` and are scoped by a NARROW window + attributes. The loop passes a
  narrow window to telemetry and a wide one to alerts.

``requests`` is imported lazily.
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

# Minimal mapping of Sysmon/4688 fields to the Splunk CIM.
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
# Pure helpers (no network): unit-tested to harden the correlation logic
# against false positives / negatives.
# ---------------------------------------------------------------------------

def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def host_clause(host: str) -> str:
    """SPL clause that matches a host by both short name and FQDN.

    An IP matches exactly. A name ``evildev`` matches ``evildev`` and
    ``evildev.<domain>`` (not ``evildevtest``), to tolerate however the ``host``
    field is indexed without opening the door to other machines.
    """
    if not host:
        return ""
    if _is_ip(host):
        return f'host="{host}"'
    return f'(host="{host}" OR host="{host}.*")'


def build_alerts_spl(alerts_index: str, host: str, host_ip: str, marker: str) -> str:
    """SPL to read live alerts correlated with our run.

    Reads the rules summary index and, if it exists, ``notable`` (Enterprise
    Security). Correlates by marker (process rules, which carry it along) OR by
    source IP (network/Kerberos 4769 rules, which do not carry the marker but do
    carry the requester's IP). The marker is unique; the IP scopes to the run's
    host.
    """
    corr = f'"{marker}"'
    if host_ip:
        corr = f'({corr} OR "{host_ip}")'
    # alert_epoch = _indextime: when the rule WROTE the hit (real detection
    # latency), as opposed to _time which is the original event's time. The
    # deduplication by (rule, marker, ip) is done in Python (fetch_alerts), NOT
    # with `| dedup`: its null handling would drop the process alerts (without
    # src_ip) or the 4769 one (without marker). Duplicates do not affect the
    # scoring (1 alert is enough -> alertado; the TTD uses the minimum).
    return (f"search (index=notable OR index={alerts_index}) {corr} "
            f"| eval alert_epoch=_indextime "
            f"| fields _time alert_epoch rule_name severity host user "
            f"aidv_marker src_ip source")


def resolve_ip(host: str) -> str:
    """Resolves the host to its IPv4 (or returns it if already an IP). '' if it
    does not resolve.

    Used to correlate network/security events that do not carry the marker but do
    carry the requester's IP (e.g. Kerberos 4769 brings IpAddress)."""
    if not host:
        return ""
    if _is_ip(host):
        return host
    try:
        return socket.gethostbyname(host)
    except OSError:
        return ""


def ensure_search_prefix(spl: str) -> str:
    """Prepends ``search`` unless the SPL already starts with a command or pipe."""
    s = spl.strip()
    if s.startswith("search ") or s.startswith("|") or s.startswith("search\n"):
        return spl
    return f"search {spl}"


def build_telemetry_spl(native: str | None, index: str, host: str, marker: str,
                        event_id: int | None = None, host_ip: str = "") -> str:
    """Builds the telemetry SPL.

    The catalog's native query takes precedence (with placeholders {index} {host}
    {host_ip} {marker}); if there is none, a generic full-term one is generated.
    If the query does not contain {marker}, correlation is by window (markerless
    events, e.g. 4769) and, if it uses {host_ip}, by the requester's IP.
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
                "Splunk not configured: set AIDVERSARY_SPLUNK_HOST and _TOKEN in .env"
            )
        self.config = config
        self.timeout = timeout
        self._base = f"https://{config.host}:{config.port}"

    def _session(self):
        import requests  # lazy import

        s = requests.Session()
        s.headers.update({"Authorization": f"Bearer {self.config.token}"})
        s.verify = self.config.verify
        return s

    def _admin_session(self):
        """Session with ADMIN credentials, only for deploying rules.

        The normal token is read-only on purpose. Deploying requires write access,
        so ``admin_token`` (Bearer) or ``admin_user``/``admin_password`` (basic) is
        used, provided by the operator via the environment. If none is present, it
        fails clearly.
        """
        import requests  # lazy import

        if not self.config.can_deploy:
            raise RuntimeError(
                "Splunk without admin credentials: set "
                "AIDVERSARY_SPLUNK_ADMIN_TOKEN or _ADMIN_USER + _ADMIN_PASSWORD. "
                "The normal token is read-only and cannot deploy rules."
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
        # Splunk accepts epoch; we use UTC seconds.
        return str(int(dt.astimezone(timezone.utc).timestamp()))

    def _export_search(self, spl: str, window: TimeWindow) -> list[dict[str, Any]]:
        """Runs a streaming search and returns the raw results."""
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
            # Reports which real indexes will be used and whether ES (notable) exists.
            detail = (f"indices sysmon={self.config.index_sysmon} "
                      f"security={self.config.index_security}; "
                      f"enterprise_security={'yes' if self._has_notable_index(s) else 'no'}")
            return HealthStatus(ok=True, version=version, capabilities=self.capabilities,
                               detail=detail)
        except Exception as exc:  # pragma: no cover - requires lab
            return HealthStatus(ok=False, version="", capabilities=self.capabilities,
                               detail=f"not accessible: {exc}")

    def _has_notable_index(self, session=None) -> bool:  # pragma: no cover - requires lab
        """True if the ``notable`` index exists (indicator of Enterprise Security)."""
        s = session or self._session()
        try:
            resp = s.get(f"{self._base}/services/data/indexes/notable",
                         params={"output_mode": "json"}, timeout=self.timeout)
            return resp.status_code == 200
        except Exception:
            return False

    def ingest_lag(self, source: str) -> float:
        """Measures the real indexing lag: median of (_indextime - _time).

        ``source`` is the catalog *logsource* (e.g. "sysmon"); it is resolved to
        the deployment's real index. Previously the logsource was used as the
        index name and the query matched nothing (returned 0).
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
        # Live alerts: scheduled rules that write to the summary index, plus ES
        # notables if any. Correlation by marker or source IP. If an index does
        # not exist, the search ignores it without error.
        host_ip = resolve_ip(host)
        spl = build_alerts_spl(self.config.index_alerts, host, host_ip, marker)
        try:
            rows = self._export_search(spl, window)
        except Exception:  # pragma: no cover
            rows = []
        hits = []
        seen: set[tuple[str, str, str]] = set()
        for raw in rows:
            # Dedupe by (rule, marker, ip): rules write repeated rows due to the
            # overlap of their window; one per hit is enough.
            key = (raw.get("rule_name", ""), raw.get("aidv_marker", ""),
                   raw.get("src_ip", ""))
            if key in seen:
                continue
            seen.add(key)
            # event_time = original event time; alert_time = when the rule wrote
            # the hit (_indextime) -> gives the real time-to-detection.
            hits.append(DetectionHit(
                run_id=marker, siem=self.name,
                rule=raw.get("rule_name", raw.get("source", "notable")),
                severity=str(raw.get("severity", "")),
                event_time=_parse_time(raw.get("_time")),
                alert_time=_parse_time(raw.get("alert_epoch")) or _parse_time(raw.get("_time")),
                host=host, user=raw.get("user", ""),
            ))
        return hits

    def _saved_search_spl(self, rule_name: str) -> str | None:  # pragma: no cover - requires lab
        """SPL of a saved search / correlation search by name, or None."""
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
        """Would a KNOWN rule match OUR activity?

        Resolves the real SPL of the saved search by name and runs it over the
        window, filtering at the end by our marker. If the rule does not exist or
        its SPL transforms and loses the marker, it returns 0: a 'detectado' is
        never fabricated. This avoids the false positive of considering a
        technique detected when there was only telemetry.
        """
        spl = self._saved_search_spl(rule_name)  # pragma: no cover - requires lab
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
        """Deploys (or updates) a rule as a scheduled saved search.

        Requires admin credentials. ``rule.query`` is the matching SPL; it is
        wrapped with the standard pipeline (marker + summary_index) so it writes
        to ``aidversary_alerts``. Idempotent: if it already exists, it updates it.
        Only with human approval (invoked by the operator, never by an agent).
        """
        from ..detections.deploy import build_saved_search
        from urllib.parse import quote

        technique = rule.techniques[0] if rule.techniques else ""
        params = build_saved_search(
            match_spl=rule.query, rule_name=rule.name, technique=technique,
        )
        s = self._admin_session()
        # Create; if it already exists (409), update the entity (without resending 'name').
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
