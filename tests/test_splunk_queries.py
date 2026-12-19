"""Pruebas de la logica de consultas de Splunk (sin red).

Blindan la correlacion contra falsos positivos / negativos: termino pleno del
marcador, host tolerante a FQDN, indice del despliegue y modo ventana cuando el
evento no lleva marcador.
"""
from datetime import datetime, timezone

from aidversary.config import SplunkConfig
from aidversary.siem.splunk import (
    build_alerts_spl,
    build_telemetry_spl,
    ensure_search_prefix,
    host_clause,
    resolve_ip,
)


def _cfg(**kw):
    base = dict(host="dc", port=8089, token="t", verify=False,
                hec_url="", hec_token="", hec_index="a")
    base.update(kw)
    return SplunkConfig(**base)


def test_host_clause_ip_exact():
    assert host_clause("192.168.1.168") == 'host="192.168.1.168"'


def test_host_clause_name_tolerates_fqdn():
    # Nombre corto casa exacto y como FQDN (dominio detras), no prefijos sueltos.
    c = host_clause("evildev")
    assert 'host="evildev"' in c and 'host="evildev.*"' in c
    assert c.startswith("(") and " OR " in c


def test_host_clause_empty():
    assert host_clause("") == ""


def test_ensure_search_prefix():
    assert ensure_search_prefix('index=x "m"').startswith("search ")
    assert ensure_search_prefix('search index=x').startswith("search ")
    assert ensure_search_prefix('| tstats count').startswith("|")


def test_build_telemetry_substitutes_index_host_marker():
    spl = build_telemetry_spl(
        'search index={index} {host} EventCode=1 "{marker}" powershell',
        index="wineventlog", host="evildev", marker="ABC", event_id=1)
    assert "index=wineventlog" in spl
    assert '"ABC"' in spl
    assert 'host="evildev"' in spl
    assert "{index}" not in spl and "{host}" not in spl and "{marker}" not in spl


def test_build_telemetry_generic_fallback_has_all_bounds():
    # Sin consulta nativa: genera una generica acotada por indice, host, EID y marcador.
    spl = build_telemetry_spl(None, index="win", host="h", marker="M", event_id=1)
    assert "index=win" in spl and "EventCode=1" in spl
    assert '"M"' in spl and 'host="h"' in spl


def test_window_correlated_query_keeps_no_marker():
    # Si la consulta nativa no tiene {marker} (p. ej. 4769), no se inyecta marcador:
    # la correlacion es por ventana + atributo, no por marcador imposible.
    spl = build_telemetry_spl(
        'search index={index} EventCode=4769 Ticket_Encryption_Type=0x17',
        index="win", host="evildc1", marker="M", event_id=4769)
    assert "M" not in spl.replace("EventCode", "")  # el marcador no aparece
    assert "EventCode=4769" in spl and "0x17" in spl


def test_host_ip_substitution_for_markerless_query():
    # Un 4769 (sin marcador) se correlaciona por IP del solicitante via {host_ip}.
    spl = build_telemetry_spl(
        'search index={index} EventCode=4769 "{host_ip}"',
        index="win", host="evildev", marker="M", event_id=4769,
        host_ip="192.168.1.168")
    assert '"192.168.1.168"' in spl
    assert "{host_ip}" not in spl and "M" not in spl.replace("EventCode", "")


def test_resolve_ip_passthrough_for_ip_and_empty():
    assert resolve_ip("10.0.0.5") == "10.0.0.5"
    assert resolve_ip("") == ""


def test_build_alerts_spl_correlates_by_marker_or_ip():
    spl = build_alerts_spl("aidversary_alerts", host="evildev",
                           host_ip="192.168.1.168", marker="MARK")
    assert "index=aidversary_alerts" in spl and "index=notable" in spl
    # Correlacion por marcador (proceso) O por IP origen (4769 sin marcador).
    assert '"MARK"' in spl and '"192.168.1.168"' in spl and " OR " in spl
    # TTD real (indextime). El dedupe se hace en Python (no en la SPL) para no
    # depender del tratamiento de nulos de `| dedup`.
    assert "alert_epoch=_indextime" in spl
    assert "| dedup" not in spl


def test_build_alerts_spl_marker_only_when_no_ip():
    spl = build_alerts_spl("ix", host="h", host_ip="", marker="MARK")
    assert '"MARK"' in spl
    # Sin IP resuelta, solo correlaciona por marcador (no abre por IP vacia).
    assert '""' not in spl


def test_fetch_alerts_dedupes_and_uses_indextime_for_ttd():
    from aidversary.siem.base import TimeWindow
    from aidversary.siem.splunk import SplunkConnector

    cfg = _cfg(host="dc", token="t")
    conn = SplunkConnector(cfg)
    # Filas simuladas: 3 del mismo acierto de proceso (regla+marcador, sin ip) y
    # 1 de Kerberoasting (sin marcador, con ip). alert_epoch = indextime (mas
    # tarde que _time) -> el TTD debe salir del indextime, no del _time.
    conn._export_search = lambda spl, window: [
        {"_time": "1000", "alert_epoch": "1090", "rule_name": "R proceso",
         "aidv_marker": "MARK", "src_ip": ""},
        {"_time": "1000", "alert_epoch": "1120", "rule_name": "R proceso",
         "aidv_marker": "MARK", "src_ip": ""},
        {"_time": "1005", "alert_epoch": "1100", "rule_name": "R 4769",
         "aidv_marker": "", "src_ip": "192.168.1.168"},
    ]
    now = datetime.now(timezone.utc)
    hits = conn.fetch_alerts(TimeWindow(now, now), "evildev", "MARK")
    # Dedupe: 2 aciertos distintos (no 3).
    assert len(hits) == 2
    rules = {h.rule for h in hits}
    assert rules == {"R proceso", "R 4769"}
    # alert_time viene del indextime (epoch 1090/1100), no del _time (1000).
    proc = next(h for h in hits if h.rule == "R proceso")
    assert int(proc.alert_time.timestamp()) == 1090


def test_index_for_maps_logsource():
    cfg = _cfg(index_sysmon="win_sys", index_security="win_sec")
    assert cfg.index_for("sysmon") == "win_sys"
    assert cfg.index_for("security") == "win_sec"
    # Desconocido -> indice de Windows por defecto (no vacio, no revienta).
    assert cfg.index_for("loquesea") == "win_sys"
    assert cfg.index_for("") == "win_sys"
