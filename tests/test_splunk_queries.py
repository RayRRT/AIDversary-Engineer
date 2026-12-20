"""Tests of the Splunk query logic (offline).

They harden correlation against false positives / negatives: full-text marker
term, FQDN-tolerant host, the deployment index and window mode when the event
carries no marker.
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
    # Short name matches exactly and as an FQDN (domain after it), not loose prefixes.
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
    # Without a native query: generates a generic one bounded by index, host, EID and marker.
    spl = build_telemetry_spl(None, index="win", host="h", marker="M", event_id=1)
    assert "index=win" in spl and "EventCode=1" in spl
    assert '"M"' in spl and 'host="h"' in spl


def test_window_correlated_query_keeps_no_marker():
    # If the native query has no {marker} (e.g. 4769), no marker is injected:
    # correlation is by window + attribute, not by an impossible marker.
    spl = build_telemetry_spl(
        'search index={index} EventCode=4769 Ticket_Encryption_Type=0x17',
        index="win", host="evildc1", marker="M", event_id=4769)
    assert "M" not in spl.replace("EventCode", "")  # the marker does not appear
    assert "EventCode=4769" in spl and "0x17" in spl


def test_host_ip_substitution_for_markerless_query():
    # A 4769 (no marker) is correlated by the requester IP via {host_ip}.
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
    # Correlation by marker (process) OR by source IP (4769 with no marker).
    assert '"MARK"' in spl and '"192.168.1.168"' in spl and " OR " in spl
    # Real TTD (indextime). The dedupe happens in Python (not in the SPL) so as
    # not to depend on how `| dedup` handles nulls.
    assert "alert_epoch=_indextime" in spl
    assert "| dedup" not in spl


def test_build_alerts_spl_marker_only_when_no_ip():
    spl = build_alerts_spl("ix", host="h", host_ip="", marker="MARK")
    assert '"MARK"' in spl
    # With no resolved IP, it correlates only by marker (it does not open on an empty IP).
    assert '""' not in spl


def test_fetch_alerts_dedupes_and_uses_indextime_for_ttd():
    from aidversary.siem.base import TimeWindow
    from aidversary.siem.splunk import SplunkConnector

    cfg = _cfg(host="dc", token="t")
    conn = SplunkConnector(cfg)
    # Simulated rows: 3 from the same process hit (rule+marker, no ip) and
    # 1 from Kerberoasting (no marker, with ip). alert_epoch = indextime (later
    # than _time) -> the TTD must come from the indextime, not the _time.
    conn._export_search = lambda spl, window: [
        {"_time": "1000", "alert_epoch": "1090", "rule_name": "R process",
         "aidv_marker": "MARK", "src_ip": ""},
        {"_time": "1000", "alert_epoch": "1120", "rule_name": "R process",
         "aidv_marker": "MARK", "src_ip": ""},
        {"_time": "1005", "alert_epoch": "1100", "rule_name": "R 4769",
         "aidv_marker": "", "src_ip": "192.168.1.168"},
    ]
    now = datetime.now(timezone.utc)
    hits = conn.fetch_alerts(TimeWindow(now, now), "evildev", "MARK")
    # Dedupe: 2 distinct hits (not 3).
    assert len(hits) == 2
    rules = {h.rule for h in hits}
    assert rules == {"R process", "R 4769"}
    # alert_time comes from the indextime (epoch 1090/1100), not the _time (1000).
    proc = next(h for h in hits if h.rule == "R process")
    assert int(proc.alert_time.timestamp()) == 1090


def test_index_for_maps_logsource():
    cfg = _cfg(index_sysmon="win_sys", index_security="win_sec")
    assert cfg.index_for("sysmon") == "win_sys"
    assert cfg.index_for("security") == "win_sec"
    # Unknown -> default Windows index (not empty, does not blow up).
    assert cfg.index_for("whatever") == "win_sys"
    assert cfg.index_for("") == "win_sys"
