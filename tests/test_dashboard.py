"""Dashboard v1: self-contained HTML derived from the store."""
from datetime import datetime, timedelta, timezone

from aidversary.coverage import build_report
from aidversary.dashboard import render_dashboard


def _report():
    now = datetime.now(timezone.utc)
    rows = [
        {"technique_id": "T1059.001", "host": "evildev", "siem": "splunk",
         "result": "alertado", "last_tested": now.isoformat(),
         "time_to_detection_seconds": 104},
        {"technique_id": "T1087.002", "host": "evildev", "siem": "splunk",
         "result": "registrado", "last_tested": (now - timedelta(days=40)).isoformat(),
         "time_to_detection_seconds": None},
    ]
    return build_report(rows, exercise="validacion", ttl_days=14, now=now)


def test_dashboard_is_self_contained_html():
    html = render_dashboard(
        report=_report(),
        runs=[{"technique_id": "T1059.001", "host": "evildev",
               "result": "alertado", "ttd": 104, "last_tested": "2026-01-01"}],
        trace_ok=True, trace_detail="12 entries, chain intact",
    )
    assert html.startswith("<!DOCTYPE html>")
    assert "validacion" in html
    assert "T1059.001" in html
    # No external resources (auditable, offline).
    assert "http://" not in html and "https://" not in html
    assert "chain intact" in html


def test_dashboard_marks_broken_trace():
    html = render_dashboard(
        report=_report(), runs=[], trace_ok=False, trace_detail="broken at seq 3",
    )
    assert "CHAIN BROKEN" in html


def test_dashboard_escapes_content():
    rep = _report()
    html = render_dashboard(
        report=rep,
        runs=[{"technique_id": "<script>", "host": "h", "result": "alertado",
               "ttd": None, "last_tested": "x"}],
        trace_ok=True, trace_detail="ok",
    )
    assert "<script>" not in html.replace("&lt;script&gt;", "")
