"""Phase 5: execution relay, Elastic connector and multi-tenant."""
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

from aidversary.executors.relay import (
    RelayExecutor,
    SubprocessRelayTransport,
    decode_response,
    encode_request,
)
from aidversary.models import Procedure, RiskLevel, TelemetryExpectation
from aidversary.siem.base import TimeWindow
from aidversary.siem.elastic import ElasticConnector, build_telemetry_query

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)


def _proc(cmd='Write-Output "aidversary-run:{marker}"', cleanup=""):
    return Procedure(
        id="p", version="1.0.0", technique_id="T1059.001", tactics=("execution",),
        name="p", description="", platform="windows", executor="powershell",
        command=cmd, cleanup=cleanup, risk=RiskLevel.R1)


# ---- relay: protocol ------------------------------------------------------

def test_encode_request_renders_marker():
    from aidversary.executors.base import render_command
    proc = _proc()
    cmd = render_command(proc, "MK123")
    req = encode_request("run", proc, "evildev", "MK123", "jdoe", cmd)
    assert req["op"] == "run" and req["marker"] == "MK123"
    assert "MK123" in req["command"] and "{marker}" not in req["command"]


def test_decode_response_hashes_stdout():
    resp = {"exit_code": 0, "stdout": "aidversary-run:MK\n",
            "started_at": T0.isoformat(), "ended_at": T0.isoformat()}
    er = decode_response(resp, run_id="MK", command="c", user="u")
    assert er.exit_code == 0 and not er.failed
    assert er.stdout_hash and len(er.stdout_hash) == 64


def test_relay_executor_with_fake_transport():
    seen = {}
    def transport(req):
        seen.update(req)
        return {"exit_code": 0, "stdout": "ok " + req["marker"],
                "started_at": T0.isoformat(), "ended_at": T0.isoformat()}
    ex = RelayExecutor(transport=transport)
    er = ex.run(_proc(), "evildev", "MK999", "jdoe")
    assert er.exit_code == 0
    assert seen["command"].count("MK999") >= 1     # marker rendered
    assert "ok MK999" in er.stdout


def test_relay_executor_handles_transport_failure():
    def boom(req):
        raise RuntimeError("relay down")
    er = RelayExecutor(transport=boom).run(_proc(), "h", "MK", "u")
    assert er.failed and "relay" in er.error


def test_relay_end_to_end_via_python_reference():
    # Real integration: launches the reference relay as a subprocess and runs a
    # BENIGN command (echo of the marker). Exercises the full subprocess path.
    transport = SubprocessRelayTransport(
        command=[sys.executable, "-m", "aidversary.executors.relay_reference"])
    proc = _proc(cmd='echo aidversary-run:{marker}')
    ex = RelayExecutor(transport=transport)
    er = ex.run(proc, "localhost", "MKE2E", "me")
    assert er.exit_code == 0
    assert "MKE2E" in er.stdout


def _rust_relay_binary() -> Path | None:
    root = Path(__file__).resolve().parents[1] / "rust" / "aidv-relay" / "target" / "release"
    for name in ("aidv-relay.exe", "aidv-relay"):
        cand = root / name
        if cand.exists():
            return cand
    return None


@pytest.mark.skipif(_rust_relay_binary() is None,
                    reason="Rust relay not compiled (cargo build --release in rust/aidv-relay)")
def test_relay_cross_language_with_rust_binary():
    # The SAME Python RelayExecutor drives the relay compiled in Rust: it proves
    # that both speak the same protocol (benign: echo of the marker).
    transport = SubprocessRelayTransport(command=[str(_rust_relay_binary())])
    er = RelayExecutor(transport=transport).run(
        _proc(cmd="echo aidversary-run:{marker}"), "localhost", "MKRUST", "me")
    assert er.exit_code == 0
    assert "MKRUST" in er.stdout


# ---- Elastic --------------------------------------------------------------

def test_elastic_telemetry_query_has_marker_host_window():
    exp = TelemetryExpectation(description="d", logsource="sysmon", event_id=1)
    body = build_telemetry_query(exp, TimeWindow(T0, T0), "evildev", "MK")
    must = body["query"]["bool"]["must"]
    dumped = str(must)
    assert '"MK"' in dumped and "evildev" in dumped and "@timestamp" in dumped


def test_elastic_search_telemetry_parses_hits():
    def transport(method, path, body):
        assert method == "POST" and "_search" in path
        return {"hits": {"hits": [
            {"_id": "e1", "_source": {"@timestamp": "2026-01-01T00:00:00Z",
                                      "host": {"name": "evildev"}}}]}}
    conn = ElasticConnector(transport=transport)
    exp = TelemetryExpectation(description="d", logsource="sysmon", event_id=1)
    evs = conn.search_telemetry(exp, TimeWindow(T0, T0), "evildev", "MK")
    assert len(evs) == 1 and evs[0].host == "evildev" and evs[0].marker == "MK"


def test_elastic_fetch_alerts_dedupes():
    def transport(method, path, body):
        src = {"@timestamp": "2026-01-01T00:00:00Z", "host": {"name": "evildev"},
               "kibana": {"alert": {"rule": {"name": "Kerberoast"}, "severity": "high"}}}
        return {"hits": {"hits": [{"_id": "a1", "_source": src},
                                  {"_id": "a2", "_source": src}]}}
    conn = ElasticConnector(transport=transport)
    hits = conn.fetch_alerts(TimeWindow(T0, T0), "evildev", "MK")
    assert len(hits) == 1                      # deduplicated by (rule, host)
    assert hits[0].rule == "Kerberoast" and hits[0].severity == "high"


def test_elastic_health_ok():
    conn = ElasticConnector(transport=lambda m, p, b: {"version": {"number": "8.13.0"}})
    h = conn.health()
    assert h.ok and "8.13" in h.version


# ---- multi-tenant ---------------------------------------------------------

def test_store_namespaces_by_tenant(tmp_path):
    from aidversary.store import Store
    from aidversary.models import Run
    st = Store(tmp_path / "t.sqlite")
    def mkrun(rid, tenant, exercise):
        return Run(run_id=rid, procedure_id="p", procedure_version="1",
                   procedure_hash="h", technique_id="T", host="h", user="u",
                   marker=rid, command="c", exercise=exercise, scope_hash="s",
                   tenant=tenant)
    st.save_run(mkrun("r1", "evilcorp", "ex-a"))
    st.save_run(mkrun("r2", "acme", "ex-b"))
    assert set(st.tenants()) == {"evilcorp", "acme"}
    assert st.exercises_for_tenant("evilcorp") == ["ex-a"]
    assert st.exercises_for_tenant("acme") == ["ex-b"]


def test_store_migration_adds_tenant_column(tmp_path):
    # Simulates an old DB without the 'tenant' column and checks that it migrates.
    import sqlite3
    p = tmp_path / "old.sqlite"
    c = sqlite3.connect(p)
    c.executescript(
        "CREATE TABLE runs (run_id TEXT PRIMARY KEY, procedure_id TEXT, "
        "procedure_version TEXT, procedure_hash TEXT, technique_id TEXT, host TEXT, "
        "user TEXT, marker TEXT, command TEXT, exercise TEXT, scope_hash TEXT, "
        "campaign TEXT, started_at TEXT, ended_at TEXT, clock_offset_seconds REAL, "
        "exit_code INTEGER, stdout_hash TEXT, pid INTEGER, status TEXT NOT NULL);")
    c.commit(); c.close()
    from aidversary.store import Store
    st = Store(p)   # must migrate without error
    cols = {r["name"] for r in st._conn.execute("PRAGMA table_info(runs)")}
    assert "tenant" in cols
