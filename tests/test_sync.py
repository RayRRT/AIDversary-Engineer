"""Tests for the runner<->cloud result sync seam (aidversary/sync.py).

Offline loopback: seed a "runner" store, export a signed bundle, import it into a
fresh "cloud" store, and assert integrity, idempotency and tamper-rejection. No
network; nothing touches the emulation core.
"""
from __future__ import annotations

import sqlite3

import pytest

from aidversary import sync
from aidversary.store import Store


def _seed(db: str, exercise: str = "e1") -> None:
    Store(db).close()  # create schema + migrations
    c = sqlite3.connect(db)
    with c:
        c.execute(
            "INSERT INTO runs (run_id,procedure_id,procedure_version,procedure_hash,"
            "technique_id,host,user,marker,command,exercise,scope_hash,status) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            ("r1", "p1", "1.0", "ph", "T1059.001", "evildev", "jdoe", "m1",
             "whoami", exercise, "sh", "completed"),
        )
        c.execute(
            "INSERT INTO observations (run_id,siem,question,query,event_count,"
            "evidence_ids,ingest_lag_seconds) VALUES (?,?,?,?,?,?,?)",
            ("r1", "splunk", "telemetry", "search ...", 3, "a,b", 1.5),
        )
        c.execute(
            "INSERT INTO detection_hits (run_id,siem,rule,severity,event_time,"
            "alert_time,host,user) VALUES (?,?,?,?,?,?,?,?)",
            ("r1", "splunk", "Rule X", "high", None, None, "evildev", "jdoe"),
        )
        c.execute(
            "INSERT INTO scores (run_id,siem,result,time_to_detection_seconds,"
            "rubric_version,explanation) VALUES (?,?,?,?,?,?)",
            ("r1", "splunk", "alerted", 45.0, "v1", "ok"),
        )
    c.close()


def _hit_count(db: str) -> int:
    c = sqlite3.connect(db)
    try:
        return c.execute("SELECT COUNT(*) FROM detection_hits").fetchone()[0]
    finally:
        c.close()


def test_export_counts_and_signature(tmp_path):
    src = str(tmp_path / "runner.sqlite")
    _seed(src)
    b = sync.export_bundle(src, "e1", runner_id="client-A", key="k")
    assert b["bundle_version"] == sync.BUNDLE_VERSION
    assert b["runner_id"] == "client-A"
    assert b["counts"] == {"runs": 1, "observations": 1, "detection_hits": 1, "scores": 1}
    assert sync.verify_bundle(b, "k") is True
    assert sync.verify_bundle(b, "wrong") is False


def test_roundtrip_into_cloud_store(tmp_path):
    src = str(tmp_path / "runner.sqlite")
    dst = str(tmp_path / "cloud.sqlite")
    _seed(src)
    bundle = sync.export_bundle(src, "e1", key="k")
    res = sync.import_bundle(dst, bundle, key="k")
    assert res["imported"] == {"runs": 1, "observations": 1, "detection_hits": 1, "scores": 1}
    st = Store(dst)
    try:
        assert "e1" in st.exercises()
        assert len(st.runs_for_exercise("e1")) == 1
        assert len(st.scores_for_exercise("e1")) == 1
    finally:
        st.close()


def test_import_is_idempotent(tmp_path):
    src = str(tmp_path / "runner.sqlite")
    dst = str(tmp_path / "cloud.sqlite")
    _seed(src)
    bundle = sync.export_bundle(src, "e1", key="k")
    sync.import_bundle(dst, bundle, key="k")
    sync.import_bundle(dst, bundle, key="k")   # re-import must not duplicate
    st = Store(dst)
    try:
        assert len(st.runs_for_exercise("e1")) == 1
    finally:
        st.close()
    assert _hit_count(dst) == 1   # detection_hits (no PK) not duplicated


def test_tampered_bundle_fails(tmp_path):
    src = str(tmp_path / "runner.sqlite")
    dst = str(tmp_path / "cloud.sqlite")
    _seed(src)
    bundle = sync.export_bundle(src, "e1", key="k")
    bundle["rows"]["scores"][0]["result"] = "not_logged"   # flip a verdict
    assert sync.verify_bundle(bundle, "k") is False
    with pytest.raises(sync.SyncSignatureError):
        sync.import_bundle(dst, bundle, key="k")


def test_unsigned_rejected_when_key_required(tmp_path):
    src = str(tmp_path / "runner.sqlite")
    dst = str(tmp_path / "cloud.sqlite")
    _seed(src)
    bundle = sync.export_bundle(src, "e1")   # no key -> no signature
    assert "signature" not in bundle
    with pytest.raises(sync.SyncSignatureError):
        sync.import_bundle(dst, bundle, key="k")


def test_import_stamps_tenant(tmp_path):
    src = str(tmp_path / "runner.sqlite")
    dst = str(tmp_path / "cloud.sqlite")
    _seed(src)
    bundle = sync.export_bundle(src, "e1", key="k")
    sync.import_bundle(dst, bundle, key="k", tenant="client-A")
    c = sqlite3.connect(dst)
    try:
        rows = c.execute("SELECT tenant FROM runs WHERE run_id='r1'").fetchall()
        assert rows and rows[0][0] == "client-A"
    finally:
        c.close()


def test_unsupported_version(tmp_path):
    src = str(tmp_path / "runner.sqlite")
    dst = str(tmp_path / "cloud.sqlite")
    _seed(src)
    bundle = sync.export_bundle(src, "e1")
    bundle["bundle_version"] = 999
    with pytest.raises(sync.SyncError):
        sync.import_bundle(dst, bundle)
