"""The loop must not fabricate 'detectado' out of the telemetry.

Before, when telemetry arrived with no alert and the technique had expected
detections, the loop tested the telemetry query ITSELF as if it were the rule
-> it counted the same events -> a false 'detectado'. Now the REAL rule is
tested by its name; if it does not exist, the honest result is 'registrado'.
"""
from aidversary.catalog import load_catalog
from aidversary.executors.simulated import SimulatedExecutor
from aidversary.loop import EmulationLoop
from aidversary.siem.simulated import SimulatedSiem
from aidversary.store import Store
from aidversary.trace import AuditTrace

KEY = "clave-de-prueba-solo-para-tests"


def test_telemetry_without_known_rule_is_registrado_not_detectado(scope, tmp_path):
    catalog = load_catalog("catalog/procedures")
    siem = SimulatedSiem()  # no registered rules -> test_detection returns 0
    # T1059.001 has expected_detections; we force telemetry WITHOUT an alert.
    outcomes = {"T1059.001": {"telemetry": True, "alert": False, "blocked": False}}
    executor = SimulatedExecutor(siem, outcomes=outcomes)
    loop = EmulationLoop(
        scope=scope, signing_key=KEY, catalog=catalog, executor=executor, siem=siem,
        store=Store(":memory:"), trace=AuditTrace(tmp_path / "a.jsonl"),
        default_host="evildev", default_user="jdoe", wait_min_seconds=0.0,
    )
    result = loop.run()
    by_tech = {r.technique_id: r.result for r in result.reports}
    # Telemetry arrived, nobody alerted and there is no real rule -> registrado (not detectado).
    assert by_tech["T1059.001"] == "registrado"
