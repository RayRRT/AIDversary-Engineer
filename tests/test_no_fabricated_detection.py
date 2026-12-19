"""El bucle no debe fabricar 'detectado' a partir de la telemetria.

Antes, cuando llegaba telemetria sin alerta y la tecnica tenia detecciones
esperadas, el bucle probaba la PROPIA consulta de telemetria como si fuera la
regla -> contaba los mismos eventos -> 'detectado' falso. Ahora se prueba la
regla REAL por su nombre; si no existe, el resultado honesto es 'registrado'.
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
    siem = SimulatedSiem()  # sin reglas registradas -> test_detection devuelve 0
    # T1059.001 tiene expected_detections; forzamos telemetria SIN alerta.
    outcomes = {"T1059.001": {"telemetry": True, "alert": False, "blocked": False}}
    executor = SimulatedExecutor(siem, outcomes=outcomes)
    loop = EmulationLoop(
        scope=scope, signing_key=KEY, catalog=catalog, executor=executor, siem=siem,
        store=Store(":memory:"), trace=AuditTrace(tmp_path / "a.jsonl"),
        default_host="evildev", default_user="jdoe", wait_min_seconds=0.0,
    )
    result = loop.run()
    by_tech = {r.technique_id: r.result for r in result.reports}
    # Llego telemetria, nadie alerto y no hay regla real -> registrado (no detectado).
    assert by_tech["T1059.001"] == "registrado"
