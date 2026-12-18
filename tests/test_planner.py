from aidversary.catalog import load_catalog
from aidversary.planner import Planner, PlannerState


def _catalog():
    return [p for (p, _h) in load_catalog("catalog/procedures").values()]


def test_kerberoasting_not_available_without_discovery(scope):
    planner = Planner(_catalog(), scope)
    # Estado inicial: solo los hechos sembrados (acceso + credencial).
    state = PlannerState.from_scope(scope)
    available_ids = {p.technique_id for p in planner.available(state)}
    # Kerberoasting requiere descubrimiento_cuentas, que aun no existe.
    assert "T1558.003" not in available_ids
    # Las de ejecucion/descubrimiento base si estan disponibles.
    assert "T1059.001" in available_ids


def test_chain_unlocks_kerberoasting(scope):
    planner = Planner(_catalog(), scope)
    state = PlannerState.from_scope(scope)
    # Ejecutar en orden hasta que kerberoasting aparezca.
    seen = []
    for _ in range(10):
        proc = planner.select_next(state)
        if proc is None:
            break
        seen.append(proc.technique_id)
        state.record_success(proc)
    assert "T1558.003" in seen
    # La ejecucion (execution) precede al descubrimiento y este a credential-access.
    assert seen.index("T1059.001") < seen.index("T1087.002")
    assert seen.index("T1087.002") < seen.index("T1558.003")


def test_all_five_techniques_run(scope):
    planner = Planner(_catalog(), scope)
    state = PlannerState.from_scope(scope)
    seen = set()
    for _ in range(10):
        proc = planner.select_next(state)
        if proc is None:
            break
        seen.add(proc.technique_id)
        state.record_success(proc)
    assert seen == {"T1059.001", "T1087.002", "T1069.002", "T1018", "T1558.003"}


def test_deterministic_order(scope):
    def sequence():
        planner = Planner(_catalog(), scope)
        state = PlannerState.from_scope(scope)
        out = []
        for _ in range(10):
            proc = planner.select_next(state)
            if proc is None:
                break
            out.append(proc.ref)
            state.record_success(proc)
        return out

    assert sequence() == sequence()
