from aidversary.guardrail import Action, Verdict, evaluate
from aidversary.killswitch import KillSwitch
from aidversary.models import Fact, Procedure, RiskLevel


def _proc(**kw):
    base = dict(
        id="p", version="1.0.0", technique_id="T1087.002", tactics=("discovery",),
        name="n", description="", platform="windows", executor="powershell",
        command="x", risk=RiskLevel.R1, port=389,
    )
    base.update(kw)
    return Procedure(**base)


def test_allows_in_scope(scope, signing_key):
    action = Action(technique_id="T1087.002", risk=RiskLevel.R1, host="evildev", port=389)
    d = evaluate(action, scope, signing_key=signing_key)
    assert d.allowed, d.reason


def test_denies_host_out_of_scope(scope, signing_key):
    action = Action(technique_id="T1087.002", risk=RiskLevel.R1, host="otro", port=389)
    d = evaluate(action, scope, signing_key=signing_key)
    assert d.denied and "fuera del alcance" in d.reason


def test_denies_technique_not_allowed(scope, signing_key):
    action = Action(technique_id="T1486", risk=RiskLevel.R1, host="evildev")
    d = evaluate(action, scope, signing_key=signing_key)
    assert d.denied and "no autorizada" in d.reason


def test_denies_risk_over_max(scope, signing_key):
    action = Action(technique_id="T1558.003", risk=RiskLevel.R4, host="evildev", port=88)
    d = evaluate(action, scope, signing_key=signing_key)
    assert d.denied and "supera el maximo" in d.reason


def test_denies_port_not_allowed(scope, signing_key):
    action = Action(technique_id="T1087.002", risk=RiskLevel.R1, host="evildev", port=4444)
    d = evaluate(action, scope, signing_key=signing_key)
    assert d.denied and "puerto" in d.reason


def test_denies_when_preconditions_missing(scope, signing_key):
    proc = _proc(requires=(Fact.parse("privilegio(evildev, admin_local)"),))
    action = Action.from_procedure(proc, "evildev")
    d = evaluate(action, scope, signing_key=signing_key, state=frozenset(), procedure=proc)
    assert d.denied and "precondiciones" in d.reason


def test_denies_when_kill_switch_engaged(scope, signing_key):
    ks = KillSwitch()
    ks.engage("parada", "ray")
    action = Action(technique_id="T1087.002", risk=RiskLevel.R1, host="evildev", port=389)
    d = evaluate(action, scope, signing_key=signing_key, kill_switch=ks)
    assert d.denied and "kill switch" in d.reason


def test_denies_with_bad_signature(scope):
    action = Action(technique_id="T1087.002", risk=RiskLevel.R1, host="evildev", port=389)
    d = evaluate(action, scope, signing_key="clave-incorrecta")
    assert d.denied and "alcance invalido" in d.reason
