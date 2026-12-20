"""Phase 3: fine-grained kill switch, ephemeral secrets, supervisor and agents."""
from datetime import datetime, timedelta, timezone

import pytest

from aidversary.agents import (
    DeterministicAnalystAgent,
    DeterministicDetectionAgent,
    LLMAgent,
)
from aidversary.coverage import build_report
from aidversary.killswitch import KillSwitch
from aidversary.secrets import EphemeralSecretsProvider, OpenBaoProvider
from aidversary.supervisor import Supervisor

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)


# ---- fine-grained kill switch ---------------------------------------------

def test_scope_kill_does_not_stop_others():
    ks = KillSwitch()
    ks.engage_scope("runner-a", reason="colgado", who="supervisor")
    assert ks.is_engaged_for("runner-a")
    assert not ks.is_engaged_for("runner-b")
    assert not ks.is_engaged           # the global one stays free


def test_global_kill_beats_scope():
    ks = KillSwitch()
    ks.engage(reason="full stop", who="ray")
    assert ks.is_engaged_for("anyone")


def test_listener_notified_on_engage():
    ks = KillSwitch()
    seen = []
    ks.add_listener(lambda scope, status: seen.append(scope))
    ks.engage_scope("r1", "x", "y")
    ks.engage("global", "ray")
    assert seen == ["r1", None]


# ---- ephemeral secrets ----------------------------------------------------

def test_lease_expires_with_ttl():
    clock = {"t": T0}
    prov = EphemeralSecretsProvider(clock=lambda: clock["t"])
    lease = prov.issue("runner-a", role="ad-reader", ttl_seconds=60)
    assert prov.valid(lease.lease_id)
    clock["t"] = T0 + timedelta(seconds=61)
    assert not prov.valid(lease.lease_id)


def test_revoke_scope():
    prov = EphemeralSecretsProvider(clock=lambda: T0)
    prov.issue("a", "r", 999)
    prov.issue("a", "r", 999)
    prov.issue("b", "r", 999)
    assert prov.revoke_scope("a") == 2
    assert len(prov.active_leases()) == 1


def test_secrets_revoked_on_kill_switch():
    prov = EphemeralSecretsProvider(clock=lambda: T0)
    ks = KillSwitch()
    prov.bind_kill_switch(ks)
    prov.issue("runner-a", "r", 999)
    prov.issue("runner-b", "r", 999)
    ks.engage_scope("runner-a", "x", "y")
    assert len(prov.active_leases()) == 1        # only runner-a's lease drops
    ks.engage("full stop", "ray")
    assert prov.active_leases() == []            # global revokes everything


def test_secret_value_never_in_clear():
    prov = EphemeralSecretsProvider(clock=lambda: T0)
    lease = prov.issue("a", "ad-reader", 60)
    assert lease.secret_ref.startswith("ephemeral:")
    assert "password" not in lease.secret_ref.lower()


def test_openbao_is_a_seam():
    prov = OpenBaoProvider(address="https://bao.local", token="t")
    with pytest.raises(NotImplementedError):
        prov.issue("a", "r", 60)


# ---- supervisor -----------------------------------------------------------

def test_supervisor_kills_over_age_runner():
    ks = KillSwitch()
    sup = Supervisor(kill_switch=ks)
    sup.register(runner_id="r1", scope_id="s1", now=T0,
                 max_lifetime_seconds=300, heartbeat_timeout_seconds=10_000)
    # Within its lifetime (and with a loose heartbeat): nothing.
    assert sup.check(T0 + timedelta(seconds=100)) == []
    # Past its lifetime: it dies and engages the fine-grained kill switch.
    decs = sup.check(T0 + timedelta(seconds=301))
    assert len(decs) == 1 and decs[0].runner_id == "r1"
    assert ks.is_engaged_for("s1")
    assert not ks.is_engaged           # fine-grained, not global


def test_supervisor_kills_stale_heartbeat():
    sup = Supervisor(kill_switch=KillSwitch())
    sup.register(runner_id="r1", scope_id="s1", now=T0,
                 max_lifetime_seconds=10_000, heartbeat_timeout_seconds=60)
    sup.heartbeat("r1", T0 + timedelta(seconds=30))
    assert sup.check(T0 + timedelta(seconds=80)) == []        # 50s since heartbeat
    assert len(sup.check(T0 + timedelta(seconds=120))) == 1   # 90s without heartbeat


def test_supervisor_check_is_idempotent():
    sup = Supervisor(kill_switch=KillSwitch())
    sup.register(runner_id="r1", scope_id="s1", now=T0,
                 max_lifetime_seconds=10, heartbeat_timeout_seconds=10)
    first = sup.check(T0 + timedelta(seconds=100))
    second = sup.check(T0 + timedelta(seconds=100))
    assert len(first) == 1 and second == []    # already dead, not killed again


# ---- deterministic agents -------------------------------------------------

def _report_with_gap():
    rows = [
        {"technique_id": "T1059.001", "host": "evildev", "siem": "splunk",
         "result": "alertado", "last_tested": T0.isoformat(),
         "time_to_detection_seconds": 50},
        {"technique_id": "T1087.002", "host": "evildev", "siem": "splunk",
         "result": "registrado", "last_tested": T0.isoformat(),
         "time_to_detection_seconds": None},
    ]
    return build_report(rows, exercise="e", ttl_days=14, now=T0)


def test_detection_agent_proposes_for_gaps_only():
    from aidversary.catalog import load_catalog
    procs = [p for (p, _h) in load_catalog("catalog/procedures").values()]
    agent = DeterministicDetectionAgent()
    props = agent.propose(_report_with_gap(), procs)
    techs = {p.technique_id for p in props}
    # T1087.002 is a gap (registrado) -> proposal; T1059.001 is covered -> no.
    assert "T1087.002" in techs
    assert "T1059.001" not in techs
    # The proposal does not carry the marker (it would be useless in production).
    body = props[0].body
    assert "{marker}" not in body and "aidversary-run" not in body
    assert props[0].requires_approval is True


def test_analyst_agent_narrative_is_deterministic():
    agent = DeterministicAnalystAgent()
    a = agent.narrative(_report_with_gap())
    b = agent.narrative(_report_with_gap())
    assert a == b
    assert "Coverage report" in a
    assert "%" in a


def test_llm_agent_without_client_raises():
    agent = LLMAgent()
    with pytest.raises(NotImplementedError):
        agent.complete("hola")
