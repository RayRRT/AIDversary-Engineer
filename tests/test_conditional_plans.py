"""Conditional plans: a procedure can gate on an earlier technique's detection
outcome (alerted / not_alerted), deterministically and additively — procedures
without conditions behave exactly as before.
"""
from __future__ import annotations

from datetime import datetime, timezone

import pytest

from aidversary.catalog.loader import CatalogError, _conditions
from aidversary.models import Condition, Fact, Procedure, RiskLevel
from aidversary.planner import Planner, PlannerState
from aidversary.scope import Scope


def _scope(techs):
    return Scope(
        client="c", exercise="e",
        allowed_cidrs=(), allowed_hosts=("h",), excluded_hosts=(), allowed_ports=(5985,),
        window_start=datetime(2020, 1, 1, tzinfo=timezone.utc),
        window_end=datetime(2099, 1, 1, tzinfo=timezone.utc),
        allowed_techniques=tuple(techs), allowed_procedures=(),
        max_risk=RiskLevel.R3, siem_sources=("splunk",),
        kill_switch_authority=("ray",), seeded_facts=(Fact.parse("initial_access(h)"),),
    )


def _proc(pid, tid, tactic, *, conditions=()):
    return Procedure(
        id=pid, version="1.0", technique_id=tid, tactics=(tactic,), name=pid,
        description="", platform="windows", executor="powershell", command="x",
        risk=RiskLevel.R1, requires=(), provides=(), conditions=conditions,
    )


def test_unconditional_procedure_is_offered():
    disc = _proc("disc", "T1087.002", "discovery")
    pl = Planner([disc], _scope(["T1087.002"]))
    assert pl.select_next(PlannerState.from_scope(pl.scope)).id == "disc"


def test_not_alerted_gate_waits_then_opens_when_dependency_not_detected():
    disc = _proc("disc", "T1087.002", "discovery")
    lat = _proc("lat", "T1021.006", "lateral-movement",
                conditions=(Condition("not_alerted", "T1087.002"),))
    pl = Planner([disc, lat], _scope(["T1087.002", "T1021.006"]))
    st = PlannerState.from_scope(pl.scope)

    # Before discovery is measured, the conditional lateral step is NOT offered.
    offered = {p.id for p in pl.available(st)}
    assert offered == {"disc"}

    # Discovery ran and was NOT detected -> the branch opens.
    st.record_outcome("T1087.002", covered=False)
    st.executed.add("disc@1.0")
    assert {p.id for p in pl.available(st)} == {"lat"}


def test_not_alerted_gate_stays_closed_when_dependency_was_detected():
    disc = _proc("disc", "T1087.002", "discovery")
    lat = _proc("lat", "T1021.006", "lateral-movement",
                conditions=(Condition("not_alerted", "T1087.002"),))
    pl = Planner([disc, lat], _scope(["T1087.002", "T1021.006"]))
    st = PlannerState.from_scope(pl.scope)
    st.record_outcome("T1087.002", covered=True)   # discovery was alerted
    st.executed.add("disc@1.0")
    assert {p.id for p in pl.available(st)} == set()   # lateral stays gated off


def test_alerted_gate_opens_only_when_detected():
    disc = _proc("disc", "T1087.002", "discovery")
    follow = _proc("follow", "T1018", "discovery",
                   conditions=(Condition("alerted", "T1087.002"),))
    pl = Planner([disc, follow], _scope(["T1087.002", "T1018"]))
    st = PlannerState.from_scope(pl.scope)
    st.executed.add("disc@1.0")
    st.record_outcome("T1087.002", covered=False)
    assert "follow" not in {p.id for p in pl.available(st)}
    st.record_outcome("T1087.002", covered=True)
    assert "follow" in {p.id for p in pl.available(st)}


def test_loader_parses_conditions():
    out = _conditions([{"not_alerted": "T1087.002"}, {"alerted": "T1018"}])
    assert out == (Condition("not_alerted", "T1087.002"), Condition("alerted", "T1018"))
    assert _conditions(None) == ()
    with pytest.raises(CatalogError):
        _conditions([{"bogus": "T1"}])
    with pytest.raises(CatalogError):
        _conditions(["not-a-mapping"])
