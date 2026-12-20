"""Grafo de diseno: alcanzabilidad, rutas y exportacion."""
from aidversary.graph import DesignGraph
from aidversary.models import Fact, Procedure, RiskLevel


def _p(pid, requires=(), provides=(), tech="T0000", risk=RiskLevel.R1):
    return Procedure(
        id=pid, version="1.0.0", technique_id=tech, tactics=("execution",),
        name=pid, description="", platform="windows", executor="powershell",
        command="x", risk=risk,
        requires=tuple(Fact.parse(r) for r in requires),
        provides=tuple(Fact.parse(p) for p in provides),
    )


def test_reachable_closure():
    g = DesignGraph((
        _p("a", requires=("acceso(h)",), provides=("ejec(h)",)),
        _p("b", requires=("ejec(h)",), provides=("descu(h)",)),
        _p("c", requires=("descu(h)",), provides=("cred(h)",)),
        _p("x", requires=("nunca(h)",), provides=("z(h)",)),   # inalcanzable
    ))
    reached, facts = g.reachable([Fact.parse("acceso(h)")])
    ids = {p.id for p in reached}
    assert ids == {"a", "b", "c"}
    assert Fact.parse("cred(h)") in facts
    assert [p.id for p in g.unreachable([Fact.parse("acceso(h)")])] == ["x"]


def test_path_to_fact_is_ordered_and_minimal():
    g = DesignGraph((
        _p("a", requires=("acceso(h)",), provides=("ejec(h)",)),
        _p("b", requires=("ejec(h)",), provides=("descu(h)",)),
        _p("c", requires=("descu(h)",), provides=("cred(h)",)),
    ))
    path = g.path_to_fact([Fact.parse("acceso(h)")], Fact.parse("cred(h)"))
    assert [p.id for p in path] == ["a", "b", "c"]


def test_path_none_when_unreachable():
    g = DesignGraph((_p("a", requires=("acceso(h)",), provides=("ejec(h)",)),))
    assert g.path_to_fact([Fact.parse("acceso(h)")], Fact.parse("imposible(h)")) is None


def test_exports_contain_nodes():
    g = DesignGraph((_p("a", requires=("acceso(h)",), provides=("ejec(h)",), tech="T1"),))
    dot = g.to_dot([Fact.parse("acceso(h)")])
    assert dot.startswith("digraph")
    assert "T1" in dot and "acceso(h)" in dot
    mer = g.to_mermaid([Fact.parse("acceso(h)")])
    assert mer.startswith("flowchart LR")
    assert "-->" in mer


def test_reachable_is_deterministic():
    procs = (
        _p("a", requires=("s(h)",), provides=("m(h)",)),
        _p("b", requires=("m(h)",), provides=("n(h)",)),
    )
    g1 = DesignGraph(procs)
    g2 = DesignGraph(tuple(reversed(procs)))
    r1 = {p.id for p in g1.reachable([Fact.parse("s(h)")])[0]}
    r2 = {p.id for p in g2.reachable([Fact.parse("s(h)")])[0]}
    assert r1 == r2 == {"a", "b"}
