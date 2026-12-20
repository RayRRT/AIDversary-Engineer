"""Fase 4: deconfliccion, perfiles de adversario, correlacion, SOC e informe."""
from datetime import datetime, timedelta, timezone

from aidversary.agents import DeterministicSOCAgent
from aidversary.catalog import load_catalog
from aidversary.correlate import CorrelationEvent, correlate
from aidversary.deconflict import Action, Deconflictor, select_admissible
from aidversary.profiles import load_profiles, order_procedures
from aidversary.report import build_campaign_report
from aidversary.coverage import build_report

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)


def _procs():
    return [p for (p, _h) in load_catalog("catalog/procedures").values()]


# ---- deconfliccion --------------------------------------------------------

def test_no_two_actions_same_host():
    cands = [
        Action("p1", "T1", "evildev"),
        Action("p2", "T2", "evildev"),   # mismo host -> no admitido
        Action("p3", "T3", "evildc1"),
    ]
    adm = select_admissible(cands, set())
    hosts = [a.host for a in adm]
    assert hosts.count("evildev") == 1
    assert "evildc1" in hosts


def test_technique_in_flight_not_repeated():
    inflight = {Action("p1", "T1", "evildev")}
    cands = [Action("p9", "T1", "evildc1")]   # misma tecnica en vuelo
    assert select_admissible(cands, inflight) == []


def test_deconflictor_tracks_state():
    dc = Deconflictor()
    assert dc.start(Action("p1", "T1", "evildev"))
    assert not dc.start(Action("p2", "T2", "evildev"))   # host ocupado
    dc.finish(Action("p1", "T1", "evildev"))
    assert dc.start(Action("p2", "T2", "evildev"))        # ya libre


def test_select_is_deterministic():
    cands = [Action("p3", "T3", "h2"), Action("p1", "T1", "h1"),
             Action("p2", "T2", "h1")]
    a = [x.procedure_ref for x in select_admissible(cands, set())]
    b = [x.procedure_ref for x in select_admissible(list(reversed(cands)), set())]
    assert a == b


# ---- perfiles -------------------------------------------------------------

def test_profile_loads_and_filters_in_order():
    profiles = load_profiles("catalog/profiles")
    assert "G0016" in profiles
    prof = profiles["G0016"]
    ordered = order_procedures(prof, _procs())
    ids = [p.id for p in ordered]
    # Solo los del perfil, en su orden declarado.
    assert ids == list(prof.procedure_ids)
    assert "proc-powershell-exec" in ids


def test_profile_without_ids_orders_by_tactic():
    from aidversary.models import AdversaryProfile
    prof = AdversaryProfile(group_id="X", name="x",
                            procedure_ids=(), tactic_order=("discovery", "execution"))
    ordered = order_procedures(prof, _procs())
    # Con tactic_order, discovery va antes que execution.
    first_tactics = [p.tactics[0] for p in ordered]
    assert first_tactics.index("discovery") < first_tactics.index("execution")


# ---- correlacion ----------------------------------------------------------

def test_correlate_groups_by_host_and_window():
    evs = [
        CorrelationEvent("evildev", "T1059.001", T0, "alertado", True, "R", "high", 40),
        CorrelationEvent("evildev", "T1087.002", T0 + timedelta(seconds=60),
                         "registrado", False),
        CorrelationEvent("evildev", "T1018", T0 + timedelta(hours=2),
                         "no_registrado", False),  # fuera de ventana -> nuevo inc
    ]
    incs = correlate(evs, gap_seconds=900)
    assert len(incs) == 2
    assert incs[0].techniques == ["T1059.001", "T1087.002"]
    assert incs[0].alerted and incs[0].severity == "high"
    assert incs[0].first_ttd_seconds == 40
    assert incs[1].techniques == ["T1018"]
    assert not incs[1].alerted


def test_correlate_separates_hosts():
    evs = [
        CorrelationEvent("a", "T1", T0, "registrado", False),
        CorrelationEvent("b", "T2", T0, "registrado", False),
    ]
    incs = correlate(evs)
    assert len(incs) == 2
    assert {i.host for i in incs} == {"a", "b"}


# ---- agente SOC + informe -------------------------------------------------

def test_soc_flags_silent_incidents():
    evs = [
        CorrelationEvent("evildev", "T1018", T0, "no_registrado", False),
        CorrelationEvent("evildc1", "T1059.001", T0, "alertado", True, "R", "high", 30),
    ]
    incs = correlate(evs)
    text = DeterministicSOCAgent().triage(incs)
    assert "Silenciosos" in text
    assert "T1018" in text


def test_campaign_report_assembles_sections():
    rows = [
        {"technique_id": "T1059.001", "host": "evildev", "siem": "splunk",
         "result": "alertado", "last_tested": T0.isoformat(),
         "time_to_detection_seconds": 50},
        {"technique_id": "T1087.002", "host": "evildev", "siem": "splunk",
         "result": "registrado", "last_tested": T0.isoformat(),
         "time_to_detection_seconds": None},
    ]
    cov = build_report(rows, exercise="e", ttl_days=14, now=T0)
    corr = [
        {"host": "evildev", "technique_id": "T1059.001",
         "started_at": T0.isoformat(), "result": "alertado", "alerted": True,
         "rule": "R", "severity": "high", "ttd": 50},
        {"host": "evildev", "technique_id": "T1087.002",
         "started_at": (T0 + timedelta(seconds=30)).isoformat(),
         "result": "registrado", "alerted": False, "rule": "", "severity": "",
         "ttd": None},
    ]
    md = build_campaign_report(report=cov, correlation_rows=corr, procedures=_procs())
    assert "Informe de cobertura" in md
    assert "Triaje SOC" in md
    assert "Reglas de deteccion propuestas" in md
    assert "```spl" in md
