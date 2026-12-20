"""Importacion determinista de deteccion publica (Sigma) -> SPL del lab.

Especifica el subconjunto soportado, la degradacion a texto pleno del perfil
rawtext (clave para este lab sin TA de Sysmon), la SPL basada en campos del
perfil cim, los fallos honestos ante lo no soportado, y la cobertura del
catalogo por reglas publicas.
"""
import textwrap

import pytest

from aidversary.detections import (
    CIM_SPLUNK,
    RAWTEXT_WINEVENTLOG,
    DetectionLibrary,
    SigmaConversionError,
    parse_sigma,
    technique_from_tag,
    to_splunk,
)
from aidversary.models import Procedure, RiskLevel


def _rule(body: str, source: str = "test"):
    return parse_sigma(textwrap.dedent(body), source=source)


PROC_DISC = """\
    title: Process Discovery via tasklist
    id: 11111111-1111-1111-1111-111111111111
    status: test
    description: tasklist process enumeration
    level: low
    tags:
      - attack.discovery
      - attack.t1057
    logsource:
      category: process_creation
      product: windows
    detection:
      selection:
        EventID: 1
        Image|endswith: '\\tasklist.exe'
      condition: selection
"""


def test_technique_from_tag_handles_sub_techniques():
    assert technique_from_tag("attack.t1558.003") == "T1558.003"
    assert technique_from_tag("attack.t1057") == "T1057"
    # No son tecnicas: tacticas y grupos se ignoran.
    assert technique_from_tag("attack.discovery") is None
    assert technique_from_tag("attack.g0016") is None


def test_parse_extracts_techniques_and_blocks():
    rule = _rule(PROC_DISC)
    assert rule.title == "Process Discovery via tasklist"
    assert rule.techniques == ("T1057",)
    assert rule.condition == "selection"
    assert set(rule.selection_blocks) == {"selection"}


def test_rawtext_degrades_fields_to_fulltext_terms():
    rule = _rule(PROC_DISC)
    spl = to_splunk(rule, RAWTEXT_WINEVENTLOG)
    # Indice del lab, EventID -> EventCode, y el campo Image|endswith degrada a
    # un termino de texto pleno con el comodin recortado.
    assert spl.startswith("search index=wineventlog ")
    assert "EventCode=1" in spl
    assert '"tasklist.exe"' in spl
    # Nada de nombres de campo (no existen sin la TA) ni marcador.
    assert "Image" not in spl
    assert "{marker}" not in spl


def test_cim_profile_keeps_fields_with_wildcards():
    rule = _rule(PROC_DISC)
    spl = to_splunk(rule, CIM_SPLUNK)
    # Con TA/CIM: Image|endswith -> process="*...\\tasklist.exe" y el indice sysmon.
    assert spl.startswith("search index=sysmon ")
    assert 'process="*' in spl
    assert "tasklist.exe" in spl
    assert "EventCode=1" in spl


def test_condition_and_not_filter():
    rule = _rule(
        """\
        title: Net user add excluding admin context
        id: 22222222-2222-2222-2222-222222222222
        tags: [attack.t1136.001]
        logsource: {category: process_creation, product: windows}
        detection:
          selection:
            Image|endswith: '\\net.exe'
            CommandLine|contains: ' user '
          filter:
            CommandLine|contains: ' /domain '
          condition: selection and not filter
        """
    )
    spl = to_splunk(rule, RAWTEXT_WINEVENTLOG)
    assert '"net.exe"' in spl
    assert '" user "' in spl
    assert "NOT " in spl
    assert '" /domain "' in spl


def test_one_of_quantifier():
    rule = _rule(
        """\
        title: Any discovery keyword
        id: 33333333-3333-3333-3333-333333333333
        tags: [attack.t1082]
        logsource: {product: windows}
        detection:
          selection_a:
            CommandLine|contains: systeminfo
          selection_b:
            CommandLine|contains: 'wmic os'
          condition: 1 of selection_*
        """
    )
    spl = to_splunk(rule, RAWTEXT_WINEVENTLOG)
    assert '"systeminfo"' in spl
    assert '"wmic os"' in spl
    assert " OR " in spl


def test_unsupported_condition_raises():
    rule = _rule(
        """\
        title: Weird aggregation
        id: 44444444-4444-4444-4444-444444444444
        tags: [attack.t1082]
        logsource: {product: windows}
        detection:
          selection:
            CommandLine|contains: foo
          condition: selection | count() > 5
        """
    )
    with pytest.raises(SigmaConversionError):
        to_splunk(rule, RAWTEXT_WINEVENTLOG)


def test_unknown_block_in_condition_raises():
    rule = _rule(
        """\
        title: Dangling reference
        id: 55555555-5555-5555-5555-555555555555
        tags: [attack.t1082]
        logsource: {product: windows}
        detection:
          selection:
            CommandLine|contains: foo
          condition: selection and missing
        """
    )
    with pytest.raises(SigmaConversionError):
        to_splunk(rule, RAWTEXT_WINEVENTLOG)


def _proc(tech: str) -> Procedure:
    from aidversary.models import TelemetryExpectation
    tele = (TelemetryExpectation(
        description="t", logsource="sysmon", event_id=1, indicators=("{marker}",),
        native_query={"splunk": 'search index={index} {host} EventCode=1 "{marker}"'},
    ),)
    return Procedure(
        id=f"proc-{tech}", version="1.0.0", technique_id=tech, tactics=("discovery",),
        name=tech, description="", platform="windows", executor="powershell",
        command="echo x", risk=RiskLevel.R1, telemetry=tele,
    )


def _write(tmp_path, name, body):
    p = tmp_path / name
    p.write_text(textwrap.dedent(body), encoding="utf-8")
    return p


def test_library_from_dir_indexes_by_technique(tmp_path):
    _write(tmp_path, "proc_disc.yml", PROC_DISC)
    lib = DetectionLibrary.from_dir(tmp_path, RAWTEXT_WINEVENTLOG)
    assert lib.techniques() == {"T1057"}
    rules = lib.for_technique("T1057")
    assert len(rules) == 1
    assert rules[0].spl.startswith("search index=wineventlog")
    # Exportable como regla desplegable y como deteccion esperada.
    assert rules[0].as_detection_rule().techniques == ("T1057",)
    assert rules[0].as_expected_detection("T1057").technique_id == "T1057"


def test_library_coverage_against_catalog(tmp_path):
    _write(tmp_path, "proc_disc.yml", PROC_DISC)
    procs = [_proc("T1057"), _proc("T1016")]   # T1016 no tiene regla publica
    lib = DetectionLibrary.from_dir(tmp_path, RAWTEXT_WINEVENTLOG)
    cov = lib.coverage(procs)
    assert cov.covered == ("T1057",)
    assert cov.uncovered == ("T1016",)
    assert abs(cov.ratio - 0.5) < 1e-9


def test_detection_agent_prefers_imported_rule(tmp_path):
    from datetime import datetime, timezone
    from aidversary.agents import DeterministicDetectionAgent
    from aidversary.coverage import build_report

    now = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
    # T1057 quedo 'registrado' => gap descubierto.
    rows = [{
        "technique_id": "T1057", "host": "evildev", "siem": "splunk",
        "result": "registrado", "last_tested": now.isoformat(),
        "time_to_detection_seconds": None,
    }]
    report = build_report(rows, exercise="e", ttl_days=14, now=now)
    procs = [_proc("T1057")]
    _write(tmp_path, "proc_disc.yml", PROC_DISC)
    lib = DetectionLibrary.from_dir(tmp_path, RAWTEXT_WINEVENTLOG)

    agent = DeterministicDetectionAgent()
    # Sin biblioteca: propuesta auto-derivada (comportamiento de siempre).
    base = agent.propose(report, procs)
    assert base and base[0].kind == "detection_rule"
    # Con biblioteca: se prefiere la regla publica importada.
    withlib = agent.propose(report, procs, library=lib)
    assert withlib and withlib[0].kind == "imported_rule"
    assert withlib[0].technique_id == "T1057"
    assert withlib[0].body.startswith("search index=wineventlog")


def test_library_records_conversion_errors_not_silent(tmp_path):
    _write(tmp_path, "bad.yml", """\
        title: Bad
        id: 66666666-6666-6666-6666-666666666666
        tags: [attack.t1082]
        logsource: {product: windows}
        detection:
          selection:
            CommandLine|contains: foo
          condition: selection | stats count
        """)
    lib = DetectionLibrary.from_dir(tmp_path, RAWTEXT_WINEVENTLOG)
    assert lib.rules == []
    assert len(lib.errors) == 1
    assert "bad.yml" in lib.errors[0][0]


def test_build_saved_search_wraps_match_spl(tmp_path):
    from aidversary.detections.deploy import build_saved_search
    params = build_saved_search(
        match_spl='search index=wineventlog EventCode=1 ("ipconfig /all")',
        rule_name='AIDV Network Configuration Discovery', technique='T1016')
    s = params['search']
    # No conserva el prefijo 'search'; anade extraccion de marcador y columnas.
    assert not s.startswith('search ')
    assert 'index=wineventlog EventCode=1 ("ipconfig /all")' in s
    assert 'aidv_marker' in s and 'src_ip' in s
    assert 'rule_name="AIDV Network Configuration Discovery"' in s
    assert 'technique="T1016"' in s
    assert params['action.summary_index._name'] == 'aidversary_alerts'
    assert params['is_scheduled'] == '1'


def test_saved_search_from_imported_rule(tmp_path):
    from aidversary.detections.deploy import saved_search_from_rule
    _write(tmp_path, 'proc_disc.yml', PROC_DISC)
    lib = DetectionLibrary.from_dir(tmp_path, RAWTEXT_WINEVENTLOG)
    imp = lib.for_technique('T1057')[0]
    params = saved_search_from_rule(imp, technique='T1057')
    assert params['name']  # nombre de la regla
    assert 'technique="T1057"' in params['search']
    assert params['severity'] if 'severity' in params else True
