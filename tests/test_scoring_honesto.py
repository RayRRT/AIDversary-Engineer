"""Scoring honesto: una alerta SOLO de metodo no cubre la tecnica."""
from datetime import datetime, timezone

from aidversary.models import DetectionHit, Result
from aidversary.scoring import ScoringInput, score

T0 = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
METHOD = frozenset({"AIDV PowerShell Encoded Scriptblock Execution"})


def _hit(rule, secs=10):
    return DetectionHit(run_id="m", siem="splunk", rule=rule, severity="low",
                        event_time=T0, alert_time=T0.replace(second=secs))


def test_behavior_alert_counts_as_alerted():
    out = score(ScoringInput(blocked=False, telemetry_event_count=1,
                             alerts=[_hit("AIDV Domain Account Enumeration")],
                             rule_matches_on_test=0, run_start=T0,
                             method_rule_names=METHOD))
    assert out.result == Result.ALERTED


def test_method_only_alert_does_not_cover_technique():
    out = score(ScoringInput(blocked=False, telemetry_event_count=1,
                             alerts=[_hit("AIDV PowerShell Encoded Scriptblock Execution")],
                             rule_matches_on_test=0, run_start=T0,
                             method_rule_names=METHOD))
    assert out.result == Result.LOGGED
    assert "metodo" in out.explanation


def test_behavior_plus_method_is_alerted_with_behavior_ttd():
    out = score(ScoringInput(blocked=False, telemetry_event_count=1,
                             alerts=[_hit("AIDV PowerShell Encoded Scriptblock Execution", 5),
                                     _hit("AIDV Domain Group Enumeration", 30)],
                             rule_matches_on_test=0, run_start=T0,
                             method_rule_names=METHOD))
    assert out.result == Result.ALERTED
    # El TTD debe venir de la regla de comportamiento, no de la de metodo.
    assert out.time_to_detection_seconds == 30


def test_empty_method_set_preserves_old_behavior():
    out = score(ScoringInput(blocked=False, telemetry_event_count=1,
                             alerts=[_hit("AIDV PowerShell Encoded Scriptblock Execution")],
                             rule_matches_on_test=0, run_start=T0))
    assert out.result == Result.ALERTED
