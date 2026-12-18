from datetime import datetime, timedelta, timezone

from aidversary.models import DetectionHit, Result
from aidversary.scoring import ScoringInput, counts_for_coverage, score


def _hit(delay_s=60):
    start = datetime.now(timezone.utc)
    return DetectionHit(run_id="m", siem="sim", rule="R", severity="high",
                        event_time=start, alert_time=start + timedelta(seconds=delay_s))


def test_blocked_wins():
    out = score(ScoringInput(blocked=True, telemetry_event_count=5, alerts=[_hit()],
                             rule_matches_on_test=1))
    assert out.result is Result.BLOCKED


def test_alerted():
    start = datetime.now(timezone.utc)
    out = score(ScoringInput(blocked=False, telemetry_event_count=3,
                             alerts=[_hit(45)], rule_matches_on_test=0, run_start=start))
    assert out.result is Result.ALERTED
    assert out.time_to_detection_seconds is not None


def test_detected_when_rule_matches_but_no_alert():
    out = score(ScoringInput(blocked=False, telemetry_event_count=3, alerts=[],
                             rule_matches_on_test=2))
    assert out.result is Result.DETECTED


def test_logged_when_telemetry_only():
    out = score(ScoringInput(blocked=False, telemetry_event_count=3, alerts=[],
                             rule_matches_on_test=0))
    assert out.result is Result.LOGGED


def test_not_logged():
    out = score(ScoringInput(blocked=False, telemetry_event_count=0, alerts=[],
                             rule_matches_on_test=0))
    assert out.result is Result.NOT_LOGGED


def test_error_and_not_measured_do_not_count():
    err = score(ScoringInput(False, 0, [], 0, execution_error=True))
    nm = score(ScoringInput(False, 0, [], 0, siem_error=True))
    assert err.result is Result.ERROR
    assert nm.result is Result.NOT_MEASURED
    assert not counts_for_coverage(err.result)
    assert not counts_for_coverage(nm.result)
    assert counts_for_coverage(Result.LOGGED)
