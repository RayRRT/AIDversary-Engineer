"""Scoring: a fixed rubric that turns observations into a result.

A versioned rubric (so the history can be recomputed) takes what the SIEM saw
and decides a result on the scale. The score has to be comparable across weeks,
so this is 100% deterministic.

Inputs (already gathered by the connector, not by AI):
  - blocked: the control blocked execution (e.g. a blocking exit code / EDR).
  - telemetry_events: expected telemetry events found.
  - alerts: alerts/notables in the run window.
  - rule_matches_on_test: a known rule matches when tested (without alerting).
  - execution_error / siem_error: failures that make measurement impossible.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from .models import DetectionHit, Result

RUBRIC_VERSION = "1.0.0"

# Scale from best to worst (for comparison and reports).
SCALE = [
    Result.BLOCKED,
    Result.ALERTED,
    Result.DETECTED,
    Result.LOGGED,
    Result.NOT_LOGGED,
]


@dataclass
class ScoringInput:
    blocked: bool
    telemetry_event_count: int
    alerts: list[DetectionHit]
    rule_matches_on_test: int
    execution_error: bool = False
    siem_error: bool = False
    run_start: datetime | None = None   # host clock, for time-to-detection
    # "Method" rules: they detect the delivery MECHANISM (e.g. encoded
    # PowerShell), not the technique. If only one of these fires, the technique is
    # NOT covered and must not score as 'alertado'. Empty => previous behavior.
    method_rule_names: frozenset[str] = frozenset()


@dataclass
class ScoringOutput:
    result: Result
    time_to_detection_seconds: float | None
    rubric_version: str
    explanation: str


def score(inp: ScoringInput) -> ScoringOutput:
    """Apply the rubric. The order of the checks is the scale's priority: the
    best applicable result is returned."""

    # Cases that cannot be measured: they do not count as a coverage failure.
    if inp.execution_error:
        return ScoringOutput(Result.ERROR, None, RUBRIC_VERSION,
                             "procedure execution failure")
    if inp.siem_error:
        return ScoringOutput(Result.NOT_MEASURED, None, RUBRIC_VERSION,
                             "the SIEM could not answer the query")

    # Blocked: the control blocked execution.
    if inp.blocked:
        return ScoringOutput(Result.BLOCKED, None, RUBRIC_VERSION,
                             "a control (EDR/AppLocker) blocked execution")

    # Separate BEHAVIOR alerts (technique-specific) from METHOD alerts (delivery
    # mechanism). Only behavior alerts cover the technique.
    behavior_alerts = [a for a in inp.alerts
                       if a.rule not in inp.method_rule_names]
    method_only = bool(inp.alerts) and not behavior_alerts

    # Alerted: there is a BEHAVIOR alert in the run window.
    if behavior_alerts:
        ttd = _time_to_detection(inp, behavior_alerts)
        rules = ", ".join(sorted({a.rule for a in behavior_alerts if a.rule}))
        return ScoringOutput(Result.ALERTED, ttd, RUBRIC_VERSION,
                             f"behavior alert(s) in the window: {rules or 'unnamed'}")

    # Detected: a known rule matches when tested, but it did not generate an alert.
    if inp.rule_matches_on_test > 0:
        return ScoringOutput(Result.DETECTED, None, RUBRIC_VERSION,
                             "a rule matches when tested but did not alert "
                             "(disabled, scheduling or threshold)")

    # Logged: the expected telemetry arrived but no behavior rule covers it. If
    # ONLY a method rule fired, say so explicitly: the technique is still
    # uncovered even though the SIEM has 'noise' from the mechanism.
    if inp.telemetry_event_count > 0 or method_only:
        if method_only:
            rules = ", ".join(sorted({a.rule for a in inp.alerts if a.rule}))
            return ScoringOutput(Result.LOGGED, None, RUBRIC_VERSION,
                                 f"only a method rule alerted ({rules}); the "
                                 f"technique itself is not covered")
        return ScoringOutput(Result.LOGGED, None, RUBRIC_VERSION,
                             "the expected telemetry arrived; no rule covers it")

    # Not logged: the expected telemetry did not arrive.
    return ScoringOutput(Result.NOT_LOGGED, None, RUBRIC_VERSION,
                         "the expected telemetry did not arrive")


def _time_to_detection(inp: ScoringInput, alerts: list[DetectionHit] | None = None) -> float | None:
    if inp.run_start is None:
        return None
    src = inp.alerts if alerts is None else alerts
    times = [a.alert_time for a in src if a.alert_time is not None]
    if not times:
        return None
    first = min(times)
    delta = (first - inp.run_start).total_seconds()
    return max(delta, 0.0)


def counts_for_coverage(result: Result) -> bool:
    """True if the result counts toward coverage (not 'error' or 'not measured')."""
    return result not in (Result.ERROR, Result.NOT_MEASURED)
