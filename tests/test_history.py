"""Tests of the history model (dashboard v2).

They focus on the tricky part: the HONEST classification of transitions (a change
for the worse is not claimed as a regression) and the burndown reconstruction.
"""
from __future__ import annotations

from aidversary.history import History, TransitionKind


def _row(tech, result, at, *, host="h1", siem="splunk", ttd=None):
    return {"technique_id": tech, "host": host, "siem": siem,
            "result": result, "ttd": ttd, "at": at}


def _kind(hist, tech):
    return {t.technique_id: t.kind
            for t in hist.transitions()}.get(tech)


def test_closure_is_detected():
    h = History.from_rows("ex", [
        _row("T1016", "logged", "2026-01-01T10:00:00+00:00"),
        _row("T1016", "alerted", "2026-01-02T10:00:00+00:00", ttd=89.0),
    ])
    assert _kind(h, "T1016") is TransitionKind.CLOSURE
    assert [t.technique_id for t in h.closures()] == ["T1016"]
    assert h.closures()[0].ttd == 89.0


def test_coverage_loss_is_review_not_regression():
    # alerted -> logged: could be a measurement correction, NOT claimed as a regression.
    h = History.from_rows("ex", [
        _row("T1082", "alerted", "2026-01-01T10:00:00+00:00"),
        _row("T1082", "logged", "2026-01-02T10:00:00+00:00"),
    ])
    assert _kind(h, "T1082") is TransitionKind.REVIEW
    assert not h.closures()
    assert [t.technique_id for t in h.to_review()] == ["T1082"]


def test_error_to_measurable_is_repaired():
    h = History.from_rows("ex", [
        _row("T1555", "error", "2026-01-01T10:00:00+00:00"),
        _row("T1555", "error", "2026-01-02T10:00:00+00:00"),
        _row("T1555", "logged", "2026-01-03T10:00:00+00:00"),
    ])
    # error==error is not a transition; error->logged is repaired.
    kinds = [t.kind for t in h.transitions()]
    assert kinds == [TransitionKind.REPAIRED]


def test_measurable_to_error_is_break():
    h = History.from_rows("ex", [
        _row("T1003", "alerted", "2026-01-01T10:00:00+00:00"),
        _row("T1003", "error", "2026-01-02T10:00:00+00:00"),
    ])
    # alerted(covered) -> error(does not count): the loss of coverage wins.
    assert _kind(h, "T1003") is TransitionKind.REVIEW


def test_no_transition_when_result_unchanged():
    h = History.from_rows("ex", [
        _row("T1083", "logged", "2026-01-01T10:00:00+00:00"),
        _row("T1083", "logged", "2026-01-02T10:00:00+00:00"),
    ])
    assert h.transitions() == []


def test_current_cells_takes_latest():
    h = History.from_rows("ex", [
        _row("T1016", "logged", "2026-01-01T10:00:00+00:00"),
        _row("T1016", "alerted", "2026-01-02T10:00:00+00:00"),
    ])
    cur = h.current_cells()
    assert len(cur) == 1
    assert cur[0].result.value == "alerted"
    assert cur[0].covered


def test_snapshots_track_gap_burndown():
    h = History.from_rows("ex", [
        _row("T1016", "logged", "2026-01-01T10:00:00+00:00"),
        _row("T1057", "logged", "2026-01-01T10:00:00+00:00"),
        _row("T1016", "alerted", "2026-01-02T10:00:00+00:00"),
        _row("T1057", "alerted", "2026-01-03T10:00:00+00:00"),
    ])
    pts = h.snapshots()
    assert len(pts) == 3                      # three distinct instants
    assert (pts[0].total, pts[0].covered, pts[0].gaps) == (2, 0, 2)
    assert (pts[1].covered, pts[1].gaps) == (1, 1)
    assert (pts[2].covered, pts[2].gaps) == (2, 0)
    assert pts[2].ratio == 1.0


def test_error_results_do_not_count_in_snapshot():
    h = History.from_rows("ex", [
        _row("T1555", "error", "2026-01-01T10:00:00+00:00"),
        _row("T1016", "alerted", "2026-01-01T10:00:00+00:00"),
    ])
    pts = h.snapshots()
    # only T1016 counts; the error does not enter the total.
    assert pts[-1].total == 1
    assert pts[-1].covered == 1


def test_same_timestamp_groups_into_one_point():
    h = History.from_rows("ex", [
        _row("T1016", "alerted", "2026-01-01T10:00:00+00:00"),
        _row("T1057", "logged", "2026-01-01T10:00:00+00:00"),
    ])
    pts = h.snapshots()
    assert len(pts) == 1
    assert pts[0].total == 2
