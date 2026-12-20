"""Coverage with expiry: fresh covers, old expires."""
from datetime import datetime, timedelta, timezone

from aidversary.coverage import DEFAULT_TTL_DAYS, build_report


NOW = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)


def _row(tech, host, result, days_ago, siem="splunk", ttd=None):
    return {
        "technique_id": tech, "host": host, "siem": siem, "result": result,
        "last_tested": (NOW - timedelta(days=days_ago)).isoformat(),
        "time_to_detection_seconds": ttd,
    }


def test_fresh_good_result_counts_as_covered():
    rep = build_report([_row("T1059.001", "h1", "alertado", 1, ttd=50)],
                       exercise="e", ttl_days=14, now=NOW)
    assert rep.covered == 1
    assert rep.cells[0].status == "cubierto"


def test_old_good_result_expires():
    rep = build_report([_row("T1059.001", "h1", "alertado", 40)],
                       exercise="e", ttl_days=14, now=NOW)
    assert rep.covered == 0
    assert rep.expired == 1
    assert rep.cells[0].status == "expirado"
    # Expired => shows up in what is pending re-testing.
    assert rep.stale_cells()[0].technique_id == "T1059.001"


def test_logged_is_a_real_gap_not_expiry():
    rep = build_report([_row("T1087.002", "h1", "registrado", 1)],
                       exercise="e", ttl_days=14, now=NOW)
    assert rep.gaps == 1
    assert rep.cells[0].status == "descubierto"


def test_coverage_ratio_ignores_unmeasured():
    rows = [
        _row("T1059.001", "h1", "alertado", 1),
        _row("T1018", "h1", "no_medido", 1),       # does not count
        _row("T1087.002", "h1", "registrado", 1),  # gap
    ]
    rep = build_report(rows, exercise="e", ttl_days=14, now=NOW)
    # 1 covered out of 2 measured (the no_medido one is not in the denominator).
    assert abs(rep.coverage_ratio - 0.5) < 1e-9


def test_boundary_at_ttl_is_fresh():
    rep = build_report([_row("T1059.001", "h1", "alertado", DEFAULT_TTL_DAYS)],
                       exercise="e", ttl_days=DEFAULT_TTL_DAYS, now=NOW)
    assert rep.cells[0].fresh
    assert rep.cells[0].covered
