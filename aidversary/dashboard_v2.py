"""Dashboard v2 (continuous): the evolution, not just the snapshot.

v1 (``dashboard.py``) answers "how am I right now in this exercise?". v2
answers "how did I get here, across everything?": burndown of gaps over time,
loop closures (before/after, with their TTD) and the changes for the worse that a human
must review. It aggregates all the exercises in the store.

Same contract as v1: a single self-contained HTML, inline CSS, no server,
no network, no JS, no dependencies. The chart is SVG computed
deterministically. Everything is derived from ``History`` (from ``history.py``), which in turn
comes from the store. Nothing written by hand. Deterministic except for the generation timestamp.
"""
from __future__ import annotations

import html
import statistics
from datetime import datetime, timezone

from .history import History, SnapshotPoint, Transition, TransitionKind
from .models import Result

_RESULT_COLOR = {
    Result.BLOCKED: "#1a7f37",
    Result.ALERTED: "#1a7f37",
    Result.DETECTED: "#9a6700",
    Result.LOGGED: "#bc4c00",
    Result.NOT_LOGGED: "#cf222e",
    Result.ERROR: "#6e7781",
    Result.NOT_MEASURED: "#6e7781",
}

_KIND_LABEL = {
    TransitionKind.CLOSURE: "closure (gap &rarr; covered)",
    TransitionKind.REVIEW: "review (covered &rarr; not covered)",
    TransitionKind.REPAIRED: "repaired (error &rarr; measurable)",
    TransitionKind.MEASURABLE_REGRESSION: "broke (measurable &rarr; error)",
    TransitionKind.OTHER: "other",
}


def _esc(x: object) -> str:
    return html.escape(str(x))


def _short_time(dt: datetime | None) -> str:
    if dt is None:
        return "?"
    return dt.astimezone(timezone.utc).strftime("%m-%d %H:%M")


def _result_badge(r: Result) -> str:
    color = _RESULT_COLOR.get(r, "#6e7781")
    return (f'<span class="badge" style="background:{color}">'
            f'{_esc(r.value)}</span>')


# ---------------------------------------------------------------------------
# Burndown chart: pure SVG, computed coordinates, no JS.
# ---------------------------------------------------------------------------

def _burndown_svg(points: list[SnapshotPoint]) -> str:
    if len(points) < 2:
        return '<p class="muted">A single measurement: there is no evolution to plot yet.</p>'
    w, h = 640, 180
    pad_l, pad_r, pad_t, pad_b = 36, 12, 12, 28
    plot_w, plot_h = w - pad_l - pad_r, h - pad_t - pad_b
    ymax = max(p.total for p in points) or 1
    n = len(points)

    def x(i: int) -> float:
        return pad_l + (plot_w * i / (n - 1))

    def y(v: int) -> float:
        return pad_t + plot_h * (1 - v / ymax)

    def path(series) -> str:
        return " ".join(
            ("M" if i == 0 else "L") + f"{x(i):.1f} {y(v):.1f}"
            for i, v in enumerate(series))

    covered = [p.covered for p in points]
    gaps = [p.gaps for p in points]
    # Lineas horizontales de referencia (0..ymax).
    grid = "".join(
        f'<line x1="{pad_l}" y1="{y(v):.1f}" x2="{w - pad_r}" y2="{y(v):.1f}" '
        f'stroke="#eaeef2"/>'
        f'<text x="{pad_l - 6}" y="{y(v) + 3:.1f}" text-anchor="end" '
        f'class="ax">{v}</text>'
        for v in range(0, ymax + 1, max(1, ymax // 4)))
    dots = "".join(
        f'<circle cx="{x(i):.1f}" cy="{y(gaps[i]):.1f}" r="2.5" fill="#cf222e"/>'
        f'<circle cx="{x(i):.1f}" cy="{y(covered[i]):.1f}" r="2.5" fill="#1a7f37"/>'
        for i in range(n))
    xlabels = (
        f'<text x="{x(0):.1f}" y="{h - 8}" text-anchor="start" class="ax">'
        f'{_esc(_short_time(points[0].at))}</text>'
        f'<text x="{x(n - 1):.1f}" y="{h - 8}" text-anchor="end" class="ax">'
        f'{_esc(_short_time(points[-1].at))}</text>')
    return (
        f'<svg viewBox="0 0 {w} {h}" class="chart" role="img" '
        f'aria-label="Burndown of gaps and coverage over time">'
        f'{grid}'
        f'<path d="{path(gaps)}" fill="none" stroke="#cf222e" stroke-width="2"/>'
        f'<path d="{path(covered)}" fill="none" stroke="#1a7f37" stroke-width="2"/>'
        f'{dots}{xlabels}</svg>'
        '<p class="legend">'
        '<span class="key" style="color:#1a7f37">&bull; covered</span> '
        '<span class="key" style="color:#cf222e">&bull; gaps</span> '
        '<span class="muted">(no expiry: operational snapshot of each measurement)</span>'
        '</p>')


# ---------------------------------------------------------------------------
# Tables
# ---------------------------------------------------------------------------

def _transitions_table(rows: list[Transition], *, empty: str) -> str:
    if not rows:
        return f'<p class="muted">{_esc(empty)}</p>'
    body = "".join(
        f"<tr><td>{_esc(t.exercise)}</td><td>{_esc(t.technique_id)}</td>"
        f"<td>{_esc(t.host)}</td>"
        f"<td>{_result_badge(t.before)} &rarr; {_result_badge(t.after)}</td>"
        f"<td>{(f'{t.ttd:.0f} s' if t.ttd else '-')}</td>"
        f"<td>{_esc(_short_time(t.at))}</td></tr>"
        for t in rows)
    return (
        '<table><tr><th>Exercise</th><th>Technique</th><th>Host</th>'
        '<th>Before &rarr; After</th><th>TTD</th><th>When</th></tr>'
        f"{body}</table>")


def _coverage_table(cells) -> str:
    body = "".join(
        f"<tr><td>{_esc(c.technique_id)}</td><td>{_esc(c.host)}</td>"
        f"<td>{_esc(c.siem)}</td><td>{_result_badge(c.result)}</td>"
        f"<td>{(f'{c.ttd:.0f} s' if c.ttd else '-')}</td></tr>"
        for c in cells)
    return (
        '<table><tr><th>Technique</th><th>Host</th><th>SIEM</th>'
        '<th>Last result</th><th>TTD</th></tr>'
        f"{body}</table>")


# ---------------------------------------------------------------------------
# Main render
# ---------------------------------------------------------------------------

def render_dashboard_v2(
    histories: list[History],
    *,
    now: datetime | None = None,
    title: str = "AIDversary &mdash; continuous dashboard",
    trace_ok: bool | None = None,
    trace_detail: str = "",
) -> str:
    now = now or datetime.now(timezone.utc)

    # Global aggregates over the CURRENT state (last measurement per cell).
    all_current = [c for h in histories for c in h.current_cells()]
    counting = [c for c in all_current if c.counts]
    total = len(counting)
    covered = sum(1 for c in counting if c.covered)
    gaps = total - covered
    ratio = (covered / total * 100) if total else 0.0
    ttds = [c.ttd for c in counting if c.covered and c.ttd]
    ttd_med = f"{statistics.median(ttds):.0f} s" if ttds else "-"

    closures = [t for h in histories for t in h.closures()]
    reviews = [t for h in histories for t in h.to_review()]

    tiles = [
        ("Measured cells", str(total), "#24292f"),
        ("Covered (behavior)", str(covered), "#1a7f37"),
        ("Real gaps", str(gaps), "#cf222e"),
        ("Current coverage", f"{ratio:.0f}%", "#0969da"),
        ("Median TTD", ttd_med, "#8250df"),
        ("Loop closures", str(len(closures)), "#1a7f37"),
    ]
    tiles_html = "".join(
        f'<div class="tile"><div class="tv" style="color:{c}">{_esc(v)}</div>'
        f'<div class="tl">{_esc(label)}</div></div>'
        for label, v, c in tiles)

    # Sections per exercise (only those with a history to tell).
    sections = []
    for h in sorted(histories, key=lambda x: x.exercise):
        pts = h.snapshots()
        cells = h.current_cells()
        cov = sum(1 for c in cells if c.covered and c.counts)
        tot = sum(1 for c in cells if c.counts)
        sections.append(
            f'<section class="card"><h3>{_esc(h.exercise)} '
            f'<span class="muted">&middot; {cov}/{tot} covered &middot; '
            f'{len(h.events)} measurements</span></h3>'
            f'{_burndown_svg(pts)}'
            '<details><summary>Current coverage per cell</summary>'
            f'{_coverage_table(cells)}</details></section>')

    if trace_ok is None:
        trace_block = ""
    else:
        color = "#1a7f37" if trace_ok else "#cf222e"
        label = "intact" if trace_ok else "BROKEN"
        trace_block = (
            f'<section class="card"><h3>Trace chain</h3>'
            f'<p><span class="badge" style="background:{color}">{label}</span> '
            f'{_esc(trace_detail)}</p></section>')

    review_note = (
        '<p class="muted">A <b>change for the worse</b> is not automatically a '
        'regression: it may be a measurement correction (e.g. a longer '
        'wait that stops counting false positives). The system does not assert it; '
        'it flags it for a human to review.</p>')

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_esc(title)}</title>
<style>
  :root {{ color-scheme: light; }}
  body {{ font: 14px/1.5 -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif;
         margin: 0; background: #f6f8fa; color: #24292f; }}
  .wrap {{ max-width: 920px; margin: 0 auto; padding: 24px 16px 48px; }}
  h1 {{ font-size: 22px; margin: 0 0 4px; }}
  h3 {{ font-size: 15px; margin: 0 0 10px; }}
  .sub {{ color: #57606a; margin: 0 0 20px; }}
  .tiles {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr));
           gap: 10px; margin-bottom: 20px; }}
  .tile {{ background: #fff; border: 1px solid #d0d7de; border-radius: 8px;
          padding: 12px 14px; }}
  .tv {{ font-size: 24px; font-weight: 700; }}
  .tl {{ color: #57606a; font-size: 12px; margin-top: 2px; }}
  .card {{ background: #fff; border: 1px solid #d0d7de; border-radius: 8px;
          padding: 16px; margin-bottom: 16px; }}
  table {{ border-collapse: collapse; width: 100%; font-size: 13px; }}
  th, td {{ text-align: left; padding: 6px 8px; border-bottom: 1px solid #eaeef2; }}
  th {{ color: #57606a; font-weight: 600; }}
  .badge {{ color: #fff; border-radius: 10px; padding: 1px 8px; font-size: 12px;
           white-space: nowrap; }}
  .muted {{ color: #57606a; font-size: 12px; }}
  .chart {{ width: 100%; height: auto; }}
  .ax {{ fill: #8c959f; font-size: 10px; }}
  .legend {{ margin: 4px 0 0; }}
  .key {{ font-size: 12px; margin-right: 10px; }}
  details summary {{ cursor: pointer; color: #0969da; font-size: 13px;
                     margin-top: 8px; }}
  details table {{ margin-top: 8px; }}
</style></head>
<body><div class="wrap">
  <h1>{_esc(title)}</h1>
  <p class="sub">Generated {_esc(now.astimezone(timezone.utc).strftime('%Y-%m-%d %H:%M UTC'))}
     &middot; {len(histories)} exercises &middot; derived from the store, no data by hand</p>

  <div class="tiles">{tiles_html}</div>

  <section class="card">
    <h3>Loop closures <span class="muted">&middot; emulate &rarr; measure &rarr; deploy &rarr; re-measure</span></h3>
    {_transitions_table(closures, empty="No closures (gap &rarr; covered) recorded yet.")}
  </section>

  <section class="card">
    <h3>To review <span class="muted">&middot; changes for the worse</span></h3>
    {_transitions_table(reviews, empty="Nothing flagged for review.")}
    {review_note}
  </section>

  {''.join(sections)}
  {trace_block}
</div></body></html>"""
