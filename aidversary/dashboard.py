"""Dashboard v1 (phase 2): static, self-contained HTML report.

Phase 1 was console only. Phase 2 adds a first visual read. To make it
robust, auditable and infrastructure-free, a single HTML file is generated with
inline CSS (no server, no dependencies, no network). It is opened in the browser
or attached to a report.

Everything is derived from the store (coverage with expiry, latest runs, TTD) and from the
trace (chain integrity). Nothing is written by hand. Deterministic except for the
generation timestamp, which is injected in the tests.
"""
from __future__ import annotations

import html
from datetime import datetime, timezone

from .coverage import CoverageReport

_STATUS_COLOR = {
    "cubierto": "#1a7f37",
    "expirado": "#9a6700",
    "descubierto": "#cf222e",
    "no_medido": "#6e7781",
}

_RESULT_COLOR = {
    "bloqueado": "#1a7f37",
    "alertado": "#1a7f37",
    "detectado": "#9a6700",
    "registrado": "#bc4c00",
    "no_registrado": "#cf222e",
    "error": "#6e7781",
    "no_medido": "#6e7781",
}


def _esc(x: object) -> str:
    return html.escape(str(x))


def _bar(ratio: float) -> str:
    pct = round(ratio * 100)
    return (
        f'<div class="bar"><div class="fill" style="width:{pct}%"></div>'
        f'<span>{pct}%</span></div>'
    )


def render_dashboard(
    *,
    report: CoverageReport,
    runs: list[dict],
    trace_ok: bool,
    trace_detail: str,
    generated_at: datetime | None = None,
    title: str = "AIDversary Engineer",
) -> str:
    """Return the complete dashboard HTML.

    ``runs`` is a list of dicts per recent run: technique_id, host, result,
    ttd, last_tested. ``report`` is the coverage report with expiry.
    """
    now = generated_at or report.generated_at or datetime.now(timezone.utc)

    # -- coverage table by technique/host ------------------------------
    cov_rows = []
    for c in report.cells:
        color = _STATUS_COLOR.get(c.status, "#6e7781")
        age = f"{c.age_days:.1f} d" if c.age_days is not None else "-"
        ttd = f"{c.time_to_detection_seconds:.0f} s" if c.time_to_detection_seconds else "-"
        cov_rows.append(
            f"<tr><td>{_esc(c.technique_id)}</td><td>{_esc(c.host)}</td>"
            f"<td>{_esc(c.siem)}</td>"
            f'<td><span class="pill" style="background:{color}">{_esc(c.status)}</span></td>'
            f"<td>{_esc(c.result.value)}</td><td>{ttd}</td><td>{age}</td></tr>"
        )
    cov_table = "\n".join(cov_rows) or '<tr><td colspan="7">no data</td></tr>'

    # -- cells to re-test (expired or with a gap) -------------------------
    stale_rows = []
    for c in report.stale_cells():
        stale_rows.append(
            f"<li><b>{_esc(c.technique_id)}</b> en {_esc(c.host)} "
            f"({_esc(c.status)})</li>"
        )
    stale_list = "\n".join(stale_rows) or "<li>nothing pending re-test</li>"

    # -- recent runs ---------------------------------------------------
    run_rows = []
    for r in runs:
        rc = _RESULT_COLOR.get(str(r.get("result")), "#6e7781")
        ttd = f"{r['ttd']:.0f} s" if r.get("ttd") else "-"
        run_rows.append(
            f"<tr><td>{_esc(r.get('technique_id'))}</td><td>{_esc(r.get('host'))}</td>"
            f'<td><span class="pill" style="background:{rc}">{_esc(r.get("result"))}</span></td>'
            f"<td>{ttd}</td><td>{_esc(r.get('last_tested') or '-')}</td></tr>"
        )
    run_table = "\n".join(run_rows) or '<tr><td colspan="5">no runs</td></tr>'

    trace_badge = (
        '<span class="pill" style="background:#1a7f37">chain intact</span>'
        if trace_ok else
        '<span class="pill" style="background:#cf222e">CHAIN BROKEN</span>'
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_esc(title)} &mdash; {_esc(report.exercise)}</title>
<style>
  :root {{ color-scheme: light dark; }}
  body {{ font-family: -apple-system, Segoe UI, Helvetica, Arial, sans-serif;
         margin: 0; background: #f6f8fa; color: #1f2328; }}
  header {{ background: #0d1117; color: #fff; padding: 20px 28px; }}
  header h1 {{ margin: 0; font-size: 20px; }}
  header .sub {{ opacity: .75; font-size: 13px; margin-top: 4px; }}
  main {{ padding: 24px 28px; max-width: 1100px; margin: 0 auto; }}
  .cards {{ display: flex; gap: 16px; flex-wrap: wrap; margin-bottom: 24px; }}
  .card {{ background: #fff; border: 1px solid #d0d7de; border-radius: 10px;
          padding: 16px 20px; min-width: 150px; }}
  .card .n {{ font-size: 28px; font-weight: 700; }}
  .card .l {{ font-size: 12px; color: #6e7781; text-transform: uppercase; }}
  h2 {{ font-size: 15px; margin: 24px 0 8px; }}
  table {{ width: 100%; border-collapse: collapse; background: #fff;
          border: 1px solid #d0d7de; border-radius: 10px; overflow: hidden; }}
  th, td {{ text-align: left; padding: 8px 12px; font-size: 13px;
           border-bottom: 1px solid #eaeef2; }}
  th {{ background: #f6f8fa; font-weight: 600; }}
  .pill {{ color: #fff; padding: 2px 8px; border-radius: 999px; font-size: 12px; }}
  .bar {{ position: relative; background: #eaeef2; border-radius: 6px; height: 22px;
         width: 220px; }}
  .bar .fill {{ background: #1a7f37; height: 100%; border-radius: 6px; }}
  .bar span {{ position: absolute; left: 8px; top: 2px; font-size: 12px;
              font-weight: 600; }}
  ul {{ background: #fff; border: 1px solid #d0d7de; border-radius: 10px;
       padding: 12px 28px; }}
  footer {{ color: #6e7781; font-size: 12px; padding: 16px 28px; }}
</style>
</head>
<body>
<header>
  <h1>{_esc(title)}</h1>
  <div class="sub">Exercise <b>{_esc(report.exercise)}</b> &middot;
     generated {_esc(now.isoformat(timespec="seconds"))} &middot; TTL {report.ttl_days} d &middot;
     {trace_badge}</div>
</header>
<main>
  <div class="cards">
    <div class="card"><div class="n">{report.covered}/{report.total}</div>
       <div class="l">cells covered</div></div>
    <div class="card"><div class="n">{report.expired}</div>
       <div class="l">expired</div></div>
    <div class="card"><div class="n">{report.gaps}</div>
       <div class="l">real gaps</div></div>
    <div class="card" style="flex:1"><div class="l">current coverage</div>
       {_bar(report.coverage_ratio)}</div>
  </div>

  <h2>Coverage by technique (last result, with expiry)</h2>
  <table>
    <tr><th>Technique</th><th>Host</th><th>SIEM</th><th>Status</th>
        <th>Result</th><th>TTD</th><th>Age</th></tr>
    {cov_table}
  </table>

  <h2>Pending re-test</h2>
  <ul>{stale_list}</ul>

  <h2>Recent runs</h2>
  <table>
    <tr><th>Technique</th><th>Host</th><th>Result</th><th>TTD</th><th>When</th></tr>
    {run_table}
  </table>
</main>
<footer>
  Trace integrity: {_esc(trace_detail)} &middot;
  AIDversary Engineer &mdash; dashboard v1 (static, no network).
</footer>
</body>
</html>"""
