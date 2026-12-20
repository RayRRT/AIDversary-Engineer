"""Dashboard v1 (fase 2): informe HTML estatico y autocontenido.

Fase 1 era solo consola. Fase 2 anade una primera lectura visual. Para que sea
robusto, auditable y sin infraestructura, se genera un unico fichero HTML con
CSS en linea (sin servidor, sin dependencias, sin red). Se abre en el navegador
o se adjunta a un informe.

Todo se deriva del almacen (cobertura con caducidad, ultimos runs, TTD) y de la
traza (integridad de la cadena). Nada se escribe a mano. Determinista salvo la
marca de tiempo de generacion, que se inyecta en las pruebas.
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
    """Devuelve el HTML completo del dashboard.

    ``runs`` es una lista de dicts por run reciente: technique_id, host, result,
    ttd, last_tested. ``report`` es el informe de cobertura con caducidad.
    """
    now = generated_at or report.generated_at or datetime.now(timezone.utc)

    # -- tabla de cobertura por tecnica/host ------------------------------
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
    cov_table = "\n".join(cov_rows) or '<tr><td colspan="7">sin datos</td></tr>'

    # -- celdas a re-probar (expiradas o con gap) -------------------------
    stale_rows = []
    for c in report.stale_cells():
        stale_rows.append(
            f"<li><b>{_esc(c.technique_id)}</b> en {_esc(c.host)} "
            f"({_esc(c.status)})</li>"
        )
    stale_list = "\n".join(stale_rows) or "<li>nada pendiente de re-probar</li>"

    # -- runs recientes ---------------------------------------------------
    run_rows = []
    for r in runs:
        rc = _RESULT_COLOR.get(str(r.get("result")), "#6e7781")
        ttd = f"{r['ttd']:.0f} s" if r.get("ttd") else "-"
        run_rows.append(
            f"<tr><td>{_esc(r.get('technique_id'))}</td><td>{_esc(r.get('host'))}</td>"
            f'<td><span class="pill" style="background:{rc}">{_esc(r.get("result"))}</span></td>'
            f"<td>{ttd}</td><td>{_esc(r.get('last_tested') or '-')}</td></tr>"
        )
    run_table = "\n".join(run_rows) or '<tr><td colspan="5">sin runs</td></tr>'

    trace_badge = (
        '<span class="pill" style="background:#1a7f37">cadena integra</span>'
        if trace_ok else
        '<span class="pill" style="background:#cf222e">CADENA ROTA</span>'
    )

    return f"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_esc(title)} — {_esc(report.exercise)}</title>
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
  <div class="sub">Ejercicio <b>{_esc(report.exercise)}</b> ·
     generado {_esc(now.isoformat(timespec="seconds"))} · TTL {report.ttl_days} d ·
     {trace_badge}</div>
</header>
<main>
  <div class="cards">
    <div class="card"><div class="n">{report.covered}/{report.total}</div>
       <div class="l">celdas cubiertas</div></div>
    <div class="card"><div class="n">{report.expired}</div>
       <div class="l">expiradas</div></div>
    <div class="card"><div class="n">{report.gaps}</div>
       <div class="l">gaps reales</div></div>
    <div class="card" style="flex:1"><div class="l">cobertura vigente</div>
       {_bar(report.coverage_ratio)}</div>
  </div>

  <h2>Cobertura por tecnica (ultimo resultado, con caducidad)</h2>
  <table>
    <tr><th>Tecnica</th><th>Host</th><th>SIEM</th><th>Estado</th>
        <th>Resultado</th><th>TTD</th><th>Edad</th></tr>
    {cov_table}
  </table>

  <h2>Pendiente de re-probar</h2>
  <ul>{stale_list}</ul>

  <h2>Runs recientes</h2>
  <table>
    <tr><th>Tecnica</th><th>Host</th><th>Resultado</th><th>TTD</th><th>Cuando</th></tr>
    {run_table}
  </table>
</main>
<footer>
  Integridad de la traza: {_esc(trace_detail)} ·
  AIDversary Engineer — dashboard v1 (estatico, sin red).
</footer>
</body>
</html>"""
