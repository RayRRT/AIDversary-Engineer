"use strict";

// Overview tab: per-client KPIs, exercise cards, gap burndown.
// Shared helpers ($, esc, kpi, pct, fmtTtd, resultChip, prettyExercise) and
// global STATE/SOURCE come from base.js (loaded first).

function currentClient() { return STATE.clients.find((c) => c.id === CURRENT_CLIENT); }

function renderOverview() {
  const c = currentClient();
  if (!c) { $("#ov-title").textContent = "No clients"; $("#ov-kpis").innerHTML = ""; $("#ov-grid").innerHTML = ""; return; }
  const measured = c.exercises.reduce((a, e) => a + e.measured, 0);
  const cov = c.exercises.reduce((a, e) => a + e.covered, 0);
  const gaps = measured - cov;
  const closures = c.exercises.reduce((a, e) => a + e.closures, 0);
  const review = c.exercises.reduce((a, e) => a + e.to_review, 0);
  const ttds = c.exercises.map((e) => e.ttd_median).filter((v) => v != null).sort((a, b) => a - b);
  const ttdMed = ttds.length ? ttds[Math.floor(ttds.length / 2)] : null;

  $("#ov-title").textContent = c.label;
  $("#ov-sub").textContent = `${c.exercises.length} exercises · live from the ${STATE.source || "production"} store`;
  $("#report-link").href = "/api/report" + (SOURCE === "simulation" ? "?source=simulation" : "");

  const alerts = STATE.alerts || [];
  const al = STATE.alerting || { configured: false };
  const notifyBtn = alerts.length
    ? (al.configured
        ? ` <button class="btn ghost" data-alert-action="regressions">Notify webhook</button>`
        : ` <span class="muted" style="font-size:12px">(set AIDVERSARY_ALERT_WEBHOOK_URL to send these)</span>`)
    : "";
  $("#ov-alerts").innerHTML = alerts.length
    ? `<div class="danger-note"><strong>&#9888; ${alerts.length} coverage regression(s) to review</strong>
        &mdash; a detection may have broken (covered &rarr; not covered, or measurable &rarr; error).
        ${alerts.slice(0, 6).map((a) => `<span class="mono">${esc(a.technique_id)}</span> ${esc(a.before)}&rarr;${esc(a.after)} <span class="muted">(${esc(prettyExercise(a.exercise))})</span>`).join(" &middot; ")}${alerts.length > 6 ? " &hellip;" : ""}${notifyBtn}</div>`
    : "";

  $("#ov-kpis").innerHTML = [
    kpi(measured, "measured cells"),
    kpi(cov, "covered", "ok"),
    kpi(gaps, "gaps", gaps ? "bad" : "ok"),
    kpi(pct(measured ? cov / measured : 0) + "%", "coverage", "accent"),
    kpi(fmtTtd(ttdMed), "ttd median", "accent"),
    kpi(closures, "loop closures", "ok"),
    kpi(review, "to review", review ? "bad" : ""),
  ].join("");

  $("#ov-grid").innerHTML = "";
  c.exercises.forEach((e) => $("#ov-grid").appendChild(exerciseCard(e)));
}

function exerciseCard(e) {
  const card = document.createElement("div");
  card.className = "card";
  const okW = e.measured ? (e.covered / e.measured) * 100 : 0;
  card.innerHTML = `
    <h3 title="${esc(e.id)}">${esc(prettyExercise(e.id))}</h3>
    <p class="hint">${e.covered}/${e.measured} covered &middot; ${pct(e.measured ? e.covered / e.measured : 0)}%
      &middot; ttd ${fmtTtd(e.ttd_median)} &middot; <span class="k-closure">${e.closures} closures</span>
      ${e.to_review ? `&middot; <span class="k-review">${e.to_review} to review</span>` : ""}</p>
    <div class="bar" style="margin-bottom:12px"><span class="s-ok" style="width:${okW}%"></span><span class="s-bad" style="width:${100 - okW}%"></span></div>
    ${burndownSvg(e.snapshots)}
    <div style="margin-top:10px">${cellTable(e.cells)}</div>
    ${transitionBlock(e)}`;
  return card;
}

function cellTable(cells) {
  if (!cells.length) return `<div class="empty">no cells</div>`;
  const rows = cells.map((c) => `<tr>
    <td>${esc(c.technique_id)}</td><td>${esc(c.host)}</td><td>${esc(c.siem)}</td>
    <td>${resultChip(c.result)}</td><td>${fmtTtd(c.ttd)}</td></tr>`).join("");
  return `<table><thead><tr><th>Technique</th><th>Host</th><th>SIEM</th><th>Result</th><th>TTD</th></tr></thead><tbody>${rows}</tbody></table>`;
}

function transitionBlock(e) {
  let out = "";
  if (e.closures_list && e.closures_list.length) {
    out += `<p class="hint" style="margin-top:12px"><span class="k-closure">&#9679; Loop closures</span></p>`;
    out += e.closures_list.map((t) => `<div class="mono muted" style="font-size:12px">
      ${esc(t.technique_id)} ${esc(t.before)} &rarr; ${esc(t.after)} &middot; ttd ${fmtTtd(t.ttd)}</div>`).join("");
  }
  if (e.review_list && e.review_list.length) {
    out += `<p class="hint" style="margin-top:12px"><span class="k-review">&#9679; To review (regression or measurement artifact?)</span></p>`;
    out += e.review_list.map((t) => `<div class="mono muted" style="font-size:12px">
      ${esc(t.technique_id)} ${esc(t.before)} &rarr; ${esc(t.after)}</div>`).join("");
  }
  return out;
}

// inline SVG gap burndown (no deps), matches dashboard_v2 semantics
function burndownSvg(snaps) {
  if (!snaps || snaps.length < 2) return `<div class="muted mono" style="font-size:12px">burndown: needs &ge;2 measurement instants</div>`;
  const W = 320, H = 90, pad = 22;
  const maxG = Math.max(1, ...snaps.map((s) => s.gaps));
  const n = snaps.length;
  const x = (i) => pad + (i * (W - pad * 2)) / (n - 1);
  const y = (g) => H - pad - (g / maxG) * (H - pad * 2);
  const pts = snaps.map((s, i) => `${x(i).toFixed(1)},${y(s.gaps).toFixed(1)}`);
  const area = `${pad},${H - pad} ${pts.join(" ")} ${(W - pad)},${H - pad}`;
  const dots = snaps.map((s, i) => `<circle class="dot-pt" cx="${x(i).toFixed(1)}" cy="${y(s.gaps).toFixed(1)}" r="2.5"/>`).join("");
  return `<svg viewBox="0 0 ${W} ${H}" width="100%" height="${H}" role="img" aria-label="gap burndown">
    <line class="grid-line" x1="${pad}" y1="${H - pad}" x2="${W - pad}" y2="${H - pad}"/>
    <polygon class="area" points="${area}"/>
    <polyline class="line" points="${pts.join(" ")}"/>${dots}
    <text x="${pad}" y="12">gaps ${snaps[0].gaps}</text>
    <text x="${W - pad}" y="12" text-anchor="end">now ${snaps[n - 1].gaps}</text>
  </svg>`;
}
