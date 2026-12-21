"use strict";

// Matrix tab: full-catalog ATT&CK coverage heatmap + per-technique drill-down.
// Clicking a cell (wired in boot.js) calls showTechnique(), which fetches run
// history from /api/technique. Shared helpers come from base.js.

function renderMatrix() {
  const m = STATE.matrix || [];
  const host = $("#matrix-board");
  if (!m.length) { host.innerHTML = `<div class="empty">no catalog</div>`; return; }
  $("#matrix-legend").innerHTML = ["alerted", "detected", "logged", "not_logged", "not_measured"]
    .map((s) => `<span class="mono" style="font-size:12px"><i class="sq v-${esc(s)}"></i> ${esc(s)}</span>`).join("");
  host.innerHTML = `<div class="matrix">` + m.map((col) => `
    <div class="mcol">
      <div class="mcol-h"><span>${esc(col.label)}</span><span class="badge">${col.covered}/${col.measured}</span></div>
      ${col.techniques.map((t) => `<div class="mcell s-${esc(t.status)}" data-tid="${esc(t.technique_id)}"
        title="${esc(t.technique_id)} ${esc(t.name)} — ${esc(t.status)}${t.measured && t.ttd != null ? " · " + fmtTtd(t.ttd) : ""}">
        <span class="mono">${esc(t.technique_id)}</span></div>`).join("")}
    </div>`).join("") + `</div>`;
}

async function showTechnique(tid) {
  const d = $("#matrix-detail");
  d.style.display = "block";
  d.innerHTML = `<div class="empty">loading ${esc(tid)}&hellip;</div>`;
  try {
    const url = "/api/technique?id=" + encodeURIComponent(tid) + (SOURCE === "simulation" ? "&source=simulation" : "");
    const r = await fetch(url);
    const j = await r.json();
    if (!r.ok) { d.innerHTML = `<div class="empty">error: ${esc(j.error || r.status)}</div>`; return; }
    const runs = j.runs || [];
    const rows = runs.map((x) => `<tr>
      <td class="mono muted">${esc((x.ended_at || x.started_at || "").replace("T", " ").slice(0, 19))}</td>
      <td>${esc(prettyExercise(x.exercise))}</td><td>${esc(x.host || "")}</td>
      <td>${x.result ? resultChip(x.result) : `<span class="chip r-not_measured">${esc(x.status || "-")}</span>`}</td>
      <td>${fmtTtd(x.ttd)}</td><td class="muted" style="font-size:12px">${esc(x.explanation || "")}</td></tr>`).join("");
    d.innerHTML = `<div class="row" style="justify-content:space-between; align-items:center">
        <h3 style="margin:0">${esc(tid)} &mdash; run history</h3>
        <a class="btn ghost" href="${esc(attackUrl(tid))}" target="_blank" rel="noopener">ATT&amp;CK &#8599;</a></div>
      ${runs.length ? `<table style="margin-top:10px"><thead><tr><th>When (UTC)</th><th>Exercise</th><th>Host</th>
        <th>Result</th><th>TTD</th><th>Explanation</th></tr></thead><tbody>${rows}</tbody></table>`
      : `<div class="empty">no runs recorded for ${esc(tid)} in this data source</div>`}`;
    d.scrollIntoView({ behavior: "smooth", block: "nearest" });
  } catch (err) { d.innerHTML = `<div class="empty">error: ${esc(err.message)}</div>`; }
}
