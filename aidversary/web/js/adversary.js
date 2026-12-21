"use strict";

// Adversary tab: the kill-chain board.
// One lane per ATT&CK tactic (a "subagent"), technique cards inside. Status is
// live from /api/state (measurement store). Click a card to expand its
// description, expected detections and telemetry.
// Shared helpers (kpi, pct, fmtTtd, resultChip, esc, attackUrl) come from base.js.

function currentAdversary() {
  return (STATE.adversaries || []).find((a) => a.group_id === CURRENT_ADV);
}

function renderAdversary() {
  const advs = STATE.adversaries || [];
  const sel = $("#adv-select");
  if (!advs.length) {
    sel.innerHTML = "";
    $("#adv-board").innerHTML = `<div class="empty">no adversary profiles found</div>`;
    return;
  }
  if (!CURRENT_ADV || !advs.find((a) => a.group_id === CURRENT_ADV)) CURRENT_ADV = advs[0].group_id;
  sel.innerHTML = advs.map((a) =>
    `<option value="${esc(a.group_id)}">${esc(a.name)} (${esc(a.group_id)})</option>`).join("");
  sel.value = CURRENT_ADV;
  renderAdversaryBoard();
}

function renderAdversaryBoard() {
  const a = currentAdversary();
  const host = $("#adv-board");
  if (!a) { host.innerHTML = `<div class="empty">pick an adversary</div>`; return; }
  const prevScroll = (() => { const k = $(".killchain", host); return k ? k.scrollLeft : 0; })();
  const covPct = pct(a.measured ? a.covered / a.measured : 0);
  const kpis = [
    kpi(a.total, "techniques"),
    kpi(a.tactics.length, "subagents (tactics)"),
    kpi(a.measured, "measured"),
    kpi(a.covered, "covered", "ok"),
    kpi(a.measured - a.covered, "gaps", a.measured - a.covered ? "bad" : "ok"),
    kpi(covPct + "%", "coverage", "accent"),
  ].join("");
  const intel = (a.intel_sources || []).map((u) =>
    `<a href="${esc(u)}" target="_blank" rel="noopener">${esc(u)}</a>`).join(" &middot; ");
  // Critical path: the first tactic in the chain with an unclosed gap is where
  // an attacker runs undetected — the chain's weakest link.
  const firstGap = a.tactics.findIndex((g) =>
    g.techniques.some((t) => t.measured && !isCovered(t.status)));
  const lanes = a.tactics.map((g, i) => laneHtml(g, i === firstGap)).join("");
  host.innerHTML = `
    <div class="kpis">${kpis}</div>
    <p class="hint" style="margin:0 0 14px">Each lane is a <strong>subagent</strong> = one ATT&amp;CK tactic; each card a technique it runs,
      ordered as the kill chain. Green lanes are fully detected; red lanes have a blind spot. Status is live from the measurement store.${intel ? " &middot; intel: " + intel : ""}</p>
    <div class="killchain">${lanes}</div>`;
  const k = $(".killchain", host);
  if (k) k.scrollLeft = prevScroll;
}

function isCovered(status) { return status === "alerted" || status === "blocked"; }

function laneHtml(g, isFirstGap) {
  const measured = g.techniques.filter((t) => t.measured);
  const cov = measured.filter((t) => isCovered(t.status)).length;
  const gaps = measured.length - cov;
  const health = measured.length === 0 ? "neutral" : (gaps > 0 ? "gap" : "clean");
  const cards = g.techniques.map(techCard).join("");
  return `<div class="lane ${health}">
    <div class="lane-h">
      <span>${esc(g.label)}${isFirstGap ? ` <span class="blind">&#9888; blind spot</span>` : ""}</span>
      <span class="badge">${cov}/${g.techniques.length}</span>
    </div>
    ${cards}</div>`;
}

// Tiny per-technique detection-history sparkline: one square per measurement
// instant, oldest -> newest, colored by result (same palette as the chips).
function techSparkline(series) {
  if (!series || !series.length) return "";
  const sq = series.map((r) => `<i class="sq v-${esc(r)}" title="${esc(r)}"></i>`).join("");
  return `<span class="spark" title="detection history (old → new)">${sq}</span>`;
}

function techCard(t) {
  const statusChip = t.measured ? resultChip(t.status) : `<span class="chip planned">planned</span>`;
  const ttd = (t.measured && t.ttd != null) ? `<span class="muted mono" style="font-size:11px">${fmtTtd(t.ttd)}</span>` : "";
  const det = (t.expected_detections || []).map((d) =>
    `<div class="mono" style="font-size:11.5px">&#9679; ${esc(d.rule_name || "(unnamed rule)")}${d.description ? " &mdash; " + esc(d.description) : ""}</div>`).join("");
  const tel = (t.telemetry || []).map((x) => `<div class="mono muted" style="font-size:11.5px">&middot; ${esc(x)}</div>`).join("");
  const rk = String(t.risk || "").toLowerCase();
  const open = OPEN_TECHS.has(t.proc_id) ? " open" : "";
  return `<div class="tcard s-${esc(t.status)}${open}" data-tk="${esc(t.proc_id)}" title="${esc(t.name)} — click for detail">
    <div class="tc-top">
      <a class="tc-id" href="${esc(attackUrl(t.technique_id))}" target="_blank" rel="noopener">${esc(t.technique_id)} &#8599;</a>
      <span class="badge risk-${esc(rk)}">${esc(t.risk)}</span>
    </div>
    <div class="tc-name">${esc(t.name)}</div>
    <div class="tc-meta">${statusChip}${ttd}${techSparkline(t.series)}</div>
    <div class="tc-detail">
      <div style="margin-bottom:4px">${esc(t.description || "(no description)")}</div>
      ${det ? `<div class="muted" style="margin:8px 0 2px">Expected detections</div>${det}` : ""}
      ${tel ? `<div class="muted" style="margin:8px 0 2px">Telemetry</div>${tel}` : ""}
      <a class="mono" style="font-size:11.5px" href="${esc(attackUrl(t.technique_id))}" target="_blank" rel="noopener">View ${esc(t.technique_id)} on MITRE ATT&amp;CK &#8599;</a>
    </div>
  </div>`;
}
