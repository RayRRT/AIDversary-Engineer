"use strict";

// AIDversary operator console - front-end.
// Deterministic: it only renders what /api/state returns. No logic that
// judges coverage lives here; that stays in the Python core.

let STATE = null;
let CURRENT_CLIENT = null;
let CURRENT_ADV = null;
const OPEN_TECHS = new Set();   // proc ids of expanded technique cards (survive refresh)
let LIVE = false;               // auto-refresh on/off
let LIVE_TIMER = null;
const LIVE_MS = 15000;
let BUILD_READY = false;        // Build form built once (don't clobber on refresh)
const ENG_TTPS = new Set();     // selected technique ids for the draft engagement
let SOURCE = "production";       // which measurement store the boards read

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
const esc = (s) => String(s == null ? "" : s).replace(/[&<>"]/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));

function toast(msg) {
  const t = $("#toast");
  t.textContent = msg; t.classList.add("show");
  clearTimeout(t._tmr); t._tmr = setTimeout(() => t.classList.remove("show"), 2200);
}

function pct(r) { return Math.round((r || 0) * 100); }
function fmtTtd(v) { return v == null ? "-" : `${Math.round(v)}s`; }

// Rubric result values are already English (logged/alerted/detected/...),
// so the chip renders the stored value directly; the CSS class r-<value>
// gives it its color.
function resultChip(r) {
  return `<span class="chip r-${esc(r)}">${esc(r)}</span>`;
}

// Cosmetic English display name for a stored exercise id (raw id kept as tooltip).
const EX_SEG = {
  lab: "Lab", phase1: "Phase 1", phase2: "Phase 2", phase3: "Phase 3",
  lowrisk: "Low-risk", smoke: "Smoke", loop: "Loop",
  discovery: "Discovery", full: "Full", wide: "Wide", validation: "Validation",
};
function prettyExercise(id) {
  const s = String(id).replace(/low-risk/g, "lowrisk");
  return s.split("-").map((p) => {
    if (/^t\d/i.test(p)) return p.toUpperCase();          // technique id
    if (/^r\d$/i.test(p)) return p.toUpperCase();         // risk round R1
    if (/^fix\d+$/i.test(p)) return "fix " + p.slice(3);  // fix3 -> fix 3
    if (EX_SEG[p]) return EX_SEG[p];
    return p.charAt(0).toUpperCase() + p.slice(1);
  }).join(" · ");
}

// ---- data load ------------------------------------------------------
async function load() {
  const url = SOURCE === "simulation" ? "/api/state?source=simulation" : "/api/state";
  const r = await fetch(url);
  if (!r.ok) { toast("failed to load state"); return; }
  STATE = await r.json();
  render();
}

function render() {
  // trace pill
  const td = $("#trace-dot");
  td.className = "dot " + (STATE.trace.ok ? "ok" : "bad");
  $("#trace-pill").lastChild.textContent = STATE.trace.ok ? " trace OK" : " trace BROKEN";
  $("#gen-pill").textContent = STATE.generated_at;

  const sim = (STATE.source === "simulation");
  document.querySelector(".app").classList.toggle("sim", sim);
  const sb = $("#src-btn");
  sb.classList.toggle("sim", sim);
  sb.textContent = sim ? "data: simulation" : "data: production";

  renderSidebar();
  if (!CURRENT_CLIENT || !STATE.clients.find((c) => c.id === CURRENT_CLIENT)) {
    CURRENT_CLIENT = STATE.clients.length ? STATE.clients[0].id : null;
  }
  renderOverview();
  renderAdversary();
  renderMatrix();
  renderBuild();
  renderAgentsTab();
  renderCampaigns();
  renderActivity();
  renderControl();
  renderTrace();
}

function renderSidebar() {
  const host = $("#client-list");
  host.innerHTML = "";
  STATE.clients.forEach((c) => {
    const measured = c.exercises.reduce((a, e) => a + e.measured, 0);
    const cov = c.exercises.reduce((a, e) => a + e.covered, 0);
    const el = document.createElement("div");
    el.className = "client" + (c.id === CURRENT_CLIENT ? " active" : "");
    el.innerHTML = `<div class="ctitle">${esc(c.label)} <span class="badge">${c.exercises.length}</span></div>
      <div class="cmeta">${cov}/${measured} covered &middot; ${pct(measured ? cov / measured : 0)}%</div>`;
    el.onclick = () => { CURRENT_CLIENT = c.id; render(); switchView("overview"); };
    host.appendChild(el);
  });
  if (!STATE.clients.length) host.innerHTML = `<div class="empty">no data yet</div>`;
}

// ---- overview -------------------------------------------------------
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
  $("#ov-alerts").innerHTML = alerts.length
    ? `<div class="danger-note"><strong>&#9888; ${alerts.length} coverage regression(s) to review</strong>
        &mdash; a detection may have broken (covered &rarr; not covered, or measurable &rarr; error).
        ${alerts.slice(0, 6).map((a) => `<span class="mono">${esc(a.technique_id)}</span> ${esc(a.before)}&rarr;${esc(a.after)} <span class="muted">(${esc(prettyExercise(a.exercise))})</span>`).join(" &middot; ")}${alerts.length > 6 ? " &hellip;" : ""}</div>`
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

function kpi(v, l, cls = "") {
  return `<div class="kpi ${cls}"><div class="v">${esc(v)}</div><div class="l">${esc(l)}</div></div>`;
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

// ---- adversary board ------------------------------------------------
// Kill chain: one lane per ATT&CK tactic (a "subagent"), technique cards
// inside. Status is live from /api/state (measurement store). Click a card
// to expand its description, expected detections and telemetry.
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

// https://attack.mitre.org/techniques/T1059/001/
function attackUrl(tid) {
  const parts = String(tid).split(".");
  return `https://attack.mitre.org/techniques/${parts[0]}/${parts[1] ? parts[1] + "/" : ""}`;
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

// ---- ATT&CK matrix --------------------------------------------------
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

// ---- build engagement (write unsigned draft scope) ------------------
function splitList(v) {
  return String(v || "").split(/[\s,\n]+/).map((s) => s.trim()).filter(Boolean);
}
function dtLocal(d) {
  const p = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
}
function field(id, label, value, hint, type = "text") {
  return `<div class="fld">
    <label for="${id}">${esc(label)}</label>
    <input id="${id}" type="${type}" value="${esc(value)}">
    ${hint ? `<span class="fhint">${esc(hint)}</span>` : ""}</div>`;
}

function renderBuild() {
  if (BUILD_READY || !STATE.catalog) return;
  const names = STATE.client_names || [];
  const advs = STATE.adversaries || [];
  const now = new Date();
  const end = new Date(now.getTime()); end.setFullYear(end.getFullYear() + 1);
  const advOpts = `<option value="">— none (custom) —</option>` +
    advs.map((a) => `<option value="${esc(a.group_id)}">${esc(a.name)} (${esc(a.group_id)})</option>`).join("");
  const riskOpts = ["R0", "R1", "R2", "R3", "R4"].map((r) =>
    `<option value="${r}"${r === "R1" ? " selected" : ""}>${r}</option>`).join("");

  $("#eng-form").innerHTML = `
    <div class="fld"><label for="eng-client">Client</label>
      <input id="eng-client" list="eng-clients" value="${esc(names[0] || "evilcorp")}">
      <datalist id="eng-clients">${names.map((n) => `<option value="${esc(n)}">`).join("")}</datalist></div>
    ${field("eng-exercise", "Engagement name", "", "becomes the scope exercise + file name")}
    <div class="fld"><label for="eng-adv">Adversary (optional)</label>
      <select id="eng-adv">${advOpts}</select>
      <span class="fhint">pre-selects its TTPs below</span></div>
    <div class="fld"><label for="eng-risk">Max risk</label>
      <select id="eng-risk">${riskOpts}</select>
      <span class="fhint">guardrail ceiling; R2+ needs a cleanup step, R3 = credential access</span></div>
    ${field("eng-hosts", "Allowed hosts", "evildev, evildc1")}
    ${field("eng-cidrs", "Allowed CIDRs", "192.168.1.0/24")}
    ${field("eng-excluded", "Excluded hosts", "", "win over allowed")}
    ${field("eng-ports", "Allowed ports", "5985, 5986, 22, 8089, 389, 88")}
    ${field("eng-wstart", "Window start", dtLocal(now), "", "datetime-local")}
    ${field("eng-wend", "Window end", dtLocal(end), "", "datetime-local")}
    ${field("eng-siem", "SIEM sources", "splunk")}
    ${field("eng-kill", "Kill-switch authority", "ray")}
    <div class="fld"><label for="eng-facts">Seeded facts (one per line)</label>
      <textarea id="eng-facts" rows="3">initial_access(evildev)
credential(evilcorp, jdoe)</textarea>
      <span class="fhint">assumed-breach starting state, e.g. initial_access(host)</span></div>`;

  renderTtps();

  // one-time wiring for this tab
  const view = $("#view-build");
  view.addEventListener("input", (e) => {
    if (e.target.classList.contains("ttp-c")) {
      const id = e.target.value;
      if (e.target.checked) ENG_TTPS.add(id); else ENG_TTPS.delete(id);
    }
    buildPreview();
  });
  view.addEventListener("change", (e) => {
    if (e.target.id === "eng-adv") applyAdversary(e.target.value);
  });
  $("#eng-save").onclick = () => saveEngagement(false);
  $("#eng-run").onclick = () => saveEngagement(true);

  BUILD_READY = true;
  buildPreview();
}

function renderTtps() {
  const host = $("#eng-ttps");
  const cat = STATE.catalog || [];
  if (!cat.length) { host.innerHTML = `<div class="empty">no catalog</div>`; return; }
  host.innerHTML = cat.map((g) => `
    <div class="ttp-lane">
      <div class="ttp-h">${esc(g.label)}</div>
      ${g.techniques.map((t) => `
        <label class="ttp">
          <input type="checkbox" class="ttp-c" value="${esc(t.technique_id)}" ${ENG_TTPS.has(t.technique_id) ? "checked" : ""}>
          <span class="mono">${esc(t.technique_id)}</span>
          <span class="ttp-name">${esc(t.name)}</span>
          <span class="badge risk-${esc(t.risk.toLowerCase())}">${esc(t.risk)}</span>
        </label>`).join("")}
    </div>`).join("");
}

function applyAdversary(groupId) {
  ENG_TTPS.clear();
  const a = (STATE.adversaries || []).find((x) => x.group_id === groupId);
  if (a) a.tactics.forEach((g) => g.techniques.forEach((t) => ENG_TTPS.add(t.technique_id)));
  renderTtps();
  buildPreview();
}

function engPayload() {
  const name = $("#eng-exercise").value.trim();
  return {
    client: $("#eng-client").value.trim(),
    exercise: name,
    filename: name,
    max_risk: $("#eng-risk").value,
    allowed_hosts: splitList($("#eng-hosts").value),
    allowed_cidrs: splitList($("#eng-cidrs").value),
    excluded_hosts: splitList($("#eng-excluded").value),
    allowed_ports: splitList($("#eng-ports").value),
    window_start: $("#eng-wstart").value,
    window_end: $("#eng-wend").value,
    siem_sources: splitList($("#eng-siem").value),
    kill_switch_authority: splitList($("#eng-kill").value),
    seeded_facts: String($("#eng-facts").value || "").split("\n").map((s) => s.trim()).filter(Boolean),
    allowed_techniques: Array.from(ENG_TTPS).sort(),
  };
}

function yamlList(arr) {
  if (!arr || !arr.length) return " []";
  return "\n" + arr.map((x) => `  - ${x}`).join("\n");
}
function buildPreview() {
  const p = engPayload();
  const txt =
    `client: ${p.client || "(required)"}\n` +
    `exercise: ${p.exercise || "(required)"}\n` +
    `max_risk: ${p.max_risk}\n` +
    `allowed_hosts:${yamlList(p.allowed_hosts)}\n` +
    `allowed_cidrs:${yamlList(p.allowed_cidrs)}\n` +
    `excluded_hosts:${yamlList(p.excluded_hosts)}\n` +
    `allowed_ports:${yamlList(p.allowed_ports)}\n` +
    `window_start: ${p.window_start || "(required)"}\n` +
    `window_end: ${p.window_end || "(required)"}\n` +
    `siem_sources:${yamlList(p.siem_sources)}\n` +
    `kill_switch_authority:${yamlList(p.kill_switch_authority)}\n` +
    `seeded_facts:${yamlList(p.seeded_facts)}\n` +
    `allowed_techniques (${p.allowed_techniques.length}):${yamlList(p.allowed_techniques)}\n` +
    `signature: ""   # unsigned draft — cannot run until signed`;
  $("#eng-preview").textContent = txt;
}

async function saveEngagement(thenRun = false) {
  const p = engPayload();
  if (!p.client || !p.exercise) { toast("client and engagement name are required"); return; }
  if (!p.allowed_techniques.length && !confirm("No TTPs selected — save anyway?")) return;
  try {
    const r = await fetch("/api/engagement", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify(p),
    });
    const j = await r.json();
    if (!r.ok) { toast("error: " + (j.error || r.status)); return; }
    $("#eng-preview").textContent = j.yaml;
    const done = $("#eng-done");
    done.style.display = "block";
    done.innerHTML = `Saved <strong>${esc(j.path)}</strong> ${j.overwrote ? "(overwrote)" : ""} as an unsigned draft.
      No signing needed to try it below. To run it <em>for real</em> later, sign it from the CLI:<div class="cmdline" style="margin-top:8px">
      <code>${esc(j.sign_hint)}</code>
      <button class="btn ghost" onclick="copyCmd(this)" data-cmd="${esc(j.sign_hint)}">copy</button></div>`;
    toast("draft saved: " + j.path);
    if (thenRun) runSimulated(j.path);
    else load();   // refresh the scopes list in Control
  } catch (err) { toast("error: " + err.message); }
}

// End-to-end SIMULATED run: executes the real loop with simulated backends
// (no lab), writes to the simulation store, and flips the boards to show it.
async function runSimulated(path) {
  const done = $("#eng-done");
  done.style.display = "block";
  done.innerHTML = `<div class="empty">running simulated end-to-end&hellip;</div>`;
  try {
    const r = await fetch("/api/run", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ scope: path }),
    });
    const j = await r.json();
    if (!r.ok) { done.innerHTML = `<div class="empty">error: ${esc(j.error || r.status)}</div>`; return; }
    const rows = j.reports.map((x) => `<tr>
      <td>${esc(x.technique_id)}</td>
      <td>${x.denied ? `<span class="chip r-not_logged">denied</span>` : resultChip(x.result)}</td>
      <td>${fmtTtd(x.ttd)}</td><td class="muted">${esc(x.explanation || "")}</td></tr>`).join("");
    done.innerHTML = `<strong>Simulated run complete</strong> &middot; ${j.covered}/${j.runs} alerted or blocked &middot;
      exercise <span class="mono">${esc(j.exercise)}</span>, client <span class="mono">${esc(j.client)}</span>
      &middot; written to the <strong>simulation</strong> store (production data untouched).
      ${j.stopped_by_kill_switch ? ` &middot; <span class="k-review">kill switch engaged</span>` : ""}
      <table style="margin-top:10px"><thead><tr><th>Technique</th><th>Result</th><th>TTD</th><th>Explanation</th></tr></thead>
      <tbody>${rows}</tbody></table>
      <div style="margin-top:8px">Data source switched to <strong>simulation</strong> — open <strong>Overview</strong> / <strong>Adversary</strong> to see it on the boards.</div>`;
    SOURCE = "simulation";
    load();
  } catch (err) { done.innerHTML = `<div class="empty">error: ${esc(err.message)}</div>`; }
}

// ---- agents ---------------------------------------------------------
function allExercises() {
  const out = [];
  STATE.clients.forEach((c) => c.exercises.forEach((e) => out.push(e.id)));
  return Array.from(new Set(out));
}

// Replace stored exercise ids inside free text with their English display name.
function prettyExerciseIds(text) {
  let s = String(text == null ? "" : text);
  allExercises().sort((a, b) => b.length - a.length).forEach((id) => {
    s = s.split(id).join(prettyExercise(id));
  });
  return s;
}

function renderAgentsTab() {
  const sel = $("#agent-exercise");
  const cur = sel.value;
  sel.innerHTML = allExercises().map((e) =>
    `<option value="${esc(e)}">${esc(prettyExercise(e))}</option>`).join("");
  if (cur) sel.value = cur;

  const llm = STATE.llm || { available: false, models: [], default_model: "", max_tokens: 0, max_calls: 0 };
  const ms = $("#agent-model");
  const mcur = ms.value;
  ms.innerHTML = `<option value="deterministic">deterministic (no LLM)</option>` +
    (llm.models || []).map((m) => `<option value="${esc(m)}">${esc(m)}${m === llm.default_model ? " (default)" : ""}</option>`).join("");
  ms.value = mcur || "deterministic";

  const st = $("#agent-llm-status");
  if (llm.available) {
    st.innerHTML = `Claude ready &middot; cost guard: ${esc(llm.max_tokens)} max tokens, ${esc(llm.max_calls)} calls/run.
      Selecting a model spends API credits; <strong>deterministic</strong> is free. Proposals are never auto-applied.`;
  } else {
    st.innerHTML = `Claude not configured &mdash; add <span class="mono">ANTHROPIC_API_KEY</span> to <span class="mono">.env</span> to enable models.
      Deterministic agents work now (no cost).`;
  }
}

async function runAgent(kind) {
  const ex = $("#agent-exercise").value;
  const model = $("#agent-model").value || "deterministic";
  if (!ex) { toast("pick an exercise"); return; }
  const via = (model && model !== "deterministic") ? " via " + model : "";
  const out = $("#agent-out");
  out.innerHTML = `<div class="empty">running ${esc(kind)}${esc(via)}&hellip;</div>`;
  try {
    const r = await fetch("/api/agent/" + kind, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ exercise: ex, model, source: SOURCE }),
    });
    const j = await r.json();
    if (!r.ok) { out.innerHTML = `<div class="empty">error: ${esc(j.error || r.status)}</div>`; return; }
    let head;
    if (j.engine === "claude") {
      const u = j.usage || {};
      head = `<div class="safe-note">Proposed by <strong>Claude</strong> (<span class="mono">${esc(j.model)}</span>)
        &middot; ${u.input_tokens || 0} in / ${u.output_tokens || 0} out tokens
        &middot; ${u.calls_made || 0}/${u.max_calls || 0} calls this run. Grounded on the deterministic output &mdash; a proposal, not applied.</div>`;
    } else {
      head = `<div class="safe-note">Deterministic agent (no LLM, no cost).${j.note ? " " + esc(j.note) : ""}</div>`;
    }
    out.innerHTML = head + `<pre>${esc(prettyExerciseIds(j.text))}</pre>`;
  } catch (err) { out.innerHTML = `<div class="empty">error: ${esc(err.message)}</div>`; }
}

// ---- campaigns ------------------------------------------------------
function statusClass(s) {
  return ({ running: "r-logged", completed: "r-alerted", killed: "r-not_logged",
    paused: "r-logged", pending: "r-not_measured", error: "r-not_logged" })[s] || "r-not_measured";
}
function renderCampaigns() {
  // scope picker for the simulated-campaign launcher
  const scopes = STATE.scopes || [];
  const ss = $("#camp-scope");
  const scur = ss.value;
  ss.innerHTML = scopes.length
    ? scopes.map((s) => `<option value="${esc(s.name)}">${esc(s.name)}${s.signed ? " 🔒" : ""}</option>`).join("")
    : `<option value="">(no scopes — create one in Build)</option>`;
  if (scur) ss.value = scur;

  const host = $("#campaigns-out");
  const cs = STATE.campaigns || [];
  if (!cs.length) {
    host.innerHTML = `<div class="empty">no campaigns yet &mdash; launch one with
      <span class="mono">aidversary campaign run</span> (signed scope)</div>`;
    return;
  }
  const rows = cs.map((c) => `<tr>
    <td class="mono">${esc(c.campaign_id)}</td>
    <td>${esc(prettyExercise(c.exercise))}</td>
    <td><span class="chip ${statusClass(c.status)}">${esc(c.status)}</span></td>
    <td class="mono">${esc(c.cycles_done)}${c.max_cycles != null ? " / " + esc(c.max_cycles) : " / &infin;"}</td>
    <td class="mono">${esc(c.interval_seconds)}s</td>
    <td class="mono muted">${esc(c.scope_hash)}</td></tr>`).join("");
  host.innerHTML = `<table><thead><tr><th>Campaign</th><th>Exercise</th><th>Status</th>
    <th>Cycles</th><th>Interval</th><th>Scope</th></tr></thead><tbody>${rows}</tbody></table>`;
}

async function runCampaign() {
  const scope = $("#camp-scope").value;
  const cycles = parseInt($("#camp-cycles").value || "3", 10);
  if (!scope) { toast("pick a scope (create one in Build)"); return; }
  const s = $("#camp-status");
  s.innerHTML = `<div class="empty">running simulated campaign (${cycles} cycles)&hellip;</div>`;
  try {
    const r = await fetch("/api/campaign/simulate", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ scope, cycles }),
    });
    const j = await r.json();
    if (!r.ok) { s.innerHTML = `<div class="empty">error: ${esc(j.error || r.status)}</div>`; return; }
    s.innerHTML = `Campaign <span class="mono">${esc(j.campaign_id)}</span> &middot; <strong>${esc(j.status)}</strong>
      &middot; ${esc(j.cycles_done)} cycles written to the simulation store. Showing simulation data &mdash; check Overview for the burndown.`;
    SOURCE = "simulation";
    load();
  } catch (err) { s.innerHTML = `<div class="empty">error: ${esc(err.message)}</div>`; }
}

// ---- activity (audit trace feed) ------------------------------------
function renderActivity() {
  const acts = STATE.activity || [];
  const actors = Array.from(new Set(acts.map((a) => a.actor).filter(Boolean))).sort();
  const sel = $("#act-actor");
  const cur = sel.value;
  sel.innerHTML = `<option value="">all actors</option>` +
    actors.map((a) => `<option value="${esc(a)}">${esc(a)}</option>`).join("");
  if (cur) sel.value = cur;
  drawActivity();
}
function drawActivity() {
  const acts = STATE.activity || [];
  const fa = $("#act-actor").value;
  const fh = $("#act-high").checked;
  const fq = ($("#act-q").value || "").toLowerCase();
  const rows = acts.filter((a) => {
    if (fa && a.actor !== fa) return false;
    if (fh && a.priority !== "high") return false;
    if (fq) {
      const hay = `${a.actor} ${a.event} ${a.technique} ${a.host} ${a.exercise} ${a.detail}`.toLowerCase();
      if (!hay.includes(fq)) return false;
    }
    return true;
  });
  const host = $("#activity-out");
  if (!rows.length) { host.innerHTML = `<div class="empty">no matching activity</div>`; return; }
  const body = rows.map((a) => `<tr class="${a.priority === "high" ? "hi" : ""}">
    <td class="mono muted">${esc((a.at || "").replace("T", " ").slice(0, 19))}</td>
    <td><span class="actor">${esc(a.actor || "?")}</span></td>
    <td class="mono">${esc(a.event)}</td>
    <td>${a.technique ? `<span class="mono">${esc(a.technique)}</span>` : ""}</td>
    <td>${esc(a.host || "")}</td>
    <td class="muted" style="font-size:12px">${esc(a.detail || "")}</td></tr>`).join("");
  host.innerHTML = `<table><thead><tr><th>When (UTC)</th><th>Actor</th><th>Event</th>
    <th>Technique</th><th>Host</th><th>Detail</th></tr></thead><tbody>${body}</tbody></table>
    <p class="hint" style="margin-top:8px">${rows.length} of ${acts.length} entries</p>`;
}

// ---- control --------------------------------------------------------
function renderControl() {
  const lab = STATE.lab || {};
  const ok = (b) => b ? `<span class="chip r-alerted">ready</span>` : `<span class="chip r-not_logged">missing</span>`;
  const signed = (STATE.scopes || []).filter((s) => s.signed).length;
  $("#lab-readiness").innerHTML = `
    <h3>Live-lab readiness</h3>
    <p class="hint">What a REAL run needs. These stay in the CLI on purpose — the browser never fires live-lab actions.</p>
    <table><tbody>
      <tr><td>Scope signing key</td><td>${ok(lab.signing_key)}</td><td class="muted">AIDVERSARY_SCOPE_SIGNING_KEY</td></tr>
      <tr><td>Signed scopes available</td><td>${signed ? `<span class="chip r-alerted">${signed}</span>` : `<span class="chip r-not_logged">0</span>`}</td><td class="muted">sign a draft from Build via the CLI</td></tr>
      <tr><td>Splunk (SIEM)</td><td>${ok(lab.splunk_configured)}</td><td class="muted">AIDVERSARY_SPLUNK_HOST + token</td></tr>
      <tr><td>WinRM (execution)</td><td>${ok(lab.winrm_configured)}</td><td class="muted">AIDVERSARY_WINRM_USER + password</td></tr>
    </tbody></table>`;

  const p = $("#profiles-out");
  p.innerHTML = STATE.profiles.length ? STATE.profiles.map((pr) => `
    <div style="margin-bottom:10px">
      <div><span class="badge">${esc(pr.group_id)}</span> <strong>${esc(pr.name)}</strong></div>
      <div class="muted mono" style="font-size:12px">${esc(pr.tactics || "(global order)")}</div>
      <div class="muted mono" style="font-size:12px">${esc(pr.procedures)} procedures</div>
    </div>`).join("") : `<div class="empty">no profiles</div>`;

  const s = $("#scopes-out");
  s.innerHTML = STATE.scopes.length ? STATE.scopes.map((f) =>
    `<div class="mono" style="font-size:12px;padding:3px 0">${f.signed ? "&#128274; " : ""}${esc(f.name)}</div>`).join("")
    : `<div class="empty">no scope files</div>`;

  const scopeExample = (STATE.scopes.find((f) => f.signed) || STATE.scopes[0] || { name: "scopes/your_scope.signed.yaml" }).name;
  $("#control-cmds").innerHTML = `
    <h3>Launch &amp; deploy</h3>
    <div class="safe-note">Safe (no lab, deterministic, read-only): agent proposals and dashboard regeneration can be run from the <strong>Agents</strong> tab.</div>
    <p class="hint">Simulated pass (touches nothing):</p>
    ${cmd(`python -m aidversary.cli run --scope ${scopeExample}`)}
    <div class="danger-note"><strong>Live lab.</strong> These run real emulation / write to Splunk. Run them in a console so the signed scope, kill switch and confirmation stay in the loop:</div>
    ${cmd(`python -m aidversary.cli run --scope ${scopeExample} --real --wait-min 75`)}
    ${cmd(`python -m aidversary.cli detections deploy --technique T1057`)}
    ${cmd(`python -m aidversary.cli campaign run --scope ${scopeExample} --campaign-id c1 --cycles 3 --interval 300 --real`)}`;
}

function cmd(text) {
  return `<div class="cmdline"><code>${esc(text)}</code>
    <button class="btn ghost" onclick="copyCmd(this)" data-cmd="${esc(text)}">copy</button></div>`;
}
function copyCmd(btn) {
  navigator.clipboard.writeText(btn.dataset.cmd).then(() => toast("copied")).catch(() => toast("copy failed"));
}

// ---- trace ----------------------------------------------------------
function renderTrace() {
  const o = $("#trace-out");
  o.innerHTML = `<div class="row" style="margin-bottom:12px">
      <span class="pill"><span class="dot ${STATE.trace.ok ? "ok" : "bad"}"></span>
        ${STATE.trace.ok ? "chain verified" : "chain BROKEN"}</span></div>
    <pre>${esc(STATE.trace.detail || "(no detail)")}</pre>`;
}

// ---- view switching -------------------------------------------------
function switchView(name) {
  $$(".tab").forEach((t) => t.classList.toggle("active", t.dataset.view === name));
  $$(".view").forEach((v) => v.classList.toggle("active", v.id === "view-" + name));
}

// ---- wire up --------------------------------------------------------
document.addEventListener("click", (e) => {
  const tab = e.target.closest(".tab");
  if (tab) switchView(tab.dataset.view);
  const ab = e.target.closest("[data-agent]");
  if (ab) runAgent(ab.dataset.agent);
  if (e.target.closest("a")) return;   // let ATT&CK links through without toggling
  const mc = e.target.closest(".mcell");
  if (mc) { showTechnique(mc.dataset.tid); return; }
  const tc = e.target.closest(".tcard");
  if (tc) {
    const k = tc.dataset.tk;
    if (OPEN_TECHS.has(k)) { OPEN_TECHS.delete(k); tc.classList.remove("open"); }
    else { OPEN_TECHS.add(k); tc.classList.add("open"); }
  }
});
$("#adv-select").addEventListener("change", (e) => { CURRENT_ADV = e.target.value; renderAdversaryBoard(); });
$("#refresh").onclick = () => { load(); toast("refreshed"); };

// auto-refresh (live mode)
function setLive(on) {
  LIVE = on;
  const btn = $("#live-btn");
  btn.classList.toggle("on", on);
  btn.innerHTML = `<span class="dot ${on ? "ok" : ""}"></span> live ${on ? "on" : "off"}`;
  if (LIVE_TIMER) { clearInterval(LIVE_TIMER); LIVE_TIMER = null; }
  if (on) LIVE_TIMER = setInterval(() => { if (!document.hidden) load(); }, LIVE_MS);
}
$("#live-btn").onclick = () => setLive(!LIVE);
$("#src-btn").onclick = () => { SOURCE = (SOURCE === "simulation") ? "production" : "simulation"; load(); };
$("#act-actor").onchange = drawActivity;
$("#act-high").onchange = drawActivity;
$("#act-q").oninput = drawActivity;
$("#camp-run").onclick = runCampaign;
window.copyCmd = copyCmd;

load();
