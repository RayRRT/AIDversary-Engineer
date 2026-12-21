"use strict";

// AIDversary operator console - front-end, shared base.
//
// Deterministic: the front-end only renders what /api/state returns. No logic
// that judges coverage lives here; that stays in the Python core.
//
// Architecture: this is a classic (non-module) multi-file SPA. Scripts share
// one global scope and are loaded in order by index.html:
//   base.js  -> shared state, helpers, data load, sidebar, view switching
//   <view>.js (one per tab) -> pure render functions, no top-level execution
//   boot.js  -> event wiring + the initial load()
// Add a view: create web/js/<view>.js with its render fn, call it from render()
// below, and add its <script> tag to index.html before boot.js.

// ---- shared state ---------------------------------------------------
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

// ---- shared helpers -------------------------------------------------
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

// Shared KPI tile (overview + adversary board).
function kpi(v, l, cls = "") {
  return `<div class="kpi ${cls}"><div class="v">${esc(v)}</div><div class="l">${esc(l)}</div></div>`;
}

// https://attack.mitre.org/techniques/T1059/001/  (adversary board + matrix)
function attackUrl(tid) {
  const parts = String(tid).split(".");
  return `https://attack.mitre.org/techniques/${parts[0]}/${parts[1] ? parts[1] + "/" : ""}`;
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
  applyViewer();
  renderAssess();
  renderOverview();
  renderAdversary();
  renderMatrix();
  renderBuild();
  renderAgentsTab();
  renderUsage();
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

// ---- RBAC viewer: a tenant-scoped user only sees their Overview ------
function applyViewer() {
  const v = STATE.viewer || { is_admin: true };
  const pill = $("#viewer-pill");
  if (v.is_admin) {
    $$(".tab").forEach((t) => { t.style.display = ""; });
    if (pill) pill.style.display = "none";
    return;
  }
  // tenant-scoped user: show only the Overview tab
  $$(".tab").forEach((t) => { t.style.display = (t.dataset.view === "overview") ? "" : "none"; });
  if (pill) { pill.style.display = ""; pill.textContent = "tenant: " + (v.tenant || "?"); }
  const ov = document.querySelector('.tab[data-view="overview"]');
  if (ov && !ov.classList.contains("active")) switchView("overview");
}

// ---- view switching -------------------------------------------------
function switchView(name) {
  $$(".tab").forEach((t) => t.classList.toggle("active", t.dataset.view === name));
  $$(".view").forEach((v) => v.classList.toggle("active", v.id === "view-" + name));
}
