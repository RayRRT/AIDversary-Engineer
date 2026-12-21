"use strict";

// Campaigns tab: continuous purple-team. Real campaigns stay in the CLI (signed
// scope); here you can launch a SIMULATED campaign (no lab) to watch the
// burndown move cycle by cycle. runCampaign() is wired in boot.js.
// Shared helpers come from base.js.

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
  const rows = cs.map((c) => {
    const done = c.status === "completed" || c.status === "killed" || c.status === "error";
    const canResume = !done;
    const resumeLabel = (c.cycles_done > 0 && c.status !== "pending") ? "Resume" : "Start";
    const actions = `
      <button class="btn ghost" data-camp-action="advance" data-camp-id="${esc(c.campaign_id)}"${canResume ? "" : " disabled"}>${resumeLabel}</button>
      <button class="btn ghost" data-camp-action="reset" data-camp-id="${esc(c.campaign_id)}">Reset</button>`;
    return `<tr>
    <td class="mono">${esc(c.campaign_id)}</td>
    <td>${esc(prettyExercise(c.exercise))}</td>
    <td><span class="chip ${statusClass(c.status)}">${esc(c.status)}</span></td>
    <td class="mono">${esc(c.cycles_done)}${c.max_cycles != null ? " / " + esc(c.max_cycles) : " / &infin;"}</td>
    <td class="mono">${esc(c.interval_seconds)}s</td>
    <td class="mono muted">${esc(c.scope_hash)}</td>
    <td class="row" style="gap:6px">${actions}</td></tr>`;
  }).join("");
  host.innerHTML = `<table><thead><tr><th>Campaign</th><th>Exercise</th><th>Status</th>
    <th>Cycles</th><th>Interval</th><th>Scope</th><th>Control</th></tr></thead><tbody>${rows}</tbody></table>
    <p class="hint" style="margin-top:8px">Resume advances up to a batch of cycles then pauses; Reset returns it to pending.</p>`;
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

async function scheduleCampaign() {
  const scope = $("#camp-scope").value;
  const cycles = parseInt($("#camp-cycles").value || "3", 10);
  const interval = parseInt($("#camp-interval").value || "0", 10);
  if (!scope) { toast("pick a scope (create one in Build)"); return; }
  const s = $("#camp-status");
  try {
    const r = await fetch("/api/campaign/control", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action: "schedule", scope, cycles, interval_seconds: interval }),
    });
    const j = await r.json();
    if (!r.ok) { s.innerHTML = `<div class="empty">error: ${esc(j.error || r.status)}</div>`; return; }
    s.innerHTML = `Scheduled <span class="mono">${esc(j.campaign_id)}</span> &middot; <strong>${esc(j.status)}</strong>
      &middot; target ${esc(j.cycles_done)}/${esc(j.max_cycles)} cycles. Press <strong>Resume</strong> on its row to advance it.`;
    SOURCE = "simulation";
    load();
  } catch (err) { s.innerHTML = `<div class="empty">error: ${esc(err.message)}</div>`; }
}

// Resume (advance a batch) / Reset a campaign, wired via delegation in boot.js.
async function campaignControl(action, campaignId) {
  const s = $("#camp-status");
  s.innerHTML = `<div class="empty">${esc(action)} ${esc(campaignId)}&hellip;</div>`;
  try {
    const r = await fetch("/api/campaign/control", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action, campaign_id: campaignId }),
    });
    const j = await r.json();
    if (!r.ok) { s.innerHTML = `<div class="empty">error: ${esc(j.error || r.status)}</div>`; return; }
    if (action === "advance") {
      s.innerHTML = `<span class="mono">${esc(j.campaign_id)}</span> &middot; <strong>${esc(j.status)}</strong>
        &middot; ${esc(j.cycles_done)}/${esc(j.max_cycles)} cycles (ran ${esc(j.ran || 0)} this batch).
        ${j.status === "paused" ? "Press <strong>Resume</strong> again to continue." : ""}
        ${j.note ? " " + esc(j.note) : ""}`;
    } else {
      s.innerHTML = `<span class="mono">${esc(j.campaign_id)}</span> reset to <strong>${esc(j.status)}</strong>.`;
    }
    SOURCE = "simulation";
    load();
  } catch (err) { s.innerHTML = `<div class="empty">error: ${esc(err.message)}</div>`; }
}
