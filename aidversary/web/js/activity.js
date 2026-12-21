"use strict";

// Activity tab: the hash-chained audit trace as a filterable feed.
// renderActivity() rebuilds the actor filter on each load; drawActivity()
// re-filters without a reload and is wired to the filter controls in boot.js.
// Shared helpers come from base.js.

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
