"use strict";

// Build tab: author an engagement as an UNSIGNED draft scope (no signing, no
// lab) and optionally run it end-to-end against the simulated backends.
// renderBuild() builds the form once (BUILD_READY guard) and wires the tab's
// own input/change listeners. Shared helpers come from base.js.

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
