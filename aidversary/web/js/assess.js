"use strict";

// New assessment: a guided, step-by-step wizard to create an assessment for a
// client. It authors an UNSIGNED draft scope (no lab) and can run it in
// SIMULATION, reusing the same endpoints as the Build tab (/api/engagement,
// /api/run). The Build tab stays as the advanced/raw form. Shared helpers
// (field, splitList, yamlList, dtLocal, esc, toast, resultChip, fmtTtd) and
// global STATE/SOURCE come from base.js / build.js (loaded earlier).

const WIZ = { step: 0, ready: false, ttps: new Set(), created: null };
const WIZ_STEPS = [
  { key: "client", title: "Client",
    tip: "An assessment belongs to a client and groups that client's exercises. Give it a client name and a short name for this engagement." },
  { key: "rules", title: "Scope & rules",
    tip: "The authorization boundary: the time window, which hosts/networks/ports are in play, and the maximum risk allowed. The guardrail enforces every one of these." },
  { key: "ttps", title: "Techniques",
    tip: "The MITRE ATT&CK techniques this assessment is allowed to run. Pick an adversary to pre-select its set, or tick techniques by hand." },
  { key: "review", title: "Review & create",
    tip: "Review the scope and create it as an unsigned draft. Nothing touches the lab — the draft just lives in the scopes folder until you sign it." },
  { key: "try", title: "Try",
    tip: "Run the assessment end-to-end against simulated backends (no lab) to see the result on the boards. Going to a real run stays in the CLI." },
];

function wizTip(text) {
  return `<span class="help" data-tip="${esc(text)}">?</span>`;
}

// Field with an inline hover help marker (own ids so they persist per step).
function wizField(id, label, value, tip, type = "text") {
  return `<div class="fld">
    <label for="${id}">${esc(label)}${tip ? wizTip(tip) : ""}</label>
    <input id="${id}" type="${type}" value="${esc(value)}"></div>`;
}

function renderAssess() {
  showStepper();
  if (WIZ.ready || !STATE.catalog) return;

  const names = STATE.client_names || [];
  const advs = STATE.adversaries || [];
  const now = new Date();
  const end = new Date(now.getTime()); end.setFullYear(end.getFullYear() + 1);
  const advOpts = `<option value="">— none (custom) —</option>` +
    advs.map((a) => `<option value="${esc(a.group_id)}">${esc(a.name)} (${esc(a.group_id)})</option>`).join("");
  const riskOpts = ["R0", "R1", "R2", "R3", "R4"].map((r) =>
    `<option value="${r}"${r === "R1" ? " selected" : ""}>${r}</option>`).join("");

  $("#wiz-body").innerHTML = `
    <!-- step 0: client -->
    <div class="wiz-panel active" data-step="0">
      <h3>Who is this assessment for?${wizTip(WIZ_STEPS[0].tip)}</h3>
      <div class="fld"><label for="wiz-client">Client ${wizTip("The organization or lab you are assessing. Reused across its engagements.")}</label>
        <input id="wiz-client" list="wiz-clients" value="${esc(names[0] || "evilcorp")}">
        <datalist id="wiz-clients">${names.map((n) => `<option value="${esc(n)}">`).join("")}</datalist></div>
      ${wizField("wiz-exercise", "Engagement name", "", "A short name for this run, e.g. q1-baseline. Becomes the scope exercise and file name.")}
    </div>

    <!-- step 1: scope & rules -->
    <div class="wiz-panel" data-step="1">
      <h3>Scope &amp; rules${wizTip(WIZ_STEPS[1].tip)}</h3>
      <div class="grid">
        <div>
          <div class="fld"><label for="wiz-risk">Max risk ${wizTip("Risk ceiling R0–R4. R0 read-only, R1 discovery, R2 needs cleanup, R3 credential access (e.g. Kerberoasting), R4 highest. The guardrail blocks anything above this.")}</label>
            <select id="wiz-risk">${riskOpts}</select></div>
          ${wizField("wiz-hosts", "Allowed hosts", "evildev, evildc1", "Hostnames the run may target. Anything else is denied.")}
          ${wizField("wiz-cidrs", "Allowed CIDRs", "192.168.1.0/24", "IP ranges allowed, in addition to the hosts above.")}
          ${wizField("wiz-excluded", "Excluded hosts", "", "Never touched, even if they match an allowed host/CIDR. Exclusions win.")}
          ${wizField("wiz-ports", "Allowed ports", "5985, 5986, 22, 8089, 389, 88", "Network ports the run may use (WinRM, SSH, Splunk, LDAP, Kerberos…).")}
        </div>
        <div>
          ${wizField("wiz-wstart", "Window start", dtLocal(now), "The scope is only valid inside this window; the guardrail refuses runs outside it.", "datetime-local")}
          ${wizField("wiz-wend", "Window end", dtLocal(end), "When authorization expires. After this the scope is dead.", "datetime-local")}
          ${wizField("wiz-siem", "SIEM sources", "splunk", "Which SIEM(s) measure detection for this assessment.")}
          ${wizField("wiz-kill", "Kill-switch authority", "ray", "Who may trip the fail-closed kill switch that halts the run.")}
          <div class="fld"><label for="wiz-facts">Seeded facts ${wizTip("Assumed-breach starting state, one per line, e.g. initial_access(evildev). The planner starts from these.")}</label>
            <textarea id="wiz-facts" rows="3">initial_access(evildev)
credential(evilcorp, jdoe)</textarea></div>
        </div>
      </div>
    </div>

    <!-- step 2: techniques -->
    <div class="wiz-panel" data-step="2">
      <h3>Techniques in play${wizTip(WIZ_STEPS[2].tip)}</h3>
      <div class="row" style="align-items:flex-end; justify-content:space-between; gap:14px">
        <div class="fld" style="max-width:420px; flex:1; margin:0"><label for="wiz-adv">Adversary (optional) ${wizTip("An ATT&CK group (e.g. APT29). Picking one pre-selects its technique set; you can still adjust below.")}</label>
          <select id="wiz-adv">${advOpts}</select></div>
        <div class="row" style="gap:10px"><span class="pill" id="wiz-ttp-count">0 selected</span>
          <button class="btn ghost" data-ttp-clear>Clear</button></div>
      </div>
      <p class="hint" style="margin:10px 0 14px">Click a technique to include it (= <span class="mono">scope.allowed_techniques</span>).
        Border colour = risk: <span class="badge risk-r1">R1</span> safe &rarr; <span class="badge risk-r3">R3</span> sensitive.</p>
      <div id="wiz-ttps" class="empty">loading&hellip;</div>
    </div>

    <!-- step 3: review & create -->
    <div class="wiz-panel" data-step="3">
      <h3>Review &amp; create${wizTip(WIZ_STEPS[3].tip)}</h3>
      <p class="hint">This is the draft scope that will be written. It is <strong>unsigned</strong> — safe, and it cannot run for real until you sign it in the CLI.</p>
      <pre id="wiz-preview" class="mono">(fill the earlier steps)</pre>
      <div class="row" style="margin-top:10px">
        <button class="btn primary" id="wiz-create">Create assessment (draft)</button>
      </div>
      <div id="wiz-created" class="safe-note" style="display:none; margin-top:12px"></div>
    </div>

    <!-- step 4: try -->
    <div class="wiz-panel" data-step="4">
      <h3>Try it${wizTip(WIZ_STEPS[4].tip)}</h3>
      <p class="hint">Run the assessment end-to-end against <strong>simulated</strong> backends (no lab, production data untouched) to see it on the boards.</p>
      <div class="row"><button class="btn primary" id="wiz-run" disabled>Run simulated</button></div>
      <div id="wiz-ran" class="empty" style="margin-top:12px">Create the draft first (step 4).</div>
      <div class="safe-note" style="margin-top:14px">
        <strong>Going real?</strong> The console never fires the lab. When you want a real run:
        sign the draft in the CLI, then use <strong>Control → Real-run preflight</strong> to check authorization and
        get the exact command. The kill switch and your confirmation stay in the loop.
      </div>
    </div>`;

  wizRenderTtps();

  // one-time wiring
  const body = $("#wiz-body");
  body.addEventListener("click", (e) => {
    const pick = e.target.closest(".tpick");
    if (pick) { wizToggleTtp(pick.dataset.ttp); return; }
    const all = e.target.closest("[data-ttp-all]");
    if (all) { wizToggleTactic(all.dataset.ttpAll); return; }
    if (e.target.closest("[data-ttp-clear]")) { WIZ.ttps.clear(); wizRenderTtps(); }
  });
  body.addEventListener("change", (e) => {
    if (e.target.id === "wiz-adv") wizApplyAdversary(e.target.value);
  });
  $("#wiz-create").onclick = wizCreate;
  $("#wiz-run").onclick = wizRun;
  $("#wiz-steps").addEventListener("click", (e) => {
    const chip = e.target.closest(".wiz-step");
    if (chip) wizGoto(parseInt(chip.dataset.step, 10));
  });

  WIZ.ready = true;
  showStep(WIZ.step);
}

function showStepper() {
  const host = $("#wiz-steps");
  if (!host) return;
  host.innerHTML = WIZ_STEPS.map((s, i) => {
    const cls = i === WIZ.step ? " active" : (i < WIZ.step ? " done" : "");
    return `<div class="wiz-step${cls}" data-step="${i}" data-tip="${esc(s.tip)}">
      <span class="n">${i + 1}</span><span class="t">${esc(s.title)}</span></div>`;
  }).join("");
}

function wizRenderTtps() {
  const host = $("#wiz-ttps");
  const cat = STATE.catalog || [];
  if (!cat.length) { host.innerHTML = `<div class="empty">no catalog</div>`; return; }
  host.innerHTML = cat.map((g) => {
    const sel = g.techniques.filter((t) => WIZ.ttps.has(t.technique_id)).length;
    const allOn = sel === g.techniques.length && sel > 0;
    const cards = g.techniques.map((t) => {
      const on = WIZ.ttps.has(t.technique_id);
      const rk = esc(t.risk.toLowerCase());
      return `<div class="tpick risk-${rk}${on ? " sel" : ""}" data-ttp="${esc(t.technique_id)}" title="${esc(t.name)}">
        <div class="tpick-top"><span class="mono">${esc(t.technique_id)}</span>
          <span class="badge risk-${rk}">${esc(t.risk)}</span></div>
        <div class="tpick-name">${esc(t.name)}</div></div>`;
    }).join("");
    return `<div class="tsection">
      <div class="tsection-h"><span>${esc(g.label)}</span><span class="badge">${sel}/${g.techniques.length}</span>
        <button class="btn ghost tsel" data-ttp-all="${esc(g.label)}">${allOn ? "none" : "all"}</button></div>
      <div class="tgrid">${cards}</div></div>`;
  }).join("");
  const n = WIZ.ttps.size;
  const c = $("#wiz-ttp-count");
  if (c) c.textContent = `${n} selected`;
}

function wizToggleTtp(tid) {
  if (WIZ.ttps.has(tid)) WIZ.ttps.delete(tid); else WIZ.ttps.add(tid);
  wizRenderTtps();
}

function wizToggleTactic(label) {
  const g = (STATE.catalog || []).find((x) => x.label === label);
  if (!g) return;
  const allOn = g.techniques.every((t) => WIZ.ttps.has(t.technique_id));
  g.techniques.forEach((t) => { if (allOn) WIZ.ttps.delete(t.technique_id); else WIZ.ttps.add(t.technique_id); });
  wizRenderTtps();
}

function wizApplyAdversary(groupId) {
  WIZ.ttps.clear();
  const a = (STATE.adversaries || []).find((x) => x.group_id === groupId);
  if (a) a.tactics.forEach((g) => g.techniques.forEach((t) => WIZ.ttps.add(t.technique_id)));
  wizRenderTtps();
}

function wizPayload() {
  const name = ($("#wiz-exercise").value || "").trim();
  return {
    client: ($("#wiz-client").value || "").trim(),
    exercise: name, filename: name,
    max_risk: $("#wiz-risk").value,
    allowed_hosts: splitList($("#wiz-hosts").value),
    allowed_cidrs: splitList($("#wiz-cidrs").value),
    excluded_hosts: splitList($("#wiz-excluded").value),
    allowed_ports: splitList($("#wiz-ports").value),
    window_start: $("#wiz-wstart").value,
    window_end: $("#wiz-wend").value,
    siem_sources: splitList($("#wiz-siem").value),
    kill_switch_authority: splitList($("#wiz-kill").value),
    seeded_facts: String($("#wiz-facts").value || "").split("\n").map((s) => s.trim()).filter(Boolean),
    allowed_techniques: Array.from(WIZ.ttps).sort(),
  };
}

function wizPreview() {
  const p = wizPayload();
  $("#wiz-preview").textContent =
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
}

// Validate the current step before moving forward. Returns true if ok.
function wizValidate(step) {
  if (step === 0) {
    if (!($("#wiz-client").value || "").trim() || !($("#wiz-exercise").value || "").trim()) {
      toast("client and engagement name are required"); return false;
    }
  }
  if (step === 1) {
    if (!$("#wiz-wstart").value || !$("#wiz-wend").value) { toast("set the window"); return false; }
  }
  if (step === 2 && WIZ.ttps.size === 0) {
    if (!confirm("No techniques selected — continue anyway?")) return false;
  }
  return true;
}

function showStep(n) {
  WIZ.step = Math.max(0, Math.min(n, WIZ_STEPS.length - 1));
  $$(".wiz-panel", $("#wiz-body")).forEach((p) =>
    p.classList.toggle("active", parseInt(p.dataset.step, 10) === WIZ.step));
  if (WIZ.step === 3) wizPreview();
  showStepper();
  renderWizNav();
}

// Move forward only through validation; backward/jump freely.
function wizGoto(n) {
  if (n > WIZ.step) {
    for (let s = WIZ.step; s < n; s++) if (!wizValidate(s)) return;
  }
  showStep(n);
}

function renderWizNav() {
  const nav = $("#wiz-nav");
  const back = WIZ.step > 0
    ? `<button class="btn ghost" data-wiz-nav="back">&larr; Back</button>` : `<span></span>`;
  const next = WIZ.step < WIZ_STEPS.length - 1
    ? `<button class="btn" data-wiz-nav="next">Next &rarr;</button>` : `<span></span>`;
  nav.innerHTML = `${back}${next}`;
}

async function wizCreate() {
  const p = wizPayload();
  if (!p.client || !p.exercise) { toast("client and engagement name are required"); return; }
  if (!p.allowed_techniques.length && !confirm("No techniques selected — create anyway?")) return;
  const done = $("#wiz-created");
  try {
    const r = await fetch("/api/engagement", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify(p),
    });
    const j = await r.json();
    if (!r.ok) { toast("error: " + (j.error || r.status)); return; }
    WIZ.created = j.path;
    $("#wiz-preview").textContent = j.yaml;
    done.style.display = "block";
    done.innerHTML = `Created <strong>${esc(j.path)}</strong> as an unsigned draft.
      Move to <strong>Try</strong> to run it in simulation. To run it for real later, sign it in the CLI:
      <div class="cmdline" style="margin-top:8px"><code>${esc(j.sign_hint)}</code>
      <button class="btn ghost" onclick="copyCmd(this)" data-cmd="${esc(j.sign_hint)}">copy</button></div>`;
    const runBtn = $("#wiz-run");
    runBtn.disabled = false;
    $("#wiz-ran").innerHTML = `Ready to run <span class="mono">${esc(j.path)}</span>.`;
    toast("draft created: " + j.path);
    showStep(4);
  } catch (err) { toast("error: " + err.message); }
}

async function wizRun() {
  if (!WIZ.created) { toast("create the draft first"); return; }
  const out = $("#wiz-ran");
  out.className = "";
  out.innerHTML = `<div class="empty">running simulated end-to-end&hellip;</div>`;
  try {
    const r = await fetch("/api/run", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ scope: WIZ.created }),
    });
    const j = await r.json();
    if (!r.ok) { out.innerHTML = `<div class="empty">error: ${esc(j.error || r.status)}</div>`; return; }
    const rows = j.reports.map((x) => `<tr>
      <td>${esc(x.technique_id)}</td>
      <td>${x.denied ? `<span class="chip r-not_logged">denied</span>` : resultChip(x.result)}</td>
      <td>${fmtTtd(x.ttd)}</td><td class="muted">${esc(x.explanation || "")}</td></tr>`).join("");
    out.innerHTML = `<strong>Simulated run complete</strong> &middot; ${j.covered}/${j.runs} alerted or blocked
      &middot; exercise <span class="mono">${esc(j.exercise)}</span>
      ${j.stopped_by_kill_switch ? `&middot; <span class="k-review">kill switch engaged</span>` : ""}
      <table style="margin-top:10px"><thead><tr><th>Technique</th><th>Result</th><th>TTD</th><th>Explanation</th></tr></thead>
      <tbody>${rows}</tbody></table>
      <div style="margin-top:8px">Data source switched to <strong>simulation</strong> — open
      <strong>Overview</strong> / <strong>Adversary</strong> to see it on the boards.</div>`;
    SOURCE = "simulation";
    load();
  } catch (err) { out.innerHTML = `<div class="empty">error: ${esc(err.message)}</div>`; }
}
