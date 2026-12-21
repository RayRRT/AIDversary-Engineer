"use strict";

// Agents tab: deterministic propose-only agents, optionally grounded through a
// selected Claude model. They PROPOSE, never apply; no LLM runs in the core.
// runAgent() is invoked from boot.js via the [data-agent] click delegate.
// Shared helpers come from base.js.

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
