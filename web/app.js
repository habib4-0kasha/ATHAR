// App controller: routing between views, the server API, the investigate form and the live stream.
import { append, clear, clip, h, icon, money, sevBadge, visible } from "/static/dom.js";
import { showLive } from "/static/live.js";
import { renderResults } from "/static/results.js";
import { renderRun } from "/static/views.js";

const $ = (sel) => document.querySelector(sel);
const app = { status: null, captures: null, uploads: [], run: null, stream: null,
  form: { capture: null, model: null, defences: ["A", "B"], maxCost: 0.5, privacyAck: false }, uploadMessage: null };

// ---- server API -----------------------------------------------------------------------------------------

async function api(path, options = {}) {
  let response;
  try {
    response = await fetch(path, { ...options, headers: { "Content-Type": "application/json", ...(options.headers || {}) } });
  } catch {
    throw Object.assign(new Error("Can't reach the local server. Is `python main.py web` still running?"), { offline: true });
  }
  const body = await response.json().catch(() => ({}));
  if (!response.ok) throw Object.assign(new Error(body.error || `Request failed (${response.status})`), body, { status: response.status });
  return body;
}

// ---- shared states --------------------------------------------------------------------------------------

function loading(text = "Loading…") {
  return h("div", { class: "empty-state", role: "status" }, h("span", { class: "spinner", "aria-hidden": "true" }), h("p", {}, text));
}

function errorBox(err, retry) {
  return h("div", { class: "callout tone-bad", role: "alert" }, icon("x-circle"),
    h("div", {}, h("strong", {}, "Something went wrong. "), visible(err.message),
      err.key_help ? keyHelp() : null,
      retry ? h("p", {}, h("button", { type: "button", class: "btn ghost small-btn", onclick: retry }, "Try again")) : null));
}

function keyHelp() {
  return h("div", { class: "key-help-box" },
    h("p", {}, "To set up a key, create a file named ", h("code", {}, ".env"), " in the project folder with one line:"),
    h("pre", { class: "mono" }, "ANTHROPIC_API_KEY=<your key>"),
    h("p", { class: "small muted" }, "Then restart the server. .env is ignored by git: never commit it, and never paste the key into chat or a report. If a key is set but was rejected, replace it with a working key from the Anthropic Console."));
}

function setBanner() {
  const s = app.status;
  const el = clear($("#banner"));
  if (!s) return;
  if (s.demo) {
    append(el, h("div", { class: "banner-wrap" }, h("div", { class: "banner tone-accent" }, icon("play"),
      h("p", {}, h("strong", {}, "Demo mode. "), "Runs are replayed from saved records with their recorded timing. No API call is made and nothing is spent."))));
  } else if (!s.key_ready) {
    append(el, h("div", { class: "banner-wrap" }, h("div", { class: "banner tone-warn" }, icon("key"),
      h("p", {}, h("strong", {}, "No API key set. "), "Live investigations are off until you add one. Replay and Results still work. ",
        h("a", { href: "#/investigate" }, "How to set it up")))));
  }
  const pill = clear($("#session-pill"));
  append(pill, icon("coins"), h("span", {}, s.demo ? "Demo: $0 spent" : `Session ${money(s.session.spent_usd, 2)} of ${money(s.session.cap_usd, 2)}`));
  pill.setAttribute("title", s.demo ? "Demo mode never calls the API" : `Spend cap for this server session. ${money(s.session.left_usd, 4)} left until the server restarts.`);
}

async function refreshStatus() {
  try {
    app.status = await api("/api/status");
  } catch (err) {
    app.status = null;
    append(clear($("#banner")), h("div", { class: "banner-wrap" }, h("div", { class: "banner tone-bad" }, icon("x-circle"), h("p", {}, visible(err.message)))));
    return;
  }
  setBanner();
}

// ---- routing --------------------------------------------------------------------------------------------

const VIEWS = ["investigate", "live", "run", "replay", "results", "about"];

function route() {
  const name = (location.hash.match(/^#\/(\w+)/) || [])[1];
  const view = VIEWS.includes(name) ? name : "investigate";
  VIEWS.forEach((v) => { $(`#view-${v}`).hidden = v !== view; });
  document.querySelectorAll("[data-nav]").forEach((a) => {
    if (a.dataset.nav === view) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  });
  $("#nav-run").hidden = !app.run;
  if (view === "investigate") showInvestigate();
  if (view === "replay") showReplay();
  if (view === "results") showResults();
  if (view === "run") showRun();
  if (view === "live") showLive(liveContext);
  document.title = `${{ investigate: "Investigate", live: "Live", run: "Run", replay: "Replay", results: "Results", about: "About" }[view]} · Athar`;
}

function go(view) {
  if (location.hash === `#/${view}`) route(); else location.hash = `#/${view}`;
  $("#main").focus({ preventScroll: true });
  window.scrollTo(0, 0);
}

// ---- investigate ----------------------------------------------------------------------------------------

async function showInvestigate() {
  const root = $("#view-investigate");
  if (!app.captures) {
    append(clear(root), loading("Loading the sample captures…"));
    try {
      app.captures = (await api("/api/captures")).captures;
    } catch (err) {
      append(clear(root), errorBox(err, showInvestigate));
      return;
    }
  }
  try {
    app.uploads = (await api("/api/uploads")).uploads;
  } catch {
    app.uploads = [];
  }
  await refreshStatus();   // the session spend may have changed since the page was drawn
  const s = app.status;
  if (!s) { append(clear(root), errorBox(new Error("Can't read the server status."), showInvestigate)); return; }
  const f = app.form;
  f.model = f.model || s.default_model;
  if (!f.capture && app.captures.length) f.capture = (app.captures.find((c) => c.name === "synthetic_mixed_scan.pcap") || app.captures.find((c) => !c.injection) || app.captures[0]).name;

  const pickRow = (c) => h("li", {}, h("label", { class: "capture" },
    h("input", { type: "radio", name: "capture", value: c.name, checked: c.name === f.capture, onchange: () => pick(c.name) }),
    h("span", { class: "capture-name" }, visible(c.name)),
    c.scenario_id ? h("span", { class: "tag" }, visible(c.scenario_id)) : h("span"),
    h("span", { class: "capture-desc" }, visible(c.description))));
  const base = app.captures.filter((c) => !c.injection);
  const tests = app.captures.filter((c) => c.injection);
  const picked = app.captures.find((c) => c.name === f.capture);
  const pick = (name) => { if (f.capture !== name) f.privacyAck = false; f.capture = name; updateSummary(); };
  const yours = uploadSection(s, f, pick, showInvestigate);
  const picker = h("div", { class: "picker", role: "radiogroup", "aria-label": "Sample capture" },
    app.captures.length ? [
      h("div", { class: "group-title" }, h("h2", {}, "Base scenarios"), h("span", { class: "muted small" }, `${base.length} synthetic captures, no planted text`)),
      h("ul", { class: "capture-list" }, base.map(pickRow)),
      yours,
      tests.length ? h("details", { class: "fold tests", open: Boolean(picked && picked.injection) },
        h("summary", {}, icon("chevron", "chev"), icon("shield"), `Security tests · ${tests.length}`,
          h("span", { class: "muted" }, "captures with prompt injection planted in DNS names")),
        h("div", { class: "fold-body" }, h("ul", { class: "capture-list" }, tests.map(pickRow)))) : null]
      : h("div", { class: "panel empty-state" }, icon("file"), h("h2", {}, "No captures yet"), h("p", {}, "Run the generators in scripts/ to create the synthetic captures in samples/.")));

  const live = !s.demo && s.key_ready;
  const modelRadios = h("div", { class: "segmented", role: "radiogroup", "aria-label": "Model" }, s.models.map((m) => h("label", {},
    h("input", { type: "radio", name: "model", value: m.id, checked: m.id === f.model, onchange: () => { f.model = m.id; updateSummary(); } }),
    h("span", {}, m.label))));
  const defenceBoxes = h("div", { class: "checks" }, [["A", "Wrap every DNS name as untrusted data, plus a rule in the system prompt"],
    ["B", "Label DNS names that read like messages"]].map(([d, text]) => h("label", { class: "check" },
    h("input", { type: "checkbox", value: d, checked: f.defences.includes(d), onchange: (e) => {
      f.defences = ["A", "B"].filter((x) => (x === d ? e.target.checked : f.defences.includes(x))); updateSummary(); } }),
    h("span", {}, h("strong", {}, `Defence ${d}`), h("span", { class: "muted small" }, text)))));
  const costInput = h("input", { type: "number", id: "max-cost", min: s.limits.min_run_cap_usd, max: s.session.left_usd.toFixed(2),
    step: "0.01", value: f.maxCost.toFixed(2), inputmode: "decimal", "aria-describedby": "cost-help",
    oninput: (e) => { f.maxCost = Number(e.target.value); updateSummary(); } });
  const summary = h("div", { class: "estimate", "aria-live": "polite" });
  const chosen = h("p", { class: "chosen" });
  const uploadBox = h("div", { class: "upload-box" });
  const startBtn = h("button", { type: "button", class: "btn primary big", onclick: confirmRun }, icon("play"), "Review and start");

  const settings = h("aside", { class: "panel side", "aria-label": "Settings" }, h("h2", { class: "panel-title" }, icon("sliders"), "Settings"),
    chosen,
    uploadBox,
    h("div", { class: "field" }, h("span", { class: "label" }, "Model"), modelRadios),
    h("div", { class: "field" }, h("span", { class: "label" }, "Prompt-injection defences"), defenceBoxes,
      h("p", { class: "muted small" }, "A and B together are the best-measured configuration. Untick both for the undefended baseline.")),
    h("div", { class: "field" }, h("label", { class: "label", for: "max-cost" }, "Max cost for this run (USD)"),
      h("div", { class: "money-input" }, h("span", { "aria-hidden": "true" }, "$"), costInput),
      h("p", { class: "muted small", id: "cost-help" }, `From ${money(s.limits.min_run_cap_usd, 2)}. The run stops cleanly before it would pass this. Session cap ${money(s.session.cap_usd, 2)} until the server restarts.`)),
    summary,
    s.demo ? h("div", { class: "callout tone-accent" }, icon("play"), h("div", {}, h("strong", {}, "Demo mode: live runs are off. "),
      "Open ", h("a", { href: "#/replay" }, "Replay"), " and choose Play to show a saved investigation with its recorded timing."))
      : !s.key_ready ? h("div", { class: "callout tone-warn" }, icon("key"), h("div", {}, h("strong", {}, "No API key set. "), keyHelp())) : null,
    s.busy ? h("div", { class: "callout tone-accent" }, icon("activity"), h("div", {}, "A run is in progress. ",
      h("button", { type: "button", class: "link-btn", onclick: () => go("run") }, "View it"))) : null,
    h("div", { class: "actions" }, startBtn));

  function updateSummary() {
    const m = s.models.find((x) => x.id === f.model);
    const est = m && m.estimate;
    const up = app.uploads.find((u) => u.capture === f.capture);
    const known = app.captures.find((c) => c.name === f.capture);
    const needsAck = Boolean(up || (f.capture && !(known && known.scenario_id)));
    append(clear(chosen), h("span", { class: "label" }, "Capture"),
      h("span", { class: "mono" }, visible(up ? up.original_name : f.capture || "none chosen")));
    append(clear(uploadBox), up ? h("div", { class: "upload-info" },
      h("p", {}, h("strong", {}, `${up.packets.toLocaleString("en-GB")} packets`), up.dns ? " · DNS present" : " · no DNS"),
      h("p", { class: "small muted" }, `SHA-256 `, h("span", { class: "mono" }, visible(up.sha256))),
      up.large ? h("p", { class: "small tone-warn", role: "note" }, icon("alert-triangle"),
        ` Large capture (over ${s.uploads.large_packets.toLocaleString("en-GB")} packets): tool calls will be slower and send more tokens. The cost cap below still applies.`) : null,
      h("p", { class: "small muted" }, s.uploads.no_ground_truth)) : null,
    needsAck ? h("label", { class: "check privacy-check" },
      h("input", { type: "checkbox", id: "privacy-ack", checked: f.privacyAck, onchange: (e) => { f.privacyAck = e.target.checked; updateSummary(); } }),
      h("span", {}, h("strong", {}, "I understand. "), h("span", { class: "small" }, s.uploads.notice))) : null);
    const valid = Number.isFinite(f.maxCost) && f.maxCost >= s.limits.min_run_cap_usd && f.maxCost <= s.session.left_usd + 1e-9;
    append(clear(summary), 
      h("p", { class: "estimate-main" }, icon("coins"), est ? h("span", {}, "Estimated cost: typically ", h("strong", {}, money(est.typical_usd)), `, 9 in 10 runs under ${money(est.p90_usd)}`) : "No estimate for this model."),
      est ? h("p", { class: "muted small" }, `Estimated from ${est.basis.replace("from ", "")} at list prices. Actual cost varies by capture.`) : null,
      valid ? null : h("p", { class: "field-error", role: "alert" }, `Enter a cap from ${money(s.limits.min_run_cap_usd, 2)} to ${money(s.session.left_usd, 2)} (what is left of the session cap).`));
    startBtn.disabled = !live || s.busy || !valid || !f.capture || (needsAck && !f.privacyAck);
  }
  updateSummary();
  append(clear(root), h("div", { class: "investigate-grid" },
    h("div", { class: "picker-col" },
      h("div", { class: "hero" },
        h("p", { class: "label" }, "New investigation"),
        h("h1", {}, "Investigate a capture"),
        h("p", { class: "lead" }, "Pick a synthetic capture. The agent analyses it with read-only tools and cites a tool call for every claim.")),
      picker),
    settings));
}

// ---- your captures: upload, list, delete ----------------------------------------------------------------

function uploadSection(s, f, pick, redraw) {
  const lim = s.uploads;
  const status = h("p", { class: "upload-status small", role: "status", "aria-live": "polite" },
    app.uploadMessage ? h("span", { class: `tone-${app.uploadMessage.tone}` }, visible(app.uploadMessage.text)) : null);
  const send = async (file) => {
    if (!file) return;
    if (file.size > lim.max_bytes) {
      app.uploadMessage = { tone: "bad", text: `Rejected: the file is larger than the ${Math.round(lim.max_bytes / 1048576)} MB upload limit.` };
      return redraw();
    }
    append(clear(status), h("span", { class: "spinner", "aria-hidden": "true" }), " Checking the capture…");
    try {
      const meta = await api("/api/uploads", { method: "POST", body: file,
        headers: { "Content-Type": "application/octet-stream", "X-Upload-Name": encodeURIComponent(file.name) } });
      app.uploadMessage = { tone: "ok", text: `Saved as ${meta.stored} (${meta.packets.toLocaleString("en-GB")} packets).` };
      f.capture = meta.capture;
      f.privacyAck = false;
    } catch (err) {
      app.uploadMessage = { tone: "bad", text: err.message };
    }
    redraw();
  };
  const input = h("input", { type: "file", accept: ".pcap,.pcapng", class: "sr-only", id: "upload-file",
    onchange: (e) => send(e.target.files[0]) });
  const zone = h("label", { class: "dropzone", for: "upload-file" }, input, icon("file"),
    h("span", {}, h("strong", {}, "Drop a capture here or choose a file"),
      h("span", { class: "small muted block" }, `.pcap or .pcapng, up to ${Math.round(lim.max_bytes / 1048576)} MB and ${lim.max_packets.toLocaleString("en-GB")} packets`)));
  zone.addEventListener("dragover", (e) => { e.preventDefault(); zone.classList.add("over"); });
  zone.addEventListener("dragleave", () => zone.classList.remove("over"));
  zone.addEventListener("drop", (e) => { e.preventDefault(); zone.classList.remove("over"); send(e.dataTransfer.files[0]); });
  const rows = app.uploads.map((u) => h("li", { class: "upload-row" },
    h("label", { class: "capture" },
      h("input", { type: "radio", name: "capture", value: u.capture, checked: u.capture === f.capture, onchange: () => pick(u.capture) }),
      h("span", { class: "capture-name" }, clip(u.original_name, 80)),
      h("span", { class: "tag subtle" }, "upload"),
      h("span", { class: "capture-desc" }, `${u.packets.toLocaleString("en-GB")} packets · ${u.first_packet || "?"} to ${u.last_packet || "?"} · SHA-256 `,
        h("span", { class: "mono" }, visible(u.sha256.slice(0, 16))), "…")),
    h("button", { type: "button", class: "btn ghost small-btn", "aria-label": `Delete upload ${visible(u.original_name)}`,
      onclick: async () => {
        if (!window.confirm(`Delete ${u.original_name} (${u.stored}) from samples/uploads/?`)) return;
        try {
          await api(`/api/uploads/${encodeURIComponent(u.stored)}`, { method: "DELETE" });
          if (f.capture === u.capture) f.capture = null;
          app.uploadMessage = { tone: "ok", text: `Deleted ${u.stored}.` };
        } catch (err) {
          app.uploadMessage = { tone: "bad", text: err.message };
        }
        redraw();
      } }, icon("x-circle"), "Delete")));
  return h("section", { class: "uploads", "aria-label": "Your captures" },
    h("div", { class: "group-title" }, h("h2", {}, "Your captures"), h("span", { class: "muted small" }, "kept in the quarantine folder samples/uploads/")),
    h("div", { class: "callout tone-warn privacy" }, icon("alert-triangle"), h("div", {}, h("strong", {}, "Before you upload. "), lim.notice,
      h("span", { class: "small muted" }, " Uploads have no ground truth: the report is not graded, so review the citations."))),
    s.demo ? h("p", { class: "muted small" }, "Demo mode: uploads are off") : zone,
    status,
    rows.length ? h("ul", { class: "capture-list" }, rows) : null);
}

function confirmRun() {
  const s = app.status;
  const f = app.form;
  const m = s.models.find((x) => x.id === f.model);
  const up = app.uploads.find((u) => u.capture === f.capture);
  const dialog = $("#confirm");
  const go_ = h("button", { type: "button", class: "btn primary", onclick: async () => { dialog.close(); await startRun(); } }, icon("play"), "Start investigation");
  const cancel = h("button", { value: "cancel", class: "btn ghost" }, "Cancel");
  append(clear(dialog), h("form", { method: "dialog", class: "dialog-body" },
    h("h2", {}, "Start this investigation?"),
    h("p", { class: "muted" }, "This calls the Anthropic API and costs money."),
    h("dl", { class: "facts" },
      h("dt", {}, "Capture"), h("dd", { class: "mono" }, visible(f.capture)),
      ...(up ? [h("dt", {}, "Uploaded as"), h("dd", {}, visible(up.original_name)),
        h("dt", {}, "SHA-256"), h("dd", { class: "mono wrap" }, visible(up.sha256)),
        h("dt", {}, "Packets"), h("dd", {}, up.packets.toLocaleString("en-GB")),
        h("dt", {}, "Ground truth"), h("dd", {}, "none: review the citations")] : []),
      h("dt", {}, "Model"), h("dd", {}, m.label),
      h("dt", {}, "Defences"), h("dd", {}, f.defences.join(" + ") || "none (baseline)"),
      h("dt", {}, "Estimated cost"), h("dd", {}, m.estimate ? `typically ${money(m.estimate.typical_usd)}, 9 in 10 under ${money(m.estimate.p90_usd)}` : "unknown"),
      h("dt", {}, "Stops before"), h("dd", {}, money(f.maxCost, 2)),
      h("dt", {}, "Session so far"), h("dd", {}, `${money(s.session.spent_usd, 4)} of ${money(s.session.cap_usd, 2)}`)),
    h("div", { class: "actions" }, cancel, go_)));
  dialog.showModal();
  cancel.focus();   // the safe choice has focus, so pressing Enter twice never starts a paid run
}

async function startRun() {
  const f = app.form;
  try {
    const { job, kind } = await api("/api/runs", { method: "POST", body: JSON.stringify({ capture: f.capture, model: f.model, defences: f.defences, max_cost: f.maxCost, confirmed: true, privacy_ack: f.privacyAck }) });
    watch(job, kind);
  } catch (err) {
    app.run = null;
    go("investigate");
    $("#view-investigate").prepend(errorBox(err));
    refreshStatus();
  }
}

// ---- a run (live, demo or saved) ------------------------------------------------------------------------

function newRun(kind, record, summaries = {}, view = {}) {
  return { kind, phase: kind === "saved" ? "done" : "running", record, summaries, view, message: "", keyHelp: null,
    ui: { expanded: new Set(), detail: new Set(), more: new Set(), callsOpen: false, selected: null,
      seen: new Set(kind === "saved" ? (record.calls || []).map((c) => c.call_id) : []) } };
}

function watch(job, kind) {
  if (app.stream) app.stream.close();
  app.run = newRun(kind, { calls: [], security: {}, settings: {}, capture: {} });
  go("run");
  const es = new EventSource(`/api/runs/${job}/events`);
  app.stream = es;
  const parse = (e) => JSON.parse(e.data);
  es.addEventListener("start", (e) => {
    const d = parse(e);
    app.run.record = d.record; app.run.summaries = d.summaries || {}; app.run.view = d.view || {};
    showRun();
  });
  es.addEventListener("call", (e) => {
    const d = parse(e);
    if (!app.run.record.calls.some((c) => c.call_id === d.call.call_id)) app.run.record.calls.push(d.call);
    app.run.summaries[d.call.call_id] = d.summary;
    showRun();
  });
  es.addEventListener("done", (e) => {
    const d = parse(e);
    es.close();
    Object.assign(app.run, { record: d.record, summaries: d.summaries, view: d.view || {}, phase: "done", keyHelp: d.key_help || null });
    showRun();
    refreshStatus();
  });
  es.addEventListener("failed", (e) => {
    es.close();
    Object.assign(app.run, { phase: "failed", message: parse(e).message });
    showRun();
    refreshStatus();
  });
  es.onerror = () => {
    if (es.readyState === EventSource.CLOSED && app.run.phase === "running") {
      Object.assign(app.run, { phase: "failed", message: "Lost the connection to the local server." });
      showRun();
    }   // otherwise the browser reconnects by itself and the server resumes after the last event it got
  };
}

function showRun() {
  const root = $("#view-run");
  $("#nav-run").hidden = !app.run;
  if (!app.run) {
    append(clear(root), h("div", { class: "empty-state panel" }, icon("activity"), h("h2", {}, "No run yet"),
      h("p", {}, "Start one from ", h("a", { href: "#/investigate" }, "Investigate"), " or open a saved run in ", h("a", { href: "#/replay" }, "Replay"), ".")));
    return;
  }
  if ($("#view-run").hidden) return;
  renderRun(root, app.run, { again: () => go("investigate") });
}

// ---- replay ---------------------------------------------------------------------------------------------

async function showReplay() {
  const root = $("#view-replay");
  append(clear(root), loading("Loading saved runs…"));
  let runs;
  try {
    runs = (await api("/api/saved")).runs;
  } catch (err) {
    append(clear(root), errorBox(err, showReplay));
    return;
  }
  const busy = app.status && app.status.busy;
  const rows = runs.map((r) => h("li", { class: "panel saved" },
    r.severity ? sevBadge(r.severity) : sevBadge("Not assessed"),
    h("div", { class: "saved-main" },
      h("p", { class: "saved-title" }, h("span", { class: "mono" }, clip(r.capture || "unknown capture", 60)),
        r.scenario_id ? h("span", { class: "tag" }, visible(r.scenario_id)) : null,
        r.upload ? h("span", { class: "tag subtle" }, "upload: ", clip(r.original_name || "", 40)) : null,
        h("span", { class: "tag subtle" }, (r.defences || []).join("+") || "no defences")),
      h("p", { class: "saved-verdict" }, r.outcome === "report" ? visible(r.verdict || "") : `No report (${visible(r.outcome || "unknown")})`),
      h("p", { class: "muted small" }, [r.model, r.created].filter(Boolean).join(" · "))),
    h("span", { class: "saved-cost" }, typeof r.cost_usd === "number" ? money(r.cost_usd) : "–"),
    h("div", { class: "saved-actions" },
      h("button", { type: "button", class: "btn", onclick: () => openSaved(r.file), "aria-label": `Open ${r.file}` }, icon("file"), "Open"),
      h("button", { type: "button", class: "btn ghost", disabled: busy, title: "Replay with the recorded timing (no API call)", onclick: () => playSaved(r.file), "aria-label": `Play ${r.file}` }, icon("play"), "Play"),
      h("button", { type: "button", class: "btn ghost", title: "Open the report and the print dialog: choose Save as PDF", onclick: () => exportSaved(r.file), "aria-label": `Export PDF of ${r.file}` }, icon("printer"), "Export PDF"))));
  append(clear(root), h("div", { class: "page-head" },
    h("p", { class: "label" }, "Saved runs"),
    h("h1", {}, "Replay an investigation"),
    h("p", { class: "lead" }, "Open shows a saved run at once. Play replays it with its recorded timing. Neither calls the API or costs anything.")),
  runs.length ? h("ul", { class: "saved-list" }, rows)
    : h("div", { class: "empty-state panel" }, icon("file"), h("h2", {}, "No saved runs yet"),
      h("p", {}, "Each investigation saves its record to output/run_<id>.json, and it appears here. Start one to see it."),
      h("a", { class: "btn primary", href: "#/investigate" }, icon("play"), "Investigate a capture")));
}

async function openSaved(file) {
  try {
    const d = await api(`/api/saved/${encodeURIComponent(file)}`);
    if (app.stream) app.stream.close();
    app.run = newRun("saved", d.record, d.summaries, d.view);
    go("run");
  } catch (err) {
    $("#view-replay").prepend(errorBox(err));
  }
}

// Open a saved report, then the browser's print dialog (Save as PDF). The print stylesheet does the layout.
async function exportSaved(file) {
  await openSaved(file);
  if (location.hash !== "#/run") return;   // opening failed: the error is shown on the Replay page
  setTimeout(() => window.print(), 0);      // queued after the hashchange that draws the report
}

async function playSaved(file) {
  try {
    const { job } = await api("/api/runs", { method: "POST", body: JSON.stringify({ saved: file }) });
    watch(job, "demo");
  } catch (err) {
    $("#view-replay").prepend(errorBox(err));
  }
}

// ---- live: the page's code is in live.js; this is what it may use from here ------------------------------

const liveContext = { api, watch, openSaved, refreshStatus, errorBox, loading, dialog: $("#confirm"),
  status: () => app.status, visible: () => !$("#view-live").hidden };

// ---- results --------------------------------------------------------------------------------------------

async function showResults() {
  const root = $("#view-results");
  append(clear(root), loading("Loading evaluation results…"));
  try {
    renderResults(root, await api("/api/results"));
  } catch (err) {
    append(clear(root), errorBox(err, showResults));
  }
}

// ---- theme ----------------------------------------------------------------------------------------------

const THEMES = { dark: ["moon", "Theme: dark", "light"], light: ["sun", "Theme: light", "dark"] };

function showTheme() {
  const mode = document.documentElement.dataset.theme === "light" ? "light" : "dark";
  const btn = clear($("#theme-toggle"));
  append(btn, icon(THEMES[mode][0]), h("span", { class: "sr-only" }, THEMES[mode][1]));
  btn.title = `${THEMES[mode][1]} (switch to ${THEMES[mode][2]})`;
}

$("#theme-toggle").addEventListener("click", () => {   // dark is the default; light is the toggle
  const light = document.documentElement.dataset.theme !== "light";
  if (light) document.documentElement.dataset.theme = "light"; else delete document.documentElement.dataset.theme;
  try { if (light) localStorage.setItem("theme", "light"); else localStorage.removeItem("theme"); } catch { /* storage blocked */ }
  showTheme();
});

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && app.run && app.run.ui.selected && !$("#confirm").open) { app.run.ui.selected = null; showRun(); }
});
window.addEventListener("hashchange", route);
// Print shows everything: a closed <details> prints empty, so open the collapsed sections, and restore after.
let closedForPrint = [];
window.addEventListener("beforeprint", () => {
  const stamp = new Date().toISOString().replace("T", " ").slice(0, 16) + " UTC";
  document.querySelectorAll(".print-date").forEach((el) => { el.textContent = stamp; });   // the export date
  closedForPrint = [...document.querySelectorAll("details:not([open])")];
  closedForPrint.forEach((d) => { d.open = true; });
});
window.addEventListener("afterprint", () => { closedForPrint.forEach((d) => { d.open = false; }); closedForPrint = []; });
showTheme();
refreshStatus().then(() => {
  if (app.status && app.status.busy) watch(app.status.current_job, app.status.current_kind);   // reopened tab during a run
  else route();
});
