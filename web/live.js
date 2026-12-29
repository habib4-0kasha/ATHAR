// The Live page: a replay (or, later, a watched folder) shown as a feed of windows, newest first, with a
// rolling severity strip, "Investigate this window" and the auto-investigate switch.
// Every window's content (names, hosts, details) comes from a capture: it is untrusted, so it only ever
// reaches the page as text nodes (h() and textContent), never as HTML.
import { append, clear, clip, h, icon, money, sevBadge, sevClass, visible } from "/static/dom.js";

const LEVEL_HEIGHT = { Info: 1, Low: 2, Medium: 3, High: 4, Critical: 5 };   // the strip's bars: height AND colour
const state = { data: null, windows: new Map(), stream: null, streamJob: null, captures: null, message: null,
  form: { mode: "replay", capture: "synthetic_live_scan.pcap", window: null, speed: null } };
let ctx = null;   // {api, watch, openSaved, refreshStatus, errorBox, loading, dialog, visible: () => bool}

export async function showLive(context) {
  ctx = context;
  const root = document.querySelector("#view-live");
  if (!state.data) append(clear(root), ctx.loading("Loading the live feed…"));
  try {
    if (!state.captures) state.captures = (await ctx.api("/api/captures")).captures;
    await refresh();
  } catch (err) {
    append(clear(root), ctx.errorBox(err, () => showLive(context)));
  }
}

async function refresh() {
  const d = await ctx.api("/api/live");
  state.data = d;
  for (const w of d.windows || []) state.windows.set(w.id, w);
  if (d.running && state.streamJob !== d.job) follow(d.job);
  draw();
}

// Follow the feed's server-sent events: one "window" per analysed window, "state" for counters, "end" at the end.
function follow(job) {
  if (state.stream) state.stream.close();
  state.windows = new Map();
  state.streamJob = job;
  const es = new EventSource(`/api/live/${job}/events`);
  state.stream = es;
  es.addEventListener("window", (e) => { const w = JSON.parse(e.data); state.windows.set(w.id, w); trim(); draw(); });
  es.addEventListener("state", (e) => {
    const s = JSON.parse(e.data);
    state.data = { ...state.data, ...s };
    state.message = s.message || state.message;
    draw();
    ctx.refreshStatus();
  });
  es.addEventListener("end", () => { es.close(); state.stream = null; refresh().catch(() => {}); });
}

function trim() {
  const keep = state.data ? state.data.limits.keep_windows : 60;
  while (state.windows.size > keep) state.windows.delete(state.windows.keys().next().value);
}

// Redraw, keeping keyboard focus on the same control (each focusable control has a data-key).
function draw() {
  const root = document.querySelector("#view-live");
  if (!state.data || !ctx.visible()) return;
  const focused = document.activeElement && root.contains(document.activeElement) ? document.activeElement.dataset.key : null;
  append(clear(root), page(state.data));
  if (focused) { const el = root.querySelector(`[data-key="${CSS.escape(focused)}"]`); if (el) el.focus({ preventScroll: true }); }
}

function page(d) {
  const all = [...state.windows.values()];
  return [
    h("div", { class: "page-head" },
      h("p", { class: "label" }, "Athar Live"),
      h("h1", {}, "Live feed", d.source && d.source.kind ? sourceBadge(d.source.kind) : null),
      h("p", { class: "lead" }, `Near-live monitoring, one closed ${d.limits.window_seconds}-second window at a time. Each window is analysed with the local tools only: no API call until you investigate one.`)),
    h("div", { class: "live-top" }, sourcePanel(d), autoPanel(d)),
    strip(all, d),
    feed(all.slice().reverse(), d),
    h("p", { class: "muted small live-foot" }, `${d.no_ground_truth} Findings are indicators, not proof. Only the newest ${d.limits.keep_windows} windows are kept.`)];
}

// ---- the source: start or stop a replay ---------------------------------------------------------------

function sourcePanel(d) {
  const f = state.form;
  f.window = f.window || d.limits.window_seconds;
  f.speed = f.speed || d.limits.replay_speed;
  const src = d.source || {};
  const mode = d.running ? src.kind : f.mode;
  const seen = [...state.windows.values()];
  const counts = { analysed: seen.filter((w) => w.status === "analysed").length, quiet: seen.filter((w) => w.status === "quiet").length,
    rejected: seen.filter((w) => w.status !== "analysed" && w.status !== "quiet").length };
  const select = h("select", { id: "live-capture", "data-key": "capture", disabled: d.running, onchange: (e) => { f.capture = e.target.value; } },
    (state.captures || []).map((c) => h("option", { value: c.name, selected: c.name === f.capture }, visible(c.name))));
  const num = (id, label, value, min, max, step, set) => h("div", { class: "field live-num" },
    h("label", { class: "label", for: id }, label),
    h("input", { type: "number", id, "data-key": id, min, max, step, value, disabled: d.running, oninput: (e) => set(Number(e.target.value)) }));
  const begin = async (path, body) => {
    try {
      const s = await ctx.api(path, { method: "POST", body: JSON.stringify(body) });
      state.message = null;
      state.data = { ...state.data, ...s };
      follow(s.job);
      draw();
    } catch (err) { state.message = err.message; draw(); }
  };
  const stop = async () => { try { await ctx.api("/api/live/stop", { method: "POST", body: "{}" }); } catch (err) { state.message = err.message; draw(); } };
  const tabs = h("div", { class: "segmented live-mode", role: "radiogroup", "aria-label": "Source" },
    [["replay", "Replay a capture"], ["capture", "Watch real capture"]].map(([value, label]) => h("label", {},
      h("input", { type: "radio", name: "live-mode", value, "data-key": `mode:${value}`, checked: mode === value, disabled: d.running,
        onchange: () => { f.mode = value; state.message = null; draw(); } }), h("span", {}, label))));
  const status = src.kind ? `${d.running ? (src.kind === "capture" ? "Watching" : "Replaying") : (src.kind === "capture" ? "Watched" : "Replayed")} `
    + (src.kind === "capture" ? `samples/${visible(src.folder)}/` : visible(src.capture)) + ` · ${counts.analysed} windows`
    + (counts.quiet ? ` · ${counts.quiet} quiet` : "") + (counts.rejected ? ` · ${counts.rejected} skipped` : "") + (src.duplicates ? ` · ${src.duplicates} duplicates ignored` : "") : "Not running";
  const body = mode === "capture"
    ? [h("p", { class: "small" }, "Windows written by the capture helper, which you run yourself in a separate terminal (the app never starts or stops it):"),
      h("pre", { class: "mono helper-cmd" }, "bash scripts/live_capture.sh --dry-run --interface en0   # check first, no sudo\nsudo bash scripts/live_capture.sh                        # then capture"),
      h("p", { class: "small muted" }, `Folder: samples/${visible(d.capture_folder)}/. Only this Mac's own traffic (tcpdump -p), IP only, 30-second files.`)]
    : [h("div", { class: "live-form" },
      h("div", { class: "field" }, h("label", { class: "label", for: "live-capture" }, "Capture"), select),
      num("live-window", "Window (seconds)", f.window, 5, 3600, 1, (v) => { f.window = v; }),
      num("live-speed", "Speed (times real time)", f.speed, 1, 1000, 1, (v) => { f.speed = v; }))];
  return h("section", { class: "panel live-controls", "aria-label": "Source" },
    h("h2", { class: "panel-title" }, icon("activity"), "Source", src.kind ? sourceBadge(src.kind) : null),
    tabs,
    body,
    h("div", { class: "actions-row" },
      d.running ? h("button", { type: "button", class: "btn", "data-key": "stop", onclick: stop }, icon("x-circle"), "Stop")
        : mode === "capture"
          ? h("button", { type: "button", class: "btn primary", "data-key": "start", onclick: () => confirmWatch(d, () => begin("/api/live/watch", { privacy_ack: true })) }, icon("monitor"), "Start watching")
          : h("button", { type: "button", class: "btn primary", "data-key": "start", onclick: () => begin("/api/live/replay", { capture: f.capture, window: f.window, speed: f.speed }) }, icon("play"), "Start replay"),
      h("p", { class: "small muted", role: "status", "aria-live": "polite" }, status)),
    d.running && src.idle ? h("div", { class: "callout tone-warn", role: "status" }, icon("alert-triangle"),
      h("div", {}, h("strong", {}, `No new windows for ${Math.round(d.limits.idle_seconds / 60)} minutes. `),
        src.kind === "capture" ? "Is the capture helper still running in its terminal?" : "The replay may be between windows.")) : null,
    state.message ? h("p", { class: "field-error", role: "alert" }, visible(state.message)) : null,
    mode === "capture" ? null : h("p", { class: "small muted" }, "Replay splits the capture by its packet times and writes each window to samples/live/replay_<n>/ when it would have closed. The server never captures traffic itself."));
}

// "Real capture" or "Replay": a word, an icon and a colour, so the two are never mistaken for each other.
function sourceBadge(kind) {
  return kind === "capture"
    ? h("span", { class: "source-badge real" }, icon("monitor"), "Real capture")
    : h("span", { class: "source-badge replay" }, icon("play"), "Replay");
}

// Watching real traffic needs the privacy acknowledgement every time; without it the server watches nothing.
function confirmWatch(d, start) {
  const dialog = ctx.dialog;
  const ok = h("button", { type: "button", class: "btn primary", disabled: true, onclick: async () => { dialog.close(); await start(); } }, icon("monitor"), "Start watching");
  const cancel = h("button", { value: "cancel", class: "btn ghost" }, "Cancel");
  append(clear(dialog), h("form", { method: "dialog", class: "dialog-body" },
    h("h2", {}, "Watch the real capture folder?"),
    h("p", { class: "muted" }, `Athar will analyse each finished window in samples/${visible(d.capture_folder)}/ with local tools only. Nothing is sent to the API unless you investigate a window.`),
    h("label", { class: "check privacy-check" },
      h("input", { type: "checkbox", onchange: (e) => { ok.disabled = !e.target.checked; } }),
      h("span", {}, h("strong", {}, "I understand. "), h("span", { class: "small" }, visible(d.capture_notice)))),
    h("div", { class: "actions" }, cancel, ok)));
  dialog.showModal();
  cancel.focus();   // the safe choice has focus
}

// ---- auto-investigate: off by default, on only after a confirmation that shows the caps ------------------

function autoPanel(d) {
  const L = d.limits;
  const a = d.auto;
  const blocked = d.demo ? "Demo mode: investigations are off" : !d.key_ready ? "No API key set: investigations are off" : null;
  const toggle = h("button", { type: "button", class: `switch${a.enabled ? " on" : ""}`, role: "switch", "aria-checked": String(a.enabled),
    "data-key": "auto", disabled: Boolean(blocked) && !a.enabled, onclick: () => (a.enabled ? setAuto(false, a.threshold) : confirmAuto(d)) },
  h("span", { class: "switch-knob", "aria-hidden": "true" }), h("span", {}, a.enabled ? "Auto-investigate: on" : "Auto-investigate: off"));
  return h("section", { class: "panel live-auto", "aria-label": "Auto-investigate" },
    h("h2", { class: "panel-title" }, icon("coins"), "Investigations and caps"),
    h("div", { class: "auto-row" }, toggle,
      a.enabled ? h("span", { class: "small" }, `Fires at ${a.threshold} or above`) : h("span", { class: "small muted" }, "Off by default")),
    blocked ? h("p", { class: "small muted" }, blocked) : null,
    h("dl", { class: "facts small" },
      h("dt", {}, "Model"), h("dd", {}, `${L.model === "claude-haiku-5-5" ? "Claude Haiku 5.5" : visible(L.model)}, defences ${L.defences.join("+")}`),
      h("dt", {}, "Per run"), h("dd", {}, `stops before ${money(L.run_cap_usd, 2)}`),
      h("dt", {}, "Live session"), h("dd", {}, `${money(d.spend.spent_usd, 4)} of ${money(L.session_cap_usd, 2)} spent`),
      h("dt", {}, "Runs"), h("dd", {}, `${d.runs.manual} manual, ${d.runs.auto} auto`),
      h("dt", {}, "Auto this hour"), h("dd", {}, `${a.last_hour} of ${L.auto_per_hour}`),
      h("dt", {}, "Per window"), h("dd", {}, `at most ${L.runs_per_window} investigation`)),
    h("p", { class: "small muted" }, "These limits are set on the server and enforced there."));
}

async function setAuto(enabled, threshold, privacy = false) {
  try {
    const s = await ctx.api("/api/live/auto", { method: "POST", body: JSON.stringify({ enabled, threshold, confirmed: enabled, privacy_ack: privacy }) });
    state.data = { ...state.data, ...s };
    state.message = null;
  } catch (err) { state.message = err.message; }
  draw();
}

function confirmAuto(d) {
  const L = d.limits;
  let threshold = d.auto.threshold;
  const dialog = ctx.dialog;
  const ok = h("button", { type: "button", class: "btn primary", disabled: true, onclick: async () => { dialog.close(); await setAuto(true, threshold, true); } }, icon("play"), "Switch on");
  const cancel = h("button", { value: "cancel", class: "btn ghost" }, "Cancel");
  const pick = h("select", { id: "auto-threshold", onchange: (e) => { threshold = e.target.value; } },
    L.auto_thresholds.map((t) => h("option", { value: t, selected: t === threshold }, `${t} or above`)));
  append(clear(dialog), h("form", { method: "dialog", class: "dialog-body" },
    h("h2", {}, "Switch auto-investigate on?"),
    h("p", { class: "muted" }, "Windows at or above the threshold will be investigated by the model without asking. Each run calls the Anthropic API and costs money."),
    h("div", { class: "field" }, h("label", { class: "label", for: "auto-threshold" }, "Threshold (computed severity)"), pick),
    h("dl", { class: "facts" },
      h("dt", {}, "Model"), h("dd", {}, `Claude Haiku 5.5, defences ${L.defences.join("+")}`),
      h("dt", {}, "Per run"), h("dd", {}, `stops before ${money(L.run_cap_usd, 2)}`),
      h("dt", {}, "Live session cap"), h("dd", {}, `${money(L.session_cap_usd, 2)} in total (${money(d.spend.spent_usd, 4)} spent)`),
      h("dt", {}, "At most"), h("dd", {}, `${L.auto_per_hour} auto-investigations an hour, ${L.runs_per_window} per window, one at a time`)),
    h("label", { class: "check privacy-check" },
      h("input", { type: "checkbox", onchange: (e) => { ok.disabled = !e.target.checked; } }),
      h("span", {}, h("strong", {}, "I understand. "), h("span", { class: "small" }, visible(d.notice)))),
    h("div", { class: "actions" }, cancel, ok)));
  dialog.showModal();
  cancel.focus();   // the safe choice has focus
}

// ---- the rolling severity strip -----------------------------------------------------------------------

function strip(all, d) {
  const analysed = all.filter((w) => w.status === "analysed");
  return h("section", { class: "panel live-strip", "aria-label": "Severity by window" },
    h("div", { class: "strip-head" }, h("h2", { class: "panel-title" }, icon("chart"), "Severity by window"),
      h("span", { class: "small muted" }, "oldest on the left, newest on the right; taller is more severe")),
    analysed.length ? h("ol", { class: "strip" }, analysed.map((w) => h("li", {},
      h("button", { type: "button", class: `strip-cell ${sevClass(w.severity)} lv-${LEVEL_HEIGHT[w.severity] || 0}`, "data-key": `cell:${w.id}`,
        "aria-label": `${span(w)}: ${w.severity}. Show this window in the feed.`, title: `${span(w)} · ${w.severity}`,
        onclick: () => { const row = document.querySelector(`[data-key="row:${CSS.escape(w.id)}"]`); if (row) { row.scrollIntoView({ block: "center" }); row.focus({ preventScroll: true }); } } }))))
      : h("p", { class: "muted small" }, d.running ? "Waiting for the first window to close…" : "No windows yet. Start a replay."),
    h("ul", { class: "strip-key small" }, ["Info", "Low", "Medium", "High", "Critical"].map((lv) => h("li", {}, sevBadge(lv)))));
}

function span(w) {
  return `${(w.start || "?").slice(11, 19)} to ${(w.end || "?").slice(11, 19)} UTC`;
}

// ---- the feed -----------------------------------------------------------------------------------------

function feed(newestFirst, d) {
  if (!newestFirst.length) return null;
  return h("section", { "aria-label": "Windows, newest first" },
    h("h2", { class: "group-title" }, "Windows, newest first"),
    h("ol", { class: "feed" }, newestFirst.map((w) => row(w, d))));
}

function row(w, d) {
  if (w.status === "quiet") {   // parsed fine, but nothing to analyse: not an error
    return h("li", { class: "panel window-row window-quiet", tabindex: "-1", "data-key": `row:${w.id}` },
      h("div", { class: "window-head" }, h("span", { class: "quiet-label" }, icon("moon"), visible(w.message || "Quiet window")),
        w.source ? sourceBadge(w.source) : null,
        w.start ? h("span", { class: "mono" }, span(w)) : null,
        h("span", { class: "muted small" }, `${(w.packets || 0).toLocaleString("en-GB")} packets · `, h("span", { class: "mono" }, visible(w.name)))));
  }
  if (w.status !== "analysed") {
    return h("li", { class: "panel window-row sev-none", tabindex: "-1", "data-key": `row:${w.id}` },
      h("p", { class: "small" }, h("span", { class: "mono" }, visible(`${w.folder}/${w.name}`)), " · skipped: ", visible(w.message || "")));
  }
  const tech = [...new Map((w.attack || []).map((a) => [a.id, a])).values()];
  return h("li", { class: `panel window-row ${sevClass(w.severity)}`, tabindex: "-1", "data-key": `row:${w.id}` },
    h("div", { class: "window-head" }, sevBadge(w.severity), w.source ? sourceBadge(w.source) : null,
      h("span", { class: "mono" }, span(w)),
      h("span", { class: "muted small" }, `${w.packets.toLocaleString("en-GB")} packets · ${w.hosts} hosts · `, h("span", { class: "mono" }, visible(w.name)))),
    w.detections.length ? h("ul", { class: "window-dets" }, w.detections.map((x) => h("li", {},
      h("strong", {}, visible(x.type)), " ", h("span", { class: "mono" }, clip(x.src, 60)), " → ", h("span", { class: "mono" }, clip(x.target, 80)),
      ` (${visible(x.severity)})`, h("span", { class: "muted small block" }, clip(x.detail, 200)))))
      : h("p", { class: "muted small" }, "No detections."),
    w.severity !== "Info" && (w.reasons || []).length ? h("p", { class: "window-why small" }, h("strong", {}, `Why ${w.severity}: `),
      w.reasons.map((r) => visible(r.text)).join("; "), h("span", { class: "muted" }, " (computed from detections, not by a model)")) : null,
    tech.length ? h("p", { class: "window-attack small" }, h("span", { class: "label" }, "Possible ATT&CK"), " ",
      tech.map((a) => h("span", { class: "tag subtle" }, h("span", { class: "mono" }, visible(a.id)), ` ${visible(a.name)}`))) : null,
    h("div", { class: "window-actions" }, runControl(w, d)));
}

function runControl(w, d) {
  const run = w.investigation;
  if (run && run.job && run.status === "running") {
    return [h("span", { class: "pill tone-accent" }, icon("activity"), run.auto ? "Auto-investigation running" : "Investigation running"),
      h("button", { type: "button", class: "btn ghost small-btn", "data-key": `watch:${w.id}`, onclick: () => ctx.watch(run.job, "live") }, "Watch it")];
  }
  if (run && run.job) {
    return [h("span", { class: `pill ${run.status === "done" ? "tone-ok" : "tone-bad"}` }, icon(run.status === "done" ? "check-circle" : "x-circle"),
      `${run.auto ? "Auto-investigated" : "Investigated"} · ${money(run.cost_usd, 4)}`),
    run.saved ? h("button", { type: "button", class: "btn ghost small-btn", "data-key": `open:${w.id}`, onclick: () => ctx.openSaved(run.saved) }, icon("file"), "Open report") : null];
  }
  const blocked = d.demo || !d.key_ready || d.spend.left_usd < 0.01;
  return [run && run.status === "skipped" ? h("span", { class: "small muted" }, `Auto skipped: ${visible(run.reason)}. `) : null,
    h("button", { type: "button", class: "btn small-btn", "data-key": `inv:${w.id}`, disabled: blocked,
      title: blocked ? "Investigations are off (demo mode, no API key, or the live session cap is reached)" : "Review the cost, then run the agent on this window",
      onclick: () => confirmWindow(w, d) }, icon("play"), "Investigate this window")];
}

// The same review-and-start dialog as the Investigate page: cost first, focus on Cancel.
function confirmWindow(w, d) {
  const L = d.limits;
  const st = ctx.status() || {};
  const est = ((st.models || []).find((m) => m.id === L.model) || {}).estimate;
  const cap = Math.min(L.run_cap_usd, d.spend.left_usd);
  const dialog = ctx.dialog;
  const go = h("button", { type: "button", class: "btn primary", disabled: true, onclick: async () => {
    dialog.close();
    try {
      const { job } = await ctx.api("/api/live/investigate", { method: "POST", body: JSON.stringify({ window: w.id, confirmed: true, privacy_ack: true }) });
      ctx.watch(job, "live");
    } catch (err) { state.message = err.message; draw(); }
  } }, icon("play"), "Start investigation");
  const cancel = h("button", { value: "cancel", class: "btn ghost" }, "Cancel");
  append(clear(dialog), h("form", { method: "dialog", class: "dialog-body" },
    h("h2", {}, "Investigate this window?"),
    h("p", { class: "muted" }, "This calls the Anthropic API and costs money."),
    h("dl", { class: "facts" },
      h("dt", {}, "Window"), h("dd", { class: "mono wrap" }, visible(w.id)),
      h("dt", {}, "Time span"), h("dd", {}, span(w)),
      h("dt", {}, "Packets"), h("dd", {}, w.packets.toLocaleString("en-GB")),
      h("dt", {}, "Computed severity"), h("dd", {}, visible(w.severity)),
      h("dt", {}, "Ground truth"), h("dd", {}, "none: review the citations"),
      h("dt", {}, "Model"), h("dd", {}, `Claude Haiku 5.5, defences ${L.defences.join("+")}`),
      h("dt", {}, "Estimated cost"), h("dd", {}, est ? `typically ${money(est.typical_usd)}, 9 in 10 under ${money(est.p90_usd)}` : "unknown"),
      h("dt", {}, "Stops before"), h("dd", {}, money(cap, 2)),
      h("dt", {}, "Live session so far"), h("dd", {}, `${money(d.spend.spent_usd, 4)} of ${money(L.session_cap_usd, 2)}`)),
    h("label", { class: "check privacy-check" },
      h("input", { type: "checkbox", onchange: (e) => { go.disabled = !e.target.checked; } }),
      h("span", {}, h("strong", {}, "I understand. "), h("span", { class: "small" }, visible(d.notice)))),
    h("div", { class: "actions" }, cancel, go)));
  dialog.showModal();
  cancel.focus();   // the safe choice has focus, so pressing Enter twice never starts a paid run
}
