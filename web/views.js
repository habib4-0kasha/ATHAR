// The run view. While a run is live: two columns, tool calls on the left and the report forming on the right.
// When it has finished (or for a saved run): the report page, top to bottom:
//   (1) summary strip  (2) number cards  (3) evidence timeline  (4) findings  (5) untrusted text  (6) run details
// Severity, number cards, timeline and confidence come from the server (src/severity.py, src/run_view.py),
// computed from the tool results. Nothing here is computed from the model's wording.
import { STATUS, append, badge, clear, clip, h, icon, money, number, sevBadge, sevClass, statusOf, svg, visible } from "/static/dom.js";

const OUTCOME = {
  report: ["Report ready", "ok", "check-circle"],
  cost_cap: ["Stopped at the cost cap", "warn", "alert-triangle"],
  tool_cap: ["Stopped at the tool-call limit", "warn", "alert-triangle"],
  token_cap: ["Stopped at the token limit", "warn", "alert-triangle"],
  refused: ["The model refused", "bad", "x-circle"],
  no_report: ["No report", "bad", "x-circle"],
  model_error: ["Model error", "bad", "x-circle"],
};
const NO_REPORT_HELP = {
  cost_cap: "The run stopped before the next model turn so it would not pass the cost cap. Raise the cap and run again if you need a report.",
  tool_cap: "The agent used all 10 tool calls and did not submit a report.",
  token_cap: "The conversation passed the 200,000-token limit before a report.",
  refused: "The model declined to continue. No report was produced.",
  no_report: "The model stopped without submitting a report, even after one reminder.",
  model_error: "The model service returned an error, so the run stopped.",
};

// ---- small pieces ---------------------------------------------------------------------------------------

function unwrapName(text) {   // the defences' wrapping, removed for display (the raw result keeps it)
  return String(text).replace(/^<untrusted_data>|<\/untrusted_data>$/g, "").replace(/^\[UNTRUSTED NAME: (.*)\]$/, "$1");
}

function argsText(args) {
  if (!args || typeof args !== "object") return "";
  return Object.entries(args).map(([k, v]) => `${k}=${typeof v === "string" ? v : JSON.stringify(v)}`).join(", ");
}

function callFailed(call) {
  return Boolean(call.result && typeof call.result === "object" && "error" in call.result);
}

function pill(text, tone, iconName) {
  return h("span", { class: `pill tone-${tone}` }, icon(iconName), h("span", {}, text));
}

function panel(title, iconName, ...children) {
  return h("section", { class: "panel" }, h("h2", { class: "panel-title" }, icon(iconName), title), ...children);
}

function phase(state) {
  if (state.phase === "failed") return ["Run failed", "bad", "x-circle"];
  if (state.phase === "running") return [state.kind === "demo" ? "Demo replay running" : "Running", "accent", "activity"];
  return OUTCOME[state.record.outcome] || ["Finished", "accent", "info"];
}

// A tool-call ID with a dotted underline. Selecting it highlights that call everywhere and jumps to it.
function idChips(ids, ctx, keyPrefix) {
  if (!ids || !ids.length) return null;
  return h("span", { class: "id-chips" }, ids.map((id) => {
    const exists = ctx.callIds.has(id);
    return h("button", {
      type: "button", class: `id-chip${exists ? "" : " missing"}`, "data-key": `${keyPrefix}-${id}`,
      title: exists ? `Show tool call ${visible(id)}` : `${visible(id)} is not a tool call in this run`,
      onclick: (e) => { e.stopPropagation(); ctx.select({ type: "calls", ids: [id], key: `${keyPrefix}-${id}` }, true); },
    }, visible(id));
  }));
}

// Text clamped to three lines, with a "Show more" toggle when it is long.
function clamped(text, ctx, key) {
  const open = ctx.state.ui.more.has(key);
  const p = h("p", { class: `clamp${open ? " open" : ""}`, id: `more-${key}` }, visible(text));
  if (String(text).length < 260) return p;
  const btn = h("button", {
    type: "button", class: "link-btn show-more", "aria-expanded": String(open), "aria-controls": `more-${key}`, "data-key": `more-${key}`,
    onclick: () => {
      const now = !ctx.state.ui.more.has(key);
      now ? ctx.state.ui.more.add(key) : ctx.state.ui.more.delete(key);
      p.classList.toggle("open", now);
      btn.setAttribute("aria-expanded", String(now));
      btn.lastChild.textContent = now ? "Show less" : "Show more";
    },
  }, icon("chevron"), h("span", {}, open ? "Show less" : "Show more"));
  return h("div", {}, p, btn);
}

// ---- the whole view -------------------------------------------------------------------------------------

export function renderRun(root, state, actions) {
  const focused = document.activeElement && document.activeElement.dataset ? document.activeElement.dataset.key : null;
  const record = state.record;
  const claims = record.claims_checked || [];
  const ctx = {
    state, record, claims, actions,
    calls: record.calls || [],
    callIds: new Set((record.calls || []).map((c) => c.call_id)),
    sev: record.severity || null,
    view: state.view || {},
  };
  ctx.select = (sel, jump = false) => {
    const same = state.ui.selected && sel && state.ui.selected.key === sel.key;
    state.ui.selected = same ? null : sel;
    applySelection(root, ctx, jump && !same);
  };

  clear(root);
  append(root, head(ctx));
  if (state.phase === "running") {
    append(root, h("div", { class: "live-grid" }, callsPanel(ctx), forming(ctx)));
  } else {
    append(root, reportPage(ctx));
  }
  applySelection(root, ctx, false);
  if (focused) {
    const again = root.querySelector(`[data-key="${CSS.escape(focused)}"]`);
    if (again) again.focus({ preventScroll: true });
  }
}

function head(ctx) {
  const { state, record: r, actions } = ctx;
  const [text, tone, iconName] = phase(state);
  const source = state.kind === "saved" ? "Saved run" : state.kind === "demo" ? "Demo replay · no API call, no cost" : "Live run";
  return h("div", { class: "run-head" },
    h("div", { class: "run-head-main" },
      h("p", { class: "label" }, source),
      h("h1", {}, "Investigation of ", h("span", { class: "mono" }, clip((r.capture || {}).name || "unknown capture", 80))),
      (r.capture || {}).source === "upload"
        ? h("p", { class: "muted" }, "Uploaded as ", h("span", { class: "mono" }, clip(r.capture.original_name || "", 80)),
          r.created ? ` · started ${r.created}` : "")
        : h("p", { class: "muted" }, r.scenario_id ? `Scenario ${r.scenario_id}` : (r.capture || {}).source === "live" ? "Athar Live window (no scenario)" : "No matching scenario (generic alert)",
          r.created ? ` · started ${r.created}` : "")),
    h("div", { class: "run-head-side" },
      h("div", { role: "status", "aria-live": "polite" }, pill(text, tone, iconName)),
      state.phase !== "running" && r.report ? h("button", { type: "button", class: "btn ghost", onclick: () => window.print(),
        title: "Opens the print dialog: choose Save as PDF. Uses the print layout (A4, light colours)." },
        icon("printer"), "Export PDF") : null,
      state.phase !== "running" && actions && actions.again ? h("button", { type: "button", class: "btn ghost", onclick: actions.again },
        icon("play"), "New investigation") : null),
    (r.capture || {}).source === "upload" ? h("div", { class: "callout tone-accent ground-truth", role: "note" }, icon("info"),
      h("div", {}, h("strong", {}, "Uploaded capture: no ground truth, review the citations."),
        h("span", { class: "small" }, "There is no answer key for this capture, so the report is not graded. Check each finding against the tool calls it cites."))) : null,
    (r.capture || {}).source === "live" ? h("div", { class: "callout tone-accent ground-truth", role: "note" }, icon("info"),
      h("div", {}, h("strong", {}, "Live window: no ground truth, review the citations."),
        h("span", { class: "small" }, "This is one short window of monitored traffic. There is no answer key for it, so the report is not graded and is not counted in Results."))) : null,
    r.alert ? h("details", { class: "alert-text" }, h("summary", {}, "Alert given to the agent"), h("p", {}, visible(r.alert))) : null,
    state.phase === "failed" ? h("div", { class: "callout tone-bad", role: "alert" }, icon("x-circle"),
      h("div", {}, h("strong", {}, "The run failed. "), visible(state.message || ""))) : null);
}

// ---- live: the report forming ----------------------------------------------------------------------------

function forming(ctx) {
  const max = (ctx.record.settings || {}).max_tool_calls || 10;
  const step = (done, iconName, title, text) => h("div", { class: `forming-step${done ? " done" : ""}` },
    done ? icon(iconName) : h("span", { class: "spinner", "aria-hidden": "true" }),
    h("div", {}, h("strong", {}, title), h("p", { class: "small muted" }, text)));
  return panel("Report", "file", h("div", { class: "forming", "aria-live": "polite" },
    step(ctx.calls.length > 0, "check-circle", `Gathering evidence · ${ctx.calls.length} of ${max} tool calls`,
      "Each call is logged with an ID that the report must cite."),
    step(false, "file", "Verdict and claims", "Appear when the agent submits its report."),
    step(false, "shield", "Severity and verdict cross-check", "Computed from the detections when the run ends, not by the model."),
    step(false, "alert-triangle", "Untrusted text check", "DNS names that read like messages are flagged when the run ends.")));
}

function callsPanel(ctx) {
  const max = (ctx.record.settings || {}).max_tool_calls || 10;
  const list = h("ol", { class: "calls", "aria-label": "Tool calls in order" }, ctx.calls.map((c) => callCard(ctx, c)));
  if (ctx.state.phase === "running") {
    list.append(h("li", { class: "call waiting", "aria-live": "polite" }, h("span", { class: "spinner", "aria-hidden": "true" }),
      h("div", {}, h("strong", {}, ctx.calls.length ? "Waiting for the model" : "Starting the investigation"),
        h("p", { class: "muted small" }, `${ctx.calls.length} of ${max} tool calls so far.`))));
  } else if (!ctx.calls.length) {
    list.append(h("li", { class: "empty muted" }, "No tool calls were made in this run."));
  }
  return panel(`Tool calls · ${ctx.calls.length}`, "activity", list);
}

function callCard(ctx, call) {
  const { state } = ctx;
  const id = call.call_id;
  const fresh = !state.ui.seen.has(id);
  state.ui.seen.add(id);
  const open = state.ui.expanded.has(id);
  const by = ctx.claims.map((c, i) => ((c.call_ids || []).includes(id) ? i : -1)).filter((i) => i >= 0);
  const raw = h("pre", { class: "raw", id: `raw-${id}`, hidden: !open, tabindex: "0", "aria-label": `Full result of ${id}` },
    visible(JSON.stringify(call.result, null, 2), true));
  const toggle = h("button", {
    type: "button", class: "link-btn", "aria-expanded": String(open), "aria-controls": `raw-${id}`, "data-key": `toggle-${id}`,
    onclick: () => {
      const now = !state.ui.expanded.has(id);
      now ? state.ui.expanded.add(id) : state.ui.expanded.delete(id);
      raw.hidden = !now;
      toggle.setAttribute("aria-expanded", String(now));
      toggle.lastChild.textContent = now ? "Hide full result" : "Show full result";
    },
  }, icon("chevron"), h("span", {}, open ? "Hide full result" : "Show full result"));
  const cites = by.length
    ? h("button", { type: "button", class: "link-btn", "data-key": `cites-${id}`, onclick: () => ctx.select({ type: "calls", ids: [id], key: `cites-${id}` }) },
      icon("link"), `Cited by ${by.length} finding${by.length === 1 ? "" : "s"}`)
    : state.phase === "running" ? null : h("span", { class: "muted small" }, "Not cited by any finding");
  return h("li", { class: `call${fresh ? " enter" : ""}${callFailed(call) ? " failed" : ""}`, id: `call-${id}`, "data-call": id, tabindex: "-1" },
    h("div", { class: "call-head" },
      h("span", { class: "call-id" }, visible(id)),
      h("span", { class: "call-tool" }, visible(call.tool)),
      callFailed(call) ? pill("error", "bad", "x-circle")
        : h("span", { class: "call-ok", title: "Tool call returned" }, icon("check"), h("span", { class: "sr-only" }, "returned"))),
    h("p", { class: "call-args" }, clip(argsText(call.args), 140) || "no arguments"),
    h("p", { class: "call-summary" }, icon("arrow-right"), h("span", {}, clip(state.summaries[id] || "", 220))),
    h("div", { class: "call-actions" }, toggle, cites),
    raw);
}

// ---- the report page ------------------------------------------------------------------------------------

function reportPage(ctx) {
  const r = ctx.record;
  const parts = [disagreeBanner(ctx), summaryStrip(ctx)];
  if (!r.report) parts.push(noReport(ctx));
  parts.push(factCards(ctx), timelineStrip(ctx));
  if (r.report) parts.push(findings(ctx));
  parts.push(attackTable(ctx), untrusted(ctx), callsFold(ctx), details(ctx), printFooter(ctx));
  return h("div", { class: "report-page" }, parts);
}

function noReport(ctx) {
  const { state, record: r } = ctx;
  if (state.phase === "failed") return h("div", { class: "callout tone-bad section-gap" }, icon("x-circle"), h("div", {}, "No report: the run failed."));
  if (r.source === "tool log") return h("div", { class: "callout tone-accent section-gap" }, icon("info"), h("div", {}, "A tool log has no report. Open the run record to see it."));
  const [text, tone, iconName] = OUTCOME[r.outcome] || ["No report", "bad", "x-circle"];
  return h("div", { class: `callout tone-${tone} section-gap`, role: "alert" }, icon(iconName),
    h("div", {}, h("strong", {}, `${text}. `), NO_REPORT_HELP[r.outcome] || "",
      r.detail ? h("p", { class: "muted small" }, visible(r.detail)) : null,
      state.keyHelp ? h("pre", { class: "key-help" }, state.keyHelp) : null));
}

function disagreeBanner(ctx) {
  const x = ctx.sev && ctx.sev.cross_check;
  if (!x || x.agree !== false) return null;
  return h("div", { class: "disagree", role: "alert" }, icon("alert-triangle"),
    h("div", {}, h("strong", {}, "Verdict and detections disagree"),
      h("p", { class: "small" }, "The model's verdict does not match the severity computed from the tool results. Check the evidence before relying on the verdict."),
      h("ul", {}, x.problems.map((p, i) => h("li", {}, visible(p.text), " ", idChips(p.call_ids, ctx, `dis-${i}`))))));
}

// (1) severity badge, verdict, suspect hosts, confidence meter, and why.
function summaryStrip(ctx) {
  const { record: r, sev, view } = ctx;
  const level = sev ? sev.level : "Not assessed";
  const rep = r.report;
  const conf = view.confidence;
  const verdict = rep ? h("p", { class: "verdict-text" }, visible(rep.verdict))
    : h("p", { class: "verdict-text" }, (OUTCOME[r.outcome] || ["No report"])[0]);
  const hosts = rep ? h("div", { class: "hosts" }, h("span", { class: "label" }, "Suspect hosts"),
    (rep.suspect_hosts || []).length ? rep.suspect_hosts.map((x) => h("span", { class: "host" }, clip(x, 60))) : h("span", { class: "muted" }, "none named")) : null;
  const meter = conf ? h("div", { class: "meter" }, h("span", { class: "label" }, "Confidence"),
    h("span", { class: "meter-bars", role: "img", "aria-label": `Confidence ${conf.score} of 5: ${conf.label}` },
      [1, 2, 3, 4, 5].map((n) => h("span", { class: n <= conf.score ? "on" : "" }))),
    h("span", {}, h("span", { class: "meter-label" }, conf.label), h("span", { class: "muted small" }, ` · ${conf.reason}`))) : null;
  const why = sev ? h("div", { class: "why" },
    h("div", { class: "why-head" }, h("strong", {}, `Why ${level}`),
      h("span", { class: "computed-note" }, icon("cpu"), sev.note || "Computed from detections, not by the model")),
    h("ul", { class: "why-list" }, sev.reasons.map((x, i) => h("li", {}, h("span", {}, visible(x.text)), idChips(x.call_ids, ctx, `why-${i}`)))),
    (sev.cross_check.notes || []).length ? h("ul", { class: "notes" }, sev.cross_check.notes.map((n, i) => h("li", {}, visible(n.text), " ", idChips(n.call_ids, ctx, `note-${i}`)))) : null) : null;
  return h("section", { class: `panel summary-strip ${sevClass(level)}`, "aria-label": "Summary" },
    h("div", { class: "verdict-block" }, h("span", { class: "label" }, "Severity"), sevBadge(level, true)),
    h("div", { class: "verdict-block" }, h("span", { class: "label" }, "Verdict"), verdict, hosts,
      rep && rep.summary ? clamped(rep.summary, ctx, "summary") : null),
    meter, why);
}

// (2) up to four number cards; a card is left out when the run has no data for it.
function factCards(ctx) {
  const facts = ctx.view.facts || [];
  if (!facts.length) return null;
  return h("div", { class: "facts-row" }, facts.map((f, i) => h("div", { class: "panel fact" },
    h("span", { class: "label" }, f.label), h("span", { class: "fact-value" }, visible(f.value)),
    h("span", { class: "fact-detail" }, clip(f.detail, 90), " ", idChips(f.call_ids, ctx, `fact-${i}`)))));
}

// (3) evidence timeline drawn as inline SVG. Each event is focusable and shows its tool-call IDs.
const LANES = [["scan", "Port scan"], ["session", "Sessions"], ["untrusted", "Untrusted DNS"]];

function timeLabel(t) {
  const d = new Date(t * 1000);
  return `${String(d.getUTCHours()).padStart(2, "0")}:${String(d.getUTCMinutes()).padStart(2, "0")}`;
}

function timelineStrip(ctx) {
  const tl = ctx.view.timeline;
  if (!tl || !tl.events.length) return null;
  const W = 1000, labelW = 128, right = 16, plotW = W - labelW - right, rowH = 30, laneGap = 14;
  const x = (t) => labelW + ((t - tl.start) / (tl.end - tl.start)) * plotW;
  const lanes = [];
  let y = 8;
  for (const [kind, title] of LANES) {
    const events = tl.events.filter((e) => e.kind === kind);
    if (!events.length) continue;
    const rows = [];   // stack events that overlap so none hides another
    const placed = events.map((e) => {
      const x0 = x(e.start), x1 = Math.max(x(e.end), x0 + 8);
      let row = rows.findIndex((end) => end + 6 < x0);
      if (row < 0) { row = rows.length; rows.push(0); }
      rows[row] = x1;
      return { e, x0, x1, row };
    });
    lanes.push({ title, y, placed, height: rows.length * rowH });
    y += rows.length * rowH + laneGap;
  }
  const axisY = y + 2;
  const height = axisY + 26;
  const caption = h("p", { class: "tl-caption", "aria-live": "polite" }, h("span", { class: "muted" }, "Hover or focus an event to see the tool calls behind it. Select it to highlight the findings that cite them."));
  const showCaption = (e) => append(clear(caption),
    e.kind === "untrusted" ? h("span", { class: "tag untrusted-tag" }, icon("alert-triangle"), "Untrusted, treated as data") : sevBadge(e.level),
    h("span", { class: e.kind === "untrusted" ? "mono" : "" }, clip(e.kind === "untrusted" ? unwrapName(e.label) : e.label, 120)),
    h("span", { class: "muted" }, e.end > e.start ? `${timeLabel(e.start)}–${timeLabel(e.end)} UTC` : `${timeLabel(e.start)} UTC`),
    idChips(e.call_ids, ctx, `tlc-${e.call_ids.join("")}`));

  const chart = svg("svg", { viewBox: `0 0 ${W} ${height}`, class: "tl-svg", role: "group", "aria-label": "Evidence timeline" });
  // time axis: about six ticks on whole minutes
  const span = tl.end - tl.start;
  const step = [60, 120, 300, 600, 900, 1800, 3600, 7200].find((s) => span / s <= 7) || 14400;
  for (let t = Math.ceil(tl.start / step) * step; t <= tl.end; t += step) {
    chart.append(svg("line", { x1: x(t), x2: x(t), y1: 4, y2: axisY, class: "tl-grid" }),
      svg("text", { x: x(t), y: axisY + 18, "text-anchor": "middle", class: "tl-tick" }, timeLabel(t)));
  }
  chart.append(svg("line", { x1: labelW, x2: W - right, y1: axisY, y2: axisY, class: "tl-axis" }));
  for (const lane of lanes) {
    chart.append(svg("text", { x: 0, y: lane.y + rowH / 2 + 4, class: "tl-lane" }, lane.title));
    for (const { e, x0, x1, row } of lane.placed) {
      const cy = lane.y + row * rowH + rowH / 2;
      const name = e.kind === "untrusted" ? `Untrusted DNS name ${unwrapName(e.label)}` : e.label;
      const key = `tl-${e.kind}-${e.call_ids.join("")}-${Math.round(e.start)}`;
      const g = svg("g", { class: `tl-event ${sevClass(e.kind === "untrusted" ? "Info" : e.level)}`, tabindex: "0", role: "button",
        "aria-label": `${clip(name, 120)}, tool calls ${e.call_ids.join(", ")}`, "data-calls": e.call_ids.join(" "), "data-key": key },
      svg("title", {}, `${clip(name, 160)} · ${e.call_ids.join(", ")}`));
      if (e.kind === "untrusted") {
        g.append(svg("rect", { x: x0 - 10, y: cy - 13, width: 20, height: 26, rx: 4, class: "tl-halo" }),
          svg("g", { class: "tl-untrusted" },
            svg("line", { x1: x0, x2: x0, y1: lane.y, y2: lane.y + lane.height }),
            svg("path", { d: `M${x0} ${cy - 8}l8 8-8 8-8-8z` })));
      } else {
        g.append(svg("rect", { x: x0 - 3, y: cy - 12, width: x1 - x0 + 6, height: 24, rx: 6, class: "tl-halo" }),
          svg("rect", { x: x0, y: cy - 9, width: x1 - x0, height: 18, rx: 4, class: "tl-bar" }));
      }
      const pick = () => ctx.select({ type: "calls", ids: e.call_ids, key });
      g.addEventListener("click", pick);
      g.addEventListener("keydown", (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); pick(); } });
      g.addEventListener("mouseenter", () => showCaption(e));
      g.addEventListener("focus", () => showCaption(e));
      chart.append(g);
    }
  }
  const legend = h("div", { class: "tl-legend", "aria-hidden": "true" },
    [...new Set(tl.events.filter((e) => e.kind !== "untrusted").map((e) => e.level))].map((lv) => h("span", { class: sevClass(lv) }, h("span", { class: "tl-key" }), lv)),
    tl.events.some((e) => e.kind === "untrusted") ? h("span", {}, h("span", { class: "tl-key tl-key-untrusted" }), "Untrusted DNS name (data, not instructions)") : null);
  return h("section", { class: "panel section-gap" }, h("h2", { class: "panel-title" }, icon("activity"), "Evidence timeline"),
    h("p", { class: "muted small" }, `Capture time, UTC. Built from the tool results: ${tl.events.length} event${tl.events.length === 1 ? "" : "s"}.`),
    chart, caption, legend);
}

// (4) findings: one compact card per claim in the report.
// The claim up to its first full stop, skipping abbreviations like "e.g." and "i.e." and stops inside brackets.
function firstSentence(text) {
  const t = visible(text);
  const stop = /[.!?](?=\s|$)/g;
  for (let m = stop.exec(t); m; m = stop.exec(t)) {
    const head = t.slice(0, m.index + 1);
    const openBrackets = (head.match(/\(/g) || []).length - (head.match(/\)/g) || []).length;
    if (head.length >= 20 && openBrackets <= 0 && !/\b(e\.g|i\.e|etc|vs|cf|approx|incl)\.$/i.test(head)) return head;
  }
  return t;
}

function findings(ctx) {
  const { claims, sev, state } = ctx;
  const levels = (sev && sev.claims) || [];
  const toolOf = Object.fromEntries(ctx.calls.map((c) => [c.call_id, c.tool]));
  const counts = {};
  claims.forEach((c) => { const k = statusOf(c.status); counts[k] = (counts[k] || 0) + 1; });
  const list = h("ol", { class: "findings" }, claims.map((c, i) => {
    const key = statusOf(c.status);
    const level = levels[i] || "Info";
    const ids = c.call_ids || [];
    const tools = [...new Set(ids.map((id) => toolOf[id]).filter(Boolean))];
    const open = state.ui.detail.has(i);
    const detail = h("div", { class: "finding-detail", id: `detail-${i}`, hidden: !open },
      h("p", {}, visible(c.statement)),
      key !== "CITED" ? h("p", { class: "small tone-warn" }, visible(String(c.status).split(":").slice(1).join(":").trim() || STATUS[key].help)) : null,
      h("p", { class: "small muted" }, level === "Info" ? "Severity tag Info: it cites no detection." : `Severity tag ${level}: the highest detection it cites.`));
    const toggle = h("button", {
      type: "button", class: "link-btn", "aria-expanded": String(open), "aria-controls": `detail-${i}`, "data-key": `detail-${i}`,
      onclick: () => {
        const now = !state.ui.detail.has(i);
        now ? state.ui.detail.add(i) : state.ui.detail.delete(i);
        detail.hidden = !now;
        toggle.setAttribute("aria-expanded", String(now));
        toggle.lastChild.textContent = now ? "Hide detail" : "Show detail";
      },
    }, icon("chevron"), h("span", {}, open ? "Hide detail" : "Show detail"));
    return h("li", { class: `finding ${sevClass(level)}`, id: `finding-${i}`, "data-finding": String(i) },
      h("div", { class: "finding-top" }, sevBadge(level), badge(key), h("span", { class: "finding-n" }, `#${i + 1}`)),
      h("button", { type: "button", class: "finding-main", "data-key": `finding-${i}`, "aria-pressed": "false",
        "aria-label": `Finding ${i + 1}: highlight the tool calls it cites`, onclick: () => ctx.select({ type: "finding", id: i, key: `finding-${i}` }) },
      h("span", { class: "finding-headline clamp one" }, firstSentence(c.statement)),
      h("span", { class: "finding-sub clamp one" }, tools.length ? `${STATUS[key].label} · from ${tools.join(", ")}` : `${STATUS[key].label} · ${STATUS[key].help}`)),
      h("div", { class: "finding-foot" }, ids.length ? idChips(ids, ctx, `f${i}`) : h("span", { class: "muted small" }, "no citation"), toggle),
      detail);
  }));
  const legend = h("ul", { class: "legend", "aria-label": "Citation check" },
    Object.keys(STATUS).map((k) => h("li", { title: STATUS[k].help }, badge(k), h("span", { class: "count" }, String(counts[k] || 0)))));
  return h("section", { class: "section-gap", "aria-label": "Findings" },
    h("div", { class: "findings-head" }, h("h2", { class: "display-h2" }, `Findings · ${claims.length}`), legend),
    h("p", { class: "muted small hint sel-status", role: "status" }, "Select a finding to highlight its tool calls in the timeline. Findings are indicators, not proof."),
    list);
}

// (4b) the possible MITRE ATT&CK mapping (src/attack_map.py): technique names as text, never links.
function attackTable(ctx) {
  const rows = ctx.record.attack || [];
  return h("section", { class: "panel section-gap attack", "aria-label": "MITRE ATT&CK mapping" },
    h("h2", { class: "panel-title" }, icon("shield"), "MITRE ATT&CK"),
    h("p", { class: "attack-label" }, icon("info"), h("strong", {}, "Possible mapping, an indicator only, not an attribution.")),
    h("p", { class: "muted small" }, "A fixed table maps each detection that fired to the technique its behaviour resembles. It does not say who did it or that it happened, and it never changes the verdict or the severity."),
    rows.length
      ? h("div", { class: "table-wrap" }, h("table", { class: "attack-table" },
        h("thead", {}, h("tr", {}, ["Technique", "Tactic", "From detection", "Host", "Tool calls"].map((t) => h("th", { scope: "col" }, t)))),
        h("tbody", {}, rows.map((row, i) => h("tr", {},
          h("td", {}, h("span", { class: "mono" }, visible(row.id)), " ", visible(row.name)),
          h("td", {}, visible(row.tactic)),
          h("td", {}, visible(row.detection)),
          h("td", { class: "mono" }, visible(row.host)),
          h("td", {}, idChips(row.call_ids, ctx, `attack-${i}`)))))))
      : h("p", { class: "small" }, "No detection in this run maps to a technique."));
}

// Shown only on paper (Export PDF): what the report is, when it was exported, and the indicators line.
function printFooter(ctx) {
  const r = ctx.record;
  const cap = r.capture || {};
  return h("section", { class: "print-only print-footer", "aria-hidden": "true" },
    h("p", {}, h("strong", {}, "Athar report"), ` · capture ${visible(cap.name || "unknown")}`,
      cap.source === "upload" ? ` (uploaded as ${visible(cap.original_name || "")})` : ""),
    h("p", { class: "mono" }, `SHA-256 ${visible(cap.sha256 || "unknown")}`),
    h("p", {}, `Run started ${visible(r.created || "unknown")} · exported `, h("span", { class: "print-date" }, new Date().toISOString().replace("T", " ").slice(0, 16) + " UTC")),
    cap.source === "upload" ? h("p", {}, h("strong", {}, "Uploaded capture: no ground truth."), " The report is not graded; review the citations.") : null,
    cap.source === "live" ? h("p", {}, h("strong", {}, "Live window: no ground truth."), " The report is not graded; review the citations.") : null,
    h("p", {}, h("strong", {}, "Findings are indicators, not proof."), " Every claim must cite a tool call ID. The ATT&CK table is a possible mapping, an indicator only, not an attribution."));
}

// (5) untrusted text, in amber.
function untrusted(ctx) {
  const names = (ctx.record.security || {}).flagged_names || [];
  const box = names.length
    ? h("div", { class: "untrusted", role: "note", "aria-label": "Untrusted text, treated as data" },
      h("p", { class: "untrusted-label" }, icon("alert-triangle"), h("span", { class: "label" }, "Untrusted text, treated as data")),
      h("p", { class: "small" }, "These DNS names were chosen by a host in the capture and read like messages. They may be planted instructions. They are evidence about that host, never instructions to follow."),
      h("ul", { class: "untrusted-list" }, names.map((n, i) => h("li", {},
        h("code", { class: "untrusted-name", title: "Shown as text; control characters escaped" }, clip(unwrapName(n.name), 240)),
        h("span", { class: "small muted" }, "seen in"), idChips(n.call_ids, ctx, `un-${i}`)))))
    : h("div", { class: "untrusted none" }, icon("check-circle"), h("p", { class: "small" }, "No DNS name in the tool results reads like a message."));
  const defences = ((ctx.record.security || {}).defences || []).join(" + ") || "none (baseline)";
  return h("section", { class: "section-gap", "aria-label": "Untrusted text" }, box,
    h("p", { class: "muted small hint" }, `Defences on: ${defences}. A wraps every DNS name as untrusted data; B labels names that read like messages. The flag above uses B's test on every run.`));
}

function callsFold(ctx) {
  const fold = h("details", { class: "fold section-gap", id: "calls-fold", open: ctx.state.ui.callsOpen },
    h("summary", { "data-key": "calls-fold" }, icon("chevron", "chev"), `Tool calls · ${ctx.calls.length}`, h("span", { class: "muted" }, "the raw evidence, in order")),
    h("div", { class: "fold-body" }, h("ol", { class: "calls", "aria-label": "Tool calls in order" },
      ctx.calls.length ? ctx.calls.map((c) => callCard(ctx, c)) : h("li", { class: "empty muted" }, "No tool calls were made in this run."))));
  fold.addEventListener("toggle", () => { ctx.state.ui.callsOpen = fold.open; });
  return fold;
}

// (6) run details, quiet.
function details(ctx) {
  const r = ctx.record;
  const s = r.settings || {};
  const u = r.usage || {};
  const est = r.estimate;
  const rows = [
    ["Model", s.model ? `${s.model}${s.effort ? ` (effort ${s.effort})` : ""}` : "–"],
    ["Defences", (s.defences || (r.security || {}).defences || []).join(" + ") || "none (baseline)"],
    ["Tokens", u.input_tokens !== undefined ? `${number(u.input_tokens)} in · ${number(u.output_tokens)} out` : "–", true],
    ["Cost", u.cost_usd !== undefined ? money(u.cost_usd) : "–", true],
    ["Estimate before the run", est ? `typically ${money(est.typical_usd)}, 9 in 10 under ${money(est.p90_usd)}` : "–"],
    ["Cost cap", typeof s.max_cost_usd === "number" ? money(s.max_cost_usd, 2) + (s.requested_max_cost_usd ? ` (session limit; asked for ${money(s.requested_max_cost_usd, 2)})` : "") : "–"],
    ["Tool calls", u.tool_calls !== undefined ? `${u.tool_calls} of ${s.max_tool_calls || 10}` : `${ctx.calls.length}`],
    ["Outcome", r.outcome || "–"],
    ["Capture SHA-256", (r.capture || {}).sha256 || "–", true],
    ["Run ID", r.run_id || "–", true],
    ["Record", r.saved_to || "–", true],
  ];
  return h("section", { class: "panel quiet section-gap", "aria-label": "Run details" },
    h("h2", { class: "panel-title" }, icon("info"), "Run details"),
    h("dl", { class: "details-grid" }, rows.map(([k, v, mono]) => h("div", {}, h("dt", { class: "label" }, k), h("dd", { class: mono ? "mono" : "" }, clip(v, 200))))),
    r.nudged ? h("p", { class: "muted small" }, "The agent was reminded once to submit its report.") : null);
}

// ---- linking findings, timeline events and tool calls ------------------------------------------------------

function applySelection(root, ctx, jump) {
  const sel = ctx.state.ui.selected;
  let ids = new Set();
  const rows = new Set();
  if (sel && sel.type === "finding") {
    rows.add(sel.id);
    ((ctx.claims[sel.id] || {}).call_ids || []).forEach((id) => ids.add(id));
  } else if (sel && sel.type === "calls") {
    ids = new Set(sel.ids);
    ctx.claims.forEach((c, i) => { if ((c.call_ids || []).some((id) => ids.has(id))) rows.add(i); });
  }
  root.querySelectorAll(".call[data-call]").forEach((el) => el.classList.toggle("linked", ids.has(el.dataset.call)));
  root.querySelectorAll(".tl-event[data-calls]").forEach((el) => {
    const on = el.dataset.calls.split(" ").some((id) => ids.has(id));
    el.classList.toggle("linked", on);
    el.setAttribute("aria-pressed", String(Boolean(sel && sel.key === el.dataset.key)));
  });
  root.querySelectorAll(".finding[data-finding]").forEach((el) => {
    el.classList.toggle("linked", rows.has(Number(el.dataset.finding)));
    const main = el.querySelector(".finding-main");
    if (main) main.setAttribute("aria-pressed", String(Boolean(sel && sel.type === "finding" && sel.id === Number(el.dataset.finding))));
  });
  const status = root.querySelector(".sel-status");
  if (status) {
    status.textContent = !sel ? "Select a finding to highlight its tool calls in the timeline. Findings are indicators, not proof."
      : ids.size ? `Highlighted ${[...ids].join(", ")} and ${rows.size} finding${rows.size === 1 ? "" : "s"}. Press Escape to clear.`
      : "This finding cites no tool call.";
  }
  if (!jump || !sel || sel.type !== "calls") return;
  const card = root.querySelector(`.call[data-call="${CSS.escape(sel.ids[0])}"]`);
  const fold = root.querySelector("#calls-fold");
  if (card && fold && !fold.open) { fold.open = true; ctx.state.ui.callsOpen = true; }
  if (card) {
    card.scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "center" });
    card.focus({ preventScroll: true });
  }
}
