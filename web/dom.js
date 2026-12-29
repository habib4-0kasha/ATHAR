// DOM helpers. Every piece of text goes into the page as a text node (textContent), never as HTML,
// so a DNS name like "<script>..." is shown as those characters and never runs.

const SVG_NS = "http://www.w3.org/2000/svg";

// Control and invisible formatting characters (terminal escapes, bidi overrides, zero-width spaces)
// are shown as \xNN / \uNNNN, like the CLI's safe(), so planted text can't hide or reorder itself.
const HIDDEN = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u2064\u2066-\u206f\ufeff\ufff9-\ufffb]/g;
const HIDDEN_AND_LINES = /[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u2064\u2066-\u206f\ufeff\ufff9-\ufffb]/g;

export function visible(value, keepLines = false) {
  const text = value === null || value === undefined ? "" : String(value);
  return text.replace(keepLines ? HIDDEN : HIDDEN_AND_LINES, (c) => {
    const code = c.charCodeAt(0);
    return code < 0x100 ? "\\x" + code.toString(16).padStart(2, "0") : "\\u" + code.toString(16).padStart(4, "0");
  });
}

// Shorten very long text for display; the full value stays in the expandable raw result.
export function clip(value, limit = 160) {
  const text = visible(value);
  return text.length <= limit ? text : `${text.slice(0, limit)}… [+${text.length - limit} characters]`;
}

// h("div", {class: "x", onclick: fn}, "text", child) -> element. Strings become text nodes.
export function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === null || value === undefined || value === false) continue;
    if (key.startsWith("on")) el.addEventListener(key.slice(2), value);
    else if (key === "dataset") Object.assign(el.dataset, value);
    else el.setAttribute(key, value === true ? "" : String(value));
  }
  append(el, children);
  return el;
}

// append(el, a, b, [c, d]) adds children in order; nested lists are flattened.
export function append(el, ...children) {
  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined || child === false) continue;
    el.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return el;
}

export function clear(el) {
  el.replaceChildren();
  return el;
}

export function svg(tag, attrs = {}, ...children) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (value !== null && value !== undefined) el.setAttribute(key, String(value));
  }
  for (const child of children.flat()) {
    if (child === null || child === undefined) continue;
    el.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return el;
}

// An icon from the sprite in index.html.
export function icon(name, extraClass = "") {
  return svg("svg", { class: `icon ${extraClass}`.trim(), "aria-hidden": "true", focusable: "false" },
    svg("use", { href: `#i-${name}` }));
}

export function money(usd, places = 4) {
  return typeof usd === "number" ? `$${usd.toFixed(places)}` : "–";
}

export function number(n) {
  return typeof n === "number" ? n.toLocaleString("en-GB") : "–";
}

// Status labels for claims: colour AND icon AND text, so none depends on colour alone.
export const STATUS = {
  CITED: { icon: "check-circle", label: "Cited", tone: "ok", help: "backed by a tool call that exists" },
  UNSUPPORTED: { icon: "alert-triangle", label: "Unsupported", tone: "warn", help: "no tool call cited" },
  WEAK: { icon: "minus-circle", label: "Weak", tone: "warn", help: "cites only tool calls that failed" },
  INVALID: { icon: "x-circle", label: "Invalid", tone: "bad", help: "cites a call ID that is not in this run" },
};

export function statusOf(text) {
  const key = String(text || "").split(":")[0].trim();
  return STATUS[key] ? key : "UNSUPPORTED";
}

export function badge(statusKey) {
  const s = STATUS[statusKey];
  return h("span", { class: `badge tone-${s.tone}` }, icon(s.icon), h("span", {}, s.label));
}

// Severity levels (computed on the server from the detections, never by the model).
// Colour AND icon AND text, so none depends on colour alone.
export const SEVERITY = {
  Critical: { icon: "octagon", cls: "sev-critical" },
  High: { icon: "alert-triangle", cls: "sev-high" },
  Medium: { icon: "diamond", cls: "sev-medium" },
  Low: { icon: "dot", cls: "sev-low" },
  Info: { icon: "info", cls: "sev-info" },
  "Not assessed": { icon: "minus-circle", cls: "sev-none" },
};

export function sevClass(level) {
  return (SEVERITY[level] || SEVERITY["Not assessed"]).cls;
}

export function sevBadge(level, large = false) {
  const s = SEVERITY[level] || SEVERITY["Not assessed"];
  return h("span", { class: `sev-badge ${s.cls}${large ? " large" : ""}` }, icon(s.icon), h("span", {}, SEVERITY[level] ? level : "Not assessed"));
}
