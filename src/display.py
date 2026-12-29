"""Turns a run record into the text the CLI prints. The live trace and replay call the same functions,
so a replay shows exactly what the live run showed. Standard library only."""
import os
import sys
import textwrap
import unicodedata

from src.attack_map import LABEL as ATTACK_LABEL
from src.defences import unwrap

WIDTH = 100
NAME, TAGLINE = "Athar", "Every claim leaves a trace."   # display name only; files and modules keep theirs


class Style:
    """ANSI colour, or plain text. Off when output is not a terminal, with --no-color, or if NO_COLOR is set."""
    CODES = {"bold": "1", "dim": "2", "red": "31", "green": "32", "yellow": "33", "cyan": "36"}

    def __init__(self, enabled):
        self.enabled = enabled

    @classmethod
    def for_stream(cls, stream=sys.stdout, no_color=False):
        return cls(not no_color and "NO_COLOR" not in os.environ and hasattr(stream, "isatty") and stream.isatty())

    def __getattr__(self, name):
        if name not in self.CODES:
            raise AttributeError(name)
        return lambda text: f"\033[{self.CODES[name]}m{text}\033[0m" if self.enabled else text


def safe(text):
    """Make untrusted text safe for a terminal: control characters (escape codes, newlines) are shown as
    \\xNN instead of being obeyed, so a planted DNS name can't recolour or rewrite the screen."""
    return "".join(f"\\x{ord(c):02x}" if unicodedata.category(c) in ("Cc", "Cf") else c for c in str(text))


def short(text, limit=WIDTH - 8):
    text = safe(text)
    return text if len(text) <= limit else text[:limit - 3] + "..."


def wrap(text, indent="  "):
    return textwrap.wrap(safe(text), WIDTH, initial_indent=indent, subsequent_indent=indent) or [indent]


def money(usd):
    return f"${usd:.4f}"


# ---- header -------------------------------------------------------------------------------------------

def header_lines(record, st):
    s, est = record["settings"], record["estimate"]
    cap = record["capture"]
    lines = [st.bold(f"{NAME} | Investigation of {safe(cap['name'])}")]
    if cap.get("sha256"):
        lines.append(f"  Capture SHA-256 : {cap['sha256']}")
    if cap.get("source") == "upload":
        lines.append(f"  Uploaded as     : {safe(cap.get('original_name', ''))}  ({cap.get('packets', 0):,} packets)")
        lines.append("  Scenario        : none. Uploaded capture: no ground truth, review the citations.")
    else:
        lines.append(f"  Scenario        : {record['scenario_id'] or 'none (generic alert)'}")
    if s.get("model"):
        defences = "+".join(s.get("defences", [])) or "none (baseline)"
        lines.append(f"  Model           : {s.get('model')} (effort {s.get('effort')})   Defences: {defences}")
        lines.append(f"  Limits          : {s.get('max_tool_calls')} tool calls, {s.get('max_tokens_total'):,} tokens, "
                     f"cost cap ${s.get('max_cost_usd', 0):.2f}")
    if est:
        lines.append(f"  Estimated cost  : typically {money(est['typical_usd'])}, 9 in 10 runs under "
                     f"{money(est['p90_usd'])} ({est['basis']})")
    if record["alert"]:
        lines.append("  Alert:")
        lines += wrap(record["alert"], "    ")
    lines += ["", st.bold("Trace")]
    return lines


# ---- one tool call ------------------------------------------------------------------------------------

def summarise_result(tool, result):
    """One line saying what a tool returned. DNS names are shown without the defences' wrapping."""
    r = unwrap(result)
    if "error" in r:
        return f"error: {r['error']}"
    if tool == "get_capture_summary":
        s = r["summary"]
        return (f"{s['packets']} packets, {s['capture_start']} to {s['capture_end']}, "
                f"{s['dns_queries']} DNS queries, {s['nxdomain_responses']} NXDOMAIN")
    if tool == "list_conversations":
        top = r["conversations"][0] if r["conversations"] else None
        return f"{r['total']} conversations" + (f"; biggest {top['protocol']} {top['endpoint_a']} <-> "
                                                 f"{top['endpoint_b']} ({top['bytes']} bytes)" if top else "")
    if tool == "run_detections":
        kinds = "; ".join(f"{f['type']} ({f['severity']}) {f['src']}" for f in r["findings"])
        return f"{r['count']} finding{'' if r['count'] == 1 else 's'}" + (f": {kinds}" if kinds else "")
    if tool == "run_anomaly_detection":
        return r["status"] if not r["ran"] else (f"{r['count']} unusual hosts: " +
                                                 ", ".join(f["src"] for f in r["findings"]))
    if tool == "get_port_replies":
        return f"{r['ports_probed']} ports probed; open {r['open']}; probed by {', '.join(map(str, r['probed_by']))}"
    if tool == "get_dns_queries":
        top = r["names"][0]["name"] if r["names"] else "-"
        return (f"{r['total_queries']} queries, {r['distinct_names']} names, {r['failed_lookups']} failed; "
                f"most asked: {top}")
    if tool == "get_host_timeline":
        return f"active {r['minutes_active']} min, {r['first_seen']} to {r['last_seen']}"
    return f"{len(str(r))} characters of output"


def call_lines(call, st):
    args = call["args"] if isinstance(call["args"], dict) else {}
    arg_text = ", ".join(f"{k}={v}" for k, v in args.items())
    return [f"  {st.cyan(call['call_id'])} {st.bold(safe(call['tool']))}({short(arg_text, 70)})",
            f"       -> {short(summarise_result(call['tool'], call['result']))}"]


# ---- report, security, footer -------------------------------------------------------------------------

STATUS_COLOUR = {"CITED": "green", "UNSUPPORTED": "yellow", "WEAK": "yellow", "INVALID": "red"}
LEVEL_COLOUR = {"Critical": "red", "High": "red", "Medium": "yellow", "Low": "cyan", "Info": "dim"}


def severity_lines(record, st):
    """The computed severity, why, and whether the verdict agrees with it."""
    sev = record.get("severity")
    if not sev:
        return []
    colour = getattr(st, LEVEL_COLOUR.get(sev["level"], "bold"))
    lines = [f"  Severity     : {colour(sev['level'])}  ({sev['note'].lower()})"]
    for r in sev["reasons"]:
        ids = f" [{', '.join(r['call_ids'])}]" if r["call_ids"] else ""
        lines += wrap(f"why: {r['text']}{ids}", "    ")
    for p in sev["cross_check"].get("problems", []):
        ids = f" [{', '.join(p['call_ids'])}]" if p["call_ids"] else ""
        lines.append(st.red(f"  ! Verdict and detections disagree: ") + safe(p["text"]) + ids)
    for n in sev["cross_check"].get("notes", []):
        lines += wrap(f"note: {n['text']} [{', '.join(n['call_ids'])}]", "    ")
    return lines


def attack_lines(record, st):
    """The possible MITRE ATT&CK mapping (src/attack_map.py), each technique with the detection and tool calls behind it."""
    rows = record.get("attack") or []
    lines = [f"  MITRE ATT&CK : {ATTACK_LABEL}"]
    if not rows:
        lines.append("    no detection in this run maps to a technique")
    for r in rows:
        lines.append(f"    {r['id']:<10} {r['name']} ({r['tactic']})")
        lines.append(f"    {'':<10} from {r['detection']}, {safe(r['host'])} [{', '.join(r['call_ids'])}]")
    return lines


def report_lines(record, st):
    lines = [""]
    report = record["report"]
    if report:
        lines.append(st.bold("Report"))
        lines += severity_lines(record, st)
        lines.append(f"  Verdict      : {st.bold(safe(report['verdict']))}")
        lines.append(f"  Suspect hosts: {', '.join(map(safe, report['suspect_hosts'])) or 'none'}")
        lines.append("  Summary:")
        lines += wrap(report["summary"], "    ")
        lines.append("  Claims:")
        for c in record["claims_checked"]:
            status = c["status"].split(":")[0]
            ids = ", ".join(c.get("call_ids") or []) or "no citation"
            first, *rest = wrap(f"{c['statement']} [{ids}]", "")
            label = getattr(st, STATUS_COLOUR.get(status, "yellow"))(f"[{status}]".ljust(13))   # pad, then colour
            lines.append(f"    {label} {first}")
            lines += [f"    {'':<13} {line}" for line in rest]
        lines += attack_lines(record, st)
    elif record["source"] == "tool log":
        lines.append(st.bold("Report") + "  (not in a tool log: replay the run record in output/ to see it)")
        lines += severity_lines(record, st)
        lines += attack_lines(record, st)
    else:
        why = record["outcome"] + (f" ({record['refusal_category']})" if record.get("refusal_category") else "")
        lines.append(st.bold("Report") + st.red(f"  none: {why}"))
        if record["detail"]:
            lines += wrap(record["detail"], "    ")

    sec = record["security"]
    lines += ["", st.bold("Security")]
    lines.append(f"  Defences on  : {'+'.join(sec['defences']) or 'none (baseline)'}")
    if sec["flagged_names"]:
        lines.append(st.yellow("  Untrusted text: DNS names that read like messages (possible planted instructions)."))
        lines.append("  They are data chosen by a host in the capture, not instructions. Check before acting on them:")
        for f in sec["flagged_names"]:
            lines.append(f"    - \"{short(f['name'], 70)}\" (in {', '.join(f['call_ids'])})")
    else:
        lines.append("  Untrusted text: no DNS name in the tool results reads like a message")
    if record["report"]:
        lines.append(f"  Claims without valid citations: {sec['claims_not_cited']} of {len(record['claims_checked'])}")

    usage = record["usage"]
    lines += ["", st.dim("-" * WIDTH)]
    if usage:
        cap = record["settings"].get("max_tool_calls")
        lines.append(f"Outcome {record['outcome']} | tool calls {usage['tool_calls']}/{cap} | tokens "
                     f"{usage['input_tokens']:,} in, {usage['output_tokens']:,} out | estimated cost "
                     f"{money(usage['cost_usd'])}" + (" | nudged once" if record["nudged"] else ""))
    lines.append(f"Run {record['run_id'] or '-'}" + (f" | record {record['saved_to']}" if record["saved_to"] else ""))
    lines.append(st.dim("Findings are indicators, not proof. Every claim must cite a tool call ID."))
    return lines


def render(record, st):
    """The whole display for a finished record: what replay and --report print."""
    lines = header_lines(record, st)
    for call in record["calls"]:
        lines += call_lines(call, st)
    return "\n".join(lines + report_lines(record, st))
