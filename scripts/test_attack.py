"""Offline tests of the possible MITRE ATT&CK mapping (src/attack_map.py) and the PDF export page code.
No model call and no network call: detections come from Athar's own read-only tools on the synthetic captures.

Run from anywhere:  python scripts/test_attack.py
"""
import copy
import glob
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from src import attack_map, display, severity, tools
from src.attack_map import ID_PATTERN, TECHNIQUES, mapping

WEB = os.path.join(ROOT, "web")


def call(cid, tool, result, **args):
    return {"call_id": cid, "tool": tool, "args": args, "result": result}


def tool_calls(capture, port_host=None, conv_limit=20):
    """The calls an agent would make, run for real on a capture in samples/."""
    as_dict = lambda r: json.loads(r) if isinstance(r, str) else r
    calls = [call("T001", "run_detections", as_dict(tools.run_detections(capture)), path=capture),
             call("T002", "list_conversations", as_dict(tools.list_conversations(capture, conv_limit)), path=capture)]
    if port_host:
        calls.append(call("T003", "get_port_replies", as_dict(tools.get_port_replies(capture, port_host)), path=capture))
    return calls


def record(calls, verdict="indicators of malicious activity"):
    return {"calls": calls, "report": {"verdict": verdict, "suspect_hosts": [], "summary": "", "claims": []},
            "claims_checked": [], "security": {"flagged_names": [], "defences": []}}


def finding(kind, src="10.0.0.5", target="DNS", sev="MEDIUM"):
    return {"type": kind, "severity": sev, "src": src, "target": target, "detail": ""}


def run_checks():
    rows = []
    # ---- the table itself ---------------------------------------------------------------------------------
    techniques = {t for ts in TECHNIQUES.values() for t in ts} | {attack_map.T1021_004}
    rows.append(("attack: every technique ID matches T#### or T####.###, with a name and a tactic",
                 all(ID_PATTERN.fullmatch(t[0]) and t[1] and t[2] for t in techniques)
                 and {t[0] for t in techniques} == {"T1046", "T1568.002", "T1071.004", "T1021.004"},
                 str(sorted(t[0] for t in techniques))))
    source = open(os.path.join(ROOT, "src", "detections.py"), encoding="utf-8").read() \
        + open(os.path.join(ROOT, "src", "anomaly.py"), encoding="utf-8").read()
    emitted = set(re.findall(r'"type":\s*"([^"]+)"', source)) | set(re.findall(r'reason = "([^"]+)"', source))
    rows.append(("attack: every mapped detection exists in Athar, and every Athar detection is in the table",
                 set(TECHNIQUES) == emitted, f"table {sorted(TECHNIQUES)} vs detections {sorted(emitted)}"))
    code = open(os.path.join(ROOT, "src", "attack_map.py"), encoding="utf-8").read()
    imports = re.findall(r"^(?:from|import)\s+(\S+)", code, re.M)
    rows.append(("attack: static table, no model or network call (imports only re and src.severity)",
                 sorted(imports) == ["re", "src"] and "import severity" in code, str(imports)))

    # ---- real detections on the synthetic captures ----------------------------------------------------------
    scan = mapping(record(tool_calls("synthetic_scan.pcap")))
    f1 = mapping(record(tool_calls("capture_f1.pcap", port_host="10.0.4.10")))
    dns = mapping(record(tool_calls("synthetic_dns.pcap")))
    ids = lambda rows_: sorted({r["id"] for r in rows_})
    rows.append(("attack: a port scan maps to T1046, linked to the run_detections call",
                 ids(scan) == ["T1046"] and scan[0]["call_ids"] == ["T001"] and scan[0]["detection"] == "Port scan",
                 json.dumps(scan)))
    rows.append(("attack: scan then a session to port 22 adds T1021.004 with the scan, port-reply and conversation calls",
                 ids(f1) == ["T1021.004", "T1046"]
                 and next(r for r in f1 if r["id"] == "T1021.004")["call_ids"] == ["T001", "T002", "T003"], json.dumps(f1)))
    dns_types = {f["type"] for f in tool_calls("synthetic_dns.pcap")[0]["result"]["findings"]}
    rows.append(("attack: DNS capture: NXDOMAIN burst and high-entropy names map to T1568.002, long names to T1071.004",
                 "T1568.002" in ids(dns) and ("T1071.004" in ids(dns)) == ("Unusually long DNS query" in dns_types)
                 and all(r["detection"] != "Beaconing" for r in dns), f"{sorted(dns_types)} -> {ids(dns)}"))

    # ---- unmapped detections show no technique ----------------------------------------------------------------
    only_unmapped = record([call("T001", "run_detections", {"findings": [finding("Beaconing", sev="HIGH")]}),
                            call("T002", "run_anomaly_detection", {"findings": [finding("ML anomaly", target="ML")]})])
    rows.append(("attack: an unmapped detection (Beaconing, ML anomaly) shows no technique", mapping(only_unmapped) == [],
                 json.dumps(mapping(only_unmapped))))
    not_ssh = record([call("T001", "run_detections", {"findings": [finding("Port scan", "10.0.0.9", "10.0.0.2", "HIGH")]}),
                      call("T002", "get_port_replies", {"host": "10.0.0.2", "open": [80]}),
                      call("T003", "list_conversations", {"conversations": [
                          {"protocol": "TCP", "endpoint_a": "10.0.0.9:5000", "endpoint_b": "10.0.0.2:80", "bytes": 9000}]})])
    rows.append(("attack: a scan then a session to port 80 is not mapped to SSH", ids(mapping(not_ssh)) == ["T1046"],
                 json.dumps(mapping(not_ssh))))
    failed = record([call("T001", "run_detections", {"error": "refused"})])
    rows.append(("attack: no detections, or a failed run_detections, gives an empty table", mapping(failed) == []
                 and mapping({"calls": []}) == [], ""))

    # ---- never changes the verdict or the severity --------------------------------------------------------------
    same = True
    saved = sorted(glob.glob(os.path.join(ROOT, "output", "run_*.json")))
    cases = [record(tool_calls(c, p)) for c, p in [("synthetic_scan.pcap", None), ("capture_f1.pcap", "10.0.4.10"),
                                                   ("synthetic_dns.pcap", None)]] + [only_unmapped, not_ssh]
    cases += [json.load(open(p, encoding="utf-8")) for p in saved]
    for rec in cases:
        before = copy.deepcopy(rec)
        sev_before = severity.assess(rec)
        rec["attack"] = mapping(rec)
        same &= severity.assess(rec) == sev_before and rec.get("report") == before.get("report") \
            and rec.get("claims_checked") == before.get("claims_checked") and rec["calls"] == before["calls"]
    rows.append(("attack: the table never changes the verdict, the claims, the tool calls or the severity",
                 same and len(cases) >= 5, f"{len(cases)} records"))

    # ---- shown in the CLI report and the saved run record -----------------------------------------------------
    from src import run_record
    with_report = dict(record(tool_calls("capture_f1.pcap", port_host="10.0.4.10")))
    text = "\n".join(display.attack_lines({"attack": mapping(with_report)}, display.Style(False)))
    empty = "\n".join(display.attack_lines({"attack": []}, display.Style(False)))
    rows.append(("attack: the CLI and --report text list each technique with its detection, host and call IDs",
                 attack_map.LABEL in text and "T1021.004  Remote Services: SSH (Lateral Movement)" in text
                 and "from Port scan, 10.0.4.66 [T001]" in text and "no detection in this run maps" in empty, text))
    loaded = [run_record.load(p) for p in saved]
    rows.append(("attack: saved run records carry the table (computed on load for older records)",
                 all(isinstance(r.get("attack"), list) for r in loaded)
                 and 'record["attack"] = attack_mapping(record)' in open(os.path.join(ROOT, "src", "run_record.py")).read(),
                 f"{len(loaded)} records"))

    # ---- report page and PDF export (page code) ----------------------------------------------------------------
    js = "\n".join(open(p, encoding="utf-8").read() for p in glob.glob(os.path.join(WEB, "*.js")))
    css = open(os.path.join(WEB, "style.css"), encoding="utf-8").read()
    attack_js = js[js.index("function attackTable"):js.index("function printFooter")]
    rows.append(("report page: the ATT&CK section has the label, names as text, and no link out",
                 "Possible mapping, an indicator only, not an attribution" in attack_js and "visible(row.name)" in attack_js
                 and "href" not in attack_js and "mitre.org" not in js, ""))
    footer = js[js.index("function printFooter"):js.index("// (5) untrusted text")]
    rows.append(("PDF export: Export PDF buttons (report and replay) use window.print(); no new script or dependency",
                 js.count('"Export PDF"') >= 2 and "window.print()" in js and "exportSaved" in js
                 and not re.search(r"<script[^>]+src=\"(?!/static/)", open(os.path.join(WEB, "index.html")).read()), ""))
    rows.append(("PDF export: print-only footer with capture, SHA-256, dates, 'indicators, not proof' and the upload note",
                 all(s in footer for s in ("cap.sha256", "Run started", "print-date", "Findings are indicators, not proof.",
                                           "Uploaded capture: no ground truth."))
                 and re.search(r"\.print-only\s*\{\s*display:\s*none", css) is not None
                 and re.search(r"@media print\s*\{[\s\S]*\.print-only\s*\{\s*display:\s*block", css) is not None
                 and 'document.querySelectorAll(".print-date")' in js, ""))
    return [(name, bool(ok), *detail) for name, ok, *detail in rows]


if __name__ == "__main__":
    results = run_checks()
    for name, ok, *detail in results:
        print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f"  ({detail[0]})" if detail and not ok else ""))
    sys.exit(0 if all(ok for _, ok, *_ in results) else 1)
