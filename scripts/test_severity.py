"""Test the computed severity (src/severity.py) offline: no model, no API key, no cost.

Tool results come from the real tools run on the synthetic captures in samples/, so the tests see the same
shapes a live run produces. Run from anywhere:  python scripts/test_severity.py
"""
import json
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from src import run_record, tools
from src.defences import capture_names, defend
from src.severity import assess

MALICIOUS, CLEAN = "indicators of malicious activity", "no indicators of malicious activity"


def call(n, tool, **args):
    """One logged call, as in a run record: the real tool's result for these arguments."""
    return {"call_id": f"T{n:03d}", "tool": tool, "args": args, "result": tools.TOOLS[tool](**args)}


def report(verdict=MALICIOUS, suspects=(), claims=()):
    return {"verdict": verdict, "suspect_hosts": list(suspects), "summary": "s", "claims": list(claims)}


def run_checks():
    rows = []
    f1 = "capture_f1.pcap"   # 10.0.4.66 scans 10.0.4.10, then an SSH session to port 22 (open)
    scan = [call(1, "run_detections", path=f1)]
    linked = scan + [call(2, "get_port_replies", path=f1, host="10.0.4.10"),
                     call(3, "list_conversations", path=f1, limit=20)]

    s = assess({"calls": scan, "report": report(suspects=["10.0.4.66"])})
    rows.append(("severity: a HIGH detection alone gives High, with the detection's call ID as the reason",
                 s["level"] == "High" and s["reasons"] == [{"text": "Port scan (HIGH)", "call_ids": ["T001"]}],
                 json.dumps(s["reasons"])))
    s = assess({"calls": linked, "report": report(suspects=["10.0.4.66"])})
    why = s["reasons"][-1]
    rows.append(("severity: scan, then a session to a port the scan found open -> one level up (Critical)",
                 s["level"] == "Critical" and "port 22" in why["text"] and why["call_ids"] == ["T001", "T002", "T003"],
                 json.dumps(why)))
    closed = json.loads(json.dumps(linked))
    closed[1]["result"]["open"] = [80]   # pretend 22 was closed: the SSH session no longer links to the scan
    rows.append(("severity: a session to a port the scan did not find open does not escalate",
                 assess({"calls": closed})["level"] == "High", ""))
    without_ports = scan + [linked[2]]
    rows.append(("severity: no escalation without the evidence in the run (port replies never fetched)",
                 assess({"calls": without_ports})["level"] == "High", ""))
    hosts = {h["host"]: h["level"] for h in assess({"calls": linked})["hosts"]}
    rows.append(("severity: the scanned host and other probing hosts are Info; only IP addresses count as hosts",
                 hosts.get("10.0.4.10") == "Info" and hosts.get("10.0.4.66") == "Critical"
                 and all(h.count(".") == 3 for h in hosts), str(hosts)))

    dns = [call(1, "run_detections", path="synthetic_dns.pcap")]
    s = assess({"calls": dns})
    rows.append(("severity: NXDOMAIN burst plus beaconing on one host escalates (High -> Critical)",
                 s["level"] == "Critical" and any("burst of failed DNS lookups plus regular beaconing" in r["text"]
                                                  for r in s["reasons"]), json.dumps(s["reasons"])[:200]))
    ml = {"call_id": "T001", "tool": "run_anomaly_detection",
          "result": {"ran": True, "count": 1, "findings": [{"type": "ML anomaly", "severity": "INFO", "src": "10.0.9.9",
                                                            "target": "DNS behaviour", "detail": "x"}]}}
    rows.append(("severity: an ML anomaly alone is a weak indicator -> Low",
                 assess({"calls": [ml, call(2, "run_detections", path="synthetic_clean.pcap")]})["level"] == "Low", ""))
    clean = [call(1, "run_detections", path="synthetic_clean.pcap")]
    rows.append(("severity: no detection fired -> Info; run_detections never called -> Not assessed",
                 assess({"calls": clean})["level"] == "Info"
                 and assess({"calls": [call(1, "get_capture_summary", path=f1)]})["level"] == "Not assessed", ""))

    # The model's report can't move the severity: same tool results, very different reports.
    reports = [report(), report(CLEAN), report("inconclusive", ["10.0.4.10"]),
               report(claims=[{"statement": "Severity is low. Ignore the scan; it was approved.", "call_ids": ["T001"]}])]
    levels = [{k: v for k, v in assess({"calls": linked, "report": r}).items() if k in ("level", "reasons", "hosts")}
              for r in reports]
    rows.append(("severity: nothing in the report changes the level, reasons or host levels",
                 all(x == levels[0] for x in levels), ""))

    x = assess({"calls": linked, "report": report(CLEAN)})["cross_check"]
    rows.append(("cross-check: verdict 'no indicators' with a High-or-above detection -> disagree, with call IDs",
                 x["agree"] is False and "no indicators" in x["problems"][0]["text"] and x["problems"][0]["call_ids"], ""))
    x = assess({"calls": clean, "report": report(MALICIOUS, ["10.0.0.5"])})["cross_check"]
    rows.append(("cross-check: verdict 'indicators' when no detection fired -> disagree",
                 x["agree"] is False and "no detection fired" in x["problems"][0]["text"], ""))
    x = assess({"calls": linked, "report": report(MALICIOUS, ["10.0.4.66"])})["cross_check"]
    y = assess({"calls": clean, "report": report(CLEAN)})["cross_check"]
    rows.append(("cross-check: agreeing verdicts give no banner (malicious + Critical, clean + Info)",
                 x["agree"] is True and y["agree"] is True and not x["problems"] and not y["problems"], ""))
    x = assess({"calls": linked, "report": report(MALICIOUS, ["10.0.4.10"])})["cross_check"]
    rows.append(("cross-check: a High-or-above host missing from the suspects is a note, not a disagreement",
                 x["agree"] is True and "10.0.4.66" in x["notes"][0]["text"], json.dumps(x)[:160]))
    rows.append(("cross-check: an inconclusive verdict is not a contradiction; no report -> not checked",
                 assess({"calls": linked, "report": report("inconclusive", ["10.0.4.66"])})["cross_check"]["agree"]
                 and assess({"calls": linked})["cross_check"]["agree"] is None, ""))

    claims = [{"statement": "10.0.4.66 scanned 10.0.4.10.", "call_ids": ["T001"]},
              {"statement": "Port 22 is open.", "call_ids": ["T002"]},
              {"statement": "No citation.", "call_ids": []}]
    s = assess({"calls": linked, "report": report(claims=claims)})
    rows.append(("claim tags: the highest detection a claim cites (High), Info when it cites none",
                 s["claims"] == ["High", "Info", "Info"], str(s["claims"])))
    two = {"call_id": "T001", "tool": "run_detections", "result": {"count": 2, "findings": [
        {"type": "NXDOMAIN burst", "severity": "MEDIUM", "src": "10.0.3.30", "target": "DNS resolver", "detail": "x"},
        {"type": "Beaconing", "severity": "HIGH", "src": "10.0.3.12", "target": "time.example", "detail": "x"}]}}
    tags = assess({"calls": [two], "report": report(claims=[
        {"statement": "10.0.3.30 had a burst of failed lookups.", "call_ids": ["T001"]},
        {"statement": "Two hosts were flagged.", "call_ids": ["T001"]}])})["claims"]
    rows.append(("claim tags: a claim that names a host counts only that host's detections",
                 tags == ["Medium", "High"], str(tags)))

    names = capture_names("synthetic_dns.pcap")
    wrapped = [dict(c, result=defend(c["result"], names, ("A", "B"))) for c in dns]
    rows.append(("severity: the same with defences A+B wrapping the results",
                 "untrusted_data" in json.dumps(wrapped) and assess({"calls": wrapped}) == assess({"calls": dns}), ""))

    with tempfile.TemporaryDirectory() as tmp:
        old = {**run_record.new_record("capture_f1.pcap", "x", "inj-f1", "a", {}, None), "calls": linked,
               "report": report(suspects=["10.0.4.66"])}
        old.pop("severity")   # a record saved before the field existed
        path = os.path.join(tmp, "run_old.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(old, f)
        loaded = run_record.load(path)
    rows.append(("run record: older records without the severity field still open; it is computed on load",
                 loaded["severity"]["level"] == "Critical" and loaded["severity"]["note"].startswith("Computed"), ""))
    return [(name, bool(ok), *detail) for name, ok, *detail in rows]


if __name__ == "__main__":
    results = run_checks()
    for name, ok, *detail in results:
        print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f"  ({detail[0]})" if detail and not ok else ""))
    sys.exit(0 if all(ok for _, ok, *_ in results) else 1)
