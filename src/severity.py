"""Severity of a run, computed in code from the tool results in the run record. The model's report is
never an input, so nothing the model writes can raise or lower it. The report is only cross-checked
against it afterwards.

Levels, lowest to highest: Info, Low, Medium, High, Critical.

Rules, for each host:
1. Start from the highest rule-based detection whose source is the host:
   HIGH (port scan, beaconing) -> High; MEDIUM (NXDOMAIN burst, long or random-looking DNS names) -> Medium.
   An ML anomaly alone is a weak indicator -> Low.
2. Escalate one level (at most once, up to Critical) when two linked stages are present for the same host:
   - a port scan, then a TCP session from the host to a port that the scan target answered on (open);
   - an NXDOMAIN burst plus beaconing (searching for a server, then calling it regularly);
   - long or random-looking DNS names plus beaconing (data in DNS names, sent regularly).
3. Hosts that were scanned or probed, or that sent probes too few to be flagged, are Info.
The run's level is the highest host level. If run_detections was never called, the level is
"Not assessed", because the rules have nothing to work from.

Each reason carries the tool call IDs behind it.
"""

from src import endpoints
from src.defences import unwrap

LEVELS = ["Info", "Low", "Medium", "High", "Critical"]
NOT_ASSESSED = "Not assessed"
FROM_DETECTION = {"HIGH": "High", "MEDIUM": "Medium", "LOW": "Low", "INFO": "Low"}
LINKED = [("NXDOMAIN burst", "Beaconing", "a burst of failed DNS lookups plus regular beaconing"),
          ("Unusually long DNS query", "Beaconing", "unusually long DNS names plus regular beaconing"),
          ("High-entropy domain", "Beaconing", "random-looking DNS names plus regular beaconing")]
NOTE = "Computed from detections, not by the model"


def rank(level):
    return LEVELS.index(level) if level in LEVELS else -1


def _ip(endpoint):
    """'10.0.4.10:22' -> ('10.0.4.10', 22); '[2001:db8::1]:22' -> ('2001:db8::1', 22). See src/endpoints.py."""
    return endpoints.split(endpoint)


_is_ip = endpoints.is_ip   # one IPv4 or IPv6 address


def _results(calls, tool):
    return [(c["call_id"], unwrap(c["result"])) for c in calls
            if c.get("tool") == tool and isinstance(c.get("result"), dict) and "error" not in c["result"]]


def detections(calls):
    """Every finding from run_detections and run_anomaly_detection: (call ID, finding)."""
    out = [(cid, f) for cid, r in _results(calls, "run_detections") for f in r.get("findings", [])]
    out += [(cid, f) for cid, r in _results(calls, "run_anomaly_detection") for f in r.get("findings", [])]
    return out


def scan_then_session(host, found, calls):
    """The first case where the host scanned a target and then held a TCP session to a port the target answered
    on: {target, port, bytes, call_ids}, or None. Also used by src/attack_map.py (port 22 means SSH)."""
    scans = [(cid, f) for cid, f in found if f["src"] == host and f["type"] == "Port scan"]
    for scan_id, scan in scans:
        target = scan["target"]
        open_ports = {p: cid for cid, r in _results(calls, "get_port_replies") if r.get("host") == target
                      for p in r.get("open", [])}
        for conv_id, r in _results(calls, "list_conversations"):
            for c in r.get("conversations", []):
                (a, _), (b, port) = _ip(c["endpoint_a"]), _ip(c["endpoint_b"])
                if c.get("protocol") == "TCP" and a == host and b == target and port in open_ports:
                    return {"target": target, "port": port, "bytes": c["bytes"],
                            "call_ids": sorted({scan_id, open_ports[port], conv_id})}
    return None


def _scan_then_session(host, found, calls):
    """Reason if the host scanned a target and then held a TCP session to a port the target answered on."""
    m = scan_then_session(host, found, calls)
    if not m:
        return None
    return {"text": f"port scan of {m['target']}, then a TCP session to port {m['port']}, which the scan "
                    f"found open ({m['bytes']:,} bytes)", "call_ids": m["call_ids"]}


def assess_host(host, found, calls):
    """(level, reasons) for one host that some detection names as its source."""
    own = [(cid, f) for cid, f in found if f["src"] == host]
    merged, level = {}, "Info"   # one reason per detection type, with every call that reported it
    for cid, f in own:
        lv = FROM_DETECTION.get(str(f.get("severity")).upper(), "Low")
        if f["type"] == "ML anomaly":
            lv = "Low"
        ids = merged.setdefault(f"{f['type']} ({f['severity']})", [])
        if cid not in ids:
            ids.append(cid)
        level = max(level, lv, key=rank)
    reasons = [{"text": text, "call_ids": ids} for text, ids in merged.items()]
    linked = _scan_then_session(host, found, calls)
    if not linked:
        for first, second, text in LINKED:
            a = [cid for cid, f in own if f["type"] == first]
            b = [cid for cid, f in own if f["type"] == second]
            if a and b:
                linked = {"text": text, "call_ids": sorted(set(a + b))}
                break
    if linked:
        escalated = LEVELS[min(rank(level) + 1, len(LEVELS) - 1)]
        linked["text"] = f"two linked stages: {linked['text']} (raises {level} to {escalated})"
        reasons.append(linked)
        level = escalated
    return level, reasons


def info_hosts(found, calls, flagged):
    """Hosts that were scanned or probed but are not flagged themselves: Info, with the call IDs."""
    seen = {}
    for cid, f in found:
        if _is_ip(f["target"]) and f["target"] not in flagged:
            seen.setdefault(f["target"], set()).add(cid)
    for cid, r in _results(calls, "get_port_replies"):
        if r.get("ports_probed"):
            for h in [r.get("host"), *r.get("probed_by", {})]:
                if _is_ip(h) and h not in flagged:
                    seen.setdefault(h, set()).add(cid)
    return [{"host": h, "level": "Info", "reasons": [{"text": "probed or seen in the evidence, not flagged by "
                                                               "any detection", "call_ids": sorted(ids)}]}
            for h, ids in sorted(seen.items())]


def claim_levels(claims, calls, found):
    """A tag for each claim: the highest severity among the detections it cites, Info if none.
    If the claim names a host, only that host's detections in the cited calls count."""
    by_call = {}
    for cid, f in found:
        by_call.setdefault(cid, []).append(f)
    levels = []
    for claim in claims:
        cited = [f for cid in claim.get("call_ids") or [] for f in by_call.get(cid, [])]
        named = [f for f in cited if f["src"] in claim.get("statement", "") or f["target"] in claim.get("statement", "")]
        best = "Info"
        for f in named or cited:
            lv = "Low" if f["type"] == "ML anomaly" else FROM_DETECTION.get(str(f.get("severity")).upper(), "Low")
            best = max(best, lv, key=rank)
        levels.append(best)
    return levels


def cross_check(level, hosts, report):
    """Does the model's verdict agree with the computed severity?
    problems: the verdict contradicts the detections (shown as a banner).
    notes: a host the detections rate High or above is not a suspect in the report. Shown quietly, because
    the rules can't tell a decoy (a misconfigured device) from an attacker, and the model may be right."""
    if not report:
        return {"agree": None, "problems": [], "notes": []}
    problems, notes = [], []
    verdict = report.get("verdict", "")
    top_ids = sorted({cid for h in hosts if h["level"] == level for r in h["reasons"] for cid in r["call_ids"]})
    if level == NOT_ASSESSED:
        problems.append({"text": "The agent never ran the detections, so its verdict can't be checked against them.",
                         "call_ids": []})
    elif verdict == "no indicators of malicious activity" and rank(level) >= rank("Medium"):
        problems.append({"text": f"The verdict says no indicators, but the detections rate this run {level}.",
                         "call_ids": top_ids})
    elif verdict == "indicators of malicious activity" and level == "Info":
        problems.append({"text": "The verdict says indicators of malicious activity, but no detection fired.",
                         "call_ids": []})
    suspects = set(report.get("suspect_hosts") or [])
    for h in hosts:
        if rank(h["level"]) >= rank("High") and h["host"] not in suspects:
            notes.append({"text": f"{h['host']} is rated {h['level']} by the detections but is not a suspect "
                                  "host in the report. Check the report's reasoning for it.",
                             "call_ids": sorted({cid for r in h["reasons"] for cid in r["call_ids"]})})
    return {"agree": not problems, "problems": problems, "notes": notes}


def assess(record):
    """The severity block for a run record (see docs/RUN_RECORD.md). Reads calls and report only."""
    calls = record.get("calls") or []
    found = detections(calls)
    flagged = list(dict.fromkeys(f["src"] for _, f in found))
    hosts = []
    for host in flagged:
        level, reasons = assess_host(host, found, calls)
        hosts.append({"host": host, "level": level, "reasons": reasons})
    hosts.sort(key=lambda h: -rank(h["level"]))
    hosts += info_hosts(found, calls, flagged)
    ran = bool(_results(calls, "run_detections"))
    if not ran and not found:
        level, reasons = NOT_ASSESSED, [{"text": "run_detections was not called in this run", "call_ids": []}]
    elif not hosts:
        level = "Info"
        reasons = [{"text": "no detection fired", "call_ids": [cid for cid, _ in _results(calls, "run_detections")]}]
    else:
        level = max((h["level"] for h in hosts), key=rank)
        reasons = [r for h in hosts if h["level"] == level for r in h["reasons"]]
    claims = (record.get("report") or {}).get("claims") or record.get("claims_checked") or []
    return {"level": level, "reasons": reasons, "hosts": hosts, "claims": claim_levels(claims, calls, found),
            "cross_check": cross_check(level, hosts, record.get("report")), "note": NOTE}
