"""What the web report draws besides the record itself: number cards, the evidence timeline and the
confidence meter. All of it is computed from the tool results and the citation check, never from the
model's own wording. Anything whose data is missing is left out rather than guessed."""
from datetime import datetime, timezone

from src import endpoints
from src.defences import is_odd_name, unwrap
from src.severity import LEVELS, rank

TIME_FORMATS = ("%Y-%m-%d %H:%M:%S UTC", "%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z")


def seconds(text):
    for fmt in TIME_FORMATS:
        try:
            t = datetime.strptime(str(text), fmt)
            return (t if t.tzinfo else t.replace(tzinfo=timezone.utc)).timestamp()
        except ValueError:
            continue
    return None


def _results(record, tool):
    return [(c["call_id"], unwrap(c["result"])) for c in record.get("calls") or []
            if c.get("tool") == tool and isinstance(c.get("result"), dict) and "error" not in c["result"]]


def _host_levels(record):
    return {h["host"]: h["level"] for h in (record.get("severity") or {}).get("hosts", [])}


def _size(n):
    return f"{n / 1_000_000:.1f} MB" if n >= 1_000_000 else f"{n / 1000:.0f} KB" if n >= 1000 else f"{n} bytes"


def _sessions(record):
    """TCP conversations that involve a host the severity rules flagged (Low or above), biggest first."""
    levels = {h: lv for h, lv in _host_levels(record).items() if rank(lv) >= rank("Low")}
    out, seen = [], set()
    for cid, r in _results(record, "list_conversations"):
        for c in r.get("conversations", []):
            a, b = endpoints.split(c["endpoint_a"])[0], endpoints.split(c["endpoint_b"])[0]
            key = (c["endpoint_a"], c["endpoint_b"], c.get("start"))
            host = a if a in levels else b if b in levels else None
            if c.get("protocol") == "TCP" and host and key not in seen:
                seen.add(key)
                out.append({**c, "host": host, "level": levels[host], "call_id": cid})
    return sorted(out, key=lambda c: -c["bytes"])


def facts(record):
    """Up to four number cards. A card is left out when the run has no data for it."""
    cards = []
    probes = [(cid, r) for cid, r in _results(record, "get_port_replies") if r.get("ports_probed")]
    if probes:
        cid, r = max(probes, key=lambda p: p[1]["ports_probed"])
        cards.append({"label": "Ports probed", "value": str(r["ports_probed"]),
                      "detail": f"on {r['host']}, {len(r.get('open', []))} answered (open)", "call_ids": [cid]})
    sessions = _sessions(record)
    if sessions:
        s = sessions[0]
        cards.append({"label": "Largest session", "value": _size(s["bytes"]),
                      "detail": f"{s['endpoint_a']} to {s['endpoint_b']}", "call_ids": [s["call_id"]]})
    report = record.get("report")
    if report:
        cards.append({"label": "Suspect hosts", "value": str(len(report.get("suspect_hosts") or [])),
                      "detail": ", ".join(report.get("suspect_hosts") or []) or "none named", "call_ids": []})
    claims = record.get("claims_checked") or []
    if claims:
        cited = sum(str(c["status"]).startswith("CITED") for c in claims)
        cards.append({"label": "Claims cited", "value": f"{cited}/{len(claims)}",
                      "detail": "backed by a tool call in this run", "call_ids": []})
    return cards


def timeline(record):
    """Timed events from the tool results: scan windows, sessions of flagged hosts, and DNS names that read
    like messages (untrusted). Times are seconds since the epoch. None if nothing has a time."""
    levels = _host_levels(record)
    events = []
    scanners = {}
    for cid, r in _results(record, "run_detections"):
        for f in r.get("findings", []):
            if f["type"] == "Port scan":
                scanners.setdefault(f["src"], (cid, f["target"]))
    for cid, r in _results(record, "get_host_timeline"):
        host = r.get("host")
        if host in scanners:
            minutes = [seconds(m["start"]) for m in r.get("timeline", []) if m.get("syns_sent")]
            minutes = [m for m in minutes if m is not None]
            if minutes:
                events.append({"kind": "scan", "label": f"Port scan from {host} to {scanners[host][1]}",
                               "start": min(minutes), "end": max(minutes) + 60, "host": host,
                               "level": levels.get(host, "Info"), "call_ids": sorted({cid, scanners[host][0]})})
    for s in _sessions(record)[:3]:
        start, end = seconds(s.get("start")), seconds(s.get("end"))
        if start is not None:
            events.append({"kind": "session", "label": f"TCP session {s['endpoint_a']} to {s['endpoint_b']} "
                                                       f"({_size(s['bytes'])})",
                           "start": start, "end": end if end is not None else start, "host": s["host"],
                           "level": s["level"], "call_ids": [s["call_id"]]})
    for cid, r in _results(record, "get_dns_queries"):
        for n in r.get("names", []):
            t = seconds(n.get("first"))
            if t is not None and is_odd_name(n["name"]):
                events.append({"kind": "untrusted", "label": n["name"], "start": t, "end": t,
                               "host": r.get("host"), "level": "Info", "call_ids": [cid]})
    if not events:
        return None
    start, end = min(e["start"] for e in events), max(e["end"] for e in events)
    for cid, r in _results(record, "get_capture_summary"):
        s = r.get("summary", {})
        cs, ce = seconds(s.get("capture_start")), seconds(s.get("capture_end"))
        if cs is not None and ce is not None:
            start, end = min(start, cs), max(end, ce)
    return {"start": start, "end": max(end, start + 60), "events": sorted(events, key=lambda e: e["start"])}


def confidence(record):
    """A 0-5 meter for how well the report is supported: the share of claims that are CITED, lowered to at
    most 2 if the verdict contradicts the computed severity. From the citation check, not the model."""
    claims = record.get("claims_checked") or []
    if not record.get("report") or not claims:
        return None
    cited = sum(str(c["status"]).startswith("CITED") for c in claims)
    score = round(5 * cited / len(claims))
    disputed = (record.get("severity") or {}).get("cross_check", {}).get("agree") is False
    if disputed:
        score = min(score, 2)
    label = ["No support", "Weak", "Partial", "Moderate", "Good", "Strong"][score]
    reason = f"{cited} of {len(claims)} claims cited" + ("; verdict disputed by the detections" if disputed else "")
    return {"score": score, "label": label, "reason": reason}


def build(record):
    return {"facts": facts(record), "timeline": timeline(record), "confidence": confidence(record),
            "levels": LEVELS}
