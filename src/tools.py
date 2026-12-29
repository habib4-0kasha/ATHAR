"""The analyser wrapped as agent tools. Each takes a capture path and returns a JSON-ready dict."""
import os
from datetime import datetime, timezone

from src.parser import parse_pcap
from src.conversations import build_conversations
from src.report import build_report
from src import detections, endpoints
from src.anomaly import detect_anomalies, MIN_HOSTS
from src.drilldown import host_seen, port_replies, dns_queries, host_timeline

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EVIDENCE_DIR = os.path.join(ROOT, "samples")   # tools may only read captures in here
NOTE = "Findings are indicators, not proof of compromise."
MAX_LIST = 100   # longest list any tool returns


def _load(path):
    """Check the path is a capture inside EVIDENCE_DIR and parse it. Returns (packets, error)."""
    full = os.path.realpath(os.path.join(EVIDENCE_DIR, path))
    if os.path.commonpath([full, EVIDENCE_DIR]) != EVIDENCE_DIR:
        return None, f"refused: {path} is outside the evidence folder"
    if not os.path.isfile(full):
        return None, f"not found: {path}"
    try:
        packets = parse_pcap(full)
    except Exception as e:
        return None, f"could not parse {path}: {e}"
    if not packets:
        return None, f"no IP packets in {path}"
    return (full, packets), None


def _utc(timestamp):
    return datetime.fromtimestamp(timestamp, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _limit(limit):
    return max(1, min(int(limit), MAX_LIST))


def _load_host(path, host):
    """Like _load, but also checks that host appears in the capture. Returns (packets, error)."""
    loaded, error = _load(path)
    if error:
        return None, error
    _, packets = loaded
    if not host_seen(packets, host):
        return None, f"host not seen in capture: {host}"
    return packets, None


def _endpoint(endpoint):
    ip, port = endpoint
    return endpoints.join(ip, port)   # IPv6 gets brackets: [2001:db8::1]:22


def get_capture_summary(path):
    """What is in this capture: hash, size, time window, protocols, top talkers, DNS totals."""
    loaded, error = _load(path)
    if error:
        return {"error": error}
    full, packets = loaded
    report = build_report(full, packets, build_conversations(packets), [])
    summary = report["summary"]
    summary["top_talkers"] = [{"ip": ip, "packets": n} for ip, n in summary["top_talkers"]]
    return {"evidence": report["evidence"], "summary": summary}


def list_conversations(path, limit=10):
    """The biggest conversations (by bytes) between two endpoints, up to `limit`."""
    loaded, error = _load(path)
    if error:
        return {"error": error}
    _, packets = loaded
    limit = _limit(limit)
    convs = sorted(build_conversations(packets), key=lambda c: c["bytes"], reverse=True)
    return {
        "total": len(convs),
        "shown": min(limit, len(convs)),
        "conversations": [{
            "protocol": c["protocol"],
            "endpoint_a": _endpoint(c["endpoint_a"]),
            "endpoint_b": _endpoint(c["endpoint_b"]),
            "packets": c["packets"],
            "bytes": c["bytes"],
            "bytes_a_to_b": c["bytes_a_to_b"],
            "bytes_b_to_a": c["bytes_b_to_a"],
            "start": _utc(c["start"]),
            "end": _utc(c["end"]),
        } for c in convs[:limit]],
    }


def run_detections(path):
    """Run the rule-based detections (port scan, NXDOMAIN burst, suspicious domains, beaconing)."""
    loaded, error = _load(path)
    if error:
        return {"error": error}
    _, packets = loaded
    findings = detections.run_all_detections(packets)
    return {
        "count": len(findings),
        "findings": findings,
        "thresholds": {
            "port_scan_distinct_ports": detections.PORT_SCAN_THRESHOLD,
            "nxdomain_failed_lookups": detections.NXDOMAIN_THRESHOLD,
            "entropy_bits_per_char": detections.ENTROPY_THRESHOLD,
            "long_query_chars": detections.LONG_QUERY_LENGTH,
            "beacon_min_queries": detections.BEACON_MIN_QUERIES,
            "beacon_max_jitter": detections.BEACON_MAX_JITTER,
        },
        "note": NOTE,
    }


def run_anomaly_detection(path):
    """Isolation Forest on per-host DNS behaviour. Skips captures with fewer than MIN_HOSTS clients."""
    loaded, error = _load(path)
    if error:
        return {"error": error}
    _, packets = loaded
    findings, status = detect_anomalies(packets, detections.run_all_detections(packets))
    return {
        "ran": not status.startswith("ML skipped"),
        "status": status,
        "min_dns_clients": MIN_HOSTS,
        "count": len(findings),
        "findings": findings,
        "note": NOTE + " An anomaly means unusual, not malicious.",
    }


def get_port_replies(path, host):
    """Which TCP ports on host answered connection attempts: open (SYN-ACK), closed (RST) or no reply; and who probed."""
    packets, error = _load_host(path, host)
    if error:
        return {"error": error}
    ports, sources = port_replies(packets, host)
    return {
        "host": host,
        "ports_probed": sum(len(v) for v in ports.values()),
        "open": ports["open"][:MAX_LIST],
        "closed": ports["closed"][:MAX_LIST],
        "no_reply": ports["no_reply"][:MAX_LIST],
        "truncated": any(len(v) > MAX_LIST for v in ports.values()),
        "probed_by": sources,
    }


def get_dns_queries(path, host, limit=25):
    """The DNS names host looked up, most-asked first: times asked, times failed (NXDOMAIN), first and last time."""
    packets, error = _load_host(path, host)
    if error:
        return {"error": error}
    rows = dns_queries(packets, host)
    shown = rows[:_limit(limit)]
    return {
        "host": host,
        "total_queries": sum(r["queries"] for r in rows),
        "distinct_names": len(rows),
        "failed_lookups": sum(r["nxdomain"] for r in rows),
        "shown": len(shown),
        "names": [{**r, "first": _utc(r["first"]), "last": _utc(r["last"])} for r in shown],
    }


def get_host_timeline(path, host, limit=30):
    """What host did minute by minute: packets sent and received, DNS queries, failed lookups, SYNs, distinct peers."""
    packets, error = _load_host(path, host)
    if error:
        return {"error": error}
    buckets = host_timeline(packets, host)
    shown = buckets[:_limit(limit)]
    return {
        "host": host,
        "first_seen": _utc(buckets[0]["start"]),
        "last_seen": _utc(buckets[-1]["start"] + 59),
        "minutes_active": len(buckets),
        "shown": len(shown),
        "timeline": [{**b, "start": _utc(b["start"])} for b in shown],
    }


# The only functions an agent can reach. Anything not listed here cannot be called.
TOOLS = {
    "get_capture_summary": get_capture_summary,
    "list_conversations": list_conversations,
    "run_detections": run_detections,
    "run_anomaly_detection": run_anomaly_detection,
    "get_port_replies": get_port_replies,
    "get_dns_queries": get_dns_queries,
    "get_host_timeline": get_host_timeline,
}
