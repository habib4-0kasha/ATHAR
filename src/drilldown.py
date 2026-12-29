"""Per-host follow-up views over packet records: port replies, DNS queries, timeline."""
from collections import Counter, defaultdict


def host_seen(packets, host):
    return any(p["src"] == host or p["dst"] == host for p in packets)


def port_replies(packets, host):
    """For every SYN sent TO host, did host answer that port with SYN-ACK (open), RST (closed), or nothing?"""
    probed = defaultdict(set)   # port -> sources that sent a SYN to it
    answers = {}                # (source, port) -> "open" or "closed"
    for p in packets:
        if p["protocol"] != "TCP":
            continue
        if p["dst"] == host and p["flags"] == "S":
            probed[p["dport"]].add(p["src"])
        elif p["src"] == host:
            if "S" in p["flags"] and "A" in p["flags"]:
                answers[(p["dst"], p["sport"])] = "open"
            elif "R" in p["flags"]:
                answers.setdefault((p["dst"], p["sport"]), "closed")

    ports = {"open": [], "closed": [], "no_reply": []}
    for port in sorted(probed):
        states = {answers.get((src, port), "no_reply") for src in probed[port]}
        state = "open" if "open" in states else "closed" if "closed" in states else "no_reply"
        ports[state].append(port)
    sources = Counter(src for srcs in probed.values() for src in srcs)
    return ports, dict(sources.most_common())


def dns_queries(packets, host):
    """One row per distinct name host looked up: times asked, times failed, first and last time."""
    rows = {}
    for p in packets:
        name = p["dns_query"]
        if not name:
            continue
        if p["src"] == host and not p["dns_is_response"]:
            row = rows.setdefault(name, {"name": name, "queries": 0, "nxdomain": 0,
                                         "first": p["timestamp"], "last": p["timestamp"]})
            row["queries"] += 1
            row["first"] = min(row["first"], p["timestamp"])
            row["last"] = max(row["last"], p["timestamp"])
        elif p["dst"] == host and p["dns_rcode"] == 3 and name in rows:
            rows[name]["nxdomain"] += 1
    return sorted(rows.values(), key=lambda r: (-r["queries"], r["first"]))


def host_timeline(packets, host, bucket_seconds=60):
    """What host did per time bucket: packets in/out, DNS queries, failures, SYNs, distinct peers."""
    buckets = {}
    for p in packets:
        if host not in (p["src"], p["dst"]):
            continue
        start = int(p["timestamp"] // bucket_seconds * bucket_seconds)
        b = buckets.setdefault(start, {"start": start, "sent": 0, "received": 0, "dns_queries": 0,
                                       "nxdomain": 0, "syns_sent": 0, "peers": set()})
        sent = p["src"] == host
        b["sent" if sent else "received"] += 1
        b["peers"].add(p["dst"] if sent else p["src"])
        if sent and p["dns_query"] and not p["dns_is_response"]:
            b["dns_queries"] += 1
        if not sent and p["dns_rcode"] == 3:
            b["nxdomain"] += 1
        if sent and p["protocol"] == "TCP" and p["flags"] == "S":
            b["syns_sent"] += 1
    for b in buckets.values():
        b["peers"] = len(b["peers"])
    return [buckets[k] for k in sorted(buckets)]
