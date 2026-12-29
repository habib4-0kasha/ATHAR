"""Test that the analyser treats IPv6 like IPv4. Each synthetic capture is converted to IPv6: the same packets,
the same timing and payloads, only the addresses are mapped into 2001:db8::/32 (the documentation range,
RFC 3849). Then the detections, severity, ATT&CK mapping and the live windows must come out the same as for the
IPv4 original. Also checks the endpoint text ([2001:db8::1]:22) and that ICMPv6 is labelled ICMP.

Local tools only: no model, no API key, the real .env never read. The converted captures are written to
samples/ipv6_test_<pid>/ (git-ignored; the tools only read inside samples/) and deleted at the end.
Run from anywhere:  python scripts/test_ipv6.py
"""
import ipaddress
import os
import shutil
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from scapy.all import ICMP, IP, IPv6, TCP, UDP, Ether, PcapReader, wrpcap
from scapy.layers.inet6 import ICMPv6EchoRequest, ICMPv6ND_NS, IPv6ExtHdrHopByHop

from src import attack_map, endpoints, live, severity, tools
from src.parser import parse_packet

CAPTURES = ["synthetic_scan.pcap", "synthetic_dns.pcap", "synthetic_mixed_scan.pcap", "synthetic_live_scan.pcap"]


def v6(address):
    """10.0.4.66 -> 2001:db8:10::4:66: one fixed mapping, so each IPv4 host keeps its own IPv6 address."""
    a, b, c, d = address.split(".")
    return str(ipaddress.ip_address(f"2001:db8:{a}:{b}::{c}:{d}"))   # compressed form, as Scapy writes it


def to_ipv6(src, dst):
    """Copy an IPv4 capture to IPv6: same transport layer and payload, same timestamps; checksums recomputed."""
    out = []
    with PcapReader(src) as reader:
        for pkt in reader:
            if not pkt.haslayer(IP):
                continue
            ip = pkt[IP]
            payload = ip.payload.copy()
            if payload.haslayer(TCP) or payload.haslayer(UDP):
                payload.chksum = None   # the checksum covers the addresses, so let Scapy recompute it
            new = Ether() / IPv6(src=v6(ip.src), dst=v6(ip.dst), hlim=ip.ttl) / payload
            new.time = pkt.time
            out.append(new)
    wrpcap(dst, out, linktype=1)
    return len(out)


def summary(found):
    """Detections without addresses: type, severity and how many there were."""
    return sorted((f["type"], f["severity"]) for f in found)


def run_checks():
    rows = []
    folder = os.path.join(tools.EVIDENCE_DIR, f"ipv6_test_{os.getpid()}")
    shutil.rmtree(folder, ignore_errors=True)
    os.makedirs(folder)
    try:
        rows += endpoint_checks()
        rows += icmp_checks()
        rows += capture_checks(folder)
        rows += live_checks(folder)
    finally:
        shutil.rmtree(folder, ignore_errors=True)
    return [(name, bool(ok), *detail) for name, ok, *detail in rows]


def endpoint_checks():
    cases = {("10.0.4.10", 22): "10.0.4.10:22", ("10.0.4.10", None): "10.0.4.10",
             ("2001:db8::4:10", 22): "[2001:db8::4:10]:22", ("fe80::1", None): "fe80::1"}
    joined = all(endpoints.join(*k) == v for k, v in cases.items())
    back = all(endpoints.split(v) == k for k, v in cases.items())
    return [("IPv6 endpoints: written as [address]:port (IPv4 unchanged as address:port) and split back exactly, "
             "including bare IPv6 addresses whose last group looks like a port", joined and back
             and endpoints.split("2001:db8::4:10") == ("2001:db8::4:10", None), "")]


def icmp_checks():
    pkts = [Ether() / IPv6(dst="2001:db8::1") / ICMPv6EchoRequest(),
            Ether() / IPv6(dst="ff02::1") / IPv6ExtHdrHopByHop() / ICMPv6ND_NS(tgt="fe80::1"),
            Ether() / IP(dst="10.0.0.1") / ICMP()]
    got = [parse_packet(p)["protocol"] for p in pkts]
    return [("ICMPv6 (echo, and neighbour discovery behind an extension header) is labelled ICMP, like IPv4 ICMP",
             got == ["ICMP", "ICMP", "ICMP"], str(got))]


def capture_checks(folder):
    rows = []
    for name in CAPTURES:
        src = os.path.join(tools.EVIDENCE_DIR, name)
        if not os.path.exists(src):
            rows.append((f"IPv6 copy of {name}: the capture exists (run the generators first)", False, "missing"))
            continue
        rel4, rel6 = name, os.path.relpath(os.path.join(folder, name), tools.EVIDENCE_DIR)
        n = to_ipv6(src, os.path.join(folder, name))
        d4, d6 = tools.run_detections(rel4), tools.run_detections(rel6)
        f4, f6 = d4.get("findings", []), d6.get("findings", [])
        hosts_mapped = all(f6[i]["src"] == v6(f4[i]["src"]) for i in range(min(len(f4), len(f6)))
                           if f4[i]["src"].count(".") == 3)
        rows.append((f"IPv6 copy of {name}: the same detections with the same severities ({len(f4)}), "
                     f"for the same hosts in their IPv6 form",
                     n > 0 and summary(f4) == summary(f6) and len(f4) == len(f6) and hosts_mapped,
                     f"{summary(f4)} | {summary(f6)}"))
    return rows


def live_checks(folder):
    """The live demo as windows: the same strip of severities, the Critical window still links the scan and the
    SSH session (which needs the [address]:port split), and the same ATT&CK techniques."""
    rows = []
    src = os.path.join(tools.EVIDENCE_DIR, "synthetic_live_scan.pcap")
    v6path = os.path.join(folder, "synthetic_live_scan.pcap")
    if not os.path.exists(v6path):
        return [("IPv6 live demo: converted capture present", False, "missing")]
    strips, critical = {}, {}
    for fam, path in (("v4", src), ("v6", v6path)):
        _, windows = live.split_windows(path)
        wdir = os.path.join(folder, f"windows_{fam}")
        os.makedirs(wdir)
        letters = []
        for i, (_, pkts) in enumerate(windows, 1):
            entry = live.analyse(live.write_window(wdir, i, pkts))
            letters.append(entry["severity"][0] if entry["status"] == "analysed" else "?")
            if entry.get("severity") == "Critical":
                critical[fam] = entry
        strips[fam] = "".join(letters)
    c4, c6 = critical.get("v4"), critical.get("v6")
    rows.append(("IPv6 live demo: every 30-second window gets the same severity as in IPv4 (High, then Critical)",
                 strips["v4"] == strips["v6"] and "H" in strips["v6"] and "C" in strips["v6"],
                 f"{strips['v4']} | {strips['v6']}"))
    ok = bool(c4 and c6)
    if ok:
        convs = tools.list_conversations(c6["id"]).get("conversations", [])   # the same call analyse made
        bracketed = any(str(c["endpoint_b"]).startswith("[2001:db8:") and str(c["endpoint_b"]).endswith("]:22")
                        for c in convs)
        ok = (sorted({a["id"] for a in c4["attack"]}) == sorted({a["id"] for a in c6["attack"]}) == ["T1021.004", "T1046"]
              and any("then a TCP session to port 22" in r["text"] for r in c6["reasons"]) and bracketed)
    rows.append(("IPv6 live demo: the Critical window links the scan to the SSH session through [address]:22 "
                 "endpoints, with T1046 and T1021.004", ok, ""))
    return rows


if __name__ == "__main__":
    found = run_checks()
    for name, ok, *detail in found:
        print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f"  ({detail[0]})" if detail and not ok else ""))
    sys.exit(0 if all(ok for _, ok, *_ in found) else 1)
