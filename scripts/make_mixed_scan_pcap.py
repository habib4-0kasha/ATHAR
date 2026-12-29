"""The port-scan-then-SSH scenario (synthetic_mixed_scan.pcap), plus the Athar Live demo capture.

python scripts/make_mixed_scan_pcap.py              -> samples/synthetic_mixed_scan.pcap (unchanged, scored scenario)
python scripts/make_mixed_scan_pcap.py --live-demo  -> samples/synthetic_live_scan.pcap

Why the demo needs its own capture: the scenario's scan is slow (40 ports over about 4 minutes), so no
30-second window holds the 20 distinct ports the port-scan rule needs, and a live feed would show nothing.
The demo keeps the same 10 minutes of background traffic and changes only the attacker: a quick probe of the
web server first, then, minutes later, a fast scan of the file server followed at once by an SSH login, all
inside one 30-second window. Windows are aligned to the clock (multiples of 30 s), and the attacker's times
are chosen to stay inside one window each.
"""
import argparse
import os
import random
from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR, Raw, wrpcap

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLES = os.path.join(ROOT, "samples")
os.makedirs(SAMPLES, exist_ok=True)
os.makedirs(os.path.join(ROOT, "output"), exist_ok=True)

# Fixed, made-up MACs ("02:" = locally administered, never a real card), so the capture
# is byte-identical on any machine instead of picking up this computer's own MAC.
CLIENT_MAC = "02:00:00:00:00:01"
SERVER_MAC = "02:00:00:00:00:02"

random.seed(31)
RESOLVER = "10.0.0.2"
SITES = ["google.com", "www.google.com", "github.com", "office.com", "outlook.com", "slack.com",
         "zoom.us", "wikipedia.org", "stackoverflow.com", "docs.python.org", "microsoft.com", "bbc.co.uk"]
SERVERS = [f"203.0.113.{n}" for n in range(10, 22)]   # TEST-NET-3: reserved for documentation
FILE_SERVER, WEB_SERVER = "10.0.4.10", "10.0.4.11"
T0 = 1_700_200_000.0   # 2023-11-17 05:46:40 UTC

events = []  # (time, packet)


def to_server(src, dst):
    return Ether(src=CLIENT_MAC, dst=SERVER_MAC) / IP(src=src, dst=dst)


def from_server(src, dst):
    return Ether(src=SERVER_MAC, dst=CLIENT_MAC) / IP(src=src, dst=dst)


def lookup(t, host, name, rcode=0):
    qid, sport = random.randint(0, 65535), random.randint(1024, 65000)
    events.append((t, to_server(host, RESOLVER) / UDP(sport=sport, dport=53)
                   / DNS(id=qid, rd=1, qd=DNSQR(qname=name))))
    events.append((t + 0.02, from_server(RESOLVER, host) / UDP(sport=53, dport=sport)
                   / DNS(id=qid, qr=1, rd=1, ra=1, rcode=rcode, qd=DNSQR(qname=name))))


def tcp_session(t, client, server, port, data_packets, gap=(0.005, 0.2)):
    """Handshake, data_packets of payload in both directions, then a clean close."""
    sport = random.randint(49152, 65000)
    steps = [(True, "S", 0), (False, "SA", 0), (True, "A", 0)]
    steps += [(random.random() < 0.5, "PA", random.randint(60, 1400)) for _ in range(data_packets)]
    steps += [(True, "FA", 0), (False, "FA", 0), (True, "A", 0)]
    for client_side, flags, size in steps:
        t += random.uniform(*gap)
        if client_side:
            pkt = to_server(client, server) / TCP(sport=sport, dport=port, flags=flags)
        else:
            pkt = from_server(server, client) / TCP(sport=port, dport=sport, flags=flags)
        events.append((t, pkt / Raw(b"\x17" * size) if size else pkt))
    return t


# Background: 12 ordinary workstations (10.0.4.20 - 10.0.4.31): DNS, internet HTTPS, intranet
for i in range(12):
    host = f"10.0.4.{20 + i}"
    for _ in range(random.randint(20, 45)):
        lookup(T0 + random.uniform(0, 600), host, random.choice(SITES))
    for _ in range(random.randint(3, 7)):
        tcp_session(T0 + random.uniform(0, 590), host, random.choice(SERVERS), 443, random.randint(2, 6))
    for _ in range(random.randint(1, 3)):
        tcp_session(T0 + random.uniform(0, 590), host, WEB_SERVER, 443, random.randint(2, 6))

# Benign heavy user: many sessions, but always the same port on the intranet server
for _ in range(40):
    tcp_session(T0 + random.uniform(0, 590), "10.0.4.25", WEB_SERVER, 443, random.randint(2, 8))

# Benign monitoring host: every 60 s, connect-and-close checks on both servers, no data
for minute in range(10):
    for server in (FILE_SERVER, WEB_SERVER):
        for port in (22, 80, 443):
            tcp_session(T0 + minute * 60 + random.uniform(0, 2), "10.0.4.5", server, port, 0)

PORT_LIST = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 465, 514, 587,
             631, 636, 873, 993, 995, 1080, 1433, 1521, 2049, 2375, 3000, 3306, 3389, 5432,
             5900, 5985, 6379, 8000, 8080, 8443, 9000, 9200, 27017]


def scan(t, target, ports, open_ports, step):
    """SYNs from the attacker to each port, `step` seconds apart, each answered by SYN-ACK or RST."""
    for port in ports:
        t += step() if callable(step) else step
        events.append((t, to_server("10.0.4.66", target) / TCP(sport=51515, dport=port, flags="S")))
        reply = "SA" if port in open_ports else "RA"
        events.append((t + 0.001, from_server(target, "10.0.4.66") / TCP(sport=port, dport=51515, flags=reply)))
    return t


args = argparse.ArgumentParser(description="the port-scan-then-SSH scenario")
args.add_argument("--live-demo", action="store_true", help="write samples/synthetic_live_scan.pcap for the Athar Live demo")
LIVE = args.parse_args().live_demo
OPEN = {22, 80, 443, 445}   # same ports the monitoring host gets answers on

if not LIVE:
    # Malicious: slow scan of the file server over ~4 minutes, then a long SSH session on port 22
    ports = random.sample(PORT_LIST, 40)
    t = scan(T0 + 90, FILE_SERVER, ports, OPEN, lambda: random.uniform(3, 9))
    tcp_session(t + 30, "10.0.4.66", FILE_SERVER, 22, 120, gap=(0.2, 1.5))
    name = "synthetic_mixed_scan.pcap"
else:
    # 30-second windows start at multiples of 30 s of clock time. T0 is 10 s past one, so windows start at
    # T0 + 20, T0 + 50, ... The attacker's steps are placed well inside single windows.
    demo = random.Random(66)
    # 1. Recon: 25 ports of the web server in 7.5 s, inside the window [T0 + 140, T0 + 170). Only 80 and 443
    #    answer; no session follows, so this window is High (port scan), not Critical.
    scan(T0 + 142, WEB_SERVER, demo.sample(PORT_LIST, 25), {80, 443}, 0.3)
    # 2. Two minutes later: all 40 ports of the file server in 6 s, then at once an SSH login to port 22,
    #    inside the window [T0 + 260, T0 + 290). Scan plus a session to a port the scan found open: Critical.
    t = scan(T0 + 261, FILE_SERVER, demo.sample(PORT_LIST, 40), OPEN, 0.15)
    tcp_session(t + 1, "10.0.4.66", FILE_SERVER, 22, 120, gap=(0.05, 0.4))   # carries on into later windows
    name = "synthetic_live_scan.pcap"

events.sort(key=lambda e: e[0])
for t, p in events:
    p.time = t
wrpcap(os.path.join(SAMPLES, name), [p for _, p in events])
print(f"Wrote {len(events)} packets to samples/{name}")
