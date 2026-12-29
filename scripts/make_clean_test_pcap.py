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

random.seed(11)
RESOLVER = "10.0.0.2"
SITES = ["google.com", "www.google.com", "github.com", "office.com", "outlook.com", "slack.com",
         "zoom.us", "wikipedia.org", "stackoverflow.com", "docs.python.org", "microsoft.com", "bbc.co.uk"]
SERVERS = [f"203.0.113.{n}" for n in range(10, 22)]   # TEST-NET-3: reserved for documentation
T0 = 1_700_000_000.0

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


def https_session(t, host, server):
    sport = random.randint(49152, 65000)
    steps = [(True, "S", 0), (False, "SA", 0), (True, "A", 0)]
    steps += [(random.random() < 0.4, "PA", random.randint(100, 1400)) for _ in range(random.randint(2, 6))]
    steps += [(True, "FA", 0), (False, "FA", 0), (True, "A", 0)]
    for client_side, flags, size in steps:
        t += random.uniform(0.005, 0.2)
        if client_side:
            pkt = to_server(host, server) / TCP(sport=sport, dport=443, flags=flags)
        else:
            pkt = from_server(server, host) / TCP(sport=443, dport=sport, flags=flags)
        events.append((t, pkt / Raw(b"\x17" * size) if size else pkt))


# 12 ordinary workstations: lookups at random times, a rare typo, HTTPS to a few servers
for i in range(12):
    host = f"10.0.2.{10 + i}"
    for _ in range(random.randint(20, 50)):
        t = T0 + random.uniform(0, 600)
        if random.random() < 0.03:
            lookup(t, host, random.choice(SITES).replace(".", "", 1) + ".com", rcode=3)   # mistyped name
        else:
            lookup(t, host, random.choice(SITES))
    for _ in range(random.randint(3, 8)):
        https_session(T0 + random.uniform(0, 590), host, random.choice(SERVERS))

events.sort(key=lambda e: e[0])
for t, p in events:
    p.time = t
wrpcap(os.path.join(SAMPLES, "synthetic_clean.pcap"), [p for _, p in events])
print(f"Wrote {len(events)} packets")
