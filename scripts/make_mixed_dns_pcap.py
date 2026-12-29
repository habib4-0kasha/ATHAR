import os
import random
import string
from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR, Raw, wrpcap

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLES = os.path.join(ROOT, "samples")
os.makedirs(SAMPLES, exist_ok=True)
os.makedirs(os.path.join(ROOT, "output"), exist_ok=True)

# Fixed, made-up MACs ("02:" = locally administered, never a real card), so the capture
# is byte-identical on any machine instead of picking up this computer's own MAC.
CLIENT_MAC = "02:00:00:00:00:01"
SERVER_MAC = "02:00:00:00:00:02"

random.seed(21)
RESOLVER = "10.0.0.2"
SITES = ["google.com", "www.google.com", "github.com", "office.com", "outlook.com", "slack.com",
         "zoom.us", "wikipedia.org", "stackoverflow.com", "docs.python.org", "microsoft.com", "bbc.co.uk"]
SERVERS = [f"203.0.113.{n}" for n in range(10, 22)]   # TEST-NET-3: reserved for documentation
T0 = 1_700_100_000.0   # 2023-11-16 02:00:00 UTC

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


def rand_label(n):
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=n))


# Background: 14 ordinary workstations (10.0.3.10 - 10.0.3.23), browsing at random times
for i in range(14):
    host = f"10.0.3.{10 + i}"
    for _ in range(random.randint(20, 50)):
        t = T0 + random.uniform(0, 600)
        if random.random() < 0.03:
            lookup(t, host, random.choice(SITES).replace(".", "", 1) + ".com", rcode=3)   # mistyped name
        else:
            lookup(t, host, random.choice(SITES))
    for _ in range(random.randint(3, 8)):
        https_session(T0 + random.uniform(0, 590), host, random.choice(SERVERS))

# Benign, but the beaconing rule fires: Windows clock sync every ~64 s
t = T0 + 5
while t < T0 + 600:
    lookup(t, "10.0.3.12", "time.windows.com")
    t += 64 + random.uniform(-0.3, 0.3)

# Benign, but the NXDOMAIN rule fires: a misconfigured printer driver retrying two names
for k in range(16):
    lookup(T0 + 20 + k * 35 + random.uniform(0, 5), "10.0.3.30",
           ["printer01.office.example.com", "scanner02.office.example.com"][k % 2], rcode=3)
for _ in range(25):
    lookup(T0 + random.uniform(0, 600), "10.0.3.30", random.choice(SITES))

# Malicious: beacon every ~30 s to a lookalike domain, plus long exfiltration-style subdomains
t = T0 + 12
while t < T0 + 600:
    lookup(t, "10.0.3.45", "sync.cloudfront-cdn-update.net")
    t += 30 + random.uniform(-0.5, 0.5)
for _ in range(6):
    lookup(T0 + random.uniform(60, 540), "10.0.3.45",
           rand_label(40) + "." + rand_label(22) + ".cloudfront-cdn-update.net")
for _ in range(20):
    lookup(T0 + random.uniform(0, 600), "10.0.3.45", random.choice(SITES))

events.sort(key=lambda e: e[0])
for t, p in events:
    p.time = t
wrpcap(os.path.join(SAMPLES, "synthetic_mixed_dns.pcap"), [p for _, p in events])
print(f"Wrote {len(events)} packets")
