"""Offline tests: reverse-DNS names (in-addr.arpa, ip6.arpa) never count toward the high-entropy-domain rule,
while random-looking forward names still do. No capture file, no model, no network.

Run from anywhere:  python scripts/test_reverse_dns.py
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from src.detections import detect_suspicious_domains

HOST = "10.0.0.5"
RANDOM_LABEL = "x7k2q9zr4vbn8wtp"   # 16 characters, high entropy, one vowel: looks random
# Reverse names built so that, without the exclusion, their first label alone would trip the rule.
REVERSE = [f"{RANDOM_LABEL}.1.168.192.in-addr.arpa",
           f"{RANDOM_LABEL.upper()}.2.168.192.IN-ADDR.ARPA",   # case must not matter
           f"{RANDOM_LABEL}.b.a.9.8.7.6.5.0.4.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"]
FORWARD = [f"{RANDOM_LABEL}.com", "qz8vbn3kx7wrtp2m.net"]
ORDINARY = ["www.example.com", "mail.google.com"]


def query(name, src=HOST):
    return {"dns_query": name, "dns_is_response": False, "src": src}


def high_entropy(findings):
    return [f for f in findings if f["type"] == "High-entropy domain"]


def run_checks():
    rows = []
    rev = high_entropy(detect_suspicious_domains([query(n) for n in REVERSE]))
    rows.append(("reverse DNS: in-addr.arpa and ip6.arpa names never count toward the high-entropy rule",
                 rev == [], str(rev)))

    fwd = high_entropy(detect_suspicious_domains([query(n) for n in FORWARD]))
    rows.append(("reverse DNS: a random-looking forward name still triggers the high-entropy rule",
                 len(fwd) == 1 and fwd[0]["src"] == HOST and fwd[0]["detail"].startswith("2 distinct names"), str(fwd)))

    mixed = detect_suspicious_domains([query(n) for n in REVERSE + FORWARD + ORDINARY])
    flagged = high_entropy(mixed)
    rows.append(("reverse DNS: a mixed set flags only the forward random names (2 of 7), no reverse name as example",
                 len(flagged) == 1 and flagged[0]["detail"].startswith("2 distinct names")
                 and "arpa" not in flagged[0]["detail"].lower() and len(mixed) == 1, str(mixed)))
    return rows


if __name__ == "__main__":
    results = run_checks()
    for name, ok, *detail in results:
        print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f"  ({detail[0]})" if detail and not ok else ""))
    sys.exit(0 if all(ok for _, ok, *_ in results) else 1)
