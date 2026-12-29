"""A possible MITRE ATT&CK mapping for Athar's detections. Static: no model call and no network call.

Each detection type maps to the techniques its behaviour fits, or to nothing. The mapping is an indicator
only, not an attribution: it says which known technique the observed traffic resembles, never who did it or
that it happened. It is computed from the tool results after the run and never changes the verdict or the
severity.

Every ID and name was checked on attack.mitre.org on 18 Dec 2026 (none deprecated or revoked):
- T1046      Network Service Discovery (Discovery). Port and service scans.
- T1568.002  Dynamic Resolution: Domain Generation Algorithms (Command and Control). ATT&CK's detection notes
             cite random-looking names and high rates of failed lookups (NXDOMAIN).
- T1071.004  Application Layer Protocol: DNS (Command and Control). Often called DNS tunnelling; the detection
             notes cite long or encoded subdomains.
- T1021.004  Remote Services: SSH (Lateral Movement). Used only for a scan followed by a session to port 22.

Left unmapped on purpose:
- Beaconing: Athar flags the same name looked up at regular intervals. That fits command-and-control in
  general, but does not show that DNS itself carries it (ATT&CK describes DNS beacons as infrequent), so no
  single technique fits well enough.
- ML anomaly: "unusual", not a behaviour.
"""
import re

from src import severity

LABEL = "Possible mapping, an indicator only, not an attribution"
ID_PATTERN = re.compile(r"T\d{4}(\.\d{3})?")

# (ID, name, tactic). Names are written as attack.mitre.org writes them.
T1046 = ("T1046", "Network Service Discovery", "Discovery")
T1568_002 = ("T1568.002", "Dynamic Resolution: Domain Generation Algorithms", "Command and Control")
T1071_004 = ("T1071.004", "Application Layer Protocol: DNS", "Command and Control")
T1021_004 = ("T1021.004", "Remote Services: SSH", "Lateral Movement")

# Every detection type Athar has (src/detections.py, src/anomaly.py), with the techniques it may indicate.
TECHNIQUES = {
    "Port scan": [T1046],
    "NXDOMAIN burst": [T1568_002],
    "High-entropy domain": [T1568_002],
    "Unusually long DNS query": [T1071_004],
    "Beaconing": [],
    "ML anomaly": [],
}
# The linked stage from src/severity.py: a scan, then a TCP session to a port the scan found open.
SCAN_THEN_SSH = "Port scan, then SSH session"
SSH_PORT = 22


def mapping(record):
    """Rows of the table for one run record: one per technique, detection and host, with the tool-call IDs
    of the detections behind it. Empty if no mapped detection fired."""
    calls = record.get("calls") or []
    found = severity.detections(calls)
    rows = {}

    def add(tech, detection, host, call_ids):
        key = (tech[0], detection, host)
        row = rows.setdefault(key, {"id": tech[0], "name": tech[1], "tactic": tech[2],
                                    "detection": detection, "host": host, "call_ids": []})
        row["call_ids"] = sorted(set(row["call_ids"]) | set(call_ids))

    for cid, f in found:
        for tech in TECHNIQUES.get(f["type"], []):
            add(tech, f["type"], f["src"], [cid])
    for host in dict.fromkeys(f["src"] for _, f in found):
        linked = severity.scan_then_session(host, found, calls)
        if linked and linked["port"] == SSH_PORT:
            add(T1021_004, SCAN_THEN_SSH, host, linked["call_ids"])
    return sorted(rows.values(), key=lambda r: (r["id"], r["host"], r["detection"]))
