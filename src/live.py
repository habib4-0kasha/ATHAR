"""Athar Live: near-live monitoring, one closed capture window at a time.

A window is one finished capture file covering a short time span (30 seconds by default). Each window is
checked like an upload, then analysed with the free local tools only (parser, detections, computed severity,
ATT&CK map). No model is called here: the model runs only when someone investigates a window (src/live_feed.py).

Where windows come from:
- replay(): split an existing capture by packet timestamps and write the windows one by one, sped up, as if
  they were arriving live (stage 1).
- a separate capture helper (stage 2), writing rolling files into samples/live/.
Either way the windows are files in samples/live/ (git-ignored), so "Investigate this window" can hand one to
the normal agent through the tools' existing path gate.

Every live limit is a constant in the block below: the web page shows them (/api/live) and the server
enforces them.
"""
import hashlib
import math
import os
import re
import time
from datetime import datetime, timezone

from src import attack_map, severity, tools, uploads
from src.parser import parse_pcap
from src.tools import EVIDENCE_DIR

LIVE_DIR = os.path.join(EVIDENCE_DIR, "live")
CAPTURE_DIR = os.path.join(LIVE_DIR, "capture")   # where the capture helper (scripts/live_capture.sh, run by the user) writes

# ---- every live limit, in one place -----------------------------------------------------------------------
WINDOW_SECONDS = 30          # length of one window of capture time (replay)
REPLAY_SPEED = 20            # replay runs this many times faster than the capture's own clock
MAX_REPLAY_WAIT = 10.0       # seconds; a long gap in a capture is never waited out in full
KEEP_WINDOWS = 60            # only the newest windows are kept on disk, so the folder can't fill the disk
QUIET_SECONDS = WINDOW_SECONDS + 5   # a window file untouched this long is finished even with no newer file
MAX_WINDOW_BYTES = uploads.MAX_UPLOAD_BYTES    # same limits as an upload
MAX_WINDOW_PACKETS = uploads.MAX_PACKETS
AUTO_DEFAULT_ON = False      # auto-investigate starts switched off
AUTO_THRESHOLD = "High"      # auto-investigate fires only at or above this computed severity
AUTO_THRESHOLDS = ("Medium", "High", "Critical")
MODEL = "claude-haiku-5-5"   # model for every live-window investigation
DEFENCES = ("A", "B")
RUN_CAP_USD = 0.10           # per investigation of one window
SESSION_CAP_USD = 0.50       # all live-window investigations together, until the server restarts
AUTO_PER_HOUR = 6            # auto-investigations in any 60 minutes
RUNS_PER_WINDOW = 1          # investigations of one window (manual or auto)
QUIET_MESSAGE = "Quiet window: no IP traffic"   # a window that parses but holds no IP packets
IDLE_SECONDS = 120           # a watched folder with no new window for this long shows "no new windows"

NO_GROUND_TRUTH = "Live window: no ground truth."
WINDOW_FILE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}\.(pcap|pcapng)")   # hidden and partial files never match
REPLAY_DIR = re.compile(r"replay_(\d{1,6})")
DONE_MARKER = ".replay-done"   # written by replay() when it has written its last window


def limits():
    """The limits as the web page shows them."""
    return {"window_seconds": WINDOW_SECONDS, "replay_speed": REPLAY_SPEED, "keep_windows": KEEP_WINDOWS,
            "max_window_bytes": MAX_WINDOW_BYTES, "max_window_packets": MAX_WINDOW_PACKETS,
            "auto_default_on": AUTO_DEFAULT_ON, "auto_threshold": AUTO_THRESHOLD,
            "auto_thresholds": list(AUTO_THRESHOLDS), "model": MODEL, "defences": list(DEFENCES),
            "run_cap_usd": RUN_CAP_USD, "session_cap_usd": SESSION_CAP_USD,
            "auto_per_hour": AUTO_PER_HOUR, "runs_per_window": RUNS_PER_WINDOW, "idle_seconds": IDLE_SECONDS}

CAPTURE_NOTICE = ("This folder holds real traffic from your own Mac, written by the capture helper you ran "
                  "(scripts/live_capture.sh). Each window is analysed here with local tools only. If you investigate a "
                  "window, its details, such as host addresses and DNS names, are sent to the Claude API. Watch only "
                  "your own traffic, never work, client or shared networks.")


def is_replay_folder(folder):
    """True for a samples/live/replay_<n>/ folder. Anything else under samples/live/ may hold real traffic."""
    return REPLAY_DIR.fullmatch(os.path.basename(os.path.realpath(folder))) is not None


def utc(t, fmt="%Y-%m-%d %H:%M:%S UTC"):
    return datetime.fromtimestamp(t, tz=timezone.utc).strftime(fmt) if t is not None else None


# ---- replay: one capture becomes a stream of windows -------------------------------------------------------

def split_windows(path, seconds=WINDOW_SECONDS):
    """Read a capture and group its packets into windows of `seconds` of capture time, aligned to the clock
    (a window starts at a multiple of `seconds`, like a rotating capture). Returns (linktype, [(start, packets)])
    in time order. Every packet lands in exactly one window; empty stretches give no window."""
    from scapy.all import PcapReader   # imported here: only replay pays for Scapy at import time
    windows = {}
    with PcapReader(path) as reader:
        linktype = getattr(reader, "linktype", None)
        for pkt in reader:
            start = math.floor(float(pkt.time) / seconds) * seconds
            windows.setdefault(start, []).append(pkt)
    return linktype, sorted(windows.items(), key=lambda w: w[0])


def new_replay_dir(live_dir=LIVE_DIR):
    """A new, empty samples/live/replay_<n>/ folder, n one more than the highest so far."""
    os.makedirs(live_dir, mode=0o700, exist_ok=True)
    taken = [int(m.group(1)) for d in os.listdir(live_dir) if (m := REPLAY_DIR.fullmatch(d))]
    path = os.path.join(live_dir, f"replay_{max(taken, default=0) + 1}")
    os.mkdir(path, 0o700)
    return path


def write_window(folder, n, packets, linktype=None):
    """Write one window. It is written under a hidden name first and then renamed, so a reader never sees a
    half-written window under its final name."""
    from scapy.all import wrpcap
    final = os.path.join(folder, f"window_{n:05d}.pcap")
    temp = os.path.join(folder, f".window_{n:05d}.pcap.partial")
    wrpcap(temp, packets, linktype=linktype)
    os.chmod(temp, 0o600)   # owner only, no execute bit
    os.replace(temp, final)
    return final


def replay(full_path, seconds=WINDOW_SECONDS, speed=REPLAY_SPEED, live_dir=LIVE_DIR, wait=time.sleep,
           on_window=None, keep=KEEP_WINDOWS):
    """Write the capture's windows into a new replay folder, one at a time. Each window is written when it
    would have closed, sped up `speed` times (no wait longer than MAX_REPLAY_WAIT). wait(seconds) returns
    True to stop early (a threading.Event's wait does that). on_window(path, start, packets) is called after
    each window is written. Returns the folder."""
    linktype, windows = split_windows(full_path, seconds)
    folder = new_replay_dir(live_dir)
    previous = None
    try:
        for n, (start, packets) in enumerate(windows, 1):
            gap = seconds if previous is None else start - previous
            if wait(min(gap / speed, MAX_REPLAY_WAIT)):
                break
            previous = start
            path = write_window(folder, n, packets, linktype)
            prune(live_dir, keep)
            if on_window:
                on_window(path, start, len(packets))
    finally:
        open(os.path.join(folder, DONE_MARKER), "w").close()   # nothing more will be written here
    return folder


# ---- watching a folder: which files are finished, new windows --------------------------------------------

def window_files(folder):
    """Window files in folder and its direct subfolders (symlinks never followed), oldest first."""
    found = []
    for base in [folder] + sorted(os.path.join(folder, d) for d in (os.listdir(folder) if os.path.isdir(folder) else [])
                                  if os.path.isdir(os.path.join(folder, d)) and not os.path.islink(os.path.join(folder, d))):
        for name in os.listdir(base):
            path = os.path.join(base, name)
            if WINDOW_FILE.fullmatch(name) and os.path.isfile(path) and not os.path.islink(path):
                found.append(path)
    return sorted(found, key=lambda p: (os.path.getmtime(p), p))


def is_finished(path, now=None, quiet=QUIET_SECONDS):
    """True once a window file will not change any more:
    - its name is a window name (hidden and .partial files never are), and
    - its folder has the replay's done marker, or a later window file exists beside it (a rotating capture
      opens the next file only after closing this one), or it has not been modified for `quiet` seconds."""
    name, folder = os.path.basename(path), os.path.dirname(path)
    if not WINDOW_FILE.fullmatch(name):
        return False
    try:
        mtime = os.path.getmtime(path)
    except OSError:
        return False
    if os.path.exists(os.path.join(folder, DONE_MARKER)):
        return True
    if any(WINDOW_FILE.fullmatch(other) and other > name for other in os.listdir(folder)):
        return True
    return (time.time() if now is None else now) - mtime >= quiet


class Watcher:
    """Finds new, finished windows in a folder. Each file is taken once, and a file with the same SHA-256 as
    one already taken is skipped as a duplicate."""

    def __init__(self, folder, quiet=QUIET_SECONDS, clock=time.time):
        self.folder, self.quiet, self.clock = folder, quiet, clock
        self.taken, self.hashes, self.duplicates = set(), set(), 0

    def poll(self):
        """[(path, sha256)] for each window that is finished and new, oldest first."""
        out = []
        for path in window_files(self.folder):
            if path in self.taken or not is_finished(path, self.clock(), self.quiet):
                continue
            self.taken.add(path)
            try:
                sha = sha256_of(path)
            except OSError:
                continue
            if sha in self.hashes:
                self.duplicates += 1
                continue
            self.hashes.add(sha)
            out.append((path, sha))
        return out


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


# ---- checking and analysing one window --------------------------------------------------------------------

def validate(path):
    """The upload checks, applied to a window file: name and extension, size, magic bytes, then the dry parse
    in a child process with a time limit. Returns the probe result; raises uploads.UploadError if rejected."""
    if not WINDOW_FILE.fullmatch(os.path.basename(path)) or os.path.islink(path):
        raise uploads.UploadError("Rejected: not a .pcap or .pcapng window file.")
    if os.path.getsize(path) > MAX_WINDOW_BYTES:   # checked before reading
        raise uploads.UploadError(f"Rejected: the window is larger than the {uploads.mb(MAX_WINDOW_BYTES)} limit.")
    with open(path, "rb") as f:
        uploads.check_bytes(f.read(MAX_WINDOW_BYTES + 1))   # empty, size and magic-number checks
    return uploads.dry_parse(path, allow_no_ip=True)        # timeout, too many packets (no IP: see analyse)


def analyse(path, sha256=None, probe=None):
    """One window, checked and then analysed with the local tools. Returns the feed entry: time span, packets,
    hosts, detections, computed severity with its reasons, ATT&CK techniques. A rejected file gives an entry
    with status "rejected" and the reason; a well-formed window with no IP packets (nothing was sent, or only
    non-IP frames such as ARP) gives status "quiet", since there is nothing for the tools to read. No model is
    called."""
    rel = os.path.relpath(os.path.realpath(path), EVIDENCE_DIR).replace(os.sep, "/")
    entry = {"id": rel, "name": os.path.basename(path), "folder": os.path.basename(os.path.dirname(path)),
             "sha256": sha256, "ground_truth": None, "note": NO_GROUND_TRUTH}
    if rel.startswith(".."):
        return {**entry, "status": "rejected", "message": "Rejected: the window is outside samples/."}
    try:
        probe = probe or validate(path)
        entry["sha256"] = sha256 or sha256_of(path)
    except (uploads.UploadError, OSError) as e:
        return {**entry, "status": "rejected", "message": str(e) if isinstance(e, uploads.UploadError)
                else "Rejected: the window could not be read."}
    if not probe.get("ip_packets"):
        return {**entry, "status": "quiet", "message": QUIET_MESSAGE, "packets": probe.get("packets", 0),
                "start": utc(probe.get("first")), "end": utc(probe.get("last"))}

    calls = []

    def call(tool, **args):   # the same tools the agent uses, logged the same way (L = local)
        result = tools.TOOLS[tool](rel, **args)
        calls.append({"call_id": f"L{len(calls) + 1:03d}", "tool": tool, "args": {"path": rel, **args},
                      "result": result})
        return result

    call("get_capture_summary")
    found = call("run_detections")
    call("run_anomaly_detection")
    targets = sorted({f["target"] for f in found.get("findings", []) if f["type"] == "Port scan"})
    for target in targets:   # what the severity rule needs to see a scan followed by a session
        call("get_port_replies", host=target)
    if targets:
        call("list_conversations")   # the default 10 largest, as the agent sees them
    record = {"calls": calls}
    level = severity.assess(record)
    findings = [f for _, f in severity.detections(calls)]
    return {**entry, "status": "analysed", "start": utc(probe.get("first")), "end": utc(probe.get("last")),
            "start_ts": probe.get("first"), "end_ts": probe.get("last"), "packets": probe["packets"],
            "ip_packets": probe.get("ip_packets"), "hosts": len(hosts_in(path)),
            "detections": [{k: f.get(k) for k in ("type", "src", "target", "severity", "detail")} for f in findings],
            "severity": level["level"], "reasons": level["reasons"],
            "attack": [{k: r[k] for k in ("id", "name", "tactic", "host", "detection")} for r in attack_map.mapping(record)],
            "calls": [c["call_id"] + " " + c["tool"] for c in calls]}


def hosts_in(path):
    """The distinct IP addresses in a window (sources and destinations)."""
    return {p[k] for p in parse_pcap(path) for k in ("src", "dst")}


# ---- retention --------------------------------------------------------------------------------------------

def prune(live_dir=LIVE_DIR, keep=KEEP_WINDOWS):
    """Delete the oldest window files so that at most `keep` remain under live_dir (its own files and its
    direct subfolders). Only window files are deleted, and replay folders left empty. Returns what was deleted."""
    files = window_files(live_dir)
    old = files[:max(0, len(files) - keep)]
    for path in old:
        os.remove(path)
    for d in os.listdir(live_dir) if os.path.isdir(live_dir) else []:
        sub = os.path.join(live_dir, d)
        if REPLAY_DIR.fullmatch(d) and os.path.isdir(sub) and not os.path.islink(sub):
            rest = [n for n in os.listdir(sub) if n != DONE_MARKER]
            if not rest and os.path.exists(os.path.join(sub, DONE_MARKER)):
                os.remove(os.path.join(sub, DONE_MARKER))
                os.rmdir(sub)
    return old
