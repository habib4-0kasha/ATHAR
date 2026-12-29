"""Safe capture uploads, shared by the CLI (`python main.py upload`) and the web app.

An upload is only ever data:
1. Its original file name must be plain ASCII and end in .pcap or .pcapng. The name is kept as text only
   and never used in a path.
2. Its first four bytes must be a pcap or pcapng magic number (the extension alone proves nothing).
3. It must not be empty or bigger than MAX_UPLOAD_BYTES.
4. It is saved in the quarantine folder samples/uploads/ under a generated name: the first 16 hex
   characters of its SHA-256 plus .pcap or .pcapng, chosen from the magic bytes.
5. A dry parse runs in a separate Python process with a time limit. It reads packets only, with the same
   Scapy reader as the tools, and returns the packet count, the first and last timestamps, and whether there
   is DNS. If the parse fails, times out, finds no IP packets (the tools would refuse it anyway) or finds
   more than MAX_PACKETS packets, the file is deleted.
Nothing in the file is ever executed. Uploads reach the agent only by sitting inside samples/, behind the
tools' existing path gate.
"""
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone

from src.tools import EVIDENCE_DIR

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UPLOAD_DIR = os.path.join(EVIDENCE_DIR, "uploads")
MAX_UPLOAD_BYTES = 25 * 1024 * 1024   # 25 MB: the one place the size limit is set
MAX_PACKETS = 200_000                 # more than this is refused rather than processed
LARGE_PACKETS = 20_000                # above this the UI warns that tool calls will be slow and use more tokens
PARSE_TIMEOUT_SECONDS = 60
MAGIC = {bytes.fromhex("a1b2c3d4"): ".pcap", bytes.fromhex("d4c3b2a1"): ".pcap",
         bytes.fromhex("a1b23c4d"): ".pcap", bytes.fromhex("4d3cb2a1"): ".pcap",   # nanosecond pcap
         bytes.fromhex("0a0d0d0a"): ".pcapng"}
SAFE_NAME = re.compile(r"[A-Za-z0-9 ._()+-]{1,120}")    # original names allowed: plain ASCII, no slashes
STORED_NAME = re.compile(r"[0-9a-f]{16}\.(pcap|pcapng)")
PRIVACY_NOTICE = ("Tool results from this capture, such as host addresses, timings and DNS names, are sent to "
                  "the Claude API. Use only synthetic or public captures.")
NO_GROUND_TRUTH = "Uploaded capture: no ground truth, review the citations."


class UploadError(ValueError):
    """A rejected upload. The message is safe to show to the user."""


def mb(n):
    return f"{n / (1024 * 1024):.0f} MB"


def check_name(original):
    """The client's file name, checked as text. It is never used to build a path."""
    if not isinstance(original, str) or not SAFE_NAME.fullmatch(original) or original.startswith(".") or ".." in original:
        raise UploadError("Rejected: the file name must be plain letters, digits, spaces and . _ ( ) + - only "
                          "(no folders, no control or non-ASCII characters), ending in .pcap or .pcapng.")
    if not original.lower().endswith((".pcap", ".pcapng")):
        raise UploadError("Rejected: only .pcap and .pcapng files can be uploaded.")
    return original


def check_bytes(data):
    """Size and magic-number checks. Returns the safe extension for the stored file."""
    if not data:
        raise UploadError("Rejected: the file is empty.")
    if len(data) > MAX_UPLOAD_BYTES:
        raise UploadError(f"Rejected: the file is larger than the {mb(MAX_UPLOAD_BYTES)} upload limit.")
    ext = MAGIC.get(bytes(data[:4]))
    if not ext:
        raise UploadError("Rejected: this is not a pcap or pcapng capture (its first bytes are not a capture "
                          "file's magic number).")
    return ext


def probe(path, max_packets=MAX_PACKETS):
    """The dry parse, run in a child process: count packets and IP packets, first and last timestamps, any DNS.
    Stops reading as soon as the count passes max_packets."""
    from scapy.all import DNS, IP, IPv6, PcapReader   # imported here: only the child process pays for Scapy
    count, ip, first, last, dns = 0, 0, None, None, False
    with PcapReader(path) as reader:
        for pkt in reader:
            count += 1
            if count > max_packets:
                return {"packets": count, "too_many": True}
            t = float(pkt.time)
            first = t if first is None else min(first, t)
            last = t if last is None else max(last, t)
            ip += bool(pkt.haslayer(IP) or pkt.haslayer(IPv6))
            dns = dns or bool(pkt.haslayer(DNS))
    return {"packets": count, "ip_packets": ip, "too_many": False, "first": first, "last": last, "dns": dns}


def dry_parse(path, timeout=PARSE_TIMEOUT_SECONDS, allow_no_ip=False):
    """Run probe() in a separate Python process with a time limit, so a hostile or huge file can neither
    hang nor crash the server. Returns the probe result, or raises UploadError. Uploads always need IP packets;
    a live window may have none (a quiet stretch), so live passes allow_no_ip=True and labels it itself."""
    code = ("import json, sys; sys.path.insert(0, sys.argv[1]); from src.uploads import probe; "
            "print(json.dumps(probe(sys.argv[2], int(sys.argv[3]))))")
    try:
        done = subprocess.run([sys.executable, "-c", code, ROOT, path, str(MAX_PACKETS)], capture_output=True,
                              text=True, timeout=timeout, cwd=ROOT)
        result = json.loads(done.stdout.strip().splitlines()[-1]) if done.returncode == 0 else None
    except (subprocess.TimeoutExpired, ValueError, IndexError, OSError):
        result = None
    if not result:
        raise UploadError("Rejected: could not parse as a capture.")
    if result["too_many"]:
        raise UploadError(f"Rejected: the capture has more than {MAX_PACKETS:,} packets, the limit for one "
                          "investigation. Cut it down first (for example with editcap or tshark).")
    if (result["packets"] == 0 or result["ip_packets"] == 0) and not allow_no_ip:   # random bytes after a magic number read as junk
        raise UploadError("Rejected: could not parse as a capture (no IP packets).")
    return result


def _utc(t):
    return datetime.fromtimestamp(t, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC") if t is not None else None


def save(data, original_name, upload_dir=None):
    """Validate, quarantine and dry-parse an upload. Returns its metadata; raises UploadError if rejected.
    The same bytes uploaded twice give the same stored file."""
    upload_dir = upload_dir or UPLOAD_DIR
    check_name(original_name)
    ext = check_bytes(data)
    sha = hashlib.sha256(data).hexdigest()
    stored = f"{sha[:16]}{ext}"
    os.makedirs(upload_dir, mode=0o700, exist_ok=True)
    final, meta_path = os.path.join(upload_dir, stored), os.path.join(upload_dir, f"{sha[:16]}.json")
    if os.path.isfile(final) and os.path.isfile(meta_path):
        return read_meta(stored, upload_dir)
    temp = os.path.join(upload_dir, f".incoming-{sha[:16]}{ext}")
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)   # no execute bit, owner only
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    try:
        probed = dry_parse(temp)
    except UploadError:
        os.remove(temp)   # a file that does not parse is deleted at once
        raise
    os.replace(temp, final)
    meta = {"stored": stored, "capture": f"uploads/{stored}", "sha256": sha, "size_bytes": len(data),
            "original_name": original_name, "format": ext.lstrip("."),
            "uploaded": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "packets": probed["packets"], "ip_packets": probed["ip_packets"], "first_packet": _utc(probed["first"]), "last_packet": _utc(probed["last"]),
            "dns": probed["dns"], "large": probed["packets"] > LARGE_PACKETS}
    with open(meta_path, "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)
    return meta


def read_meta(stored, upload_dir=None):
    upload_dir = upload_dir or UPLOAD_DIR
    if not STORED_NAME.fullmatch(stored or ""):
        raise UploadError("No such upload.")
    try:
        with open(os.path.join(upload_dir, f"{stored[:16]}.json"), encoding="utf-8") as f:
            meta = json.load(f)
    except (OSError, ValueError):
        raise UploadError("No such upload.") from None
    if meta.get("stored") != stored or not os.path.isfile(os.path.join(upload_dir, stored)):
        raise UploadError("No such upload.")
    return meta


def meta_for_capture(capture):
    """Metadata if `capture` (a path inside samples/) is an upload, else None."""
    head, _, stored = str(capture).replace("\\", "/").partition("/")
    if head != "uploads":
        return None
    try:
        return read_meta(stored)
    except UploadError:
        return None


def list_uploads(upload_dir=None):
    """Every upload with its metadata, newest first. Leftover partial files are ignored."""
    upload_dir = upload_dir or UPLOAD_DIR
    out = []
    for name in os.listdir(upload_dir) if os.path.isdir(upload_dir) else []:
        if STORED_NAME.fullmatch(name):
            try:
                out.append(read_meta(name, upload_dir))
            except UploadError:
                continue
    return sorted(out, key=lambda m: m["uploaded"], reverse=True)


def delete(stored, upload_dir=None):
    """Remove an upload and its metadata. Only generated names are accepted, so nothing else can be deleted."""
    upload_dir = upload_dir or UPLOAD_DIR
    if not STORED_NAME.fullmatch(stored or ""):
        raise UploadError("No such upload.")
    removed = False
    for name in (stored, f"{stored[:16]}.json"):
        path = os.path.join(upload_dir, name)
        if os.path.isfile(path):
            os.remove(path)
            removed = True
    if not removed:
        raise UploadError("No such upload.")
    return stored
