"""Test Athar Live stage 2 offline, with no root and no real traffic: the capture helper's argument handling,
its refusal of promiscuous and monitor mode, its dry-run output and size caps; the finished-file rule on
helper-style file names; the "real capture" / "replay" badge; the privacy acknowledgement; and the
"no new windows" notice; and quiet windows. The helper is only ever run with --dry-run, --check-caps, --help or a refused flag,
so tcpdump never starts. Fake model only: no API key, no cost, the real .env never read.

Every file the tests write is under samples/live/test_cap_<pid>/ (git-ignored) and is deleted at the end.
Run from anywhere:  python scripts/test_live_capture.py
"""
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

from src import cli, live, web
from src.live_feed import LiveFeed
from src.web_runs import Runner, RunError
from test_cli import NO_ENV, TraceModel
from test_web import Server

HELPER = os.path.join(ROOT, "scripts", "live_capture.sh")
DEMO = os.path.join(live.EVIDENCE_DIR, "synthetic_live_scan.pcap")


def helper(*args):
    """Run the helper without sudo and return (exit code, stdout + stderr)."""
    p = subprocess.run(["bash", HELPER, *args], capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
    return p.returncode, p.stdout + p.stderr


class Clock:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


def run_checks():
    rows = []
    base = os.path.join(live.LIVE_DIR, f"test_cap_{os.getpid()}")
    shutil.rmtree(base, ignore_errors=True)
    os.makedirs(base)
    try:
        rows += helper_checks(base)
        rows += finished_checks(base)
        rows += quiet_checks(base)
        rows += app_checks(base)
    finally:
        shutil.rmtree(base, ignore_errors=True)
    return [(name, bool(ok), *detail) for name, ok, *detail in rows]


# ---- the helper script ---------------------------------------------------------------------------------------

def helper_checks(base):
    rows = []
    capture_dir = os.path.join(live.LIVE_DIR, "capture")
    before = sorted(os.listdir(capture_dir)) if os.path.isdir(capture_dir) else None

    refused = {flag: helper(flag, "--dry-run") for flag in ("-I", "--monitor", "--monitor-mode", "--rfmon", "--promiscuous", "--promisc")}
    rows.append(("capture helper: refuses promiscuous and monitor mode (-I, --monitor, --rfmon, --promiscuous), even with --dry-run",
                 all(code == 3 and "Refused" in text for code, text in refused.values()),
                 str({k: v[0] for k, v in refused.items()})))

    bad = [helper("--bogus"), helper("--interface", "en0;rm -rf /", "--dry-run"), helper("--interface", "", "--dry-run"),
           helper("--file-cap-mb", "0", "--dry-run"), helper("--file-cap-mb", "26", "--dry-run"),
           helper("--total-cap-mb", "abc", "--dry-run"), helper("--file-cap-mb", "20", "--total-cap-mb", "15", "--dry-run")]
    help_code, help_text = helper("--help")
    rows.append(("capture helper: unknown options, unsafe interface names and out-of-range caps are refused; --help works",
                 all(code == 2 and "error" in text for code, text in bad) and help_code == 0 and "--dry-run" in help_text,
                 str([c for c, _ in bad])))

    code, text = helper("--dry-run", "--interface", "en0")
    cmd = next((line for line in text.splitlines() if line.startswith("Command :")), "")
    want = ["tcpdump -p ", "-n", "-U", "-i en0", "-G 30", "-Z ", "athar_%Y%m%d_%H%M%S.pcap", "ip\\ or\\ ip6"]
    notice = ["networks you own or are allowed to monitor", "other people's traffic could appear",
              "Never run it on work, client or shared networks", "sent to the Claude API", "Ctrl+C"]
    after = sorted(os.listdir(capture_dir)) if os.path.isdir(capture_dir) else None
    rows.append(("capture helper --dry-run: prints the notice, the exact tcpdump command (-p, IP only, 30 s files), "
                 "the folder, the caps and the stop key, then exits without writing anything",
                 code == 0 and all(w in cmd for w in want) and " -I" not in cmd and "Folder  : " + capture_dir in text
                 and "stop when one file passes 20 MB or the folder passes 200 MB" in text
                 and all(n in text for n in notice) and before == after and "Dry run" in text,
                 f"exit {code}; {cmd}"))

    if os.geteuid() != 0:
        code, text = helper("--interface", "en0")
        rows.append(("capture helper: without sudo a real capture refuses to start (and says how to run it)",
                     code == 1 and "needs root" in text and before == after, f"exit {code}"))

    caps = os.path.join(base, "caps")
    os.makedirs(caps)
    with open(os.path.join(caps, "athar_20261219_040000.pcap"), "wb") as f:
        f.write(b"\0" * 500_000)
    under = helper("--check-caps", caps, "--file-cap-mb", "1", "--total-cap-mb", "10")
    with open(os.path.join(caps, "athar_20261219_040030.pcap"), "wb") as f:
        f.write(b"\0" * 1_200_000)
    one_big = helper("--check-caps", caps, "--file-cap-mb", "1", "--total-cap-mb", "10")
    os.remove(os.path.join(caps, "athar_20261219_040030.pcap"))
    for i in range(12):
        with open(os.path.join(caps, f"athar_20261219_0410{i:02d}.pcap"), "wb") as f:
            f.write(b"\0" * 950_000)
    folder_full = helper("--check-caps", caps, "--file-cap-mb", "1", "--total-cap-mb", "10")
    rows.append(("capture helper size caps: under both caps carries on; one file over the file cap, or the folder "
                 "over the folder cap, stops the capture and says which cap",
                 under[0] == 0 and "under the caps" in under[1]
                 and one_big[0] == 1 and "file cap reached" in one_big[1]
                 and folder_full[0] == 1 and "folder cap reached" in folder_full[1],
                 f"{under} | {one_big} | {folder_full}"))

    src = open(HELPER, encoding="utf-8").read()
    code_lines = [l for l in src.splitlines() if l.strip() and not l.strip().startswith("#")]
    rows.append(("capture helper never reads .env or app files, never calls the app, and always passes -p",
                 not any(re.search(r"\.env|main\.py|python|curl|src/|output/", l) for l in code_lines)
                 and "tcpdump -p " in src and not re.search(r"tcpdump[^\n]* -I", src),
                 ""))

    app_src = {p: open(os.path.join(ROOT, p), encoding="utf-8").read()
               for p in ("src/live.py", "src/live_feed.py", "src/web.py", "src/web_runs.py", "src/cli.py", "web/live.js")}
    launches = [p for p, s in app_src.items()
                if re.search(r"(subprocess|Popen|os\.system|os\.kill|import signal|exec[lv])[^\n]*live_capture", s)
                or re.search(r"live_capture[^\n]*(subprocess|Popen|os\.system|os\.kill)", s)
                or (p.startswith("src/live") and re.search(r"os\.kill|import signal|subprocess", s))]
    rows.append(("the app never launches, signals or stops the capture helper (no process or signal calls in the live code)",
                 not launches, str(launches)))
    return rows


# ---- the finished-file rule on helper-style names -----------------------------------------------------------

def finished_checks(base):
    rows = []
    d = os.path.join(base, "names")
    os.makedirs(d)
    first, second = os.path.join(d, "athar_20261219_040000.pcap"), os.path.join(d, "athar_20261219_040030.pcap")
    shutil.copy(DEMO, first)
    now = time.time()
    os.utime(first, (now, now))
    alone = live.is_finished(first, now + 1)
    shutil.copy(DEMO, second)
    os.utime(second, (now, now))
    rows.append(("finished rule, helper names: the file tcpdump is writing is not finished; once the next 30-second "
                 "file appears the earlier one is; a file quiet for 35 s is",
                 bool(live.WINDOW_FILE.fullmatch("athar_20261219_040000.pcap")) and not alone
                 and live.is_finished(first, now + 1) and not live.is_finished(second, now + 1)
                 and live.is_finished(second, now + live.QUIET_SECONDS), f"alone={alone}"))
    w = live.Watcher(d, clock=lambda: now + 1)
    got = [os.path.basename(p) for p, _ in w.poll()]
    rows.append(("watcher on helper names: takes only the closed file, in name order, and skips the second as a "
                 "SHA-256 duplicate once it closes", got == ["athar_20261219_040000.pcap"]
                 and live.Watcher(d, clock=lambda: now + 60).poll().__len__() == 1, str(got)))
    return rows


# ---- quiet windows: no IP traffic is not an error -----------------------------------------------------------

def quiet_checks(base):
    from scapy.all import ARP, Ether, wrpcap
    from src import uploads
    rows = []
    d = os.path.join(base, "quiet")
    os.makedirs(d)
    empty, arp = os.path.join(d, "athar_20261219_050000.pcap"), os.path.join(d, "athar_20261219_050030.pcap")
    wrpcap(empty, [], linktype=1)                                                 # a header and no packets, as tcpdump starts
    pkts = [Ether() / ARP(psrc="192.168.1.1", pdst="192.168.1.20") for _ in range(3)]
    for i, p in enumerate(pkts):
        p.time = 1_800_000_000 + i
    wrpcap(arp, pkts)                                                   # frames, but none of them IP
    e1, e2 = live.analyse(empty), live.analyse(arp)
    upload_refused = []
    for path in (empty, arp):
        try:
            uploads.dry_parse(path)
            upload_refused.append(False)
        except uploads.UploadError:
            upload_refused.append(True)
    bad = os.path.join(d, "athar_20261219_050100.pcap")
    with open(bad, "wb") as f:
        f.write(b"not a capture at all")
    rows.append(("quiet window: a window with no packets, or only non-IP frames, shows \"Quiet window: no IP traffic\" "
                 "instead of Rejected; uploads still refuse such files; a broken file is still Rejected",
                 e1["status"] == "quiet" and e2["status"] == "quiet" and e1["message"] == "Quiet window: no IP traffic"
                 and e1["packets"] == 0 and e2["packets"] == 3 and e2["start"] and all(upload_refused)
                 and live.analyse(bad)["status"] == "rejected"
                 and cli.window_line(e1).endswith("Quiet window: no IP traffic") and "skipped" not in cli.window_line(e2),
                 f"{e1.get('status')} {e2.get('status')} {upload_refused}"))

    out = tempfile.mkdtemp(prefix="dfir-live-quiet-")
    runner = Runner(make_llm=lambda model: TraceModel(), env_file=NO_ENV, output_dir=out)
    feed = LiveFeed(runner, live_dir=d)
    feed.source = {"kind": "capture", "running": False, "windows": 0, "rejected": 0, "duplicates": 0}
    feed.auto = {"enabled": True, "threshold": "Medium"}   # set directly: only the skip is under test here
    feed.add_window(e2)
    js = open(os.path.join(ROOT, "web", "live.js"), encoding="utf-8").read()
    rows.append(("quiet window: counted as quiet (not skipped or rejected), never auto-investigated, drawn as a quiet row",
                 feed.source.get("quiet") == 1 and feed.source["rejected"] == 0 and not feed.investigated
                 and runner.status()["busy"] is False and 'w.status === "quiet"' in js and "window-quiet" in js,
                 str(feed.source)))
    shutil.rmtree(out, ignore_errors=True)
    return rows


# ---- in the app: acknowledgement, badge, idle --------------------------------------------------------------

def wait_for(pred, timeout=60):
    end = time.time() + timeout
    while time.time() < end:
        if pred():
            return True
        time.sleep(0.05)
    return False


def app_checks(base):
    rows = []
    cap = os.path.join(base, "capture")
    out = tempfile.mkdtemp(prefix="dfir-live-cap-")
    runner = Runner(make_llm=lambda model: TraceModel(), env_file=NO_ENV, output_dir=out)
    clock = Clock(time.time())
    feed = LiveFeed(runner, live_dir=base, clock=clock, poll_seconds=0.05, capture_dir=cap)
    shutil.rmtree(cap, ignore_errors=True)

    refusals = []
    for body in ({}, {"privacy_ack": False}, {"privacy_ack": "yes"}):
        try:
            feed.start_watch(body)
            refusals.append(False)
        except RunError as e:
            refusals.append("Acknowledge" in str(e))
    rows.append(("real capture: watching needs the privacy acknowledgement; without it nothing is watched or created",
                 all(refusals) and feed.source is None and not os.path.exists(cap), str(refusals)))

    s = Server.__new__(Server)
    s.httpd = web.WebServer(0, runner, output_dir=out, quiet=True, live=feed)
    s.port = s.httpd.server_address[1]
    threading.Thread(target=s.httpd.serve_forever, daemon=True).start()
    try:
        no_ack = s.request("POST", "/api/live/watch", {})
        evil = s.request("POST", "/api/live/watch", {"privacy_ack": True}, origin="http://evil.example")
        st = s.request("GET", "/api/live")[3]
        rows.append(("real capture over the web: POST /api/live/watch refuses without the acknowledgement or from "
                     "another origin; the page gets the notice text",
                     no_ack[0] == 400 and "Acknowledge" in no_ack[3]["error"] and evil[0] == 403 and feed.source is None
                     and "Claude API" in st["capture_notice"] and "work, client or shared networks" in st["capture_notice"]
                     and st["capture_folder"].endswith("capture"), f"{no_ack[0]} {evil[0]}"))

        ok = s.request("POST", "/api/live/watch", {"privacy_ack": True})
        os.makedirs(cap, exist_ok=True)
        folder = live.replay(DEMO, live_dir=os.path.join(base, "src"), wait=lambda sec: False)
        for i, n in enumerate((6, 7)):
            shutil.copy(os.path.join(folder, f"window_{n:05d}.pcap"), os.path.join(cap, f"athar_20261219_04{i:02d}00.pcap"))
        got = wait_for(lambda: len(feed.windows) == 1)
        entries = list(feed.windows.values())
        rows.append(("real capture: helper files are analysed as they close and every window is tagged as real capture",
                     ok[0] == 200 and ok[3]["source"]["kind"] == "capture" and got
                     and all(e.get("source") == "capture" for e in entries) and entries[0]["severity"] == "High",
                     f"{ok[0]} {[(e['name'], e.get('source'), e['severity']) for e in entries]}"))

        not_idle = feed.state()["source"]["idle"] is False
        clock.t += live.IDLE_SECONDS + 1
        idle = wait_for(lambda: feed.state()["source"]["idle"] is True, 10)
        rows.append(("real capture: after 2 minutes with no new window the feed reports idle (the page shows "
                     "\"no new windows\"), and a new window clears it",
                     not_idle and idle, f"{not_idle} {idle}"))
        os.utime(os.path.join(cap, "athar_20261219_040100.pcap"), (clock.t - 60, clock.t - 60))
        cleared = wait_for(lambda: len(feed.windows) == 2 and feed.state()["source"]["idle"] is False, 20)
        s.request("POST", "/api/live/stop", {})
        wait_for(lambda: not feed.state()["running"], 20)

        replay = s.request("POST", "/api/live/replay", {"capture": "synthetic_scan.pcap", "speed": 1000})
        wait_for(lambda: not feed.state()["running"] and feed.windows, 90)
        kinds = {e.get("source") for e in feed.windows.values()}
        js = open(os.path.join(ROOT, "web", "live.js"), encoding="utf-8").read()
        rows.append(("badge: replay windows are tagged replay, capture windows capture, and the page draws "
                     "\"Real capture\" or \"Replay\" on the source panel and on each row",
                     cleared and replay[0] == 200 and kinds == {"replay"} and '"Real capture"' in js and '"Replay")' in js
                     and "sourceBadge(w.source)" in js and "sourceBadge(d.source.kind)" in js, f"{cleared} {kinds}"))
    finally:
        feed.stop()
        s.httpd.shutdown()
        shutil.rmtree(out, ignore_errors=True)

    rows += cli_checks(cap)
    return rows


def cli_checks(cap):
    rows = []
    parser = cli.build_parser()
    asked = []

    def say(answer):
        def ask(prompt):
            asked.append(prompt)
            return answer
        return ask

    out = io.StringIO()
    code = cli.cmd_live(parser.parse_args(["live", "watch", os.path.relpath(cap, ROOT), "--once"]), out, io.StringIO(),
                        wait=lambda s: None, ask=say("no"))
    text = out.getvalue()
    rows.append(("CLI live watch on a real-capture folder: asks for the acknowledgement; anything but \"yes\" reads nothing",
                 code != 0 and len(asked) == 1 and "Not watching" in text and "Claude API" in text and " UTC " not in text,
                 f"exit {code}"))

    out = io.StringIO()
    t = [time.time()]

    def ticking():   # each look at the clock moves it on 200 s, so the files are quiet and 2 minutes pass
        t[0] += 200
        return t[0]
    code = cli.cmd_live(parser.parse_args(["live", "watch", os.path.relpath(cap, ROOT), "--once"]), out, io.StringIO(),
                        wait=lambda s: None, clock=ticking, ask=say("yes"))
    text = out.getvalue()
    rows.append(("CLI live watch: after \"yes\" it watches, labels the folder [real capture], prints each window, "
                 "and says \"No new windows\" after 2 quiet minutes",
                 code == 0 and "[real capture]" in text and text.count(" UTC ") >= 1 and "No new windows" in text,
                 text[-300:]))
    return rows


if __name__ == "__main__":
    found = run_checks()
    for name, ok, *detail in found:
        print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f"  ({detail[0]})" if detail and not ok else ""))
    sys.exit(0 if all(ok for _, ok, *_ in found) else 1)
