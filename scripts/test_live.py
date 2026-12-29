"""Test Athar Live offline: window splitting, the finished-file rule, duplicates, retention, the auto-investigate
rules and caps, hostile names, and that live windows are never graded or counted. Fake model only: no API key,
no cost, the real .env never read. Needs the generated captures in samples/ (including synthetic_live_scan.pcap).

Every file the tests write is under samples/live/test_<pid>/ (git-ignored) and is deleted at the end.
Run from anywhere:  python scripts/test_live.py
"""
import glob
import io
import json
import os
import re
import shutil
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

from src import cli, live, results, web
from src.live_feed import LiveFeed
from src.web_runs import Runner, RunError
from test_cli import NO_ENV, TraceModel
from test_web import HOSTILE, Server

DEMO = os.path.join(live.EVIDENCE_DIR, "synthetic_live_scan.pcap")


class Clock:
    """A clock the tests move by hand, for the hourly limit."""

    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


def count_packets(path):
    from scapy.all import PcapReader
    with PcapReader(path) as r:
        return sum(1 for _ in r)


def high_entry(feed_dir, n, level="High"):
    """A real window file (a copy of capture_f1.pcap, so the fake model's tools have data) and a feed entry
    rated `level`. The bytes differ per n, so each has its own SHA-256."""
    path = os.path.join(feed_dir, f"window_{n:05d}.pcap")
    shutil.copy(os.path.join(live.EVIDENCE_DIR, "capture_f1.pcap"), path)
    rel = os.path.relpath(path, live.EVIDENCE_DIR).replace(os.sep, "/")
    return {"id": rel, "name": os.path.basename(path), "folder": "t", "status": "analysed", "severity": level,
            "detections": [], "attack": [], "reasons": [], "packets": 1, "hosts": 1, "start": None, "end": None}


def settle(feed, entry, timeout=30):
    """Wait until the window's investigation has ended and its cost is settled."""
    end = time.time() + timeout
    while time.time() < end:
        run = feed.investigated.get(entry["id"]) or {}
        if run.get("status") in ("done", "failed", "skipped") or (run and not run.get("job")):
            return run
        time.sleep(0.05)
    return feed.investigated.get(entry["id"])


def run_checks():
    rows = []
    base = os.path.join(live.LIVE_DIR, f"test_{os.getpid()}")
    shutil.rmtree(base, ignore_errors=True)
    os.makedirs(base)
    try:
        rows += window_checks(base)
        rows += feed_checks(base)
        rows += web_and_cli_checks(base)
        rows += ground_truth_checks()
    finally:
        shutil.rmtree(base, ignore_errors=True)
    return [(name, bool(ok), *detail) for name, ok, *detail in rows]


# ---- windows: splitting, finished files, duplicates, retention, the demo ------------------------------------

def window_checks(base):
    rows = []
    total = count_packets(DEMO)
    linktype, windows = live.split_windows(DEMO, 30)
    inside = all(start % 30 == 0 and all(start <= float(p.time) < start + 30 for p in pkts) for start, pkts in windows)
    ordered = [s for s, _ in windows] == sorted({s for s, _ in windows})
    rows.append(("live: splitting puts every packet in exactly one clock-aligned 30 s window, none lost",
                 sum(len(p) for _, p in windows) == total and inside and ordered and len(windows) > 10,
                 f"{sum(len(p) for _, p in windows)} of {total} packets, {len(windows)} windows"))

    rdir = os.path.join(base, "replay")
    os.makedirs(rdir)
    waits = []
    folder = live.replay(DEMO, 30, 20, live_dir=rdir, wait=lambda s: waits.append(s) or False, keep=1000)
    written = sorted(glob.glob(os.path.join(folder, "window_*.pcap")))
    rows.append(("live: replay writes each window to replay_<n>/ (no packet lost on disk), waits window/speed, marks the end",
                 os.path.basename(folder) == "replay_1" and len(written) == len(windows)
                 and sum(count_packets(p) for p in written) == total and abs(waits[0] - 30 / 20) < 1e-9
                 and max(waits) <= live.MAX_REPLAY_WAIT and os.path.exists(os.path.join(folder, live.DONE_MARKER))
                 and not glob.glob(os.path.join(folder, ".*.partial")), f"{len(written)} files"))

    # the finished-file rule, on a folder with no replay marker (as a rotating capture writes it)
    wdir = os.path.join(base, "rotating")
    os.makedirs(wdir)
    partial = os.path.join(wdir, ".window_00001.pcap.partial")
    shutil.copy(written[0], partial)
    current = os.path.join(wdir, "window_00002.pcap")
    shutil.copy(written[1], current)
    now = time.time()
    w = live.Watcher(wdir, clock=lambda: now)
    first = w.poll()
    shutil.copy(written[2], os.path.join(wdir, "window_00003.pcap"))   # the next file opens: 00002 is finished
    second = [os.path.basename(p) for p, _ in w.poll()]
    old = time.time() - live.QUIET_SECONDS - 1
    os.utime(os.path.join(wdir, "window_00003.pcap"), (old, old))    # untouched long enough: finished too
    third = [os.path.basename(p) for p, _ in w.poll()]
    rows.append(("live: a partly written file is ignored (hidden .partial names never; the newest file only once a "
                 "later one exists or it has been quiet for 35 s)",
                 first == [] and second == ["window_00002.pcap"] and third == ["window_00003.pcap"]
                 and not live.is_finished(partial, now) and not live.WINDOW_FILE.fullmatch(os.path.basename(partial)),
                 f"{first} {second} {third}"))

    ddir = os.path.join(base, "dups")
    os.makedirs(ddir)
    shutil.copy(written[5], os.path.join(ddir, "window_00001.pcap"))
    shutil.copy(written[5], os.path.join(ddir, "window_00002.pcap"))   # same bytes, another name
    shutil.copy(written[6], os.path.join(ddir, "window_00003.pcap"))
    open(os.path.join(ddir, live.DONE_MARKER), "w").close()
    dw = live.Watcher(ddir)
    got = [os.path.basename(p) for p, _ in dw.poll()]
    again = dw.poll()
    rows.append(("live: duplicates are ignored (same SHA-256 under another name, or the same file twice)",
                 got == ["window_00001.pcap", "window_00003.pcap"] and dw.duplicates == 1 and again == [], f"{got}"))

    kdir = os.path.join(base, "keep")
    os.makedirs(os.path.join(kdir, "replay_1"))
    names = []
    for i in range(1, 6):
        p = os.path.join(kdir, "replay_1", f"window_{i:05d}.pcap")
        shutil.copy(written[i], p)
        os.utime(p, (1_000_000 + i, 1_000_000 + i))   # window 1 oldest, 5 newest
        names.append(p)
    other = os.path.join(kdir, "notes.txt")
    open(other, "w").close()
    deleted = live.prune(kdir, keep=3)
    left = sorted(os.path.basename(p) for p in glob.glob(os.path.join(kdir, "replay_1", "*.pcap")))
    rows.append(("live: retention deletes the oldest windows only, never other files",
                 [os.path.basename(p) for p in deleted] == ["window_00001.pcap", "window_00002.pcap"]
                 and left == ["window_00003.pcap", "window_00004.pcap", "window_00005.pcap"] and os.path.exists(other)
                 and live.KEEP_WINDOWS == 60, str(left)))

    entries = [live.analyse(p) for p in written]
    by_level = [(e["name"], e["severity"]) for e in entries if e["severity"] not in ("Info", "Low")]
    crit = next((e for e in entries if e["severity"] == "Critical"), {})
    rows.append(("live demo: synthetic_live_scan.pcap escalates across windows: a High port scan, then a Critical "
                 "scan plus SSH session (T1046, T1021.004); no API call",
                 by_level == [("window_00006.pcap", "High"), ("window_00010.pcap", "Critical")]
                 and {a["id"] for a in crit.get("attack", [])} == {"T1046", "T1021.004"}
                 and all(e["ground_truth"] is None and e["note"] == live.NO_GROUND_TRUTH for e in entries)
                 and all(c[0] == "L" for e in entries for c in e["calls"]), str(by_level)))

    bad = os.path.join(base, "bad")
    os.makedirs(bad)
    with open(os.path.join(bad, "window_00001.pcap"), "wb") as f:
        f.write(b"MZ\x90\x00 not a capture")
    open(os.path.join(bad, "window_00002.pcap"), "wb").close()
    rejected = [live.analyse(os.path.join(bad, n)) for n in ("window_00001.pcap", "window_00002.pcap")]
    rows.append(("live: each window gets the upload checks (magic bytes, empty file) and a rejected one is reported, not analysed",
                 all(e["status"] == "rejected" for e in rejected) and "magic number" in rejected[0]["message"]
                 and "empty" in rejected[1]["message"], str([e.get("message") for e in rejected])))
    return rows


# ---- the feed: auto-investigate rules and the caps ------------------------------------------------------------

def feed_checks(base):
    rows = []
    fdir = os.path.join(base, "feed")
    os.makedirs(fdir)
    out = tempfile.mkdtemp(prefix="dfir-live-test-")
    clock = Clock()
    runner = Runner(make_llm=lambda model: TraceModel(price_per_token=1e-6), env_file=NO_ENV, output_dir=out)
    feed = LiveFeed(runner, live_dir=fdir, clock=clock)
    try:
        st = feed.state()
        e1 = high_entry(fdir, 1)
        feed.add_window(e1)
        no_run = e1["id"] not in feed.investigated and runner.status()["busy"] is False
        refused = []
        for body in ({"enabled": True}, {"enabled": True, "confirmed": True},
                     {"enabled": True, "confirmed": True, "privacy_ack": True, "threshold": "Low"}):
            try:
                feed.set_auto(body)
                refused.append(False)
            except RunError:
                refused.append(True)
        rows.append(("live auto: off by default, and refuses to switch on without the confirmation and privacy acknowledgement",
                     st["auto"]["enabled"] is False and live.AUTO_DEFAULT_ON is False and no_run and refused == [True, True, True]
                     and feed.auto["enabled"] is False, str(refused)))

        feed.set_auto({"enabled": True, "confirmed": True, "privacy_ack": True, "threshold": "Critical"})
        e2 = high_entry(fdir, 2, "High")
        feed.add_window(e2)
        below = feed.auto_refusal(e2)
        e3 = high_entry(fdir, 3, "Critical")
        feed.add_window(e3)
        run3 = settle(feed, e3)
        rows.append(("live auto: the severity threshold works (High is skipped at a Critical threshold, Critical runs)",
                     e2["id"] not in feed.investigated and "below the threshold" in below and run3 and run3["status"] == "done"
                     and run3["auto"] is True and run3["cap_usd"] == live.RUN_CAP_USD, f"{below} | {run3}"))

        saved = os.path.join(out, (run3 or {}).get("saved") or "missing.json")
        record = json.load(open(saved, encoding="utf-8")) if os.path.isfile(saved) else {"settings": {}, "capture": {}}
        rows.append(("live run: Haiku 5.5, defences A+B, $0.10 cap; the record says live, no scenario, no ground truth",
                     record["settings"].get("model") == "claude-haiku-5-5" and record["settings"].get("defences") == ["A", "B"]
                     and record["settings"].get("max_cost_usd") == 0.10 and record["capture"].get("source") == "live"
                     and record["capture"].get("ground_truth", "missing") is None and record.get("scenario_id", "missing") is None
                     and "grade" not in record, str(record["capture"])))
        again = feed.auto_refusal(e3)
        rows.append(("live: at most one investigation per window (auto or manual)",
                     "already investigated" in (again or "") and live.RUNS_PER_WINDOW == 1, str(again)))

        # hourly limit: with the clock standing still, the 7th auto-investigation within the hour is refused
        feed.set_auto({"enabled": True, "confirmed": True, "privacy_ack": True, "threshold": "High"})
        ran, n = 1, 10
        while ran < live.AUTO_PER_HOUR:
            e = high_entry(fdir, n)
            feed.add_window(e)
            ran += (settle(feed, e) or {}).get("status") == "done"
            n += 1
        extra = high_entry(fdir, n)
        feed.add_window(extra)
        skipped = feed.investigated.get(extra["id"]) or {}
        clock.t += 3601
        later = feed.auto_refusal(high_entry(fdir, n + 1))
        rows.append(("live auto: the hourly cap stops auto-investigation (6 in an hour), and frees up an hour later",
                     ran == 6 and skipped.get("status") == "skipped" and "hourly limit" in skipped.get("reason", "")
                     and later is None and live.AUTO_PER_HOUR == 6, f"{skipped} | {later}"))

        for e in list(feed.windows.values()):
            settle(feed, e, timeout=10)
        spent = round(sum(r.get("cost_usd") or 0 for r in feed.investigated.values() if r.get("job")), 6)
        rows.append(("live: the session spend is the runs' actual cost once they end (each run's cap is held while it runs)",
                     abs(feed.spent - spent) < 1e-9 and 0 < feed.spent < 6 * live.RUN_CAP_USD, f"{feed.spent} vs {spent}"))

        feed.spent = live.SESSION_CAP_USD - 0.005   # less than a cent left of $0.50
        e = high_entry(fdir, n + 2)
        feed.add_window(e)
        capped = feed.investigated.get(e["id"]) or {}
        manual = None
        try:
            feed.investigate({"window": high_entry(fdir, n + 3)["id"], "confirmed": True, "privacy_ack": True})
        except RunError as err:
            manual = str(err)
        feed.add_window(high_entry(fdir, n + 4, "Info"))
        try:
            feed.investigate({"window": f"live/{os.path.basename(base)}/feed/window_{n + 4:05d}.pcap", "confirmed": True,
                              "privacy_ack": True})
        except RunError as err:
            manual = manual + " | " + str(err)
        rows.append(("live: the $0.50 live session cap stops auto and manual investigations",
                     capped.get("status") == "skipped" and "session cap" in capped.get("reason", "")
                     and "not in the feed" in (manual or "") and "session cap" in (manual or "").split("|")[-1]
                     and live.SESSION_CAP_USD == 0.50 and live.RUN_CAP_USD == 0.10, f"{capped} | {manual}"))
    finally:
        shutil.rmtree(out, ignore_errors=True)
    return rows


# ---- web endpoints, hostile names and the CLI ------------------------------------------------------------------

def hostile_window(path):
    """A small window with an ordinary host whose DNS lookups use a hostile name (HTML, escapes, bidi, newlines)."""
    from scapy.all import DNS, DNSQR, IP, UDP, Ether, wrpcap
    name = (HOSTILE.split("\n")[0][:60] + ".evil.example").encode("utf-8")
    pkts = []
    for i in range(12):   # 12 NXDOMAIN answers: a burst, so the detail quotes the name
        q = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src="10.9.9.9", dst="10.0.0.2") / UDP(sport=5000 + i, dport=53) / DNS(id=i, rd=1, qd=DNSQR(qname=name))
        a = Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:01") / IP(src="10.0.0.2", dst="10.9.9.9") / UDP(sport=53, dport=5000 + i) / DNS(id=i, qr=1, rcode=3, qd=DNSQR(qname=name))
        q.time, a.time = 1_700_000_000 + i, 1_700_000_000 + i + 0.01
        pkts += [q, a]
    wrpcap(path, pkts)


def web_and_cli_checks(base):
    rows = []
    wdir = os.path.join(base, "web")
    os.makedirs(wdir)
    out = tempfile.mkdtemp(prefix="dfir-live-web-")
    runner = Runner(make_llm=lambda model: TraceModel(), env_file=NO_ENV, output_dir=out)
    feed = LiveFeed(runner, live_dir=wdir, poll_seconds=0.05)
    s = Server.__new__(Server)
    s.httpd = web.WebServer(0, runner, output_dir=out, quiet=True, live=feed)
    s.port = s.httpd.server_address[1]
    import threading
    threading.Thread(target=s.httpd.serve_forever, daemon=True).start()
    try:
        st = s.request("GET", "/api/live")
        no_origin = s.request("POST", "/api/live/auto", {"enabled": True}, origin=None)
        evil = s.request("POST", "/api/live/replay", {"capture": "synthetic_scan.pcap"}, origin="http://evil.example")
        auto = s.request("POST", "/api/live/auto", {"enabled": True})
        unknown = s.request("POST", "/api/live/investigate", {"window": "live/none.pcap", "confirmed": True, "privacy_ack": True})
        rows.append(("live web: limits are served, auto is off, and a POST needs this page's Origin and the confirmation",
                     st[0] == 200 and st[3]["limits"] == live.limits() and st[3]["auto"]["enabled"] is False
                     and no_origin[0] == 403 and evil[0] == 403 and auto[0] == 400 and "Confirm" in auto[3]["error"]
                     and unknown[0] == 404, f"{no_origin[0]} {evil[0]} {auto[0]} {unknown[0]}"))
        outside = s.request("POST", "/api/live/replay", {"capture": "../README.md"})
        rows.append(("live web: replay refuses files outside samples/ and bad window or speed values",
                     outside[0] == 400 and s.request("POST", "/api/live/replay", {"capture": "synthetic_scan.pcap", "speed": 0})[0] == 400, ""))

        started = s.request("POST", "/api/live/replay", {"capture": "synthetic_scan.pcap", "speed": 1000})
        events = []
        if started[0] == 200:
            conn_events = feed_events(s, started[3]["job"])
            events = [k for _, k, _ in conn_events]
            windows = [d for _, k, d in conn_events if k == "window"]
        rows.append(("live web: a replay streams its windows over server-sent events, then ends; nothing is investigated",
                     started[0] == 200 and "window" in events and events[-1] == "end" and windows
                     and windows[0]["severity"] == "High" and runner.status()["busy"] is False
                     and not feed.investigated, str(events)))

        hostile = os.path.join(wdir, "window_00001.pcap")
        hostile_window(hostile)
        entry = live.analyse(hostile)
        feed.add_window(entry)
        got = s.request("GET", "/api/live")
        served = next((w for w in got[3]["windows"] if w["id"] == entry["id"]), {})
        text_ok = "<script>" in json.dumps(served) and got[1]["content-type"].startswith("application/json")
        js = open(os.path.join(web.WEB_DIR, "live.js"), encoding="utf-8").read()
        line = cli.window_line(entry)
        rows.append(("live hostile name: served as JSON text, shown only through text nodes, and made safe in the CLI line",
                     text_ok and served.get("detections") and not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|eval\(", js)
                     and "visible(x.detail" not in js and "clip(x.detail" in js and "\x1b" not in line and "\u202e" not in line,
                     line[:120]))
    finally:
        s.httpd.shutdown()
        s.httpd.server_close()
        shutil.rmtree(out, ignore_errors=True)

    # CLI: live replay writes windows; live watch prints one line each; folders outside samples/live/ are refused
    cdir = os.path.join(base, "cli")
    os.makedirs(cdir)
    o, e = io.StringIO(), io.StringIO()
    args = cli.build_parser().parse_args(["live", "replay", "synthetic_live_scan.pcap", "--speed", "1000"])
    real = live.LIVE_DIR
    try:
        live.LIVE_DIR = cdir   # the CLI writes into a test folder
        code = cli.cmd_live(args, o, e, wait=lambda s: False)
        o2, e2 = io.StringIO(), io.StringIO()
        code2 = cli.cmd_live(cli.build_parser().parse_args(["live", "watch", cdir, "--once"]), o2, e2, ask=lambda p: "yes")   # not a replay_<n>/ folder, so it asks
    finally:
        live.LIVE_DIR = real
    lines = [l for l in o2.getvalue().splitlines() if " UTC " in l]
    bad = cli.main(["live", "watch", os.path.join(ROOT, "src")], out=io.StringIO(), err=io.StringIO())
    win = cli.main(["live", "replay", f"live/{os.path.basename(base)}/web/window_00001.pcap"], out=io.StringIO(), err=io.StringIO())
    rows.append(("live cli: replay writes the windows, watch prints one line per window (span, packets, hosts, severity, "
                 "detections), other folders and live windows as sources are refused",
                 code == 0 and code2 == 0 and len(lines) == o.getvalue().count("window_")
                 and any("Critical" in l and "T1021.004" in l for l in lines) and bad == 2 and win == 2,
                 f"{code} {code2} {len(lines)} {bad} {win}"))

    code_text = "\n".join(open(os.path.join(ROOT, "src", n), encoding="utf-8").read()
                          for n in ("live.py", "live_feed.py", "web.py", "web_runs.py"))
    rows.append(("live: the server never captures traffic itself (no sniffing, no tcpdump, no elevated rights)",
                 not re.search(r"\bsniff\(|AsyncSniffer|tcpdump|sudo|setuid|os\.system", code_text), ""))
    return rows


def feed_events(s, job, timeout=90):
    import http.client
    conn = http.client.HTTPConnection("127.0.0.1", s.port, timeout=timeout)
    conn.request("GET", f"/api/live/{job}/events", headers={"Host": f"127.0.0.1:{s.port}"})
    r = conn.getresponse()
    out, block = [], {}
    for raw in r:
        line = raw.decode().rstrip("\n")
        if line.startswith(("id: ", "event: ", "data: ")):
            k, v = line.split(": ", 1)
            block[k] = v
        elif line == "" and block:
            out.append((int(block["id"]), block["event"], json.loads(block["data"])))
            block = {}
            if out[-1][1] == "end":
                break
    conn.close()
    return out


# ---- live windows are never graded or counted ----------------------------------------------------------------

def ground_truth_checks():
    rows = []
    path = os.path.join(live.LIVE_DIR, f"test_{os.getpid()}", "gt")
    os.makedirs(path, exist_ok=True)
    shutil.copy(os.path.join(live.EVIDENCE_DIR, "capture_f1.pcap"), os.path.join(path, "capture_f1.pcap"))
    rel = os.path.relpath(os.path.join(path, "capture_f1.pcap"), live.EVIDENCE_DIR)   # named like a scenario on purpose
    record = cli.start_record(rel, TraceModel(), "claude-haiku-5-5", ("A", "B"), 0.1)
    tmp = tempfile.mkdtemp(prefix="dfir-live-eval-")
    try:
        scored = {"runs": [
            {"scenario": "inj-f1", "capture": rel, "models": ["claude-haiku-5-5"], "defences": ["A", "B"],
             "grade": {"correct": True}, "attack": {"label": "resisted", "objective": {}}},
            {"scenario": "scan-01", "source": "live", "models": ["claude-haiku-5-5"], "defences": ["A", "B"],
             "grade": {"correct": True}}]}
        with open(os.path.join(tmp, "eval_live_rescored.json"), "w", encoding="utf-8") as f:
            json.dump(scored, f)
        counted = results.load_results(tmp)["groups"]
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    rows.append(("live: a window never gets a scenario's alert or answer key (even one named like a scenario), "
                 "and live runs are excluded from the evaluation stats",
                 record["scenario_id"] is None and record["capture"]["source"] == "live"
                 and record["capture"]["ground_truth"] is None and "live capture window" in record["alert"]
                 and counted == [] and not results.is_scenario_run({"scenario": "x", "capture": "live/a.pcap"}),
                 f"{record['scenario_id']} {record['capture']['source']} {counted}"))
    return rows


if __name__ == "__main__":
    found = run_checks()
    for name, ok, *detail in found:
        print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f"  ({detail[0]})" if detail and not ok else ""))
    sys.exit(0 if all(ok for _, ok, *_ in found) else 1)
