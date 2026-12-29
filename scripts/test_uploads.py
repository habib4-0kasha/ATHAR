"""Offline tests of capture upload (src/uploads.py, `python main.py upload`, the web upload endpoints).
No API key, no cost: runs use the scripted fake model. Run as part of test_cli.py and test_web.py.

Every test capture is made fresh from a generator's capture (samples/synthetic_scan.pcap) with shifted
timestamps, so its SHA-256 is new and the cleanup can never delete one of your own uploads.
"""
import glob
import http.client
import io
import json
import os
import random
import re
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import scapy.all  # noqa: F401  (loads the layers, so Scapy reads Ethernet frames correctly)
from scapy.utils import PcapNgWriter, PcapReader, wrpcap

from src import cli, results, run_record, tools, uploads

SCRATCH = tempfile.mkdtemp(prefix="dfir-upload-test-")
PCAP_MAGIC_NS = bytes.fromhex("a1b23c4d")


def fresh_capture(fmt="pcap", packets=12):
    """A small valid capture built from a generator's output, with a random time shift (a new SHA-256)."""
    with PcapReader(os.path.join(tools.EVIDENCE_DIR, "synthetic_scan.pcap")) as r:
        pkts = [p for _, p in zip(range(packets), r)]
    shift = random.randint(1, 10_000_000)
    for p in pkts:
        p.time = float(p.time) + shift
    path = os.path.join(SCRATCH, f"fresh_{shift}.{fmt}")
    if fmt == "pcap":
        wrpcap(path, pkts)
    else:
        w = PcapNgWriter(path)
        for p in pkts:
            w.write(p)
        w.close()
    with open(path, "rb") as f:
        return f.read()


def rejected(data, name, upload_dir):
    try:
        uploads.save(data, name, upload_dir)
        return None
    except uploads.UploadError as e:
        return str(e)


def core_checks():
    """The module and the CLI commands."""
    rows = []
    tmp = tempfile.mkdtemp(prefix="dfir-uploads-", dir=SCRATCH)
    good = fresh_capture()

    rows.append(("upload: rejects a wrong extension, wrong magic bytes, an empty file and an oversized file",
                 "only .pcap and .pcapng" in (rejected(good, "capture.txt", tmp) or "")
                 and "magic number" in (rejected(b"MZ\x90\x00" + good[4:], "capture.pcap", tmp) or "")
                 and "empty" in (rejected(b"", "capture.pcap", tmp) or "")
                 and "larger than the 25 MB" in (rejected(good[:4] + b"\0" * uploads.MAX_UPLOAD_BYTES, "big.pcap", tmp) or "")
                 and os.listdir(tmp) == [], str(os.listdir(tmp))))
    names = ["../../etc/passwd.pcap", "..\\..\\x.pcap", "/etc/x.pcap", "café.pcap", "bell\x07.pcap",
             "line\nbreak.pcap", "rtl‮gnp.pcap", ".hidden.pcap", "<script>alert(1)</script>.pcap"]
    msgs = [rejected(good, n, tmp) for n in names]
    rows.append(("upload: rejects path traversal, unicode, control characters, hidden names and HTML in the file name",
                 all(m and "file name must be plain" in m for m in msgs) and os.listdir(tmp) == []
                 and not any("script" in m or "passwd" in m for m in msgs), str(msgs)))

    meta = uploads.save(good, "uniqueclientname.pcap", tmp)
    ng = uploads.save(fresh_capture("pcapng"), "Capture From Wireshark.PCAPNG", tmp)
    stored = os.listdir(tmp)
    rows.append(("upload: accepts a small valid pcap and pcapng made from the generator captures",
                 meta["packets"] == 12 and meta["format"] == "pcap" and ng["format"] == "pcapng" and ng["packets"] == 12
                 and meta["first_packet"] and meta["dns"] is False, f"{meta} {ng}"))
    rows.append(("upload: the stored name is the SHA-256 prefix plus a safe extension, never the client's name",
                 re.fullmatch(r"[0-9a-f]{16}\.pcap", meta["stored"]) and meta["sha256"].startswith(meta["stored"][:16])
                 and not any("uniqueclientname" in n or "Wireshark" in n for n in stored)
                 and meta["original_name"] == "uniqueclientname.pcap"
                 and not os.stat(os.path.join(tmp, meta["stored"])).st_mode & 0o111, str(stored)))
    again = uploads.save(good, "other-name.pcap", tmp)
    rows.append(("upload: the same bytes uploaded twice keep one stored file",
                 again["stored"] == meta["stored"] and len(os.listdir(tmp)) == 4, str(os.listdir(tmp))))

    corrupt = bytes.fromhex("d4c3b2a1") + os.urandom(3000)
    msg = rejected(corrupt, "corrupt.pcap", tmp)
    rows.append(("upload: a corrupt capture with a valid magic number is deleted and reported as unparsable",
                 msg and "could not parse as a capture" in msg and len(os.listdir(tmp)) == 4, f"{msg} {os.listdir(tmp)}"))
    path = os.path.join(SCRATCH, "slow.pcap")
    with open(path, "wb") as f:
        f.write(good)
    try:
        uploads.dry_parse(path, timeout=0.001)
        timed_out = False
    except uploads.UploadError as e:
        timed_out = "could not parse" in str(e)
    rows.append(("upload: the dry parse runs in a child process with a time limit", timed_out, ""))
    saved_limit = uploads.MAX_PACKETS
    try:
        uploads.MAX_PACKETS = 5
        msg = rejected(fresh_capture(), "many.pcap", tmp)
    finally:
        uploads.MAX_PACKETS = saved_limit
    rows.append(("upload: more packets than the limit is refused with a clear message",
                 msg and "more than 5 packets" in msg and len(os.listdir(tmp)) == 4, str(msg)))

    listed = uploads.list_uploads(tmp)
    bad_deletes = []
    for name in ["../README.md", "x.json", meta["stored"][:16] + ".json", ".env"]:
        try:
            uploads.delete(name, tmp)
            bad_deletes.append(name)
        except uploads.UploadError:
            pass
    uploads.delete(meta["stored"], tmp)
    rows.append(("upload: list shows uploads; delete only accepts generated names and removes file and metadata",
                 len(listed) == 2 and not bad_deletes and len(os.listdir(tmp)) == 2
                 and os.path.isfile(os.path.join(ROOT, "README.md")), f"{bad_deletes} {os.listdir(tmp)}"))

    # ---- the CLI ----------------------------------------------------------------------------------------
    from test_cli import TraceModel, run
    capture_file = os.path.join(SCRATCH, "cli capture.pcap")
    with open(capture_file, "wb") as f:
        f.write(fresh_capture())
    code, out, err = run(["upload", capture_file])
    saved = re.search(r"samples/(uploads/[0-9a-f]{16}\.pcap)", out)
    created = []
    try:
        if saved:
            created.append(saved.group(1).split("/")[1])
        rows.append(("cli upload: validates and copies into samples/uploads/, printing the path and SHA-256",
                     code == 0 and saved and re.search(r"SHA-256\s+: [0-9a-f]{64}", out) and "sent to the Claude API" in out,
                     out + err))
        bad = os.path.join(SCRATCH, "notes.pcap")
        with open(bad, "wb") as f:
            f.write(b"hello, not a capture")
        code2, out2, err2 = run(["upload", bad])
        code3, _, err3 = run(["upload", os.path.join(SCRATCH, "missing.pcap")])
        rows.append(("cli upload: a rejected or missing file is a usage error (exit 2) with a clear message",
                     code2 == 2 and "magic number" in err2 and out2 == "" and code3 == 2 and "can't read" in err3, err2 + err3))
        if saved:
            code, out, err = run(["investigate", f"samples/{saved.group(1)}", "--defences", "A,B"], make_llm=TraceModel)
            found = re.search(r"record (output/\S+\.json)", out + err)
            record = json.load(open(os.path.join(ROOT, found.group(1)))) if found else None
            rows.append(("cli investigate: takes an upload inside samples/; no scenario, no ground truth, privacy note shown",
                         code == 0 and record and record["scenario_id"] is None and record["capture"]["source"] == "upload"
                         and record["capture"]["original_name"] == "cli capture.pcap" and record["capture"]["ground_truth"] is None
                         and record["capture"]["sha256"] and "no ground truth, review the citations" in out
                         and "sent to the Claude API" in err and "grade" not in json.dumps(record),
                         (out + err)[-400:]))
            if found:
                os.remove(os.path.join(ROOT, found.group(1)))
        answers = iter(["n"])
        before = len(uploads.list_uploads())
        args = cli.build_parser().parse_args(["uploads", "--clear"])
        buf = io.StringIO()
        cli.cmd_uploads(args, buf, buf, ask=lambda prompt: next(answers))
        rows.append(("cli uploads --clear: lists the uploads and deletes nothing without a yes",
                     "Nothing deleted." in buf.getvalue() and len(uploads.list_uploads()) == before
                     and (not saved or saved.group(1) in buf.getvalue()), buf.getvalue()[-200:]))
    finally:
        for name in created:
            try:
                uploads.delete(name)
            except uploads.UploadError:
                pass

    # ---- path gate, no grading, no evaluation stats ----------------------------------------------------
    gate = []
    for text in ["/etc/hosts", "../README.md", os.path.join(ROOT, "README.md"), "samples/../main.py"]:
        try:
            cli.resolve_capture(text)
            gate.append(text)
        except ValueError:
            pass
    loaded, error = tools._load("../README.md")
    rows.append(("path gate: still refuses files outside samples/ (CLI and tools)",
                 not gate and loaded is None and "refused" in error, str(gate)))
    rows.append(("no grading: uploads are not listed as scenarios and never get expected answers",
                 all(not c["name"].startswith("uploads") for c in cli.list_captures())
                 and "expected" not in json.dumps(uploads.list_uploads()), ""))
    out_dir = tempfile.mkdtemp(prefix="dfir-results-", dir=SCRATCH)
    base = {"models": ["claude-haiku-5-5"], "defences": [], "grade": {"correct": True}, "judge": {}}
    with open(os.path.join(out_dir, "eval_x_rescored.json"), "w") as f:
        json.dump({"runs": [{**base, "scenario": "dns-01", "capture": "synthetic_dns.pcap"},
                            {**base, "scenario": "upload", "capture": "uploads/0123456789abcdef.pcap"},
                            {**base, "scenario": None, "capture": "uploads/fedcba9876543210.pcap"}]}, f)
    data = results.load_results(out_dir)
    rows.append(("no grading: uploads are kept out of the Results page's evaluation stats",
                 len(data["groups"]) == 1 and data["groups"][0]["controls"]["runs"] == 1, json.dumps(data)[:200]))
    return [(name, bool(ok), *detail) for name, ok, *detail in rows]


def web_checks(server):
    """The upload endpoints of a running test server (scripts/test_web.py's Server)."""
    rows = []
    created = []

    def post(data, name, content_type="application/octet-stream", origin=True):
        conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=60)
        headers = {"Host": f"127.0.0.1:{server.port}", "Content-Type": content_type,
                   "X-Upload-Name": __import__("urllib.parse").parse.quote(name)}
        if origin:
            headers["Origin"] = f"http://127.0.0.1:{server.port}"
        conn.request("POST", "/api/uploads", body=data, headers=headers)
        r = conn.getresponse()
        raw = r.read()
        conn.close()
        body = json.loads(raw) if raw.startswith(b"{") else None
        if r.status == 201:
            created.append(body["stored"])
        return r.status, {k.lower(): v for k, v in r.getheaders()}, raw, body

    try:
        status, headers, _, meta = post(fresh_capture(), "web test.pcap")
        rows.append(("web upload: a valid capture is saved under a generated name with its SHA-256 and packet count",
                     status == 201 and re.fullmatch(r"[0-9a-f]{16}\.pcap", meta["stored"]) and len(meta["sha256"]) == 64
                     and meta["packets"] == 12 and meta["original_name"] == "web test.pcap", str(meta)))
        no_origin = post(fresh_capture(), "x.pcap", origin=False)[0]
        wrong_type = post(fresh_capture(), "x.pcap", content_type="multipart/form-data")[0]
        rows.append(("web upload: needs this page's Origin and a raw octet-stream body", no_origin == 403 and wrong_type == 415, ""))

        status, headers, raw, body = post(b"<html>" + os.urandom(100), "fake.pcap")
        hostile = post(fresh_capture(), '<img src=x onerror=alert(1)>.pcap')
        rows.append(("web upload: wrong magic bytes and an HTML file name are refused; the name is not echoed back",
                     status == 400 and "magic number" in body["error"] and hostile[0] == 400
                     and b"onerror" not in hostile[2] and hostile[1]["content-type"].startswith("application/json"), str(body)))

        corrupt = post(bytes.fromhex("a1b2c3d4") + os.urandom(2000), "broken.pcap")
        alive = server.request("GET", "/api/status")[0]
        rows.append(("web upload: a corrupt capture is deleted and reported, and the server keeps running",
                     corrupt[0] == 400 and "could not parse as a capture" in corrupt[3]["error"] and alive == 200
                     and not glob.glob(os.path.join(uploads.UPLOAD_DIR, ".incoming-*")), str(corrupt[3])))

        conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=10)   # declares 30 MB, sends 10 bytes
        conn.putrequest("POST", "/api/uploads", skip_host=True)
        for k, v in {"Host": f"127.0.0.1:{server.port}", "Origin": f"http://127.0.0.1:{server.port}",
                     "Content-Type": "application/octet-stream", "Content-Length": str(30 * 1024 * 1024),
                     "X-Upload-Name": "big.pcap"}.items():
            conn.putheader(k, v)
        conn.endheaders(b"0123456789")
        r = conn.getresponse()
        big = (r.status, json.loads(r.read()))
        conn.close()
        saved_limit = uploads.MAX_UPLOAD_BYTES
        try:
            uploads.MAX_UPLOAD_BYTES = 500   # below the test capture's 864 bytes
            small_limit = post(fresh_capture(), "over.pcap")
        finally:
            uploads.MAX_UPLOAD_BYTES = saved_limit
        rows.append(("web upload: an oversized body is refused from its declared size, before it is read",
                     big[0] == 413 and "25 MB" in big[1]["error"] and small_limit[0] == 413, str(big)))

        listing = server.request("GET", "/api/uploads")[3]["uploads"]
        rows.append(("web upload: the list shows previous uploads with original name as JSON text",
                     any(u["stored"] == meta["stored"] and u["original_name"] == "web test.pcap" for u in listing), ""))

        capture = meta["capture"]
        body = {"capture": capture, "model": "claude-haiku-5-5", "defences": ["A", "B"], "max_cost": 0.05, "confirmed": True}
        no_ack = server.request("POST", "/api/runs", body)
        rows.append(("web run: an upload needs the privacy checkbox before the run starts",
                     no_ack[0] == 400 and "sent to the Claude API" in no_ack[3]["error"], str(no_ack[3])))
        ok = server.request("POST", "/api/runs", {**body, "privacy_ack": True})
        events = server.events(ok[3]["job"]) if ok[0] == 202 else []
        record = events[-1][2]["record"] if events else {}
        rows.append(("web run: with the box ticked it runs; the record keeps the SHA-256, original name and no ground truth",
                     ok[0] == 202 and events[-1][1] == "done" and record["capture"]["source"] == "upload"
                     and record["capture"]["sha256"] == meta["sha256"] and record["scenario_id"] is None
                     and record["capture"]["ground_truth"] is None and "grade" not in json.dumps(record), str(ok)))
        outside = server.request("POST", "/api/runs", {**body, "capture": "../README.md", "privacy_ack": True})
        rows.append(("web run: the path gate still refuses a capture outside samples/",
                     outside[0] == 400 and "inside samples/" in outside[3]["error"], str(outside[3])))

        bad = [server.request("DELETE", f"/api/uploads/{n}", origin=f"http://127.0.0.1:{server.port}")[0]
               for n in ["..%2FREADME.md", "x.json", meta["stored"][:16] + ".json"]]
        no_origin = server.request("DELETE", f"/api/uploads/{meta['stored']}")[0]
        gone = server.request("DELETE", f"/api/uploads/{meta['stored']}", origin=f"http://127.0.0.1:{server.port}")
        rows.append(("web upload: delete removes an upload by its generated name only, and needs this page's Origin",
                     bad == [404, 404, 404] and no_origin == 403 and gone[0] == 200
                     and not os.path.exists(os.path.join(uploads.UPLOAD_DIR, meta["stored"])), f"{bad} {no_origin} {gone[0]}"))
        if gone[0] == 200:
            created.remove(meta["stored"])

        js = "\n".join(open(p, encoding="utf-8").read() for p in glob.glob(os.path.join(ROOT, "web", "*.js")))
        uses = re.findall(r"[^\n]{0,40}original_name[^\n]{0,10}", js)
        rows.append(("web upload: the original file name is only ever shown through visible()/clip() as text",
                     uses and all(re.search(r"(visible|clip)\([^)]*original_name", u) or "find(" in u or "original_name ||" in u
                                         or "${u.original_name}" in u for u in uses), str(uses)))
    finally:
        for name in created:
            try:
                uploads.delete(name)
            except uploads.UploadError:
                pass
    return rows
