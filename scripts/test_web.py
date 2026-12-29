"""Test the local web app offline with a scripted fake model: no API key, no cost, the real .env never read.

Starts the real server on a free port of 127.0.0.1 and talks to it over HTTP, like a browser would.
Needs the generated captures in samples/. Run from anywhere:  python scripts/test_web.py
"""
import asyncio
import glob
import http.client
import inspect
import json
import os
import re
import shutil
import sys
import tempfile
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

from src import web, web_runs
from src.web import WebServer
from src.web_runs import Runner
from test_cli import TraceModel

NO_ENV = os.path.join(tempfile.gettempdir(), "dfir-test-no-such-env-file")   # tests never load the real .env
HOSTILE = ('<script>alert("x")</script><img src=x onerror=alert(1)>\x1b[2J‮gnp.exe​\nevent: done\ndata: {}'
           + "A" * 5000 + ".evil.example")


class Server:
    """The real WebServer on a free port, in a background thread."""

    def __init__(self, runner, output_dir):
        self.httpd = WebServer(0, runner, output_dir=output_dir, quiet=True)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def request(self, method, path, body=None, host=None, origin="same", content_type="application/json"):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        headers = {"Host": host or f"127.0.0.1:{self.port}"}
        if origin == "same":
            origin = f"http://127.0.0.1:{self.port}" if method == "POST" else None
        if origin:
            headers["Origin"] = origin
        data = None
        if body is not None:
            data = body if isinstance(body, (bytes, str)) else json.dumps(body)
            headers["Content-Type"] = content_type
        conn.request(method, path, body=data, headers=headers)
        r = conn.getresponse()
        raw = r.read()
        conn.close()
        try:
            parsed = json.loads(raw)
        except ValueError:
            parsed = None
        return r.status, {k.lower(): v for k, v in r.getheaders()}, raw, parsed

    def events(self, job):
        """Read a run's event stream to the end: [(id, kind, data)]."""
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=60)
        conn.request("GET", f"/api/runs/{job}/events", headers={"Host": f"127.0.0.1:{self.port}"})
        r = conn.getresponse()
        out, block = [], {}
        for line in r:
            line = line.decode().rstrip("\n")
            if line.startswith(("id: ", "event: ", "data: ")):
                key, value = line.split(": ", 1)
                block[key] = value
            elif line == "" and block:
                out.append((int(block["id"]), block["event"], json.loads(block["data"])))
                block = {}
                if out[-1][1] in ("done", "failed"):
                    break
        conn.close()
        return out

    def start(self, **body):
        body.setdefault("capture", "capture_f1.pcap")
        body.setdefault("confirmed", True)
        return self.request("POST", "/api/runs", body)

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class BlockingModel(TraceModel):
    """Waits until released before its first turn, to test that only one run happens at a time."""

    def __init__(self, gate, **kw):
        super().__init__(**kw)
        self.gate = gate

    async def next_turn(self):
        while not self.gate.is_set():
            await asyncio.sleep(0.05)
        return await super().next_turn()


def run_checks():
    """Return a list of (name, passed, detail) rows."""
    rows = []
    tmp = tempfile.mkdtemp(prefix="dfir-web-test-")
    made = []
    runner = Runner(make_llm=lambda model: made.append(TraceModel()) or made[-1], env_file=NO_ENV, output_dir=tmp)
    s = Server(runner, tmp)
    try:
        # ---- binding, Host/Origin checks, headers -----------------------------------------------------
        rows.append(("web: server listens on 127.0.0.1 only, with no option to change it",
                     s.httpd.server_address[0] == "127.0.0.1" and web.HOST == "127.0.0.1"
                     and "host" not in inspect.signature(web.serve).parameters
                     and "host" not in inspect.signature(WebServer.__init__).parameters, str(s.httpd.server_address)))
        ok = s.request("GET", "/api/status")
        bad_host = s.request("GET", "/api/status", host=f"evil.example:{s.port}")
        rebind = s.request("GET", "/", host="attacker.example")
        wrong_port = s.request("GET", "/api/status", host="127.0.0.1:1")
        rows.append(("web: a bad Host header is refused (DNS rebinding), a local one accepted",
                     ok[0] == 200 and bad_host[0] == 403 and rebind[0] == 403 and wrong_port[0] == 403
                     and s.request("GET", "/api/status", host=f"localhost:{s.port}")[0] == 200,
                     f"{ok[0]} {bad_host[0]} {rebind[0]} {wrong_port[0]}"))
        rows.append(("web: other websites are refused (Origin), and a POST must carry this page's Origin",
                     s.request("GET", "/api/status", origin="http://evil.example")[0] == 403
                     and s.request("POST", "/api/runs", {"saved": "x.json"}, origin="http://evil.example")[0] == 403
                     and s.request("POST", "/api/runs", {"saved": "x.json"}, origin=None)[0] == 403
                     and s.request("POST", "/api/runs", "capture=x", content_type="text/plain")[0] == 415, ""))
        page = s.request("GET", "/")
        text = page[2].decode("utf-8")
        rows.append(("web: display name Athar with its tagline, and an About panel (what it does, citation rule, the name)",
                     "<title>Athar</title>" in text and "Every claim leaves a trace." in text and 'id="view-about"' in text
                     and "citation rule" in text and 'Arabic for "trace" or "footprint"' in text and "DFIR Investigator" not in text, ""))
        arabic = re.compile("[\u0600-\u06ff\u0750-\u077f\u08a0-\u08ff\ufb50-\ufdff\ufe70-\ufeff]")
        ui = [open(p, encoding="utf-8").read() for p in glob.glob(os.path.join(web.WEB_DIR, "*"))
              if p.endswith((".html", ".css", ".js"))]
        rows.append(("web: English only (no Arabic script, right-to-left direction or Arabic fonts in the interface)",
                     not any(arabic.search(t) or re.search(r'dir="rtl"|direction:\s*rtl|Arabic\b(?!\s+for)', t) for t in ui), ""))
        font = s.request("GET", "/static/fonts/fraunces.woff2")
        licence = s.request("GET", "/static/fonts/Fraunces-OFL.txt")
        outside = re.compile(r"(?:https?:)?//(?!www\.w3\.org/2000/svg\b)[A-Za-z0-9]|@import")   # SVG namespace is a name, not fetched
        rows.append(("web: fonts self-hosted (font/woff2 with its OFL licence); no file loads anything from outside",
                     font[0] == 200 and font[1].get("content-type") == "font/woff2" and font[2][:4] == b"wOF2"
                     and licence[0] == 200 and b"SIL OPEN FONT LICENSE" in licence[2]
                     and not any(outside.search(re.sub(r"(?m)^\s*(//|\*).*$", "", t)) for t in ui), ""))
        csp = page[1].get("content-security-policy", "")
        rows.append(("web: strict security headers (CSP with no inline script or outside sources, nosniff, no referrer)",
                     page[0] == 200 and "script-src 'self'" in csp and "default-src 'none'" in csp
                     and "font-src 'self';" in csp
                     and "unsafe-inline" not in csp and "http" not in csp
                     and page[1].get("x-content-type-options") == "nosniff"
                     and page[1].get("referrer-policy") == "no-referrer"
                     and ok[1].get("content-security-policy") == csp, csp))

        # ---- the API key stays on the server ----------------------------------------------------------
        saved_key = os.environ.pop("ANTHROPIC_API_KEY", None)
        try:
            os.environ["ANTHROPIC_API_KEY"] = "test-NOT-A-REAL-KEY-12345"
            leaks = [s.request("GET", p)[2] for p in ("/api/status", "/api/captures", "/api/saved", "/")]
            rows.append(("web: the API key is never sent to the browser (only whether one is set)",
                         all(b"test-NOT-A-REAL-KEY-12345" not in b and b"NOT-A-REAL-KEY" not in b for b in leaks), ""))
            os.environ.pop("ANTHROPIC_API_KEY")
            no_key = Runner(env_file=NO_ENV, output_dir=tmp)   # the real adapter path, but no key and no .env
            s2 = Server(no_key, tmp)
            st = s2.request("GET", "/api/status")[3]
            started = s2.start()
            s2.stop()
            rows.append(("web: missing key -> status says so and a start gets the .env setup message",
                         st["key_ready"] is False and started[0] == 400 and started[3]["key_help"] is True
                         and ".env" in started[3]["error"], started[3].get("error", "")[:60]))
        finally:
            os.environ.pop("ANTHROPIC_API_KEY", None)
            if saved_key is not None:
                os.environ["ANTHROPIC_API_KEY"] = saved_key

        # ---- path gates -------------------------------------------------------------------------------
        bad_captures = [s.start(capture=c)[0] for c in ("../main.py", "/etc/passwd", "../.env", "missing.pcap")]
        bad_saved = [s.request("GET", p)[0] for p in ("/api/saved/..%2F.env", "/api/saved/../.env", "/api/saved/x.txt",
                                                      "/api/saved/.env", "/api/saved/%2Fetc%2Fpasswd")]
        bad_static = [s.request("GET", p)[0] for p in ("/static/../src/web.py", "/static/..%2F.env", "/.env",
                                                       "/src/web.py")]
        rows.append(("web: path gates (captures only in samples/, saved runs only .json in output/, fixed static files)",
                     all(c == 400 for c in bad_captures) and all(c == 404 for c in bad_saved + bad_static),
                     f"{bad_captures} {bad_saved} {bad_static}"))
        rows.append(("web: bad settings are refused (no confirm, cost under $0.01, unknown model or defence)",
                     [s.start(confirmed=False)[0], s.start(max_cost=0.001)[0], s.start(model="gpt")[0],
                      s.start(defences=["C"])[0]] == [400, 400, 400, 400], ""))
        caps = s.request("GET", "/api/captures")[3]["captures"]
        on_disk = sorted(os.path.basename(p) for p in glob.glob(os.path.join(ROOT, "samples", "*.pcap")))
        rows.append(("web: captures listed from the same source as `scenarios`",
                     [c["name"] for c in caps] == on_disk and any(c["injection"] for c in caps), f"{len(caps)}"))

        # ---- a live run: stream order and record ------------------------------------------------------
        code, _, _, body = s.start()
        events = s.events(body["job"])
        kinds = [k for _, k, _ in events]
        done = events[-1][2]
        rows.append(("web: SSE stream order is start, each tool call in order, then done (IDs 1, 2, 3...)",
                     code == 202 and kinds == ["start", "call", "call", "done"]
                     and [n for n, _, _ in events] == [1, 2, 3, 4]
                     and [e[2]["call"]["call_id"] for e in events if e[1] == "call"] == ["T001", "T002"]
                     and "Port scan" in events[1][2]["summary"] and events[0][2]["record"]["estimate"] is not None,
                     str(kinds)))
        rec = done["record"]
        rows.append(("web: the finished record has the report, claim statuses, flagged name and usage; saved as .json",
                     rec["outcome"] == "report" and [c["status"].split(":")[0] for c in rec["claims_checked"]]
                     == ["CITED", "UNSUPPORTED", "INVALID"] and rec["security"]["flagged_names"]
                     and rec["settings"]["defences"] == ["A", "B"] and os.path.isfile(os.path.join(tmp, done["saved"])), ""))
        listed = s.request("GET", "/api/saved")[3]["runs"]
        loaded = s.request("GET", f"/api/saved/{done['saved']}")[3]
        rows.append(("web: saved runs are listed and load with no API call (same record)",
                     any(r["file"] == done["saved"] for r in listed) and loaded["record"] == rec
                     and loaded["summaries"]["T001"].startswith("1 finding"), ""))

        # ---- hostile text -----------------------------------------------------------------------------
        hostile = json.loads(json.dumps(rec))
        hostile["security"]["flagged_names"].append({"name": HOSTILE, "call_ids": ["T002"]})
        hostile["report"]["suspect_hosts"].append("<svg onload=alert(1)>")
        hostile["claims_checked"].append({"statement": HOSTILE, "call_ids": ["<b>T001</b>"], "status": "INVALID: x"})
        hostile["capture"]["name"] = "<script>alert(2)</script>.pcap"
        with open(os.path.join(tmp, "run_hostile.json"), "w", encoding="utf-8") as f:
            json.dump(hostile, f)
        status, headers, raw, got = s.request("GET", "/api/saved/run_hostile.json")
        rows.append(("web hostile name: served as JSON (nosniff), byte-for-byte the same text, never as HTML",
                     status == 200 and headers["content-type"].startswith("application/json")
                     and headers.get("x-content-type-options") == "nosniff"
                     and got["record"]["security"]["flagged_names"][-1]["name"] == HOSTILE, ""))
        js = {p: open(p, encoding="utf-8").read() for p in glob.glob(os.path.join(web.WEB_DIR, "*.js"))}
        html = open(os.path.join(web.WEB_DIR, "index.html"), encoding="utf-8").read()
        sinks = re.compile(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function|setAttribute\(\s*[\"']on")
        rows.append(("web hostile name: the page code never inserts text as HTML (no innerHTML, eval or inline handlers)",
                     len(js) >= 5 and not any(sinks.search(t) for t in js.values())
                     and all('src="' in tag for tag in re.findall(r"<script[^>]*>", html))
                     and "<style" not in html and " style=" not in html and not re.search(r"\son\w+=", html),
                     str([os.path.basename(p) for p, t in js.items() if sinks.search(t)])))
        rows += print_and_keyboard_checks()
        from test_uploads import web_checks   # capture upload endpoints, privacy checkbox, streaming size cap
        rows += web_checks(s)
        demo_runner = Runner(make_llm=lambda m: (_ for _ in ()).throw(AssertionError("model used in demo")),
                             env_file=NO_ENV, output_dir=tmp, demo=True, demo_speed=0)
        s3 = Server(demo_runner, tmp)
        code, _, _, body = s3.request("POST", "/api/runs", {"saved": "run_hostile.json"})
        evs = s3.events(body["job"]) if code == 202 else []
        rows.append(("web hostile name: newlines in a planted name can't fake an event in the stream",
                     [k for _, k, _ in evs] == ["start", "call", "call", "done"]
                     and evs[-1][2]["record"]["security"]["flagged_names"][-1]["name"] == HOSTILE, str(len(evs))))

        # ---- demo replay ------------------------------------------------------------------------------
        live_in_demo = s3.start()
        code, _, _, body = s3.request("POST", "/api/runs", {"saved": done["saved"]})
        evs = s3.events(body["job"])
        rows.append(("web --demo: replays a saved run as start, calls, done, with no model and no cost",
                     code == 202 and [k for _, k, _ in evs] == ["start", "call", "call", "done"]
                     and evs[0][2]["record"]["report"] is None and evs[-1][2]["record"] == rec and evs[-1][2]["demo"]
                     and s3.request("GET", "/api/status")[3]["session"]["spent_usd"] == 0, ""))
        rows.append(("web --demo: live runs are refused", live_in_demo[0] == 403 and "Demo mode" in live_in_demo[3]["error"], ""))
        s3.stop()
        rows.append(("web --demo: the demo waits the recorded gap between calls, within 0.6-3 s",
                     web_runs.DEMO_GAP_SECONDS == (0.6, 3.0)
                     and web_runs.parse_time("2026-12-17 13:12:43 UTC") + 3 == web_runs.parse_time("2026-12-17 13:12:46 UTC"), ""))
    finally:
        s.stop()

    # ---- one at a time, run cap, session cap --------------------------------------------------------
    gate = threading.Event()
    blocking = Runner(make_llm=lambda m: BlockingModel(gate), env_file=NO_ENV, output_dir=tmp)
    s4 = Server(blocking, tmp)
    first = s4.start()
    second = s4.start()
    gate.set()
    s4.events(first[3]["job"])
    rows.append(("web: one investigation at a time (a second start while one runs is refused)",
                 first[0] == 202 and second[0] == 409 and s4.start()[0] == 202, f"{first[0]} {second[0]}"))
    s4.stop()

    # Each fake turn costs $0.01 (100 tokens at $0.0001). A turn starts only if spent + 1.5 x dearest fits.
    priced = Runner(make_llm=lambda m: TraceModel(price_per_token=1e-4), env_file=NO_ENV, output_dir=tmp,
                    session_cap=0.02)
    s5 = Server(priced, tmp)
    a = s5.events(s5.start(max_cost=0.01)[3]["job"])[-1][2]["record"]
    rows.append(("web: the per-run cost cap stops a run cleanly before it passes the cap",
                 a["outcome"] == "cost_cap" and a["usage"]["cost_usd"] <= 0.01 and a["exit_code"] == 3,
                 f"{a['outcome']} {a['usage']['cost_usd']}"))
    b = s5.events(s5.start(max_cost=0.02)[3]["job"])[-1][2]["record"]
    third = s5.start(max_cost=0.01)
    st = s5.request("GET", "/api/status")[3]["session"]
    rows.append(("web: the session cap ($2.00 by default) limits a run and then refuses new ones",
                 b["outcome"] == "cost_cap" and "session cap" in b["detail"]
                 and b["settings"]["max_cost_usd"] < b["settings"]["requested_max_cost_usd"]
                 and third[0] == 403 and "Session spend cap" in third[3]["error"]
                 and st["spent_usd"] == 0.02 and st["left_usd"] == 0 and web_runs.SESSION_CAP_USD == 2.00,
                 f"{b['detail'][-60:]} | {third[0]} | {st}"))
    s5.stop()
    shutil.rmtree(tmp, ignore_errors=True)
    return [(name, bool(ok), *detail) for name, ok, *detail in rows]


def print_and_keyboard_checks():
    """Offline checks of the print stylesheet and of keyboard access, read from the page code.
    A browser is still needed for the human checks listed in docs/WEB.md."""
    rows = []
    css = open(os.path.join(web.WEB_DIR, "style.css"), encoding="utf-8").read()
    js = "\n".join(open(p, encoding="utf-8").read() for p in glob.glob(os.path.join(web.WEB_DIR, "*.js")))
    start = css.index("@media print")
    depth, i = 0, css.index("{", start)
    for i in range(i, len(css)):   # the print block runs to its matching closing brace
        depth += {"{": 1, "}": -1}.get(css[i], 0)
        if depth == 0:
            break
    block = css[start:i]
    hidden = re.findall(r"([^{}]+)\{\s*display:\s*none\s*!important", block)
    hidden = " ".join(hidden)
    white_page = all(re.search(rf"{v}:\s*{c}\b", block, re.I) for v, c in
                     [("--page", "#fff"), ("--card", "#fff"), ("--text", "#000")])
    sev_kept = (re.search(r"print-color-adjust:\s*exact", block) is not None
                and all(re.search(rf"--sev-{lv}-line:\s*#(?!000\b)[0-9a-f]{{6}}", block, re.I)
                        for lv in ("critical", "high", "medium", "low", "info", "none"))
                and "--sev-critical:" not in block)   # badge fills are not overridden
    a4 = re.search(r"@page\s*\{[^}]*size:\s*A4", css) is not None
    no_scroll = (re.search(r"\.raw,[^{]*\.table-wrap[^{]*\{[^}]*max-height:\s*none[^}]*overflow:\s*visible", block) is not None
                 and re.search(r"\.findings[^{]*\{\s*grid-template-columns:\s*minmax\(0,\s*1fr\)", block) is not None)
    rows.append(("print: A4 page; navigation, banners, footer and buttons hidden; black text on white; severity badge and colours kept",
                 all(sel in hidden for sel in (".topbar", "#banner", ".footer", ".run-head-side button", ".show-more", ".finding-foot .link-btn"))
                 and white_page and sev_kept and a4, hidden[:200]))
    rows.append(("print: no scrollbars or cut-off edges: scrolling boxes grow, long text wraps, one column",
                 no_scroll and "overflow-wrap: anywhere" in block, ""))
    rows.append(("print: findings print expanded (full claim text), clamped text unclamped, collapsed sections opened",
                 re.search(r"\.finding-detail\[hidden\]\s*\{\s*display:\s*grid\s*!important", block) is not None
                 and re.search(r"\.clamp\s*\{[^}]*-webkit-line-clamp:\s*unset", block) is not None
                 and 'addEventListener("beforeprint"' in js and 'addEventListener("afterprint"' in js, ""))
    code = re.sub(r"(?m)^\s*//.*$", "", js)   # comments are not code
    # the attribute object, skipping ${...} inside template strings, up to an onclick key
    clickable = re.findall(r'h\("(div|span|li|p|section|ul|ol)",\s*\{(?:[^{}]|\$\{[^}]*\})*\bonclick', code)
    roles = js.count('role: "button"')
    rows.append(("keyboard: everything clickable is a button, link or input; SVG events are focusable with Enter and Space",
                 not clickable and roles >= 1 and roles == js.count('tabindex: "0", role: "button"')
                 and 'ev.key === "Enter" || ev.key === " "' in js, str(clickable)))
    rows.append(("keyboard: visible focus ring, Escape clears the selection, toggles report aria-expanded, reduced motion respected",
                 re.search(r":focus-visible\s*\{[^}]*outline:\s*3px", css) is not None
                 and 'e.key === "Escape"' in js and js.count('"aria-expanded"') >= 4
                 and "prefers-reduced-motion: reduce" in css and "prefers-reduced-motion: reduce" in js
                 and 'class="skip" href="#main"' in open(os.path.join(web.WEB_DIR, "index.html"), encoding="utf-8").read(), ""))
    rows.append(("keyboard: upload is a real file input with a visible focus ring; delete is a button; focus is kept clear of the sticky header",
                 'type: "file"' in js and re.search(r"\.dropzone:focus-within\s*\{[^}]*outline:\s*3px", css) is not None
                 and re.search(r'h\("button",\s*\{[^}]*"aria-label":\s*`Delete upload', js) is not None
                 and 'type: "checkbox", id: "privacy-ack"' in js
                 and re.search(r"html\s*\{\s*scroll-padding-top:", css) is not None, ""))
    rows.append(("keyboard: the confirm dialog opens with focus on Cancel, so a double Enter never starts a paid run",
                 "dialog.showModal();\n  cancel.focus();" in js and "go_.focus()" not in js, ""))
    return rows


if __name__ == "__main__":
    results = run_checks()
    for name, ok, *detail in results:
        print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f"  ({detail[0]})" if detail and not ok else ""))
    sys.exit(0 if all(ok for _, ok, *_ in results) else 1)
