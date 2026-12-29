"""Athar local web app: python main.py web [--port 8765] [--no-open] [--demo]. Standard library only.

Security decisions (explained in docs/THEORY.md and docs/WEB.md):
- Listens on 127.0.0.1 only, so nothing else on the network can reach it.
- Every request's Host header must be 127.0.0.1 or localhost on our port (stops DNS rebinding), and an
  Origin header, if sent, must be this server (stops other websites). POST needs a matching Origin.
- Strict Content-Security-Policy: scripts and styles only from this server, no inline script, nothing
  external. The browser code inserts all untrusted text with textContent, never as HTML.
- The API key stays in this process. The browser is only told whether a key is set.
- Files: the page's own static files, saved run records (*.json directly inside output/) and the captures'
  names. Nothing else on disk can be requested.
- Live: the server analyses window files in samples/live/ that a replay (or a separate capture helper)
  wrote. It never captures traffic itself and needs no elevated rights.
"""
import json
import os
import re
import sys
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

from src import cli, results, run_record, uploads
from src.live_feed import LiveFeed
from src.web_runs import OUTPUT_DIR, Runner, RunError, view

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WEB_DIR = os.path.join(ROOT, "web")
HOST = "127.0.0.1"
LOCAL_NAMES = {"127.0.0.1", "localhost"}
MAX_BODY = 10_000   # bytes; a start request is about 100
UPLOAD_CHUNK = 64 * 1024   # an upload body is read in pieces, never more than uploads.MAX_UPLOAD_BYTES in all
SAVED_NAME = re.compile(r"[A-Za-z0-9_.-]{1,120}\.json")
STATIC = {"/": "index.html", "/static/style.css": "style.css", "/static/app.js": "app.js",
          "/static/views.js": "views.js", "/static/results.js": "results.js", "/static/dom.js": "dom.js",
          "/static/theme.js": "theme.js", "/static/live.js": "live.js",
          # Self-hosted fonts (SIL Open Font License; the licence files are served next to them).
          "/static/fonts/fraunces.woff2": "fonts/fraunces-latin-var.woff2",
          "/static/fonts/plus-jakarta-sans.woff2": "fonts/plus-jakarta-sans-latin-var.woff2",
          "/static/fonts/jetbrains-mono.woff2": "fonts/jetbrains-mono-latin-var.woff2",
          "/static/fonts/Fraunces-OFL.txt": "fonts/Fraunces-OFL.txt",
          "/static/fonts/PlusJakartaSans-OFL.txt": "fonts/PlusJakartaSans-OFL.txt",
          "/static/fonts/JetBrainsMono-OFL.txt": "fonts/JetBrainsMono-OFL.txt"}
TYPES = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8",
         ".js": "text/javascript; charset=utf-8", ".woff2": "font/woff2", ".txt": "text/plain; charset=utf-8"}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; "
       "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
SECURITY_HEADERS = {"Content-Security-Policy": CSP, "X-Content-Type-Options": "nosniff",
                    "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY",
                    "Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Resource-Policy": "same-origin"}


def host_allowed(value, port):
    """True for '127.0.0.1:<port>' or 'localhost:<port>' (port may be left out). Anything else, e.g. a
    rebinding attacker's domain that resolves to 127.0.0.1, is refused."""
    if not value:
        return False
    host, _, given_port = value.rpartition(":") if value.count(":") == 1 else (value, "", "")
    return host.lower() in LOCAL_NAMES and given_port in ("", str(port))


def origin_allowed(value, port):
    parts = urlsplit(value or "")
    return parts.scheme == "http" and parts.hostname in LOCAL_NAMES and parts.port == port


def saved_runs(output_dir):
    """Run records directly inside output/ that load, newest first, with what the list shows."""
    out = []
    for name in os.listdir(output_dir) if os.path.isdir(output_dir) else []:
        if not (SAVED_NAME.fullmatch(name) and name.startswith(("run_", "agent_"))):
            continue
        path = os.path.join(output_dir, name)
        try:
            r = run_record.load(path)
        except (OSError, ValueError, KeyError, json.JSONDecodeError):
            continue
        out.append({"file": name, "created": r.get("created"), "capture": (r.get("capture") or {}).get("name"),
                    "scenario_id": r.get("scenario_id"), "model": (r.get("settings") or {}).get("model"),
                    "defences": (r.get("security") or {}).get("defences", []), "outcome": r.get("outcome"),
                    "verdict": (r.get("report") or {}).get("verdict"), "source": r.get("source"),
                    "severity": (r.get("severity") or {}).get("level"),
                    "upload": (r.get("capture") or {}).get("source") == "upload",
                    "original_name": (r.get("capture") or {}).get("original_name"),
                    "cost_usd": (r.get("usage") or {}).get("cost_usd"), "mtime": os.path.getmtime(path)})
    return sorted(out, key=lambda r: r["mtime"], reverse=True)


def saved_path(name, output_dir):
    """The path of a saved record named in a URL, or None: a plain .json file name directly inside output/."""
    if not SAVED_NAME.fullmatch(name or ""):
        return None
    path = os.path.realpath(os.path.join(output_dir, name))
    if os.path.dirname(path) != os.path.realpath(output_dir) or not os.path.isfile(path):
        return None
    return path


class Handler(BaseHTTPRequestHandler):
    server_version = "athar"
    sys_version = ""

    # ---- plumbing ---------------------------------------------------------------------------------------

    def log_message(self, fmt, *args):   # method and path only: no headers, no bodies
        if self.server.quiet:
            return
        sys.stderr.write(f"[web] {self.command} {urlsplit(self.path).path} -> {args[1] if len(args) > 1 else ''}\n")

    def send(self, status, body, content_type="application/json; charset=utf-8", extra=None):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        for k, v in {**SECURITY_HEADERS, "Content-Type": content_type, "Content-Length": str(len(data)),
                     "Cache-Control": "no-store", **(extra or {})}.items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def error(self, status, message, **more):
        self.send(status, {"error": message, **more})

    def guard(self):
        """The DNS-rebinding and cross-site checks. True if the request may go on."""
        port = self.server.server_address[1]
        if not host_allowed(self.headers.get("Host"), port):
            self.error(403, "Refused: this server only answers to http://127.0.0.1 or http://localhost.")
            return False
        origin = self.headers.get("Origin")
        if origin is not None and not origin_allowed(origin, port):
            self.error(403, "Refused: requests from other websites are not allowed.")
            return False
        if self.command in ("POST", "DELETE") and origin is None:
            self.error(403, f"Refused: a {self.command} must come from this page (Origin header missing).")
            return False
        return True

    # ---- routes -----------------------------------------------------------------------------------------

    def do_GET(self):
        if not self.guard():
            return
        path = urlsplit(self.path).path
        app, runner = self.server, self.server.runner
        if path in STATIC:
            return self.static(STATIC[path])
        if path == "/api/status":
            return self.send(200, runner.status())
        if path == "/api/captures":
            return self.send(200, {"captures": cli.list_captures()})
        if path == "/api/saved":
            return self.send(200, {"runs": saved_runs(app.output_dir)})
        if path.startswith("/api/saved/"):
            file = saved_path(path.removeprefix("/api/saved/"), app.output_dir)
            if not file:
                return self.error(404, "No such saved run. Saved runs are .json files directly inside output/.")
            try:
                return self.send(200, view(run_record.load(file)))
            except (ValueError, KeyError, json.JSONDecodeError) as e:
                return self.error(400, f"That file is not a run record: {e}")
        if path == "/api/uploads":
            return self.send(200, {"uploads": uploads.list_uploads()})
        if path == "/api/results":
            return self.send(200, results.load_results(app.output_dir))
        m = re.fullmatch(r"/api/runs/([0-9a-f]{12})/events", path)
        if m:
            job = runner.job(m.group(1))
            return self.stream(job) if job else self.error(404, "No such run.")
        if path == "/api/live":
            return self.send(200, app.live.state())
        m = re.fullmatch(r"/api/live/([0-9a-f]{12})/events", path)
        if m:
            job = app.live.feed_job(m.group(1))
            return self.stream(job) if job else self.error(404, "That feed has ended. Reload the Live page.")
        self.error(404, "Not found.")

    do_HEAD = do_GET

    LIVE_POSTS = {"/api/live/replay": "start_replay", "/api/live/watch": "start_watch", "/api/live/stop": "stop",
                  "/api/live/auto": "set_auto",
                  "/api/live/investigate": "investigate"}

    def do_POST(self):
        if not self.guard():
            return
        path = urlsplit(self.path).path
        if path == "/api/uploads":
            return self.upload()
        if path != "/api/runs" and path not in self.LIVE_POSTS:
            return self.error(404, "Not found.")
        if not (self.headers.get("Content-Type") or "").startswith("application/json"):
            return self.error(415, "Send JSON.")
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY:
            return self.error(413, "Request too large.")
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
            if not isinstance(body, dict):
                raise ValueError
        except ValueError:
            return self.error(400, "The request body must be a JSON object.")
        if path in self.LIVE_POSTS:
            return self.live_post(self.LIVE_POSTS[path], body)
        runner = self.server.runner
        try:
            if "saved" in body:   # demo replay of a saved run: no model, no cost
                file = saved_path(str(body["saved"]), self.server.output_dir)
                if not file:
                    return self.error(404, "No such saved run.")
                job = runner.start_demo(file)
            else:
                job = runner.start_live(body)
        except RunError as e:
            return self.error(e.status, str(e), key_help=e.key_help)
        except (ValueError, KeyError, json.JSONDecodeError) as e:
            return self.error(400, f"That file is not a run record: {e}")
        self.send(202, {"job": job.id, "kind": job.kind})

    def live_post(self, action, body):
        """The Live page's actions. Every limit is checked in src/live_feed.py, whatever the page sends."""
        feed = self.server.live
        try:
            if action == "investigate":
                job = feed.investigate(body)
                return self.send(202, {"job": job.id, "kind": job.kind})
            if action == "stop":
                return self.send(200, feed.stop())
            return self.send(200, getattr(feed, action)(body))
        except RunError as e:
            return self.error(e.status, str(e), key_help=e.key_help)

    def do_DELETE(self):
        if not self.guard():
            return
        path = urlsplit(self.path).path
        if not path.startswith("/api/uploads/"):
            return self.error(404, "Not found.")
        if self.server.runner.status()["busy"]:
            return self.error(409, "Wait for the running investigation to finish before deleting uploads.")
        try:
            return self.send(200, {"deleted": uploads.delete(path.removeprefix("/api/uploads/"))})
        except uploads.UploadError as e:
            return self.error(404, str(e))

    def upload(self):
        """A capture sent as the raw request body, its original name in the X-Upload-Name header
        (percent-encoded). The size is checked from Content-Length before reading, and again while reading,
        so an oversized body is never held in memory."""
        if self.headers.get("Content-Type") != "application/octet-stream":
            return self.error(415, "Send the capture as application/octet-stream.")
        if self.headers.get("Transfer-Encoding"):
            self.close_connection = True
            return self.error(411, "Send a Content-Length; chunked uploads are not accepted.")
        try:
            length = int(self.headers.get("Content-Length") or "")
        except ValueError:
            self.close_connection = True
            return self.error(411, "Send a Content-Length.")
        if length > uploads.MAX_UPLOAD_BYTES:
            self.close_connection = True   # the body is left unread; the connection is dropped
            return self.error(413, f"Rejected: the file is larger than the {uploads.mb(uploads.MAX_UPLOAD_BYTES)} "
                                   "upload limit.")
        chunks, received = [], 0
        while received < length:
            chunk = self.rfile.read(min(UPLOAD_CHUNK, length - received))
            if not chunk:
                self.close_connection = True
                return self.error(400, "The upload ended early.")
            chunks.append(chunk)
            received += len(chunk)
        name = unquote(self.headers.get("X-Upload-Name") or "", errors="strict")
        try:
            meta = uploads.save(b"".join(chunks), name)
        except uploads.UploadError as e:
            return self.error(400, str(e))
        except UnicodeDecodeError:
            return self.error(400, "Rejected: the file name is not valid text.")
        except Exception:   # a bug in the checks must never crash the server or leave a file behind
            return self.error(500, "Rejected: could not parse as a capture.")
        self.send(201, meta)

    def static(self, name):
        path = os.path.join(WEB_DIR, name)
        try:
            with open(path, "rb") as f:
                data = f.read()
        except OSError:
            return self.error(404, "Not found.")
        self.send(200, data, TYPES[os.path.splitext(name)[1]])

    def stream(self, job):
        """Server-sent events: each event's ID is its position, so a reconnecting browser can resume."""
        self.send_response(200)
        for k, v in {**SECURITY_HEADERS, "Content-Type": "text/event-stream; charset=utf-8",
                     "Cache-Control": "no-store", "Connection": "close"}.items():
            self.send_header(k, v)
        self.end_headers()
        seen = int(self.headers.get("Last-Event-ID") or 0) if (self.headers.get("Last-Event-ID") or "").isdigit() else 0
        try:
            while True:
                events, finished = job.wait_after(seen, timeout=15)
                if not events and not finished:
                    self.wfile.write(b": still running\n\n")   # keeps the connection open
                for n, kind, data in events:   # json.dumps escapes newlines, so data stays on one line
                    self.wfile.write(f"id: {n}\nevent: {kind}\ndata: {json.dumps(data)}\n\n".encode())
                    seen = n
                self.wfile.flush()
                if finished and seen >= len(job.events):
                    return
        except (BrokenPipeError, ConnectionResetError):
            return   # the browser went away; the run carries on and can be watched again


class WebServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, port, runner, output_dir=OUTPUT_DIR, quiet=False, live=None):
        super().__init__((HOST, port), Handler)   # always 127.0.0.1: there is no option to change it
        self.runner, self.output_dir, self.quiet = runner, output_dir, quiet
        self.live = live or LiveFeed(runner)   # the Live page's feed; it never captures traffic itself


def serve(port=8765, open_browser=True, demo=False, out=None, err=None):
    out, err = out or sys.stdout, err or sys.stderr
    try:
        server = WebServer(port, Runner(demo=demo))
    except OSError as e:
        print(f"error: can't listen on 127.0.0.1:{port} ({e.strerror}). Try another port: --port 8766", file=err)
        return cli.EXIT_USAGE
    url = f"http://127.0.0.1:{port}/"
    print(f"Athar web app at {url}" + ("  (demo mode: replays only, no API calls)" if demo else ""),
          file=out)
    print("Press Ctrl+C to stop. Session spend cap $2.00 until the server restarts.", file=out)
    out.flush()
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.", file=out)
    finally:
        server.server_close()
    return cli.EXIT_REPORT
