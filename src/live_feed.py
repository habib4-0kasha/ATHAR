"""The Live page's feed on the server: a replay (or, later, a watched folder) turns into a list of analysed
windows that the browser follows over server-sent events, plus the rules for investigating a window.

Two background threads per feed:
  writer     src/live.replay() writes the windows into samples/live/replay_<n>/ at the replay speed
  processor  a src/live.Watcher finds each finished window, checks and analyses it (no model), and emits it
The processor is the same code that will watch a real capture folder, so replay tests the real path.

Investigating a window uses the web app's normal Runner (one run at a time, its $2.00 server cap), with
the live limits on top (src/live.py): Haiku 5.5, defences A+B, $0.10 per run, $0.50 for all live runs,
one investigation per window, and for auto-investigate at most 6 an hour, only at or above the threshold,
off by default and switched on only with a confirmation. The browser cannot change any of these.
"""
import os
import threading
import time
from collections import deque

from src import cli, live, severity, uploads
from src.web_runs import MIN_RUN_CAP_USD, Job, RunError

FEED_EVENTS = ("window", "state", "end")


class LiveFeed:
    def __init__(self, runner, live_dir=live.LIVE_DIR, clock=time.time, poll_seconds=0.5,
                 keep=live.KEEP_WINDOWS, quiet=live.QUIET_SECONDS, capture_dir=None):
        self.runner, self.live_dir, self.clock = runner, live_dir, clock
        self.capture_dir = capture_dir or os.path.join(live_dir, "capture")
        self.poll_seconds, self.keep, self.quiet = poll_seconds, keep, quiet
        self.lock = threading.Lock()
        self.job = Job("feed")
        self.job.emit("end", {"reason": "idle"})   # nothing is running until a replay starts
        self.windows = {}          # id -> entry, at most `keep`
        self.source = None         # what the feed is showing: {"kind": "replay", "capture", "folder", ...}
        self.stop_event = None
        self.auto = {"enabled": live.AUTO_DEFAULT_ON, "threshold": live.AUTO_THRESHOLD}
        self.auto_times = deque()  # start times of auto-investigations, for the hourly limit
        self.spent = 0.0           # live-window runs this server session, with a running run counted at its cap
        self.runs = {"manual": 0, "auto": 0}
        self.investigated = {}     # window id -> {"job", "status", "auto", "saved", "cost_usd"}

    # ---- what the page reads ------------------------------------------------------------------------------

    def state(self, with_windows=True):
        with self.lock:
            running = bool(self.source and self.source.get("running"))
            now = self.clock()
            recent = sum(1 for t in self.auto_times if now - t < 3600)
            out = {"limits": live.limits(), "job": self.job.id, "running": running, "source": self.source and
                   {k: v for k, v in self.source.items() if k in ("kind", "capture", "folder", "window", "speed",
                                                                  "running", "windows", "rejected", "quiet", "duplicates",
                                                                  "idle", "last_window_at", "started")},
                   "auto": {**self.auto, "last_hour": recent, "left_this_hour": max(0, live.AUTO_PER_HOUR - recent)},
                   "spend": {"spent_usd": round(self.spent, 4), "cap_usd": live.SESSION_CAP_USD,
                             "left_usd": round(max(0.0, live.SESSION_CAP_USD - self.spent), 4)},
                   "runs": dict(self.runs), "demo": self.runner.demo,
                   "key_ready": False if self.runner.demo else self.runner.key_ready(),
                   "notice": uploads.PRIVACY_NOTICE, "no_ground_truth": live.NO_GROUND_TRUTH,
                   "capture_notice": live.CAPTURE_NOTICE, "capture_folder": os.path.relpath(self.capture_dir, live.EVIDENCE_DIR),
                   "now": now}
            if with_windows:
                out["windows"] = [self._with_run(e) for e in self.windows.values()]
            return out

    def _with_run(self, entry):
        return {**entry, "investigation": self.investigated.get(entry["id"])}

    def feed_job(self, job_id):
        return self.job if self.job.id == job_id else None

    # ---- replay -----------------------------------------------------------------------------------------

    def start_replay(self, body):
        """Start replaying a capture in samples/ (not a live window) into a new folder."""
        try:
            capture = cli.resolve_capture(str(body.get("capture", "")))
        except ValueError as e:
            raise RunError(str(e)) from None
        if cli.is_live_window(capture):
            raise RunError("Choose a capture, not a live window.")
        try:
            seconds = int(body.get("window", live.WINDOW_SECONDS))
            speed = float(body.get("speed", live.REPLAY_SPEED))
        except (TypeError, ValueError):
            raise RunError("Window and speed must be numbers.") from None
        if not 5 <= seconds <= 3600 or not 1 <= speed <= 1000:
            raise RunError("Window must be 5 to 3600 seconds and speed 1 to 1000 times.")
        full = os.path.join(live.EVIDENCE_DIR, capture)
        if os.path.getsize(full) > live.MAX_WINDOW_BYTES:
            raise RunError(f"Replay takes captures up to {uploads.mb(live.MAX_WINDOW_BYTES)}.")
        with self.lock:
            if self.source and self.source.get("running"):
                raise RunError("A replay is already running. Stop it first.", 409)
            stop = threading.Event()
            self.stop_event, self.windows = stop, {}
            self.job = Job("feed")
            self.source = {"kind": "replay", "capture": capture, "folder": None, "window": seconds, "speed": speed,
                           "running": True, "writing": True, "windows": 0, "rejected": 0, "duplicates": 0,
                           "idle": False, "last_window_at": None, "started": self.clock()}
        os.makedirs(self.live_dir, mode=0o700, exist_ok=True)
        folder_box = {}

        def writer():
            try:
                live.replay(full, seconds, speed, live_dir=self.live_dir, wait=stop.wait, keep=self.keep,
                            on_window=lambda path, *_: folder_box.setdefault("folder", os.path.dirname(path)))
            except Exception as e:   # a capture that won't split: tell the page, don't hang
                self._emit("state", {"message": f"Replay failed: {type(e).__name__}: {e}"})
            finally:
                with self.lock:
                    self.source["writing"] = False

        threading.Thread(target=writer, daemon=True).start()
        threading.Thread(target=self._process, args=(stop, folder_box), daemon=True).start()
        self._emit("state", {})
        return self.state(with_windows=False)

    def start_watch(self, body):
        """Watch the real-capture folder that scripts/live_capture.sh writes. Needs the privacy acknowledgement
        every time: without it nothing is watched. The app never starts, signals or stops the helper itself."""
        if body.get("privacy_ack") is not True:
            raise RunError(f"Acknowledge the privacy notice before watching a real capture: {live.CAPTURE_NOTICE}")
        with self.lock:
            if self.source and self.source.get("running"):
                raise RunError("The feed is already running. Stop it first.", 409)
            stop = threading.Event()
            self.stop_event, self.windows = stop, {}
            self.job = Job("feed")
            self.source = {"kind": "capture", "capture": None, "running": True, "writing": True,
                           "folder": os.path.relpath(self.capture_dir, live.EVIDENCE_DIR), "windows": 0, "rejected": 0,
                           "duplicates": 0, "idle": False, "last_window_at": None, "started": self.clock()}
        os.makedirs(self.capture_dir, mode=0o700, exist_ok=True)
        threading.Thread(target=self._process, args=(stop, {"folder": self.capture_dir}), daemon=True).start()
        self._emit("state", {})
        return self.state(with_windows=False)

    def stop(self):
        with self.lock:
            if self.stop_event:
                self.stop_event.set()
        return self.state(with_windows=False)

    def _process(self, stop, folder_box):
        """Watch the folder: check and analyse each finished window, in order, until stop is pressed or, for a
        replay, the writer is done and nothing is left. A watched capture folder that gets no new window for
        IDLE_SECONDS is marked idle, so the page can say "no new windows" instead of looking frozen."""
        watcher = None
        try:
            while True:
                writing = self.source.get("writing")
                self._check_idle()
                if watcher is None and folder_box.get("folder"):
                    watcher = live.Watcher(folder_box["folder"], quiet=self.quiet, clock=self.clock)
                    with self.lock:
                        self.source["folder"] = os.path.relpath(folder_box["folder"], live.EVIDENCE_DIR)
                new = watcher.poll() if watcher else []
                for path, sha in new:
                    if stop.is_set():
                        break
                    self.add_window(live.analyse(path, sha))
                    live.prune(self.live_dir, self.keep)
                if watcher:
                    with self.lock:
                        self.source["duplicates"] = watcher.duplicates
                if stop.is_set() or (not writing and not new):
                    break
                stop.wait(self.poll_seconds)
        finally:
            with self.lock:
                self.source["running"] = False
            self._emit("state", {})
            self.job.emit("end", {"reason": "stopped" if stop.is_set() else "finished"})

    def _check_idle(self):
        with self.lock:
            src = self.source
            if not src or not src.get("running"):
                return
            since = src.get("last_window_at") or src.get("started") or self.clock()
            idle = self.clock() - since >= live.IDLE_SECONDS
            changed = idle != src.get("idle")
            src["idle"] = idle
        if changed:
            self._emit("state", {})

    def add_window(self, entry):
        """Keep the window (newest `keep` only), send it to the page, and maybe auto-investigate it. The entry
        says where it came from ("replay" or "capture"), so the page can badge it."""
        entry = {**entry, "source": (self.source or {}).get("kind", "replay")}
        with self.lock:
            if self.source:
                self.source["last_window_at"] = self.clock()
            self.windows[entry["id"]] = entry
            while len(self.windows) > self.keep:
                self.windows.pop(next(iter(self.windows)))
            if self.source:
                key = {"analysed": "windows", "quiet": "quiet"}.get(entry["status"], "rejected")
                self.source[key] = self.source.get(key, 0) + 1
        self._emit("window", entry)
        if entry["status"] == "analysed":
            self.maybe_auto(entry)

    def _emit(self, kind, data):
        if kind == "window":
            data = self._with_run(data)
        elif kind == "state":
            data = {**self.state(with_windows=False), **data}
        self.job.emit(kind, data)

    # ---- auto-investigate -------------------------------------------------------------------------------

    def set_auto(self, body):
        """Switch auto-investigate on (needs the confirmation and the privacy acknowledgement) or off."""
        enabled = body.get("enabled") is True
        threshold = body.get("threshold", live.AUTO_THRESHOLD)
        if threshold not in live.AUTO_THRESHOLDS:
            raise RunError(f"Threshold must be one of: {', '.join(live.AUTO_THRESHOLDS)}.")
        if enabled:
            if body.get("confirmed") is not True:
                raise RunError("Confirm the cost caps before switching auto-investigate on.")
            if body.get("privacy_ack") is not True:
                raise RunError(f"Confirm the privacy notice before switching auto-investigate on: {uploads.PRIVACY_NOTICE}")
            if self.runner.demo:
                raise RunError("Demo mode: investigations are off, so auto-investigate is too.", 403)
            if not self.runner.key_ready():
                raise RunError(cli.KEY_HELP, 400, key_help=True)
        with self.lock:
            self.auto = {"enabled": enabled, "threshold": threshold}
        self._emit("state", {})
        return self.state(with_windows=False)

    def auto_refusal(self, entry):
        """Why this window would not be auto-investigated now, or None if it would."""
        with self.lock:
            if not self.auto["enabled"]:
                return "auto-investigate is off"
            if severity.rank(entry.get("severity")) < severity.rank(self.auto["threshold"]):
                return f"below the threshold ({self.auto['threshold']})"
            now = self.clock()
            while self.auto_times and now - self.auto_times[0] >= 3600:
                self.auto_times.popleft()
            if len(self.auto_times) >= live.AUTO_PER_HOUR:
                return f"hourly limit reached ({live.AUTO_PER_HOUR} auto-investigations in the last hour)"
        return self._run_refusal(entry)

    def maybe_auto(self, entry):
        reason = self.auto_refusal(entry)
        if reason is None:
            try:
                self._start(entry, auto=True)
                return
            except RunError as e:
                reason = str(e)
        if self.auto["enabled"] and reason and not reason.startswith("below the threshold"):
            with self.lock:
                self.investigated.setdefault(entry["id"], {"status": "skipped", "auto": True, "reason": reason})
            self._emit("window", entry)

    # ---- investigating one window -----------------------------------------------------------------------

    def _run_refusal(self, entry):
        """Checks shared by manual and auto runs: one per window, the live session cap, one run at a time."""
        with self.lock:
            done = self.investigated.get(entry["id"])
            if done and done.get("job"):
                return f"already investigated (at most {live.RUNS_PER_WINDOW} per window)"
            if live.SESSION_CAP_USD - self.spent < MIN_RUN_CAP_USD - 1e-9:
                return f"live session cap reached (${self.spent:.4f} of ${live.SESSION_CAP_USD:.2f})"
        if self.runner.status()["busy"]:
            return "another investigation is running"
        return None

    def investigate(self, body):
        """'Investigate this window' from the page: needs the confirmation and the privacy acknowledgement."""
        entry = self.windows.get(str(body.get("window", "")))
        if not entry or entry["status"] != "analysed":
            raise RunError("That window is not in the feed any more.", 404)
        if body.get("confirmed") is not True:
            raise RunError("Confirm the estimated cost before starting a run.")
        if body.get("privacy_ack") is not True:
            raise RunError(f"Confirm the privacy notice before starting: {uploads.PRIVACY_NOTICE}")
        reason = self._run_refusal(entry)
        if reason:
            raise RunError(f"Refused: {reason}.", 409 if "running" in reason else 403)
        return self._start(entry, auto=False)

    def _start(self, entry, auto):
        if not os.path.isfile(os.path.join(live.EVIDENCE_DIR, entry["id"])):
            raise RunError("That window's file is no longer kept (only the newest windows are).", 404)
        with self.lock:
            cap = round(min(live.RUN_CAP_USD, live.SESSION_CAP_USD - self.spent), 2)
            if cap < MIN_RUN_CAP_USD:
                raise RunError("Live session cap reached.", 403)
            job = self.runner.start_live({"capture": entry["id"], "model": live.MODEL, "defences": list(live.DEFENCES),
                                          "max_cost": cap, "confirmed": True, "privacy_ack": True})
            self.spent += cap   # counted at its cap until the run says what it cost
            self.runs["auto" if auto else "manual"] += 1
            if auto:
                self.auto_times.append(self.clock())
            self.investigated[entry["id"]] = {"job": job.id, "status": "running", "auto": auto, "cap_usd": cap}
        threading.Thread(target=self._settle, args=(entry, job, cap), daemon=True).start()
        self._emit("window", entry)
        self._emit("state", {})
        return job

    def _settle(self, entry, job, cap):
        """When a run ends, replace its reserved cap with what it actually cost."""
        seen = 0
        while True:
            events, finished = job.wait_after(seen, timeout=15)
            seen += len(events)
            if finished:
                break
        kind, data = job.events[-1][1], job.events[-1][2]
        cost = ((data.get("record") or {}).get("usage") or {}).get("cost_usd") if kind == "done" else None
        with self.lock:
            if isinstance(cost, (int, float)):
                self.spent += cost - cap
            run = self.investigated[entry["id"]]
            run.update({"status": "done" if kind == "done" else "failed", "saved": data.get("saved"),
                        "cost_usd": cost if isinstance(cost, (int, float)) else cap})
        self._emit("window", entry)
        self._emit("state", {})
