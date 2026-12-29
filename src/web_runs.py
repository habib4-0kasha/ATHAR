"""Runs for the web app: one investigation at a time, a per-run and a per-session cost cap, a demo replay
with realistic timing, and an event list that the server streams to the browser (server-sent events).

A run happens in a background thread. Each step adds an event to the run's Job:
  start  the run record as it is before the first tool call (capture, settings, estimate, alert)
  call   one tool call as it returns (ID, tool, arguments, result) and a one-line summary
  done   the finished run record (report, claim statuses, security section, usage)
  failed the run could not finish (message)
The browser shows the same record whether it arrives live, from the demo or from a saved file.
"""
import asyncio
import copy
import os
import threading
import time
import uuid
from datetime import datetime

from src import agent, cli, display, run_record, run_view, severity, uploads
from src.llm import AnthropicAdapter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUTPUT_DIR = os.path.join(ROOT, "output")
MODELS = {"claude-haiku-5-5": "Claude Haiku 5.5", "claude-opus-5-5": "Claude Opus 5.5"}
DEFAULT_MODEL = "claude-haiku-5-5"
DEFAULT_RUN_CAP_USD = 0.50
MIN_RUN_CAP_USD = 0.01
SESSION_CAP_USD = 2.00       # total for all live runs until the server restarts
DEMO_GAP_SECONDS = (0.6, 3.0)   # the demo waits the recorded gap between calls, kept within these bounds


class RunError(Exception):
    """A run that can't start: the message is shown in the browser. status is the HTTP status."""

    def __init__(self, message, status=400, key_help=False):
        super().__init__(message)
        self.status, self.key_help = status, key_help


class Job:
    """The events of one run, in order. Readers wait on the condition for new events."""

    def __init__(self, kind):
        self.id, self.kind = uuid.uuid4().hex[:12], kind   # kind: "live", "demo" or "feed" (src/live_feed.py)
        self.events, self.finished = [], False
        self.cond = threading.Condition()

    def emit(self, kind, data):
        with self.cond:
            self.events.append((len(self.events) + 1, kind, data))
            self.finished = self.finished or kind in ("done", "failed", "end")   # "end": a live feed stopped
            self.cond.notify_all()

    def wait_after(self, seen, timeout):
        """Events after the first `seen` ones (waits up to `timeout` seconds for one), and whether the run ended."""
        with self.cond:
            self.cond.wait_for(lambda: len(self.events) > seen or self.finished, timeout)
            return self.events[seen:], self.finished


def summaries(calls):
    """{call ID: one-line result} with the CLI's wording. Unknown result shapes get a plain fallback."""
    out = {}
    for c in calls:
        try:
            out[c["call_id"]] = display.summarise_result(c["tool"], c["result"])
        except (KeyError, TypeError, AttributeError, IndexError):
            out[c["call_id"]] = "result (expand to see it)"
    return out


def view(record):
    """What the browser gets for a record: the record, one-line summaries of its calls, and what the report
    page draws (severity, number cards, timeline, confidence), all computed here from the tool results."""
    if not record.get("severity"):   # a run still in progress, or an old record
        record = {**record, "severity": severity.assess(record)}
    return {"record": record, "summaries": summaries(record.get("calls") or []), "view": run_view.build(record)}


class Runner:
    def __init__(self, make_llm=None, env_file=cli.ENV_FILE, demo=False, output_dir=OUTPUT_DIR,
                 session_cap=SESSION_CAP_USD, demo_speed=1.0):
        """make_llm(model) -> client; None means the real Anthropic adapter (the tests pass a fake).
        demo: replays only, the API is never called. demo_speed scales the demo's waits (0 in tests)."""
        self.make_llm, self.env_file, self.demo = make_llm, env_file, demo
        self.output_dir, self.session_cap, self.demo_speed = output_dir, session_cap, demo_speed
        self.lock = threading.Lock()
        self.current, self.jobs, self.session_spent = None, {}, 0.0

    # ---- status -----------------------------------------------------------------------------------------

    def key_ready(self):
        """True if a key is set. Only this yes/no ever leaves the server, never the key."""
        return self.make_llm is not None or cli.api_key_ready(self.env_file)

    def status(self):
        with self.lock:
            busy = self.current is not None and not self.current.finished
            spent = self.session_spent
        return {"demo": self.demo, "key_ready": False if self.demo else self.key_ready(), "busy": busy,
                "current_job": self.current.id if busy else None,
                "current_kind": self.current.kind if busy else None,
                "session": {"spent_usd": round(spent, 4), "cap_usd": self.session_cap,
                            "left_usd": round(max(0.0, self.session_cap - spent), 4)},
                "limits": {"min_run_cap_usd": MIN_RUN_CAP_USD, "default_run_cap_usd": DEFAULT_RUN_CAP_USD},
                "models": [{"id": m, "label": label, "estimate": cli.estimate(m)} for m, label in MODELS.items()],
                "default_model": DEFAULT_MODEL, "default_defences": ["A", "B"],
                "uploads": {"max_bytes": uploads.MAX_UPLOAD_BYTES, "max_packets": uploads.MAX_PACKETS,
                            "large_packets": uploads.LARGE_PACKETS, "notice": uploads.PRIVACY_NOTICE,
                            "no_ground_truth": uploads.NO_GROUND_TRUTH}}

    def job(self, job_id):
        return self.jobs.get(job_id)

    # ---- start ------------------------------------------------------------------------------------------

    def _claim(self, kind):
        """Become the one run in progress, or refuse."""
        if self.current is not None and not self.current.finished:
            raise RunError("Another investigation is running. Wait for it to finish.", 409)
        job = Job(kind)
        self.current = self.jobs[job.id] = job
        return job

    def start_live(self, body):
        if self.demo:
            raise RunError("Demo mode replays saved runs only: live runs are off. "
                           "Restart without --demo to run a live investigation.", 403)
        if body.get("confirmed") is not True:
            raise RunError("Confirm the estimated cost before starting a run.")
        try:
            capture = cli.resolve_capture(str(body.get("capture", "")))
        except ValueError as e:
            raise RunError(str(e)) from None
        upload = uploads.meta_for_capture(capture)
        if capture.startswith("uploads/") and not upload:
            raise RunError("That upload no longer exists. Upload it again.", 404)
        if (upload or not cli.load_scenarios().get(capture)) and body.get("privacy_ack") is not True:
            raise RunError(f"Confirm the privacy notice before starting: {uploads.PRIVACY_NOTICE}")
        if upload and upload["packets"] > uploads.MAX_PACKETS:
            raise RunError(f"The capture has more than {uploads.MAX_PACKETS:,} packets, the limit for one investigation.")
        model = body.get("model", DEFAULT_MODEL)
        if model not in MODELS:
            raise RunError(f"Unknown model. Choose one of: {', '.join(MODELS)}.")
        defences = body.get("defences", ["A", "B"])
        if not isinstance(defences, list) or any(d not in ("A", "B") for d in defences):
            raise RunError("Defences must be a list containing A, B, both or neither.")
        defences = tuple(d for d in ("A", "B") if d in defences)
        try:
            max_cost = round(float(body.get("max_cost", DEFAULT_RUN_CAP_USD)), 2)
        except (TypeError, ValueError):
            raise RunError("Max cost must be a number of US dollars.") from None
        if not MIN_RUN_CAP_USD <= max_cost <= self.session_cap:
            raise RunError(f"Max cost must be between ${MIN_RUN_CAP_USD:.2f} and ${self.session_cap:.2f}.")
        if not self.key_ready():
            raise RunError(cli.KEY_HELP, 400, key_help=True)
        with self.lock:
            left = self.session_cap - self.session_spent
            if left < MIN_RUN_CAP_USD - 1e-9:   # tolerance for float rounding
                raise RunError(f"Session spend cap reached (${self.session_spent:.4f} of ${self.session_cap:.2f}). "
                               "Restart the server to start a new session.", 403)
            job = self._claim("live")
        cap = min(max_cost, left)
        threading.Thread(target=self._run_live, args=(job, capture, model, defences, max_cost, cap),
                         daemon=True).start()
        return job

    def start_demo(self, path):
        """Replay a saved record with its recorded timing. No model, no cost."""
        record = run_record.load(path)
        with self.lock:
            job = self._claim("demo")
        threading.Thread(target=self._run_demo, args=(job, record), daemon=True).start()
        return job

    # ---- the two kinds of run ---------------------------------------------------------------------------

    def _new_llm(self, model):
        if self.make_llm:
            return self.make_llm(model)
        return AnthropicAdapter(model=model, fallback=False)

    def _run_live(self, job, capture, model, defences, max_cost, cap):
        spent = cap   # if the run fails before we know its cost, count the whole cap against the session
        try:
            llm = self._new_llm(model)
            record = cli.start_record(capture, llm, model, defences, cap)
            if cap < max_cost:
                record["settings"]["requested_max_cost_usd"] = max_cost
            job.emit("start", view(record))
            on_call = lambda reply: job.emit("call", {"call": {k: reply.get(k) for k in
                                                               ("call_id", "tool", "args", "result")},
                                                      "summary": summaries([reply]).get(reply["call_id"])})
            scenario = {"id": record["scenario_id"] or "web", "alert": record["alert"], "capture": capture}
            run = asyncio.run(agent.investigate(scenario, llm, defences, on_call=on_call, max_cost=cap))
            if run["outcome"] == "cost_cap" and cap < max_cost:
                run["detail"] += f" (limited by the session cap: ${cap:.4f} was left of ${self.session_cap:.2f})"
            name = run["run_id"] or datetime.now().strftime("run_%Y%m%d_%H%M%S_%f")
            cli.finish_run(record, run, llm, os.path.join(self.output_dir, f"{name}.json"))
            spent = record["usage"]["cost_usd"]
            job.emit("done", {**view(record), "saved": os.path.basename(record["saved_to"]),
                              "auth_error": bool(run.get("auth_error")),
                              "key_help": cli.KEY_HELP if run.get("auth_error") else None})
        except Exception as e:   # anything unexpected: tell the browser instead of leaving it waiting
            job.emit("failed", {"message": f"The run failed: {type(e).__name__}: {e}"})
        finally:
            with self.lock:
                self.session_spent += spent

    def _run_demo(self, job, record):
        try:
            start = copy.deepcopy(record)
            start.update({"calls": [], "report": None, "claims_checked": [], "outcome": None, "usage": None,
                          "detail": ""})
            start["security"] = {**record["security"], "flagged_names": [], "claims_not_cited": 0}
            job.emit("start", {**view(start), "demo": True})
            calls, times = record.get("calls") or [], [parse_time(c.get("time")) for c in record.get("calls") or []]
            self._pause(DEMO_GAP_SECONDS[1])   # the model's first turn
            for i, call in enumerate(calls):
                if i:
                    gap = (times[i] - times[i - 1]) if times[i] and times[i - 1] else 1.0
                    self._pause(min(max(gap, DEMO_GAP_SECONDS[0]), DEMO_GAP_SECONDS[1]))
                job.emit("call", {"call": call, "summary": summaries([call]).get(call["call_id"])})
            self._pause(DEMO_GAP_SECONDS[1])   # the model writing its report
            job.emit("done", {**view(record), "demo": True, "saved": os.path.basename(record.get("saved_to") or "")})
        except Exception as e:
            job.emit("failed", {"message": f"The demo replay failed: {type(e).__name__}: {e}"})

    def _pause(self, seconds):
        time.sleep(seconds * self.demo_speed)


def parse_time(text):
    """Seconds since the epoch for a logged call time, or None. The log uses '... UTC' or ISO format."""
    if not text:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S UTC", "%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return datetime.strptime(text, fmt).timestamp()
        except ValueError:
            continue
    return None
