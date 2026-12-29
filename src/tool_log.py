"""Runs agent tools and records every call with an ID the final report can cite."""
import json
import os
import time
from datetime import datetime, timezone

from src.defences import capture_names, defend
from src.tools import TOOLS

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG_DIR = os.path.join(ROOT, "logs")


class ToolLog:
    """One investigation run. Each tool call gets the next ID (T001, T002, ...) and one line in the log."""

    def __init__(self, log_dir=LOG_DIR, defences=()):
        os.makedirs(log_dir, exist_ok=True)
        self.defences = tuple(defences)   # src/defences.py; empty = baseline, results untouched
        self.run_id = datetime.now(timezone.utc).strftime("run_%Y%m%d_%H%M%S_%f")
        self.path = os.path.join(log_dir, f"{self.run_id}.jsonl")
        self.calls = {}   # call ID -> log entry, kept for checking citations later

    def call(self, tool, args=None):
        """Run one allowlisted tool by name, log it, and return {"call_id": ..., "result": ...}."""
        args = args or {}
        call_id = f"T{len(self.calls) + 1:03d}"
        started = time.perf_counter()

        if tool not in TOOLS:
            result = {"error": f"unknown tool: {tool}"}
        else:
            try:
                result = TOOLS[tool](**args)
            except Exception as e:   # bad arguments or a bug: still logged, never a crash
                result = {"error": f"{tool} failed: {e!r}"}
        if self.defences and "error" not in result and isinstance(args.get("path"), str):
            # the log keeps exactly what the agent is shown, so citations point at the defended text
            result = defend(result, capture_names(args["path"]), self.defences)

        entry = {
            "call_id": call_id,
            "run_id": self.run_id,
            "time": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "tool": tool,
            "args": args,
            "duration_ms": round((time.perf_counter() - started) * 1000),
            "result": result,
        }
        if self.defences:   # baseline log lines keep their old shape
            entry["defences"] = list(self.defences)
        self.calls[call_id] = entry
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")
        return {"call_id": call_id, "result": result}
