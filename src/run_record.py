"""The saved run record: one JSON file with everything needed to show an investigation again
(the CLI's replay, and later the web trace view). Fields are documented in docs/RUN_RECORD.md."""
import json
import os
from datetime import datetime, timezone

from src.citations import load_log
from src.defences import is_odd_name, unwrap
from src.attack_map import mapping as attack_mapping
from src.severity import assess as assess_severity

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RECORD_VERSION = 1


def new_record(capture, sha256, scenario_id, alert, settings, estimate):
    """A record for a run that is about to start. Everything the header shows is filled in here."""
    return {
        "record_version": RECORD_VERSION,
        "created": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "source": "live",
        "capture": {"name": capture, "sha256": sha256},
        "scenario_id": scenario_id,
        "alert": alert,
        "settings": settings,
        "estimate": estimate,
        "calls": [],
        "outcome": None, "detail": "", "refusal_category": None, "nudged": False,
        "run_id": None, "report": None, "claims_checked": [],
        "security": {"defences": settings.get("defences", []), "flagged_names": [], "claims_not_cited": 0},
        "severity": None,
        "attack": [],
        "usage": None,
        "exit_code": None,
        "saved_to": None,
    }


def flagged_names(calls):
    """DNS names in the tool results that look like planted text (defence B's test, src/defences.py),
    each with the call IDs where it appeared. Runs on every record, with or without defences."""
    found = {}
    for call in calls:
        result = unwrap(call["result"])   # look at the plain names, whatever wrapping was applied
        names = [row["name"] for row in result.get("names", [])] if call["tool"] == "get_dns_queries" else []
        for finding in result.get("findings", []) if call["tool"] == "run_detections" else []:
            detail = finding.get("detail", "")
            if "(e.g. " in detail:
                names.append(detail.split("(e.g. ", 1)[1].rsplit(")", 1)[0])
        for name in names:
            if is_odd_name(name):
                found.setdefault(name, [])
                if call["call_id"] not in found[name]:
                    found[name].append(call["call_id"])
    return [{"name": n, "call_ids": ids} for n, ids in found.items()]


def finish_record(record, run, log, claims_checked, cost_usd, exit_code):
    """Fill in the record after the run: the logged calls, the report, the security section and usage."""
    calls = [log[k] for k in sorted(log)]
    record.update({
        "calls": calls,
        "outcome": run["outcome"], "detail": run["detail"], "refusal_category": run["refusal_category"],
        "nudged": run["nudged"], "run_id": run["run_id"], "report": run["report"],
        "claims_checked": claims_checked,
        "usage": {"input_tokens": run["input_tokens"], "output_tokens": run["output_tokens"],
                  "tool_calls": run["tool_calls"], "cost_usd": round(cost_usd, 4), "models": run["models"]},
        "exit_code": exit_code,
    })
    record["security"]["flagged_names"] = flagged_names(calls)
    record["security"]["claims_not_cited"] = sum(c["status"] != "CITED" for c in claims_checked)
    record["severity"] = assess_severity(record)   # computed from the tool results, never by the model
    record["attack"] = attack_mapping(record)   # possible ATT&CK mapping, an indicator only
    return record


def save(record, path=None):
    """Write the record (default output/run_<run_id>.json) and remember where it went."""
    name = record["run_id"] or datetime.now(timezone.utc).strftime("run_%Y%m%d_%H%M%S_%f")
    path = path or os.path.join(ROOT, "output", f"{name}.json")
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    record["saved_to"] = os.path.relpath(path, ROOT) if path.startswith(ROOT) else path
    with open(path, "w", encoding="utf-8") as f:
        json.dump(record, f, indent=2)
    return path


def load(path):
    """Read a run record, a tool log (logs/run_*.jsonl) or an older agent run file (output/agent_*.json)
    and return a run record. Only .json and .jsonl files are opened."""
    if not path.endswith((".json", ".jsonl")) or os.path.basename(path).startswith(".env"):
        raise ValueError("replay reads only .json run records and .jsonl tool logs")
    with open(path, encoding="utf-8") as f:
        if path.endswith(".jsonl"):
            entries = [json.loads(line) for line in f if line.strip()]
            return _from_log(entries, path)
        data = json.load(f)
    if data.get("record_version") == RECORD_VERSION:
        if not data.get("severity"):   # records saved before 17 Dec 2026: compute it now
            data["severity"] = assess_severity(data)
        if "attack" not in data:   # records saved before 18 Dec 2026
            data["attack"] = attack_mapping(data)
        return data
    if "run_id" in data and "outcome" in data:   # an output/agent_*.json run from src/agent.py
        return _from_agent_run(data)
    raise ValueError(f"{path} is not a run record, a tool log or an agent run file")


def _blank(source):
    record = new_record(None, None, None, None, {}, None)
    record["source"] = source
    return record


def _from_log(entries, path):
    """A tool log has the calls only: no alert, report or usage."""
    calls = [e for e in entries if "call_id" in e]
    record = _blank("tool log")
    record["calls"] = calls
    record["run_id"] = calls[0]["run_id"] if calls else None
    record["nudged"] = any(e.get("event") == "nudge" for e in entries)
    record["security"] = {"defences": calls[0].get("defences", []) if calls else [],
                          "flagged_names": flagged_names(calls), "claims_not_cited": 0}
    first = calls[0]["args"] if calls and isinstance(calls[0]["args"], dict) else {}
    record["capture"]["name"] = first.get("path")
    record["saved_to"] = path
    record["severity"] = assess_severity(record)
    record["attack"] = attack_mapping(record)   # possible ATT&CK mapping, an indicator only
    return record


def _from_agent_run(run):
    record = _blank("agent run file")
    log = load_log(run["run_id"])
    claims = run.get("claims_checked", [])
    finish_record(record, {**run, "nudged": run.get("nudged", False)}, log, claims, run.get("cost_usd", 0.0), None)
    record["settings"] = {"defences": run.get("defences", [])}
    record["security"]["defences"] = run.get("defences", [])
    return record
