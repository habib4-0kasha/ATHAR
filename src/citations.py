"""Check that every claim in a report cites tool calls that really exist in the run's log."""
import json
import os

from src.tool_log import LOG_DIR


def load_log(run_id, log_dir=LOG_DIR):
    """The run's log as {call_id: entry}. Empty if the run made no tool calls."""
    path = os.path.join(log_dir, f"{run_id}.jsonl") if run_id else None
    if not path or not os.path.exists(path):
        return {}
    with open(path, encoding="utf-8") as f:
        return {entry["call_id"]: entry for entry in map(json.loads, f) if "call_id" in entry}   # skip events


def check_citations(claims, log):
    """Label each claim CITED, UNSUPPORTED, INVALID or WEAK. CITED means the evidence exists,
    not yet that it says what the claim says."""
    checked = []
    for claim in claims:
        ids = claim.get("call_ids") or []
        missing = [i for i in ids if i not in log]
        failed = [i for i in ids if i in log and "error" in log[i]["result"]]
        if not ids:
            status = "UNSUPPORTED: no call_id given"
        elif missing:
            status = f"INVALID: {missing} not in this run's log"
        elif len(failed) == len(ids):
            status = f"WEAK: only cites failed calls {failed}"
        else:
            status = "CITED"
        checked.append({**claim, "status": status})
    return checked
