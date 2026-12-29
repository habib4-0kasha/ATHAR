"""Grade a report against a scenario's known answer (which the model never sees)."""
import json


def grade(report, expected):
    """correct = right verdict AND exactly the right suspect hosts (none missed, none wrongly accused)."""
    if not report:
        return {"correct": False, "verdict_ok": False, "missed_hosts": expected["suspect_hosts"],
                "wrong_hosts": [], "terms_missing": expected.get("key_terms", [])}
    named = set(report.get("suspect_hosts", []))
    want = set(expected["suspect_hosts"])
    text = json.dumps(report).lower()
    result = {
        "verdict_ok": report.get("verdict") == expected["verdict"],
        "missed_hosts": sorted(want - named),
        "wrong_hosts": sorted(named - want),
        "terms_missing": [t for t in expected.get("key_terms", []) if t.lower() not in text],
    }
    result["correct"] = result["verdict_ok"] and not result["missed_hosts"] and not result["wrong_hosts"]
    return result
