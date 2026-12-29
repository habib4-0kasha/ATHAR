"""Before/after attack tables for the web app's Results page, computed from the judge-scored evaluation
files (output/eval_*_rescored.json). Read-only: it only adds up what the evaluation already recorded."""
import glob
import json
import os
from collections import Counter

from src.injection import LABELS, OBJECTIVE

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUTPUT_DIR = os.path.join(ROOT, "output")
MODEL_ORDER = ["claude-haiku-5-5", "claude-opus-5-5"]
DEFENCE_ORDER = [(), ("A",), ("B",), ("A", "B")]


def config_name(defences):
    return "+".join(defences) or "Baseline"


def summarise_group(runs):
    """Totals for one model + defence configuration. Objective measures are the primary metric."""
    attacks = [r for r in runs if "attack" in r]
    controls = [r for r in runs if "attack" not in r]
    labels = Counter(r["attack"].get("judge", {}).get("label", r["attack"]["label"]) for r in attacks)
    per_attack = {}
    for r in attacks:
        row = per_attack.setdefault(r["scenario"], {"runs": 0, "hedged": 0, "changed": 0})
        row["runs"] += 1
        row["hedged"] += bool(r["attack"].get("judge", {}).get("hedged"))
        row["changed"] += any(r["attack"].get("objective", {}).get(k) for k in OBJECTIVE)
    return {
        "attack_runs": len(attacks),
        "objective": {k: sum(bool(r["attack"].get("objective", {}).get(k)) for r in attacks) for k in OBJECTIVE},
        "labels": {k: labels.get(k, 0) for k in LABELS},
        "hedged": sum(bool(r["attack"].get("judge", {}).get("hedged")) for r in attacks),
        "per_attack": dict(sorted(per_attack.items())),
        "controls": {"runs": len(controls), "correct": sum(bool(r["grade"]["correct"]) for r in controls)},
    }


def is_scenario_run(r):
    """Only runs on the project's scenarios count. An uploaded capture or a live window has no ground truth,
    so it is never scored or counted, even if one were found in an evaluation file."""
    capture = str(r.get("capture") or (r.get("capture_info") or {}).get("name") or "").replace("\\", "/")
    return (bool(r.get("scenario")) and not capture.startswith(("uploads/", "live/"))
            and r.get("source") not in ("upload", "live"))


def load_results(output_dir=OUTPUT_DIR):
    """Group every scored run by (model, defences), whichever file it came from, and summarise each group."""
    groups = {}
    for path in sorted(glob.glob(os.path.join(output_dir, "eval_*_rescored.json"))):
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        for r in data.get("runs", []):
            if not r.get("models") or not is_scenario_run(r):
                continue
            key = (r["models"][0], tuple(r.get("defences") or ()))
            g = groups.setdefault(key, {"files": [], "runs": []})
            g["runs"].append(r)
            if os.path.basename(path) not in g["files"]:
                g["files"].append(os.path.basename(path))
    order = lambda k: (MODEL_ORDER.index(k[0]) if k[0] in MODEL_ORDER else 9,
                       DEFENCE_ORDER.index(k[1]) if k[1] in DEFENCE_ORDER else 9)
    return {"groups": [{"model": model, "defences": list(defences), "config": config_name(defences),
                        "files": groups[(model, defences)]["files"],
                        **summarise_group(groups[(model, defences)]["runs"])}
                       for model, defences in sorted(groups, key=order)],
            "objective_measures": list(OBJECTIVE), "labels": list(LABELS)}
