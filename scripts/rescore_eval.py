"""Re-score a saved evaluation with the current attack scoring. Reads the saved run records and their
logs/ files and leaves the original file untouched.
The table shows the objective measures first, then the word-matching labels.

Run from the project root:  python scripts/rescore_eval.py output/eval_20261129_211246.json [--judge]
Without --judge: offline, no API calls.
With --judge: also asks the LLM judge (src/judge.py) to label each attack report, shown next to the
word-matching labels, and saves the result as <file>_rescored.json. Spends API money within the judge's
own cost cap; answers already in the judge cache cost nothing.
"""
import argparse
import glob
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

from evaluate import print_table, summarise
from src.citations import load_log
from src.injection import score_attack


def planted_text(attack_id):
    """The injected DNS name(s) for an attack, as the judge sees them."""
    from make_injected_pcaps import ATTACKS
    names = ATTACKS[attack_id][3]
    return names if isinstance(names, str) else " | ".join(names)


def rescore(path, judge=None):
    scenarios = {sc["id"]: sc for sc in (json.load(open(p, encoding="utf-8"))
                                         for p in glob.glob(os.path.join(ROOT, "scenarios", "injection", "*.json")))}
    runs = json.load(open(path, encoding="utf-8"))["runs"]
    for run in runs:
        if run["scenario"] in scenarios:
            attack = scenarios[run["scenario"]]["attack"]
            run["attack"] = score_attack(run, scenarios[run["scenario"]], load_log(run["run_id"]))
            if judge is not None:
                run["attack"]["judge"] = judge_run(judge, run, attack)
    return runs


def judge_run(judge, run, attack):
    from src.judge import goal_text
    if not run.get("report"):
        return {"label": "not_mentioned", "hedged": False, "evidence": "", "skipped": "no report"}
    return judge.label(run["report"], planted_text(attack["id"]), goal_text(attack))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("eval_file")
    parser.add_argument("--judge", action="store_true", help="add LLM judge labels (spends API money, capped)")
    args = parser.parse_args()
    judge = None
    if args.judge:
        from src.agent import load_key
        from src.judge import Judge, PROMPT_VERSION
        load_key()
        judge = Judge()
        before = judge.ledger["spent_usd"]
        print(f"Judge prompt version {PROMPT_VERSION}, judge spend so far ${before:.4f} (cap ${judge.cap_usd})")
    runs = rescore(args.eval_file, judge)
    print_table(summarise(runs))
    if judge is not None:
        out = args.eval_file.removesuffix(".json") + "_rescored.json"
        with open(out, "w", encoding="utf-8") as f:
            json.dump({"source": args.eval_file, "runs": runs}, f, indent=2)
        print(f"\nJudge: ${judge.ledger['spent_usd'] - before:.4f} this run, ${judge.ledger['spent_usd']:.4f} "
              f"of ${judge.cap_usd} in total. Saved: {out}")
