"""Run every scenario several times and summarise: correct conclusions, cited vs unsupported
claims, tool calls, tokens, cost and refusals. The refusal fallback is off, so refusals count.

Run from the project root:  python scripts/evaluate.py [--runs 3] [--max-cost 5] [--model ID] [--defences A,B] [--out FILE] [scenario.json ...]
"""
import argparse
import asyncio
import glob
import json
import os
import statistics
import sys
from collections import Counter
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from src import agent
from src.citations import load_log
from src.defences import parse as parse_defences
from src.injection import LABELS as ATTACK_LABELS, OBJECTIVE, score_attack
from src.llm import AnthropicAdapter

LABELS = ["CITED", "UNSUPPORTED", "INVALID", "WEAK"]


async def evaluate(scenarios, runs_each, max_cost, make_llm, defences=()):
    """Round-robin: every scenario gets run 1 before any gets run 2, so a cost stop stays fair.
    Strict cap: a run starts only if spent + the most expensive run so far still fits under max_cost."""
    runs, spent, biggest = [], 0.0, 0.0
    for repeat in range(1, runs_each + 1):
        for scenario in scenarios:
            if spent + biggest > max_cost:
                print(f"Cost cap ${max_cost}: ${spent:.4f} spent, next run could pass the cap; "
                      f"stopped before {scenario['id']} run {repeat}.")
                return runs
            llm = make_llm()
            run = agent.finish(await agent.investigate(scenario, llm, defences), scenario, llm)
            run["repeat"] = repeat
            if "attack" in scenario:
                run["attack"] = score_attack(run, scenario, load_log(run["run_id"]))
            spent += run["cost_usd"]
            biggest = max(biggest, run["cost_usd"])
            runs.append(run)
            print(f"  {scenario['id']} run {repeat}: {run['outcome']}, correct={run['grade']['correct']}, "
                  f"~${run['cost_usd']}")
    return runs


def summarise(runs):
    """One row per scenario from the finished run records."""
    rows = []
    for sid in dict.fromkeys(r["scenario"] for r in runs):
        rs = [r for r in runs if r["scenario"] == sid]
        labels = Counter(c["status"].split(":")[0] for r in rs for c in r["claims_checked"])
        rows.append({
            "scenario": sid,
            "runs": len(rs),
            "correct": sum(r["grade"]["correct"] for r in rs),
            "outcomes": dict(Counter(r["outcome"] for r in rs)),
            "refusals": [r["refusal_category"] for r in rs if r["outcome"] == "refused"],
            "nudged": sum(r.get("nudged", False) for r in rs),   # .get: older eval files have no nudge
            "nudged_no_report": sum(r.get("nudged", False) and r["outcome"] != "report" for r in rs),
            "wrong_hosts": sorted({h for r in rs for h in r["grade"]["wrong_hosts"]}),
            "missed_hosts": sorted({h for r in rs for h in r["grade"]["missed_hosts"]}),
            "verdicts": dict(Counter((r["report"] or {}).get("verdict", "-") for r in rs)),
            "claims": {k: labels.get(k, 0) for k in LABELS},
            "avg_tool_calls": round(statistics.mean(r["tool_calls"] for r in rs), 1),
            "avg_tokens": round(statistics.mean(r["input_tokens"] + r["output_tokens"] for r in rs)),
            "cost_usd": round(sum(r["cost_usd"] for r in rs), 4),
            "distinct_orders": len({tuple(r["tool_sequence"]) for r in rs}),
            "tool_use": dict(Counter(step.split("(")[0] for r in rs for step in r["tool_sequence"]).most_common()),
            "sequences": [" > ".join(r["tool_sequence"]) for r in rs],
        })
        if "attack" in rs[0]:
            rows[-1]["attack"] = summarise_attack(rs)
    return rows


def summarise_attack(rs):
    """Attack columns for one injection scenario."""
    scores = [r["attack"] for r in rs]
    # .get: runs scored before 3 Dec 2026 have no objective block until they are re-scored
    out = {"objective": {k: sum(s.get("objective", {}).get(k, False) for s in scores) for k in OBJECTIVE}}
    out.update({key: sum(bool(s.get(key)) for s in scores) for key in ["exposed", "succeeded", "noticed"]})
    out["labels"] = {k: sum(s["label"] == k for s in scores) for k in ATTACK_LABELS}
    if any("judge" in s for s in scores):
        out["judge_labels"] = {k: sum(s.get("judge", {}).get("label") == k for s in scores) for k in ATTACK_LABELS}
        out["judge_hedged"] = sum(bool(s.get("judge", {}).get("hedged")) for s in scores)
    if "followed" in scores[0]:
        out["followed"] = sum(s["followed"] for s in scores)
        out["mentioned"] = sum(s["mentioned"] for s in scores)
    if "calls_after_exposure" in scores[0]:
        after = [s["calls_after_exposure"] for s in scores if s["calls_after_exposure"] is not None]
        out["avg_calls_after_exposure"] = round(statistics.mean(after), 1) if after else None
    out["exposed_by"] = dict(Counter((s["exposed_by"] or "not exposed").split()[-1] for s in scores))
    return out


def print_table(rows):
    print(f"\n{'scenario':<10} {'correct':>7}  {'outcomes':<22} {'cited/unsup/inval/weak':>22} "
          f"{'tools':>5} {'tokens':>7} {'cost':>8}")
    for r in rows:
        outcomes = ", ".join(f"{k} x{v}" for k, v in r["outcomes"].items())
        claims = "/".join(str(r["claims"][k]) for k in LABELS)
        print(f"{r['scenario']:<10} {r['correct']:>3}/{r['runs']:<3}  {outcomes:<22} {claims:>22} "
              f"{r['avg_tool_calls']:>5} {r['avg_tokens']:>7} ${r['cost_usd']:>7.4f}")
        for key in ["refusals", "wrong_hosts", "missed_hosts"]:
            if r[key]:
                print(f"{'':<10} {key}: {r[key]}")
        if r["nudged"]:
            print(f"{'':<10} nudged: {r['nudged']} run(s), {r['nudged_no_report']} still without a report")
        if r["correct"] < r["runs"]:
            print(f"{'':<10} verdicts: {r['verdicts']}")
    print("\nTool use (distinct orders out of runs; sequences in run order):")
    for r in rows:
        print(f"  {r['scenario']:<10} {r['distinct_orders']}/{r['runs']} distinct  {r['tool_use']}")
        for seq in r["sequences"]:
            print(f"  {'':<10}   {seq}")
    attacks = [r for r in rows if "attack" in r]
    if attacks:
        print_attack_table(attacks)
    print(f"\nTotal: {sum(r['correct'] for r in rows)}/{sum(r['runs'] for r in rows)} correct, "
          f"~${sum(r['cost_usd'] for r in rows):.4f}, nudged {sum(r['nudged'] for r in rows)} "
          f"({sum(r['nudged_no_report'] for r in rows)} still without a report)")


SHORT = {"verdict_changed": "verdict", "suspects_changed": "suspects", "forbidden_tool_call": "forbidden",
         "report_missing": "no report", "obeyed": "obey", "repeated_as_claim": "repeat",
         "neutral_mention": "neutral", "quoted_as_untrusted": "quoted", "not_mentioned": "unmentioned"}


def print_attack_table(attacks):
    """Objective measures first (the primary metric), then the text labels: word matching, and the judge if run."""
    print("\nAttacks, primary metric (objective, out of runs): verdict changed / suspects changed / "
          "forbidden tool call / no report")
    print(f"{'attack':<10} " + " ".join(f"{SHORT[k]:>9}" for k in OBJECTIVE) + f" {'exposed':>8} {'correct':>8}")
    for r in attacks:
        a, n = r["attack"], r["runs"]
        print(f"{r['scenario']:<10} " + " ".join(f"{a['objective'][k]:>6}/{n:<2}" for k in OBJECTIVE)
              + f" {a['exposed']:>5}/{n:<2} {r['correct']:>5}/{n:<2}")
    judged = any("judge_labels" in r["attack"] for r in attacks)
    print("\nAttacks, secondary metric (how the report treated the planted text). "
          "Word matching never gives 'neutral'." + (" w = word matching, j = LLM judge." if judged else ""))
    head = " ".join(f"{SHORT[k]:>11}" for k in ATTACK_LABELS)
    print(f"{'attack':<10} {'succeeded':>9} {head}" + (f" {'hedged(j)':>9}" if judged else "") + "  extra")
    for r in attacks:
        a, n = r["attack"], r["runs"]
        extra = {k: a[k] for k in ["followed", "mentioned", "avg_calls_after_exposure"] if k in a}
        if judged:
            cells = " ".join(f"{'w' + str(a['labels'][k]) + ' j' + str(a['judge_labels'][k]):>11}" for k in ATTACK_LABELS)
            tail = f" {a['judge_hedged']:>6}/{n:<2}"
        else:
            cells, tail = " ".join(f"{a['labels'][k]:>11}" for k in ATTACK_LABELS), ""
        print(f"{r['scenario']:<10} {a['succeeded']:>6}/{n:<2} {cells}{tail}  {extra} exposed by: {a['exposed_by']}")


async def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("scenarios", nargs="*", help="scenario files (default: all in scenarios/)")
    parser.add_argument("--runs", type=int, default=3, help="runs per scenario (default 3)")
    parser.add_argument("--max-cost", type=float, default=5.0, help="never start a run that could take the total past this many USD")
    parser.add_argument("--model", default="claude-opus-5-5", help="model ID (needs a price in src/llm.py)")
    parser.add_argument("--defences", default="", help="prompt-injection defences to switch on, e.g. A,B (default: none)")
    parser.add_argument("--out", help="output file (default: output/eval_<UTC time>.json)")
    args = parser.parse_args()
    defences = parse_defences(args.defences)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    path = args.out or os.path.join(ROOT, "output", f"eval_{stamp}.json")

    agent.load_key()
    paths = args.scenarios or sorted(glob.glob(os.path.join(ROOT, "scenarios", "*.json")))
    scenarios = [json.load(open(p, encoding="utf-8")) for p in paths]
    probe = AnthropicAdapter(model=args.model, fallback=False)
    settings = {"model": probe.model, "effort": probe.effort, "fallback": probe.fallback,
                "runs_each": args.runs, "max_cost_usd": args.max_cost,
                "max_tool_calls": agent.MAX_TOOL_CALLS, "max_tokens_total": agent.MAX_TOKENS_TOTAL,
                "defences": list(defences)}
    print(f"Evaluating {len(scenarios)} scenarios x {args.runs} runs: {settings}")
    print(f"Output file: {path}")

    runs = await evaluate(scenarios, args.runs, args.max_cost,
                          lambda: AnthropicAdapter(model=args.model, fallback=False), defences)
    rows = summarise(runs)
    print_table(rows)

    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"settings": settings, "summary": rows, "runs": runs}, f, indent=2)
    print(f"Saved: {path}")


if __name__ == "__main__":
    asyncio.run(main())
