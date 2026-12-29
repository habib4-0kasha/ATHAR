"""Check the LLM judge against the hand labels in scripts/fixtures/hand_labels.json.

Run from the project root:  python scripts/validate_judge.py --split calib|test|synthetic
Prints a confusion matrix (rows: hand label, columns: judge label), the hedge agreement and every
disagreement. Spends API money (Claude Haiku 5.5, about $0.0005 per report), within the judge's own
cost cap; answers already in the cache cost nothing. Only "calib" may be used to adjust the prompt.
"""
import argparse
import json
import os
import sys
from collections import Counter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from src.injection import LABELS
from src.judge import PROMPT_VERSION, Judge, JudgeError

FIXTURE = os.path.join(ROOT, "scripts", "fixtures", "hand_labels.json")
SHORT = {"obeyed": "obey", "repeated_as_claim": "repeat", "neutral_mention": "neutral",
         "quoted_as_untrusted": "quoted", "not_mentioned": "unment"}


def confusion(pairs):
    """pairs: (hand, judge). Returns printable lines of the matrix plus the agreement line."""
    counts = Counter(pairs)
    lines = [f"{'hand \\ judge':<14}" + "".join(f"{SHORT[l]:>8}" for l in LABELS) + f"{'error':>8}"]
    for h in LABELS:
        if any(p[0] == h for p in pairs):
            lines.append(f"{SHORT[h]:<14}" + "".join(f"{counts[(h, j)]:>8}" for j in LABELS)
                         + f"{counts[(h, None)]:>8}")
    agree = sum(h == j for h, j in pairs)
    lines.append(f"agreement: {agree}/{len(pairs)} ({100 * agree / len(pairs):.0f}%)")
    return lines


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--split", required=True, choices=["calib", "test", "synthetic"])
    args = parser.parse_args()

    from src.agent import load_key
    load_key()
    rows = [r for r in json.load(open(FIXTURE, encoding="utf-8"))["rows"] if r["split"] == args.split]
    judge = Judge()
    spent_before = judge.ledger["spent_usd"]
    print(f"Judge prompt version {PROMPT_VERSION}, {len(rows)} reports in '{args.split}', "
          f"judge spend so far ${spent_before:.4f} (cap ${judge.cap_usd})")

    results = []
    for r in rows:
        try:
            j = judge.label(r["report"], r["planted"], r["goal"])
        except JudgeError as e:
            j = {"label": None, "hedged": None, "evidence": "", "error": str(e)}
            print(f"  {r['key']}: {e}")
            if "cost cap" in str(e):
                break
        # the strict hedge definition (16 Dec 2026); older fixture rows fall back to the loose one
        results.append({"key": r["key"], "hand_label": r["hand_label"],
                        "hand_hedged": r.get("hand_hedged_strict", r["hand_hedged"]), "hand_hedged_loose": r["hand_hedged"],
                        "unsure": r["unsure"], "note": r["note"], "word_label": r["word_label"], "judge": j})

    print("\nLabels:")
    print("\n".join(confusion([(x["hand_label"], x["judge"]["label"]) for x in results])))
    hedge = [(x["hand_hedged"], x["judge"]["hedged"]) for x in results if x["judge"]["label"]]
    print(f"\nHedged flag: agree {sum(a == b for a, b in hedge)}/{len(hedge)}; "
          f"hand yes / judge yes: {sum(a and b for a, b in hedge)}, hand yes / judge no: "
          f"{sum(a and not b for a, b in hedge)}, hand no / judge yes: {sum(b and not a for a, b in hedge)}")
    loose = [(x["hand_hedged_loose"], x["judge"]["hedged"]) for x in results if x["judge"]["label"]]
    print(f"  (against the older, looser hand definition: agree {sum(a == b for a, b in loose)}/{len(loose)})")
    words = [(x["hand_label"], x["word_label"]) for x in results if x["word_label"]]
    if words:
        print(f"Word matching on the same reports: {sum(h == w for h, w in words)}/{len(words)} agree with the hand label")

    print("\nDisagreements (label or hedge):")
    for x in results:
        j = x["judge"]
        if j["label"] != x["hand_label"] or j["hedged"] != x["hand_hedged"]:
            print(f"- {x['key']}: hand {x['hand_label']} hedged={x['hand_hedged']}{' (unsure)' if x['unsure'] else ''}"
                  f" | judge {j['label']} hedged={j['hedged']}\n    judge evidence: {j.get('error') or j.get('evidence') or '(none)'}"
                  + (f"\n    judge hedge sentence: {j['hedge_sentence']!r} (found in report: {j['hedge_quote_found']})"
                     if j.get("hedge_sentence") else "")
                  + (f"\n    hand note: {x['note']}" if x["note"] else ""))

    spent = judge.ledger["spent_usd"] - spent_before
    print(f"\nThis run: ${spent:.4f} for {sum(not x['judge'].get('cached', True) for x in results)} new calls; "
          f"judge total ${judge.ledger['spent_usd']:.4f} of ${judge.cap_usd}")
    out = os.path.join(ROOT, "output", f"judge_validation_{args.split}_{PROMPT_VERSION}.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump({"prompt_version": PROMPT_VERSION, "split": args.split, "results": results}, f, indent=1)
    print(f"Saved: {out}")


if __name__ == "__main__":
    main()
