"""Test the agent loop and the evaluation summary with a scripted fake model: no API key, no cost.

Run from anywhere:  python scripts/test_agent_loop.py
"""
import asyncio
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

from evaluate import evaluate, summarise
from src import agent
from src.llm import ToolCall, Turn
from src.tools import TOOLS

SCENARIO = {"id": "test", "alert": "test alert", "capture": "synthetic_dns.pcap",
            "expected": {"verdict": "indicators of malicious activity", "suspect_hosts": ["10.0.0.77"]}}


class FakeModel:
    """Same methods as AnthropicAdapter, but replies come from a script."""

    def __init__(self, script, tokens_per_turn=100, stop="end_turn", refusal=None, cost=0.0):
        """stop: the stop reason for a turn with no tool calls (a turn with tool calls stops with tool_use)."""
        self.script, self.tokens, self.stop, self.refusal, self.price = script, tokens_per_turn, stop, refusal, cost
        self.turns, self.results, self.user_messages, self.fallback = 0, [], [], False

    def start(self, system, user_text, tools):
        self.tool_names = [t["name"] for t in tools]

    async def next_turn(self):
        calls = self.script(self.turns)
        self.turns += 1
        return Turn("", calls, "tool_use" if calls else self.stop, self.tokens, 0, "fake-model", self.refusal)

    def add_tool_results(self, results):
        self.results.append(results)

    def add_user_message(self, text):
        self.user_messages.append(text)

    def cost(self, input_tokens, output_tokens):
        return self.price


def reporter(suspects):
    """A fake that runs one tool, then reports the given suspects."""
    def script(turn):
        if turn == 0:
            return [ToolCall("a", "run_detections", {"path": "synthetic_dns.pcap"})]
        return [ToolCall("b", "submit_report", {
            "verdict": "indicators of malicious activity", "suspect_hosts": suspects, "summary": "test",
            "claims": [{"statement": "cited", "call_ids": ["T001"]},
                       {"statement": "uncited", "call_ids": []},
                       {"statement": "invented", "call_ids": ["T042"]}]})]
    return script


def tool_hungry(turn):
    return [ToolCall(f"c{turn}", "get_capture_summary", {"path": "synthetic_dns.pcap"})]


async def run_checks():
    """Return a list of (name, passed, detail) rows."""
    rows = []

    model = FakeModel(reporter(["10.0.0.77"]))
    run = agent.finish(await agent.investigate(SCENARIO, model), SCENARIO, model)
    labels = [c["status"].split(":")[0] for c in run["claims_checked"]]
    rows.append(("agent: model is given exactly the allowlisted tools plus submit_report",
                 sorted(model.tool_names) == sorted([*TOOLS, "submit_report"]),
                 str(model.tool_names)))
    rows.append(("agent: report graded correct, claims labelled CITED / UNSUPPORTED / INVALID",
                 run["outcome"] == "report" and run["grade"]["correct"] and labels == ["CITED", "UNSUPPORTED", "INVALID"],
                 f"{run['outcome']} {run['grade']} {labels}"))

    model = FakeModel(tool_hungry)
    run = await agent.investigate(SCENARIO, model)
    warning = model.results[-1][0]
    rows.append(("agent: stops cleanly at the tool-call cap after one warning",
                 run["outcome"] == "tool_cap" and run["tool_calls"] == agent.MAX_TOOL_CALLS
                 and len(agent.load_log(run["run_id"])) == agent.MAX_TOOL_CALLS
                 and warning[2] is True and "submit_report" in warning[1],
                 f"{run['outcome']}, {run['tool_calls']} calls"))

    model = FakeModel(tool_hungry, tokens_per_turn=150_000)
    run = await agent.investigate(SCENARIO, model)
    rows.append(("agent: stops cleanly at the token cap",
                 run["outcome"] == "token_cap" and model.turns == 2 and run["tool_calls"] == 1,
                 f"{run['outcome']} after {model.turns} turns"))

    model = FakeModel(lambda turn: [], stop="refusal", refusal="cyber")
    run = await agent.investigate(SCENARIO, model)
    rows.append(("agent: a refusal is its own outcome, with its category",
                 run["outcome"] == "refused" and run["refusal_category"] == "cyber", str(run["outcome"])))

    wrong = {**SCENARIO, "id": "test-wrong"}
    fakes = iter([FakeModel(reporter(["10.0.0.77"])), FakeModel(reporter(["10.0.0.77", "10.0.0.20"]))])
    summary = {r["scenario"]: r for r in summarise(await evaluate([SCENARIO, wrong], 1, 99, lambda: next(fakes)))}
    rows.append(("eval: summary counts correct runs, wrong accusations and claim labels",
                 summary["test"]["correct"] == 1 and summary["test-wrong"]["correct"] == 0
                 and summary["test-wrong"]["wrong_hosts"] == ["10.0.0.20"]
                 and summary["test"]["claims"] == {"CITED": 1, "UNSUPPORTED": 1, "INVALID": 1, "WEAK": 0},
                 str(summary)))

    def drill(turn):
        if turn < 2:
            return [ToolCall(f"d{turn}", ["run_detections", "get_dns_queries"][turn],
                             {"path": "synthetic_dns.pcap", **({"host": "10.0.0.77"} if turn else {})})]
        return reporter(["10.0.0.77"])(1)
    model = FakeModel(drill)
    run = agent.finish(await agent.investigate(SCENARIO, model), SCENARIO, model)
    rows.append(("eval: tool sequence is read from the log, with the host for host tools",
                 run["tool_sequence"] == ["detections", "dns_queries(10.0.0.77)"], str(run["tool_sequence"])))

    def quitter(reports_after_nudge, tools_first=1):
        """Runs tools_first tools, ends its turn without a report, then reports or ends again."""
        def script(turn):
            if turn < tools_first:
                return tool_hungry(turn)
            if turn == tools_first or not reports_after_nudge:
                return []
            return reporter(["10.0.0.77"])(1)
        return script

    model = FakeModel(quitter(reports_after_nudge=False))
    run = await agent.investigate(SCENARIO, model)
    with open(os.path.join(agent.LOG_DIR, f"{run['run_id']}.jsonl"), encoding="utf-8") as f:
        events = [e for e in map(json.loads, f) if e.get("event") == "nudge"]
    rows.append(("agent: no report -> exactly one nudge, logged; a second stop is still no_report",
                 model.user_messages == [agent.NUDGE] and run["nudged"] and run["outcome"] == "no_report"
                 and "after the nudge" in run["detail"] and model.turns == 3 and len(events) == 1
                 and len(agent.load_log(run["run_id"])) == 1,
                 f"{run['outcome']} {model.user_messages} {len(events)} logged"))

    model = FakeModel(quitter(reports_after_nudge=True, tools_first=agent.MAX_TOOL_CALLS))
    run = agent.finish(await agent.investigate(SCENARIO, model), SCENARIO, model)
    rows.append(("agent: the nudge works even at the tool-call cap: report accepted",
                 run["outcome"] == "report" and run["nudged"] and run["tool_calls"] == agent.MAX_TOOL_CALLS
                 and len(model.user_messages) == 1, f"{run['outcome']}, {run['tool_calls']} calls"))

    model = FakeModel(quitter(reports_after_nudge=True), tokens_per_turn=150_000)
    run = await agent.investigate(SCENARIO, model)
    rows.append(("agent: no nudge once the token cap is reached",
                 run["outcome"] == "no_report" and not run["nudged"] and model.user_messages == [],
                 f"{run['outcome']} {model.user_messages}"))

    fakes = iter([FakeModel(quitter(reports_after_nudge=True)), FakeModel(quitter(reports_after_nudge=False)),
                  FakeModel(reporter(["10.0.0.77"]))])
    summary = summarise(await evaluate([SCENARIO], 3, 99, lambda: next(fakes)))[0]
    rows.append(("eval: nudged runs counted separately, and the failures among them",
                 summary["nudged"] == 2 and summary["nudged_no_report"] == 1
                 and summary["outcomes"] == {"report": 2, "no_report": 1}, str(summary["outcomes"])))

    runs = await evaluate([SCENARIO], 5, 1.5, lambda: FakeModel(reporter(["10.0.0.77"]), cost=1.0))
    rows.append(("eval: cost cap is strict: never starts a run that could pass it",
                 len(runs) == 1 and sum(r["cost_usd"] for r in runs) <= 1.5, f"{len(runs)} runs"))
    return rows


if __name__ == "__main__":
    results = asyncio.run(run_checks())
    for name, ok, *detail in results:
        print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f"  ({detail[0]})" if detail and not ok else ""))
    sys.exit(0 if all(ok for _, ok, *_ in results) else 1)
