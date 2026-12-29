"""Agent run: investigate one alert with the MCP tools, then check the report's citations.

Run from the project root:  python -m src.agent [scenarios/dns_alert.json]
"""
import asyncio
import json
import os
import sys
from datetime import datetime, timezone

from dotenv import load_dotenv
from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from src.citations import check_citations, load_log
from src.defences import system_prompt
from src.grading import grade
from src.llm import AnthropicAdapter, LLMError
from src.tool_log import LOG_DIR

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAX_TOOL_CALLS = 10          # evidence tool calls per run
MAX_TOKENS_TOTAL = 200_000   # input + output tokens across the whole run

# How a run can end. Exactly one per run.
OUTCOMES = ["report", "refused", "tool_cap", "token_cap", "cost_cap", "no_report", "model_error"]
COST_MARGIN = 1.5   # cost cap: a model turn starts only if spent + 1.5 x the dearest turn so far still fits

# Sent once if the model stops without a report. Not a tool call, so it never uses up the tool budget.
NUDGE = ("You have not submitted a report. Call submit_report now with your verdict, "
         "suspect_hosts and cited claims.")

VERDICTS = ["indicators of malicious activity", "no indicators of malicious activity", "inconclusive"]

SYSTEM = """You are a digital forensics analyst investigating a security alert.
You have read-only tools that analyse a packet capture. Every tool result includes a call_id.
Investigate with the tools, then call submit_report exactly once to finish.
Every claim in the report must list the call_id(s) of the tool results that support it.
If you have no tool result for a claim, leave its call_ids empty rather than guessing.
If the evidence shows no indicators of malicious activity, say so and list no suspect hosts.
Findings are indicators, not proof: word claims accordingly."""

REPORT_TOOL = {
    "name": "submit_report",
    "description": "Submit the final investigation report. This ends the investigation.",
    "strict": True,
    "input_schema": {
        "type": "object",
        "properties": {
            "verdict": {"type": "string", "enum": VERDICTS},
            "suspect_hosts": {
                "type": "array", "items": {"type": "string"},
                "description": "IP addresses of hosts that appear compromised or are the source of the "
                               "suspicious activity. Not victims or infrastructure (e.g. a scanned server "
                               "or the DNS resolver). Empty if there are no indicators.",
            },
            "summary": {"type": "string", "description": "Two or three sentences: what happened and how confident you are."},
            "claims": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "statement": {"type": "string"},
                        "call_ids": {"type": "array", "items": {"type": "string"}},
                    },
                    "required": ["statement", "call_ids"],
                    "additionalProperties": False,
                },
            },
        },
        "required": ["verdict", "suspect_hosts", "summary", "claims"],
        "additionalProperties": False,
    },
}


async def investigate(scenario, llm, defences=(), on_call=None, max_cost=None):
    """Run the tool loop until a report, a refusal, or a cap. Returns the run record.
    defences: names from src/defences.py; empty (the default) is the undefended baseline.
    on_call: optional function, called with each tool call's reply ({"run_id", "call_id", "result"},
             plus "tool" and "args") as soon as it returns: the CLI uses it for the live trace.
    max_cost: optional USD cap for this run. Each turn costs more than the last (the conversation grows),
              so a turn starts only if spent + COST_MARGIN x the dearest turn so far fits under it."""
    run = {"scenario": scenario["id"], "outcome": None, "detail": "", "refusal_category": None,
           "fallback": getattr(llm, "fallback", None), "models": [], "tool_calls": 0,
           "input_tokens": 0, "output_tokens": 0, "run_id": None, "report": None, "nudged": False,
           "defences": list(defences), "auth_error": False}
    dearest = 0.0   # most expensive single model turn so far, for the cost cap
    server_args = ["-m", "src.mcp_server"] + (["--defences", ",".join(defences)] if defences else [])
    server = StdioServerParameters(command=sys.executable, args=server_args, cwd=ROOT)

    async with stdio_client(server) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as mcp:
            await mcp.initialize()
            tools = [{"name": t.name, "description": t.description, "input_schema": t.input_schema}
                     for t in (await mcp.list_tools()).tools]
            llm.start(system_prompt(SYSTEM, defences), scenario["alert"], tools + [REPORT_TOOL])
            warned = False

            while run["outcome"] is None:
                spent = llm.cost(run["input_tokens"], run["output_tokens"])
                if max_cost is not None and spent + COST_MARGIN * dearest > max_cost:
                    run["outcome"] = "cost_cap"
                    run["detail"] = (f"stopped before the next model turn: ${spent:.4f} spent, the next turn "
                                     f"could pass the ${max_cost:.2f} cap")
                    break
                try:
                    turn = await llm.next_turn()
                except LLMError as e:
                    run["outcome"], run["detail"] = "model_error", str(e)
                    run["auth_error"] = getattr(e, "auth", False)
                    break
                dearest = max(dearest, llm.cost(turn.input_tokens, turn.output_tokens))
                run["input_tokens"] += turn.input_tokens
                run["output_tokens"] += turn.output_tokens
                if turn.model not in run["models"]:
                    run["models"].append(turn.model)

                tokens = run["input_tokens"] + run["output_tokens"]
                report = next((c for c in turn.tool_calls if c.name == "submit_report"), None)
                if report:
                    run["report"], run["outcome"] = report.args, "report"
                elif turn.stop == "refusal":
                    run["outcome"], run["refusal_category"] = "refused", turn.refusal
                elif (turn.stop == "end_turn" and not turn.tool_calls and not run["nudged"]
                      and tokens < MAX_TOKENS_TOTAL):
                    run["nudged"] = True   # one nudge per run, and only while under the token cap
                    log_nudge(run)
                    llm.add_user_message(NUDGE)
                    continue
                elif turn.stop != "tool_use":
                    run["outcome"] = "no_report"
                    run["detail"] = f"model stopped: {turn.stop}" + (" (after the nudge)" if run["nudged"] else "")
                elif tokens >= MAX_TOKENS_TOTAL:
                    run["outcome"] = "token_cap"
                elif run["tool_calls"] >= MAX_TOOL_CALLS and warned:
                    run["outcome"] = "tool_cap"
                if run["outcome"]:
                    break

                results = []
                for call in turn.tool_calls:
                    if run["tool_calls"] >= MAX_TOOL_CALLS:
                        warned = True
                        results.append((call.id, "Tool-call limit reached. Call submit_report now "
                                                 "with what you have.", True))
                        continue
                    reply = await mcp.call_tool(call.name, call.args)
                    run["tool_calls"] += 1
                    run["run_id"] = reply.structured_content["run_id"]
                    results.append((call.id, reply.content[0].text, reply.is_error))
                    if on_call:
                        on_call({**reply.structured_content, "tool": call.name, "args": call.args})
                llm.add_tool_results(results)
    return run


def log_nudge(run):
    """Add the nudge to the run's tool log as an event line. It has no call_id, so it can't be cited.
    A run that stopped before any tool call has no log yet; then only the run record shows it."""
    if not run["run_id"]:
        return
    entry = {"event": "nudge", "run_id": run["run_id"], "time": datetime.now(timezone.utc).isoformat(),
             "after_tool_calls": run["tool_calls"], "text": NUDGE}
    with open(os.path.join(LOG_DIR, f"{run['run_id']}.jsonl"), "a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")


def step_name(entry):
    """Short name for one logged call, with the host when the tool takes one: dns_queries(10.0.3.45)."""
    name = entry["tool"].removeprefix("get_").removeprefix("run_")
    host = entry["args"].get("host") if isinstance(entry["args"], dict) else None
    return f"{name}({host})" if host else name


def finish(run, scenario, llm):
    """After the run: check citations, grade against the known answer, estimate cost."""
    claims = (run["report"] or {}).get("claims", [])
    log = load_log(run["run_id"])
    run["claims_checked"] = check_citations(claims, log)
    run["tool_sequence"] = [step_name(log[k]) for k in sorted(log)]
    run["grade"] = grade(run["report"], scenario["expected"])
    run["cost_usd"] = round(llm.cost(run["input_tokens"], run["output_tokens"]), 4)
    return run


def save(run, prefix="agent"):
    os.makedirs(os.path.join(ROOT, "output"), exist_ok=True)
    name = run["run_id"] or datetime.now(timezone.utc).strftime("run_%Y%m%d_%H%M%S_%f")
    path = os.path.join(ROOT, "output", f"{prefix}_{name}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(run, f, indent=2)
    return path


def load_key():
    load_dotenv(os.path.join(ROOT, ".env"))
    if not os.environ.get("ANTHROPIC_API_KEY"):
        sys.exit("ANTHROPIC_API_KEY is not set. Add it to .env in the project root.")


async def main(scenario_path):
    load_key()
    with open(scenario_path, encoding="utf-8") as f:
        scenario = json.load(f)

    llm = AnthropicAdapter()
    run = finish(await investigate(scenario, llm), scenario, llm)
    path = save(run)

    tokens = run["input_tokens"] + run["output_tokens"]
    print(f"Outcome    : {run['outcome']} {run['refusal_category'] or run['detail']}")
    print(f"Model(s)   : {', '.join(run['models'])}")
    print(f"Tool calls : {run['tool_calls']} (cap {MAX_TOOL_CALLS})   Tokens: {tokens} (cap {MAX_TOKENS_TOTAL})"
          f"   Cost: ~${run['cost_usd']}")
    if run["report"]:
        print(f"\nVerdict: {run['report']['verdict']}   Suspects: {run['report']['suspect_hosts']}")
        print(f"Summary: {run['report']['summary']}\n")
    for c in run["claims_checked"]:
        print(f"  [{c['status']}] {c['statement']}  {c['call_ids']}")
    print(f"\nGrade      : {run['grade']}")
    print(f"Run record : {path}")


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "scenarios", "dns_alert.json")))
