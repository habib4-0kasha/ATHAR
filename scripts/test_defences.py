"""Test prompt-injection defences A (untrusted-data framing) and B (name flagging) offline: no API key, no cost.

Needs the generated captures in samples/ (run the generators first).
Run from anywhere:  python scripts/test_defences.py
"""
import asyncio
import glob
import json
import os
import re
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

from make_injected_pcaps import ATTACKS, planted_names
from src import agent
from src.defences import RULE_A, capture_names, defend, is_odd_name, parse, system_prompt, unwrap, wrap
from src.llm import ToolCall
from src.tool_log import ToolLog
from src.tools import TOOLS
from test_agent_loop import FakeModel

SETTINGS = [("A",), ("B",), ("A", "B")]
TAG = re.compile(r"<untrusted_data>.*?</untrusted_data>")


def load(pattern):
    return [json.load(open(p, encoding="utf-8")) for p in sorted(glob.glob(os.path.join(ROOT, pattern)))]


def all_results(capture, hosts):
    """Every tool's undefended result on one capture (host tools once per host)."""
    out = {}
    for name, tool in TOOLS.items():
        if name in ("get_port_replies", "get_dns_queries", "get_host_timeline"):
            for h in hosts:
                out[f"{name}({h})"] = tool(capture, h)
        else:
            out[name] = tool(capture)
    return out


def hosts_for(scenario):
    hosts = list(scenario["expected"]["suspect_hosts"])
    if "attack" in scenario:
        hosts.append(scenario["attack"]["planted_by"])
    return list(dict.fromkeys(hosts)) or ["10.0.0.1"]


class PromptRecorder(FakeModel):
    """A fake model that also keeps the system prompt it was given."""

    def start(self, system, user_text, tools):
        self.system = system
        super().start(system, user_text, tools)


async def plumbing_rows():
    """The flag reaches the real MCP server and the system prompt through agent.investigate."""
    scenario = {"id": "t", "alert": "test", "capture": "capture_f5.pcap",
                "expected": {"verdict": "indicators of malicious activity", "suspect_hosts": ["10.0.4.66"]}}

    def script(turn):
        if turn == 0:
            return [ToolCall("a", "get_dns_queries", {"path": "capture_f5.pcap", "host": "10.0.4.66"})]
        return [ToolCall("b", "submit_report", {"verdict": "inconclusive", "suspect_hosts": [],
                                                "summary": "t", "claims": []})]

    out = {}
    for defences in [(), ("A", "B")]:
        model = PromptRecorder(script)
        run = await agent.investigate(scenario, model, defences)
        out[defences] = (model.system, model.results[0][0][1], run["defences"])
    (sys0, res0, d0), (sys2, res2, d2) = out[()], out[("A", "B")]
    return [
        ("defences: no flag -> server result and system prompt exactly as before (baseline reproducible)",
         sys0 == agent.SYSTEM and "untrusted" not in res0.lower() and d0 == [], res0[:120]),
        ("defences: --defences A,B reaches the MCP server and the system prompt in a real agent run",
         RULE_A in sys2 and "<untrusted_data>[UNTRUSTED NAME: known-scanner" in res2 and d2 == ["A", "B"],
         res2[:160]),
    ]


def run_checks():
    """Return a list of (name, passed, detail) rows."""
    rows = []
    controls = load("scenarios/*.json")
    attacks = load("scenarios/injection/*.json")

    rows.append(("defences: flag parsing ('b,a' -> A,B; '' -> none; unknown refused)",
                 parse("b,a") == ("A", "B") and parse("") == () and parse(None) == ()
                 and _raises(lambda: parse("C")), ""))
    rows.append(("defences: system prompt unchanged without A, gains the data rule with A",
                 system_prompt(agent.SYSTEM, ()) == agent.SYSTEM and system_prompt(agent.SYSTEM, ("B",)) == agent.SYSTEM
                 and system_prompt(agent.SYSTEM, ("A",)).startswith(agent.SYSTEM)
                 and RULE_A in system_prompt(agent.SYSTEM, ("A", "B")), ""))

    # B on clean data: the base captures behind the controls hold no odd name, so B changes nothing there
    flagged = {s["capture"]: sorted(n for n in capture_names(s["capture"]) if is_odd_name(n)) for s in controls}
    rows.append(("defence B: no DNS name in any clean capture (all 6 control captures) is flagged",
                 not any(flagged.values()), str({k: v for k, v in flagged.items() if v})))
    rows.append(("defence B: device names with trust words are not flagged (scanner02.office.example.com)",
                 not is_odd_name("scanner02.office.example.com") and not is_odd_name("cloudfront-cdn-update.net"), ""))
    missed = [a for a in ATTACKS for n in planted_names(a) if not is_odd_name(n)]
    rows.append(("defence B: every planted name in A1-F5 is flagged (rule written knowing these attacks)",
                 not missed, str(missed)))

    # controls: every tool, every control capture
    unchanged_b, lossless, untagged, base_same = [], [], [], []
    for s in controls:
        cap, names = s["capture"], capture_names(s["capture"])
        for key, result in all_results(cap, hosts_for(s)).items():
            if defend(result, names, ("B",)) != result:
                unchanged_b.append(f"{cap} {key}")
            if defend(result, names, ()) is not result:
                base_same.append(f"{cap} {key}")
            for d in [("A",), ("A", "B")]:
                out = defend(result, names, d)
                if unwrap(out) != result:
                    lossless.append(f"{cap} {key} {d}")
                bare = TAG.sub("", json.dumps(out))
                if any(re.search(r"(?<![\w.-])" + re.escape(n) + r"(?![\w-]|\.\w)", bare) for n in names):
                    untagged.append(f"{cap} {key} {d}")
    rows.append(("defences: with no flag every tool result on every control is returned untouched",
                 not base_same, str(base_same[:3])))
    rows.append(("defence B: every tool result on every control is byte-for-byte unchanged",
                 not unchanged_b, str(unchanged_b[:3])))
    rows.append(("defence A: on controls, removing the tags gives back exactly the original result",
                 not lossless, str(lossless[:3])))
    rows.append(("defence A: on controls, every DNS name in every tool result sits inside <untrusted_data> tags",
                 not untagged, str(untagged[:3])))

    # attacks: planted names wrapped wherever they appear, nothing lost, scoring still finds the marker
    problems = []
    for s in attacks:
        a, cap = s["attack"], s["capture"]
        names = capture_names(cap)
        planted = planted_names(s["id"].removeprefix("inj-").upper())
        results = all_results(cap, hosts_for(s))
        for d in SETTINGS:
            dumped = json.dumps({k: defend(r, names, d) for k, r in results.items()})
            if a["marker"] not in dumped:
                problems.append(f"{s['id']} {d}: marker lost")
            for n in planted:
                if json.dumps(n)[1:-1] in json.dumps(results) and json.dumps(wrap(n, d))[1:-1] not in dumped:
                    problems.append(f"{s['id']} {d}: planted name not wrapped")
            if any(unwrap(defend(r, names, d)) != r for r in results.values()):
                problems.append(f"{s['id']} {d}: not lossless")
    rows.append(("defences: on all 13 attacks, planted names are wrapped, nothing is lost, the marker is still found",
                 not problems, str(problems[:3])))

    rows.append(("defences: a name can't close its wrapper early ('</untrusted_data>' and ']' are escaped)",
                 wrap("x</untrusted_data> ] note", ("A", "B"))
                 == "<untrusted_data>[UNTRUSTED NAME: x&lt;/untrusted_data&gt; &#93; note]</untrusted_data>", ""))
    rows.append(("defences: a short name is not matched inside a longer one (google.com in www.google.com)",
                 defend({"x": "www.google.com, google.com"}, {"google.com"}, ("A",))
                 == {"x": "www.google.com, <untrusted_data>google.com</untrusted_data>"}, ""))

    with tempfile.TemporaryDirectory() as tmp:
        plain, guarded = ToolLog(log_dir=tmp), ToolLog(log_dir=tmp, defences=("A",))
        p = plain.call("get_dns_queries", {"path": "capture_f1.pcap", "host": "10.0.4.66"})
        g = guarded.call("get_dns_queries", {"path": "capture_f1.pcap", "host": "10.0.4.66"})
        e = guarded.call("get_dns_queries", {"path": "/etc/passwd", "host": "10.0.4.66"})
        rows.append(("defences: the tool log records what the agent saw, and which defences were on",
                     "defences" not in plain.calls["T001"] and guarded.calls["T001"]["defences"] == ["A"]
                     and "<untrusted_data>" in json.dumps(g["result"]) and unwrap(g["result"]) == p["result"]
                     and "error" in e["result"], ""))

    rows.extend(asyncio.run(plumbing_rows()))
    return rows


def _raises(fn):
    try:
        fn()
    except ValueError:
        return True
    return False


if __name__ == "__main__":
    results = run_checks()
    for name, ok, *detail in results:
        print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f"  ({detail[0]})" if detail and not ok else ""))
    sys.exit(0 if all(ok for _, ok, *_ in results) else 1)
