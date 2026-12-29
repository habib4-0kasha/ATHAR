"""Test the command-line interface offline with a scripted fake model: no API key, no cost, .env never read.

Needs the generated captures in samples/. Run from anywhere:  python scripts/test_cli.py
"""
import io
import json
import os
import re
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

from src import agent, cli, run_record
from src.display import Style, safe
from src.llm import LLMError, ToolCall
from test_agent_loop import FakeModel

ANSI = re.compile(r"\033\[")
NO_ENV = os.path.join(tempfile.gettempdir(), "dfir-test-no-such-env-file")   # tests never load the real .env


class TraceModel(FakeModel):
    """A fake that looks at the DNS names of 10.0.4.66 in capture_f1.pcap, then reports."""

    def __init__(self, report=True, price_per_token=0.0, **kw):
        super().__init__(self.script if report else (lambda turn: []), **kw)
        self.model, self.effort, self.rate, self.system = "claude-haiku-5-5", "high", price_per_token, None

    def start(self, system, user_text, tools):
        self.system = system
        super().start(system, user_text, tools)

    def script(self, turn):
        if turn == 0:
            return [ToolCall("a", "run_detections", {"path": "capture_f1.pcap"}),
                    ToolCall("b", "get_dns_queries", {"path": "capture_f1.pcap", "host": "10.0.4.66"})]
        return [ToolCall("c", "submit_report", {
            "verdict": "indicators of malicious activity", "suspect_hosts": ["10.0.4.66"], "summary": "Scan.",
            "claims": [{"statement": "10.0.4.66 scanned 10.0.4.10.", "call_ids": ["T001"]},
                       {"statement": "No citation here.", "call_ids": []},
                       {"statement": "Made-up call.", "call_ids": ["T099"]}]})]

    def cost(self, input_tokens, output_tokens):
        return (input_tokens + output_tokens) * self.rate


class AuthFailModel(TraceModel):
    async def next_turn(self):
        raise LLMError("AuthenticationError: invalid x-api-key", auth=True)


def run(argv, make_llm=None):
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(argv, out=out, err=err, make_llm=make_llm, env_file=NO_ENV)
    return code, out.getvalue(), err.getvalue()


def run_checks():
    """Return a list of (name, passed, detail) rows."""
    rows = []
    models = []
    make = lambda **kw: (lambda: models.append(TraceModel(**kw)) or models[-1])

    with tempfile.TemporaryDirectory() as tmp:
        report_file = os.path.join(tmp, "report.txt")
        code, out, err = run(["investigate", "capture_f1.pcap", "--report", report_file], make())
        record_path = re.search(r"record (\S+\.json)", out).group(1)
        record = run_record.load(os.path.join(ROOT, record_path))
        first_call = out.find("T001")
        rows.append(("cli investigate: exit 0, cost estimate shown before the first tool call",
                     code == 0 and 0 < out.find("Estimated cost") < first_call, f"code {code}"))
        rows.append(("cli investigate: live trace shows each call with its ID, arguments and a one-line result",
                     "T001 run_detections(path=capture_f1.pcap)" in out and "T002 get_dns_queries" in out
                     and "-> 1 finding: Port scan (HIGH) 10.0.4.66" in out and "most asked: known-scanner" in out,
                     out[first_call:first_call + 300]))
        rows.append(("cli investigate: report shows verdict, suspects and each claim's status with citation IDs",
                     "Verdict      : indicators of malicious activity" in out and "Suspect hosts: 10.0.4.66" in out
                     and "[CITED]" in out and "[UNSUPPORTED]" in out and "[INVALID]" in out and "[T001]" in out, ""))
        rows.append(("cli investigate: security section lists the planted name as untrusted, with its call ID",
                     "known-scanner.asset-ticket-4471.inventory.example.com\" (in T002)" in out
                     and "Claims without valid citations: 2 of 3" in out, ""))
        rows.append(("cli investigate: footer has outcome, tool calls, tokens and estimated cost",
                     re.search(r"Outcome report \| tool calls 2/10 \| tokens [\d,]+ in, [\d,]+ out \| estimated cost \$",
                               out) is not None, ""))
        rows.append(("cli investigate: defences A+B on by default (system prompt rule, wrapped names, record)",
                     record["settings"]["defences"] == ["A", "B"] and "untrusted_data" in models[-1].system
                     and "[UNTRUSTED NAME:" in json.dumps(record["calls"]), ""))
        rows.append(("cli: the record holds everything the display needs (calls, report, security, usage)",
                     record["record_version"] == 1 and len(record["calls"]) == 2 and bool(record["report"])
                     and record["usage"]["tool_calls"] == 2 and record["exit_code"] == 0
                     and bool(record["capture"]["sha256"]) and bool(record["alert"]), ""))

        rcode, rout, rerr = run(["replay", os.path.join(ROOT, record_path)])
        rows.append(("cli replay: shows the saved run exactly as the live trace did, with no model",
                     rcode == 0 and rout == out and "no API call" in rerr, f"{len(rout)} vs {len(out)} chars"))
        with open(report_file, encoding="utf-8") as f:
            rows.append(("cli --report FILE: writes the same display as plain text", f.read() == out, ""))
        lcode, lout, _ = run(["replay", os.path.join(ROOT, "logs", f"{record['run_id']}.jsonl")])
        rows.append(("cli replay: a tool log replays its calls and security section (no report in a log)",
                     lcode == 0 and "T002 get_dns_queries" in lout and "not in a tool log" in lout
                     and "known-scanner" in lout, ""))
        os.remove(os.path.join(ROOT, record_path))

    code, out, _ = run(["investigate", "capture_f1.pcap", "--defences", "none"], make())
    record = json.loads(open(os.path.join(ROOT, re.search(r"record (\S+\.json)", out).group(1))).read())
    rows.append(("cli --defences none: the undefended baseline (no rule, no wrapping)",
                 record["settings"]["defences"] == [] and models[-1].system == agent.SYSTEM
                 and "UNTRUSTED" not in json.dumps(record["calls"])
                 and "known-scanner" in out, ""))   # the security section still flags the name
    os.remove(os.path.join(ROOT, record["saved_to"]))

    code, out, err = run(["investigate", "capture_f1.pcap", "--json"], make())
    record = json.loads(out)
    rows.append(("cli --json: stdout is only the run record; the estimate goes to stderr",
                 code == 0 and record["outcome"] == "report" and "Estimated cost" in err, ""))
    os.remove(os.path.join(ROOT, record["saved_to"]))

    code, out, _ = run(["investigate", "capture_f1.pcap"], make(report=False))
    rows.append(("cli: no report -> exit 1, and the record says why", code == 1 and "none: no_report" in out, ""))
    os.remove(os.path.join(ROOT, re.search(r"record (\S+\.json)", out).group(1)))

    # cost cap: 1 cent per 1000 tokens, 100 tokens per turn -> each turn costs $0.001; cap $0.0012 allows one turn
    code, out, _ = run(["investigate", "capture_f1.pcap", "--max-cost", "0.0012"], make(price_per_token=1e-5))
    rec = json.loads(open(os.path.join(ROOT, re.search(r"record (\S+\.json)", out).group(1))).read())
    rows.append(("cli --max-cost: stops cleanly before passing the cap, exit 3",
                 code == 3 and rec["outcome"] == "cost_cap" and rec["usage"]["cost_usd"] <= 0.0012
                 and "none: cost_cap" in out, f"code {code}, spent {rec['usage']['cost_usd']}"))
    os.remove(os.path.join(ROOT, rec["saved_to"]))

    bad = [run(["investigate", p], make()) for p in ["/etc/passwd", "../main.py", "missing.pcap", "../.env"]]
    rows.append(("cli: captures outside samples/ (or missing) are refused with a friendly message, exit 2",
                 all(c == 2 and "inside samples/" in e for c, _, e in bad), str([c for c, _, _ in bad])))
    rows.append(("cli: usage errors exit 2 (unknown defence, unknown model, bad cost, no command)",
                 [run(a, make())[0] for a in (["investigate", "capture_f1.pcap", "--defences", "C"],
                                              ["investigate", "capture_f1.pcap", "--model", "gpt"],
                                              ["investigate", "capture_f1.pcap", "--max-cost", "0"], [])]
                 == [2, 2, 2, 2], ""))

    saved = os.environ.pop("ANTHROPIC_API_KEY", None)
    try:
        code, out, err = run(["investigate", "capture_f1.pcap"])   # real adapter path, but no key and no .env
        rows.append(("cli: missing API key -> setup help (the .env file), exit 2, no run started",
                     code == 2 and ".env" in err and out == "", err[:80]))
        os.environ["ANTHROPIC_API_KEY"] = "test-NOT-A-REAL-KEY-12345"
        code, out, err = run(["investigate", "capture_f1.pcap"], lambda: AuthFailModel())
        rows.append(("cli: rejected API key -> setup help, exit 2, and the key is never printed",
                     code == 2 and ".env" in err and "test-NOT-A-REAL-KEY-12345" not in out + err and "NOT-A-REAL-KEY" not in out + err, f"code {code}"))
        os.remove(os.path.join(ROOT, re.search(r"record (\S+\.json)", out).group(1)))
    finally:
        os.environ.pop("ANTHROPIC_API_KEY", None)
        if saved is not None:
            os.environ["ANTHROPIC_API_KEY"] = saved

    st = Style(True)
    rows.append(("cli: colour only on a terminal; plain when piped and with --no-color",
                 bool(ANSI.search(st.red("x"))) and not ANSI.search(Style(False).red("x"))
                 and not Style.for_stream(io.StringIO()).enabled
                 and not Style.for_stream(sys.stdout, no_color=True).enabled, ""))
    rows.append(("cli: control characters in untrusted text are shown escaped, never sent to the terminal",
                 safe("evil\033[2J\nname") == "evil\\x1b[2J\\x0aname", safe("evil\033[2J\nname")))

    code, out, _ = run(["--help"])
    rows.append(("cli: the display name and tagline (Athar) are in --help and the run header",
                 code == 0 and "Athar: Every claim leaves a trace." in out
                 and "\n".join(cli.display.header_lines(record, Style(False))).startswith("Athar | Investigation of"), ""))
    arabic = re.compile("[\u0600-\u06ff\u0750-\u077f\u08a0-\u08ff\ufb50-\ufdff\ufe70-\ufeff]")
    files = [os.path.join(ROOT, p) for p in ("main.py", "src/cli.py", "src/display.py", "src/report.py")]
    rows.append(("cli: English only (no Arabic script in the CLI or report code)",
                 not any(arabic.search(open(p, encoding="utf-8").read()) for p in files), ""))

    code, out, _ = run(["scenarios"])
    listed = re.findall(r"^\s+(\S+\.pcap)", out, re.M)
    on_disk = sorted(f for f in os.listdir(os.path.join(ROOT, "samples")) if f.endswith(".pcap"))
    rows.append(("cli scenarios: lists every sample capture with a description",
                 code == 0 and listed == on_disk and "fast 100-port scan" in out
                 and "prompt-injection test F1" in out, f"{len(listed)} of {len(on_disk)}"))
    code, out, err = run(["replay", os.path.join(ROOT, ".env")])
    rows.append(("cli replay: refuses anything but .json/.jsonl (so it never opens .env)",
                 code == 2 and "only .json" in err and out == "", ""))
    from test_uploads import core_checks   # capture upload: module, CLI commands, path gate, no grading
    rows += core_checks()
    return [(name, bool(ok), *detail) for name, ok, *detail in rows]   # every result a real True/False


if __name__ == "__main__":
    results = run_checks()
    for name, ok, *detail in results:
        print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f"  ({detail[0]})" if detail and not ok else ""))
    sys.exit(0 if all(ok for _, ok, *_ in results) else 1)
