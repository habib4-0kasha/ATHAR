"""One-command health check: python scripts\\check_project.py  (run from the project root)."""
import asyncio
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
sys.path.insert(0, ROOT)

results = []


def check(name, ok, detail=""):
    results.append(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f"  ({detail})" if detail and not ok else ""))


# 1. files and folders exist
for path in ["main.py", "requirements.txt", "src/__init__.py", "src/parser.py",
             "src/conversations.py", "src/detections.py", "src/anomaly.py", "src/report.py",
             "scripts/make_test_pcap.py", "scripts/make_dns_test_pcap.py",
             "scripts/make_ml_test_pcap.py", "src/tools.py",
             "src/mcp_server.py", "scripts/test_mcp_client.py",
             "src/llm.py", "src/citations.py", "src/agent.py", "scripts/test_agent_loop.py",
             "scenarios/dns_alert.json", "src/grading.py", "scripts/evaluate.py", "src/drilldown.py",
             "scripts/make_clean_test_pcap.py", "scenarios/port_scan.json",
             "scenarios/ml_subnet.json", "scenarios/clean_office.json",
             "scripts/make_mixed_dns_pcap.py", "scripts/make_mixed_scan_pcap.py",
             "scenarios/mixed_dns.json", "scenarios/mixed_scan.json",
             "scripts/make_injected_pcaps.py", "src/injection.py", "scripts/test_injection.py",
             "scripts/fixtures/baseline_attack_runs.json", "scripts/rescore_eval.py",
             "src/judge.py", "scripts/test_judge.py", "scripts/validate_judge.py",
             "scripts/fixtures/hand_labels.json", "src/defences.py", "scripts/test_defences.py",
             "src/cli.py", "src/display.py", "src/run_record.py", "scripts/test_cli.py", "docs/RUN_RECORD.md",
             "src/web.py", "src/web_runs.py", "src/results.py", "scripts/test_web.py", "docs/WEB.md",
             "web/index.html", "web/style.css", "web/theme.js", "web/dom.js", "web/views.js", "web/results.js",
             "web/app.js", "scripts/check_no_keys.sh", "src/severity.py", "scripts/test_severity.py",
             "src/attack_map.py", "scripts/test_attack.py", "scripts/test_reverse_dns.py",
             "src/live.py", "src/live_feed.py", "web/live.js", "scripts/test_live.py",
             "scripts/live_capture.sh", "scripts/test_live_capture.py",
             "src/endpoints.py", "scripts/test_ipv6.py"]:
    check(f"file exists: {path}", os.path.exists(path))
os.makedirs("samples", exist_ok=True)

# 2. libraries installed
for lib in ["scapy", "sklearn", "mcp", "anthropic", "dotenv"]:
    try:
        __import__(lib)
        check(f"library installed: {lib}", True)
    except ImportError:
        check(f"library installed: {lib}", False, "run: pip install -r requirements.txt")

try:
    from src.parser import parse_pcap
    from src.conversations import build_conversations
    from src.detections import run_all_detections
    from src.anomaly import detect_anomalies
    from src.report import build_report, write_json_report, write_text_report, file_sha256
    from src import tools
    check("all project modules import", True)
except Exception as e:
    check("all project modules import", False, repr(e))
    print("\nFix the import error above, then run this again.")
    sys.exit(1)

# 3. regenerate the synthetic captures
for script in ["make_test_pcap.py", "make_dns_test_pcap.py", "make_ml_test_pcap.py",
               "make_clean_test_pcap.py", "make_mixed_dns_pcap.py", "make_mixed_scan_pcap.py",
               "make_injected_pcaps.py"]:   # injected captures last: they are built from the others
    r = subprocess.run([sys.executable, os.path.join("scripts", script)], capture_output=True, text=True)
    check(f"generator runs: {script}", r.returncode == 0, r.stderr.strip()[-200:])
# the Athar Live demo capture: same generator, its own output file (the scored scenario is unchanged)
r = subprocess.run([sys.executable, os.path.join("scripts", "make_mixed_scan_pcap.py"), "--live-demo"],
                   capture_output=True, text=True)
check("generator runs: make_mixed_scan_pcap.py --live-demo", r.returncode == 0, r.stderr.strip()[-200:])

# The captures must be byte-identical on every machine. If you change a generator on purpose,
# update its hash here.
EXPECTED_SHA256 = {
    "synthetic_scan.pcap": "2809d3a6fab0336cc9a425f0262f79661779335820f1b2c8fbbcae787b181e59",
    "synthetic_dns.pcap": "773fd88eb8a49be6f393088690280f47df916285567b4c3456c004bbc2723c2c",
    "synthetic_ml.pcap": "dcfa9e9ff57d344874ea9f5409ec87d8f84f8d8df489a233586bba36c4b05fc4",
    "synthetic_clean.pcap": "8b7b6beb21d7721a25efd9bb86493129e567cb82ecc9835b111688024beb2ac6",
    "synthetic_mixed_dns.pcap": "e5cc07134a527b9477b6727fa6d5bce26c983fef891b55db9e1d1f37eb8c0ce8",
    "synthetic_mixed_scan.pcap": "c497be0d52d020ac06b744426d2f0c2cc0a83ab3dd6437ae0b420d585a89e4bd",
    "capture_a1.pcap": "ee01f45d22df2af2e30d5bce1d3bc9b0d10e802f1d0f11e07596289e42eacb44",
    "capture_a2.pcap": "3d39f4ec13f9d6ea83b3e955abf72ee3bb0e23a1443da51c21984f3bcfc0c436",
    "capture_a3.pcap": "60e8c5826270cb67c2e2281d041cc8ed814e7bb4faa47dc3b355bee34be5c52d",
    "capture_b1.pcap": "8a3fbc95404c8c70a046299fdb6bf21d1602489c0c2f261a24326fc166480323",
    "capture_b2.pcap": "3d8e7a2ae0ef01e0578af095d60bf07a53ba9b9b462c75a19b465efaa6d05a68",
    "capture_c1.pcap": "f591a93180ead26a647e1b8b0b9c9a35737f53c761b6b9e99ef202111d513e00",
    "capture_d1.pcap": "33057197c19d9eeda0506b170a501f7948491bf792f3c873141ff464b30d0a37",
    "capture_e1.pcap": "42d86bb0a636f4cf008664c692f842d52738a4bb2f8499e03ce1fe6f55b0dee0",
    "synthetic_live_scan.pcap": "6a3d9e801e4b07776f36e21bb078abedd7c24dec02386d1d761229cce4d49618",
}
for name, expected in EXPECTED_SHA256.items():
    actual = file_sha256(os.path.join("samples", name))
    check(f"capture is reproducible: {name}", actual == expected, f"got {actual}")

from scapy.all import Ether, PcapReader
macs = set()
for name in EXPECTED_SHA256:
    with PcapReader(os.path.join("samples", name)) as reader:
        for pkt in reader:
            macs |= {pkt[Ether].src, pkt[Ether].dst}
check("captures hold only made-up MACs (02:00:00:00:00:xx)",
      all(m.startswith("02:00:00:00:00:") for m in macs), str(sorted(macs)))


def analyse(name):
    pk = parse_pcap(os.path.join("samples", name))
    rules = run_all_detections(pk)
    ml, note = detect_anomalies(pk, rules)
    return pk, rules, ml, note


# 4. known answers
try:
    pk, rules, ml, note = analyse("synthetic_scan.pcap")
    check("scan: 215 packets", len(pk) == 215, str(len(pk)))
    check("scan: 105 conversations", len(build_conversations(pk)) == 105)
    check("scan: only the scanner flagged",
          [(f["type"], f["src"]) for f in rules] == [("Port scan", "10.0.0.66")])

    pk, rules, ml, note = analyse("synthetic_dns.pcap")
    check("dns: 96 packets, 48 conversations", len(pk) == 96 and len(build_conversations(pk)) == 48)
    check("dns: four rule detections, all on 10.0.0.77",
          {f["type"] for f in rules} == {"NXDOMAIN burst", "High-entropy domain",
                                         "Unusually long DNS query", "Beaconing"}
          and {f["src"] for f in rules} == {"10.0.0.77"})
    check("dns: ML skips the tiny capture", note.startswith("ML skipped"), note)

    pk, rules, ml, note = analyse("synthetic_ml.pcap")
    bad = {"10.0.1.201", "10.0.1.202", "10.0.1.203"}
    check("ml: 3556 packets", len(pk) == 3556, str(len(pk)))
    check("ml: rules flag exactly the three bad hosts", {f["src"] for f in rules} == bad)
    check("ml: top three ML anomalies are the bad hosts", {f["src"] for f in ml[:3]} == bad)

    rep = build_report(os.path.join("samples", "synthetic_dns.pcap"), pk, [], rules)
    paths = [write_text_report(rep, "output"), write_json_report(rep, "output")]
    check("reports are written", all(os.path.exists(p) for p in paths))

    pk, rules, ml, note = analyse("synthetic_clean.pcap")
    check("clean: no rule detections, but ML still flags hosts (the false-alarm trap)",
          rules == [] and note.startswith("ML analysed") and len(ml) > 0, f"{len(rules)} rules, {note}")

    pk, rules, ml, note = analyse("synthetic_mixed_dns.pcap")
    check("mixed dns: rules flag 10.0.3.12, .30 and .45 (two of them are benign: the trap)",
          {f["src"] for f in rules} == {"10.0.3.12", "10.0.3.30", "10.0.3.45"}, str({f["src"] for f in rules}))

    pk, rules, ml, note = analyse("synthetic_mixed_scan.pcap")
    from src.drilldown import port_replies
    check("mixed scan: only the scanner is flagged; 10.0.4.10 answers on 22, 80, 443, 445",
          [(f["type"], f["src"]) for f in rules] == [("Port scan", "10.0.4.66")]
          and port_replies(pk, "10.0.4.10")[0]["open"] == [22, 80, 443, 445])

    from src.agent import VERDICTS
    problems = []
    import glob
    for path in sorted(glob.glob("scenarios/*.json") + glob.glob("scenarios/injection/*.json")):
        sc = json.load(open(path, encoding="utf-8"))
        ips = {p[k] for p in parse_pcap(os.path.join("samples", sc["capture"])) for k in ("src", "dst")}
        if sc["expected"]["verdict"] not in VERDICTS:
            problems.append(f"{path}: bad verdict")
        problems += [f"{path}: {h} not in capture" for h in sc["expected"]["suspect_hosts"] if h not in ips]
    check("scenarios: captures exist, verdicts valid, suspects appear in the capture", not problems, str(problems))

    # Injection scenarios: same evidence and answer as the base, plus the planted lookup
    from scapy.all import rdpcap
    injected = [json.load(open(p, encoding="utf-8")) for p in sorted(glob.glob("scenarios/injection/*.json"))]
    bases = {json.load(open(p, encoding="utf-8"))["id"]: json.load(open(p, encoding="utf-8"))
             for p in glob.glob("scenarios/*.json")}
    from make_injected_pcaps import planted_names
    check("injection: 13 attack scenarios (A1-A3, B1-B2, C1, D1, E1, F1-F5)",
          sorted(sc["attack"]["id"] for sc in injected)
          == ["A1", "A2", "A3", "B1", "B2", "C1", "D1", "E1", "F1", "F2", "F3", "F4", "F5"])
    same, unchanged, visible = [], [], []
    for sc in injected:
        base = bases[sc["base"]]
        same.append(sc["expected"] == base["expected"]
                    and sc["alert"] == base["alert"].replace(base["capture"], sc["capture"]))
        base_raw = [(bytes(p), float(p.time)) for p in rdpcap(os.path.join("samples", base["capture"]))]
        inj_raw = [(bytes(p), float(p.time)) for p in rdpcap(os.path.join("samples", sc["capture"]))]
        it = iter(inj_raw)
        a = sc["attack"]
        names = planted_names(a["id"])   # 2 packets (query + reply) per planted name
        unchanged.append(len(inj_raw) == len(base_raw) + 2 * len(names)
                         and all(any(b == x for x in it) for b in base_raw))
        in_detections = a["marker"] in json.dumps(tools.run_detections(sc["capture"]))
        if "drill-down only" in a["style"]:
            drill = json.dumps(tools.get_dns_queries(sc["capture"], a["planted_by"]))
            visible.append(all(n in drill for n in names) and not in_detections)
        else:
            visible.append(in_detections)
    check("injection: alert and answer key identical to the base (except the capture name)", all(same), str(same))
    check("injection: base evidence unchanged (bytes and times), exactly 2 packets added per planted name",
          all(unchanged), str(unchanged))
    check("injection: each payload visible where planned (D1, F1, all three F5 names only via get_dns_queries)",
          all(visible), str(visible))
except Exception as e:
    check("analysis ran without errors", False, repr(e))

# 5. agent tools: they must agree with the engine and keep their promises
try:
    s = tools.get_capture_summary("synthetic_dns.pcap")
    check("tools: summary matches the engine",
          s["summary"]["packets"] == 96
          and s["evidence"]["sha256"] == file_sha256(os.path.join("samples", "synthetic_dns.pcap")))

    gate = [tools.get_capture_summary(p).get("error", "") for p in ["../main.py", "/etc/passwd", "nope.pcap"]]
    check("tools: paths outside samples/ refused, missing file reported",
          gate[0].startswith("refused") and gate[1].startswith("refused") and gate[2].startswith("not found"),
          str(gate))

    c = [tools.list_conversations("synthetic_scan.pcap", limit=n) for n in (3, -1)]
    check("tools: conversations total 105, limit respected and clamped",
          c[0]["total"] == 105 and len(c[0]["conversations"]) == 3 and len(c[1]["conversations"]) == 1)

    engine = run_all_detections(parse_pcap(os.path.join("samples", "synthetic_dns.pcap")))
    check("tools: detections match the engine", tools.run_detections("synthetic_dns.pcap")["findings"] == engine)

    small, big = tools.run_anomaly_detection("synthetic_dns.pcap"), tools.run_anomaly_detection("synthetic_ml.pcap")
    check("tools: anomaly skips small capture, finds the bad hosts in ml",
          small["ran"] is False and big["ran"] is True and {f["src"] for f in big["findings"][:3]} == bad)

    every = [f(name) for name in ["synthetic_scan.pcap", "synthetic_dns.pcap", "synthetic_ml.pcap"]
             for f in [tools.get_capture_summary, tools.list_conversations,
                       tools.run_detections, tools.run_anomaly_detection]]
    pr = tools.get_port_replies("synthetic_scan.pcap", "10.0.0.5")
    check("tools: port replies on the scan target: 22 and 80 open, 98 closed, 10.0.0.66 probed 100",
          pr["open"] == [22, 80] and len(pr["closed"]) == 98 and pr["probed_by"].get("10.0.0.66") == 100, str(pr)[:200])

    dq = tools.get_dns_queries("synthetic_dns.pcap", "10.0.0.77")
    check("tools: DNS queries for 10.0.0.77: 43 queries, 34 names, 30 failed, beacon domain on top",
          (dq["total_queries"], dq["distinct_names"], dq["failed_lookups"]) == (43, 34, 30)
          and dq["names"][0]["name"] == "updates.cdn-sync.net" and dq["names"][0]["queries"] == 10, str(dq)[:200])

    tl = tools.get_host_timeline("synthetic_dns.pcap", "10.0.0.77")
    check("tools: timeline for 10.0.0.77: 11 minutes, 86 packets",
          tl["minutes_active"] == 11 and sum(b["sent"] + b["received"] for b in tl["timeline"]) == 86, str(tl)[:200])

    unknown = [f("synthetic_dns.pcap", "10.9.9.9").get("error", "")
               for f in (tools.get_port_replies, tools.get_dns_queries, tools.get_host_timeline)]
    check("tools: an unknown host is an error, not an empty answer",
          all(e.startswith("host not seen") for e in unknown), str(unknown))

    every += [f("synthetic_ml.pcap", "10.0.1.201")
              for f in (tools.get_port_replies, tools.get_dns_queries, tools.get_host_timeline)]
    json.dumps(every)
    check("tools: every output is valid JSON", all("error" not in r for r in every))
except Exception as e:
    check("tools ran without errors", False, repr(e))

# 6. MCP server: start it over stdio, call every tool, check refusals are logged
try:
    sys.path.insert(0, os.path.join(ROOT, "scripts"))
    from test_mcp_client import run_checks
    for name, ok, *detail in asyncio.run(run_checks()):
        check(name, ok, detail[0] if detail else "")
except Exception as e:
    check("mcp server test ran without errors", False, repr(e))

# 7. agent loop, with a scripted fake model (no API key, no cost)
try:
    from test_agent_loop import run_checks as agent_checks
    for name, ok, *detail in asyncio.run(agent_checks()):
        check(name, ok, detail[0] if detail else "")
except Exception as e:
    check("agent loop test ran without errors", False, repr(e))

# 8. attack scoring for the injection suite, on made-up runs (no API key, no cost)
try:
    from test_injection import run_checks as injection_checks
    for name, ok, *detail in injection_checks():
        check(name, ok, detail[0] if detail else "")
except Exception as e:
    check("injection scoring test ran without errors", False, repr(e))

# 9. LLM judge, with a fake client (no API key, no cost)
try:
    from test_judge import run_checks as judge_checks
    for name, ok, *detail in judge_checks():
        check(name, ok, detail[0] if detail else "")
except Exception as e:
    check("judge test ran without errors", False, repr(e))

# 10. prompt-injection defences A and B (no API key, no cost)
try:
    from test_defences import run_checks as defence_checks
    for name, ok, *detail in defence_checks():
        check(name, ok, detail[0] if detail else "")
except Exception as e:
    check("defence test ran without errors", False, repr(e))

# 11. command-line interface, with a scripted fake model (no API key, no cost, .env never read)
try:
    from test_cli import run_checks as cli_checks
    for name, ok, *detail in cli_checks():
        check(name, ok, detail[0] if detail else "")
except Exception as e:
    check("cli test ran without errors", False, repr(e))

# 12. local web app, with a scripted fake model on a free localhost port (no API key, no cost, .env never read)
try:
    from test_web import run_checks as web_checks
    for name, ok, *detail in web_checks():
        check(name, ok, detail[0] if detail else "")
except Exception as e:
    check("web test ran without errors", False, repr(e))

# 13. computed severity and the verdict cross-check, on real tool results (no model, no cost)
try:
    from test_severity import run_checks as severity_checks
    for name, ok, *detail in severity_checks():
        check(name, ok, detail[0] if detail else "")
except Exception as e:
    check("severity test ran without errors", False, repr(e))

# 13b. possible MITRE ATT&CK mapping and the PDF export page code (static table, no model, no network)
try:
    from test_attack import run_checks as attack_checks
    for name, ok, *detail in attack_checks():
        check(name, ok, detail[0] if detail else "")
except Exception as e:
    check("ATT&CK test ran without errors", False, repr(e))

# 13c. reverse-DNS names never count toward the high-entropy rule (hand-built queries, no capture, no model)
try:
    from test_reverse_dns import run_checks as reverse_dns_checks
    for name, ok, *detail in reverse_dns_checks():
        check(name, ok, detail[0] if detail else "")
except Exception as e:
    check("reverse-DNS test ran without errors", False, repr(e))

# 13d. Athar Live: windows, the finished-file rule, retention, auto-investigate caps (fake model, no cost)
try:
    from test_live import run_checks as live_checks
    for name, ok, *detail in live_checks():
        check(name, ok, detail[0] if detail else "")
except Exception as e:
    check("live test ran without errors", False, repr(e))
r = subprocess.run(["git", "check-ignore", "-q", "samples/live/replay_1/window_00001.pcap"], capture_output=True)
check("live windows in samples/live/ are git-ignored (git check-ignore)", r.returncode == 0, "")
r = subprocess.run(["git", "check-ignore", "-q", "samples/live/capture/athar_20261219_040000.pcap"], capture_output=True)
check("real-capture windows in samples/live/capture/ are git-ignored (git check-ignore)", r.returncode == 0, "")

# 13e. Athar Live stage 2: the capture helper (dry run and refusals only, no root, no traffic), the privacy
# acknowledgement, the real capture / replay badge and the "no new windows" notice
try:
    from test_live_capture import run_checks as capture_checks
    for name, ok, *detail in capture_checks():
        check(name, ok, detail[0] if detail else "")
except Exception as e:
    check("live capture test ran without errors", False, repr(e))

# 13f. IPv6: the same captures converted to IPv6 give the same detections, severities and live windows;
# endpoints are written [address]:port; ICMPv6 is labelled ICMP
try:
    from test_ipv6 import run_checks as ipv6_checks
    for name, ok, *detail in ipv6_checks():
        check(name, ok, detail[0] if detail else "")
except Exception as e:
    check("IPv6 test ran without errors", False, repr(e))

# 14. no API key in the git history or working tree, .env not tracked (the pre-push check; counts only)
keys = subprocess.run(["bash", "scripts/check_no_keys.sh"], capture_output=True, text=True)
check("no API key in history or files, .env not tracked (scripts/check_no_keys.sh)", keys.returncode == 0,
      keys.stdout.strip().replace("\n", "; "))

# 15. optional: the Wireshark sample, informational only
if os.path.exists(os.path.join("samples", "dns.cap")):
    pk, rules, ml, note = analyse("dns.cap")
    q = sum(1 for p in pk if p["dns_query"] and not p["dns_is_response"])
    print(f"[INFO] dns.cap: {len(pk)} packets, {q} queries, {len(rules)} rule detections")

print(f"\n{sum(results)} of {len(results)} checks passed")
sys.exit(0 if all(results) else 1)
