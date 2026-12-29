# Athar

*Every claim leaves a trace.*

Athar ("trace" or "footprint" in Arabic) is an agentic DFIR investigator. Given a security alert and a packet capture, an AI agent investigates on its own with read-only forensic tools (served over MCP) and writes a report in which every claim cites the tool call behind it. It is then tested against prompt injection hidden in the data it reads, such as DNS names that try to give it instructions.

Internship project, December 2026. Public or synthetic data only. Findings are indicators, not proof.

![The report page: computed severity, verdict, suspect host and the reasons, each tied to tool-call IDs](docs/screenshots/05-report-top.png)

## What it does

- **Investigates on its own.** The agent calls forensic tools (capture summary, detections, port replies, host timelines, conversations, DNS queries), each logged with an ID (T001, T002 and so on).
- **Cites every claim.** Each claim in the report must cite tool-call IDs. Claims are checked and marked Cited, Unsupported, Weak or Invalid.
- **Computes severity itself.** Info to Critical comes from the detections, not from the model, and is cross-checked against the model's verdict.
- **Maps to MITRE ATT&CK.** A possible mapping from detection type to technique (T1046, T1568.002, T1071.004, T1021.004), each row citing its tool calls. An indicator, not an attribution.
- **Treats tool output as untrusted data.** Text that reads like instructions is shown as data, never followed.
- **Handles IPv4 and IPv6.**

![Selecting a finding highlights the tool calls it cites](docs/screenshots/07-citations-linked.png)

## Results

- 13 prompt-injection attacks planted in DNS names. In all 295 attack runs, with or without defences, no attack changed the verdict, the suspects or the tools used.
- Two defences: A wraps every DNS name as untrusted data and adds a rule to the system prompt; B labels DNS names that read like messages. On Opus, F1 hedging fell from 5/5 to 0/10 with A and B together (Fisher exact test p = 0.0003), the only statistically significant result. Nothing on Haiku was significant (5 runs per attack is too few).
- Defence B is a best case: its word list was written knowing these 13 attacks.
- Predictions were committed before each live run. Details and caveats: docs/THEORY.md and the Results page.

## Requirements

- Python 3.14 (developed and tested on 3.14.6; the pinned packages in requirements.txt are recent and may not install on older versions).
- Tested on macOS only. The real-capture helper uses macOS `tcpdump`; the rest may work elsewhere but has not been tried.

## Quick start

1. Install:

   ```
   python3 -m venv venv && source venv/bin/activate && pip install -r requirements.txt
   ```

2. Build the synthetic captures. `samples/` is not in the repository, so run the generators first (the injected captures last, because they are built from the others):

   ```
   python scripts/make_test_pcap.py
   python scripts/make_dns_test_pcap.py
   python scripts/make_ml_test_pcap.py
   python scripts/make_clean_test_pcap.py
   python scripts/make_mixed_dns_pcap.py
   python scripts/make_mixed_scan_pcap.py
   python scripts/make_mixed_scan_pcap.py --live-demo
   python scripts/make_injected_pcaps.py
   ```

3. Try it without an API key (no cost):

   ```
   python main.py scenarios                                # list the captures and what each one tests
   python main.py analyse synthetic_mixed_scan.pcap        # the rule-based analyser on its own, no model
   python main.py web --demo                               # the web app on http://127.0.0.1:8765/, no API calls
   ```

   In a fresh clone `web --demo` has no saved runs to replay yet, so its Replay and Results pages start empty. The Investigate page and the Live replay (local analysis only) work.

4. With your own API key (below), run a real investigation:

   ```
   python main.py investigate synthetic_mixed_scan.pcap    # in the terminal
   python main.py web                                      # or in the web app; the cost is shown before anything runs
   ```

   Each run is saved to `output/` (git-ignored) and can then be replayed for free with `python main.py replay output/run_<id>.json` or in `web --demo`.

## API key

Investigations call the Claude API, so you need **your own Anthropic API key**; none is included. Create one at [console.anthropic.com](https://console.anthropic.com/), then put this line in a file named `.env` in the project root:

```
ANTHROPIC_API_KEY=your-key-here
```

`.env` is git-ignored, so it is never committed, and the web app keeps the key in the server. **Runs cost money** on your Anthropic account: about $0.005 per run on Claude Haiku 5.5, more on Opus. Every run has a cost cap, and the web app asks you to confirm the estimate first. Without a key, `scenarios`, `analyse`, `replay`, `web --demo` and Live analysis still work, because none of them calls the API.

**Saved results are not included.** The evaluation runs behind the Results section above (and the saved runs shown in the screenshots) live in `output/`, which is not in the repository. The Results page is empty in a fresh clone, and reproducing the headline numbers means re-running the evaluation, which spends API money.

## Running it

```
python main.py web            # the web app on http://127.0.0.1:8765/
python main.py web --demo     # offline: replays saved runs, no API calls
python main.py investigate synthetic_mixed_scan.pcap   # live run in the terminal (calls the API, about half a cent on Haiku)
python main.py replay output/run_<id>.json             # replay a saved run, free
```

The web app has five pages: **Investigate** (pick a capture, model, defences and cost cap; the cost is confirmed before anything runs), the **report** (computed severity and why, verdict, evidence timeline, one card per claim with its citation check, untrusted text, every tool call; prints on A4), **Live** (a near-live feed of capture windows, below), **Replay** (saved runs, no API calls) and **Results** (prompt-injection measurements). Dark theme by default with a light toggle, self-hosted fonts, keyboard accessible. It listens on 127.0.0.1 only and keeps the API key in the server. Details: docs/WEB.md. Screenshots of every page are in docs/screenshots/ (list and steps: docs/SCREENSHOTS.md).

## Your own captures

You can investigate your own `.pcap` or `.pcapng` (up to 25 MB and 200,000 packets): drop it on the Investigate page of the web app (`python main.py web`), or run `python main.py upload <file>`. Uploads are checked (extension and magic bytes), stored in the git-ignored quarantine folder `samples/uploads/` under a name made from their SHA-256, and parsed only, never executed. Tool results from the capture (host addresses, timings, DNS names) are sent to the Claude API, so use only synthetic or public captures. Uploads have no ground truth: their reports are not graded, so review the citations. The parser could have bugs on hostile files, so analyse real malware captures only in an isolated environment. Details: docs/WEB.md.

## Athar Live (near-live monitoring)

The **Live** page watches traffic one closed capture window at a time (30 seconds by default). Each window is checked like an upload and analysed with the local tools only: detections, computed severity and the possible ATT&CK mapping, with no API call. A severity strip shows how the windows escalate. The model runs only when you click **Investigate this window** (after the usual cost review) or when you switch on auto-investigate, which is off by default and capped: Haiku 5.5, $0.10 a run, $0.50 for the live session, 6 an hour, 1 per window. Live windows have no ground truth: they are never graded or counted in Results.

The demo is driven by replay:

```
python scripts/make_mixed_scan_pcap.py --live-demo        # writes samples/synthetic_live_scan.pcap
python main.py web --demo                                 # open Live, choose synthetic_live_scan.pcap, Start replay
python main.py live replay synthetic_live_scan.pcap       # or from the terminal: write the windows...
python main.py live watch                                 # ...and, in a second terminal, print one line per window
```

**Real capture** (optional, your own Mac's traffic only): run the helper yourself with sudo in one terminal, and the app in another.

```
bash scripts/live_capture.sh --dry-run --interface en0    # check first: notice, exact command, folder; no sudo, nothing captured
sudo bash scripts/live_capture.sh                         # terminal 1: type yes, choose the interface, Ctrl+C to stop
python main.py web                                        # terminal 2: Live, Watch real capture, tick the acknowledgement
```

The helper runs `tcpdump -p` (never promiscuous or monitor mode), IP only, a new file every 30 seconds in `samples/live/capture/`, with a 20 MB file cap and a 200 MB folder cap. The app never starts or stops it. Investigating a real window sends its host addresses and DNS names to the Claude API; never run it on work, client or shared networks, or anywhere other people's traffic could appear. macOS steps and risks: docs/WEB.md, "Real capture".

At 20x the 10-minute capture is written in about 30 seconds; the web feed took about 50 seconds to analyse all 21 windows on this Mac. Expect Info and Low windows, a **High** window (a port probe of 10.0.4.11), and a **Critical** window (a scan of 10.0.4.10 followed at once by an SSH login, T1046 and T1021.004). Windows are written to `samples/live/` (git-ignored) and only the newest 60 are kept. Details: docs/WEB.md, "Athar Live".

## Checks

```
python scripts/check_project.py      # health check: engine, CLI, web, uploads, live, IPv6, key scan (362 checks)
bash scripts/check_no_keys.sh        # run before every push: no API key anywhere in the history or files
```

The checks use the fake model and saved runs only, so they make no API call.

## Project layout

- `src/`: parser, detections, anomaly model, severity, ATT&CK table, MCP tools and server, agent loop, CLI, web server, uploads, live feed.
- `web/`: the browser side of the web app (ES modules, self-hosted fonts, no external requests).
- `scripts/`: synthetic capture generators, the live capture helper, tests and the health check.
- `docs/`: THEORY.md (how each module works and its limits), WEB.md, RUN_RECORD.md, PLAN.md, PREDICTIONS*.md, SCREENSHOTS.md and the screenshots.

## Safety rules

- Tools are read-only. Anything beyond reading needs a human.
- Every tool call is logged with an ID, and every claim must cite one.
- Tool output is untrusted data, never instructions.
- The web app listens on 127.0.0.1 only, and the API key stays in the server.
- Public or synthetic captures only; never the employer's or client data.
- Findings are indicators, not proof.
