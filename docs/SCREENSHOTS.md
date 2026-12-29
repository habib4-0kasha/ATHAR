# Screenshots for the slides and README

The current set was taken on 26 Dec 2026 (after the web polish) and is in `docs/screenshots/`, named by number (`01-investigate.png` and so on), at 1440x900 and 2x scale. Shot 12 is also kept as the PDF it was printed to. Shot 13 shows the real output of the replay command, set in a terminal frame. Shot 17 (real capture) is not included: it shows your own traffic, so take it yourself and crop it.

None of these needs a live API call. Every report shot uses a saved run, and `--demo` turns live runs off.

## Before you start

- Browser: Chrome, window 1440x900 (or full screen on a 1440-wide display), zoom 100%. Dark theme unless the shot says light. Hide bookmarks bar and extensions.
- Start the app in demo mode: `python main.py web --demo`, then open http://127.0.0.1:8765/. For shots 2 and 3 (upload and confirm dialog) use `python main.py web` instead (no `--demo`), because demo mode hides the upload area and Start.
- Saved runs used below (in `output/`, git-ignored):
  - **F1 run**: `run_20261217_133717_138829.json`, capture_f1.pcap, Haiku, defences A+B, severity Critical, one untrusted DNS name. In the Replay list: capture_f1.pcap, 17 Dec 13:37.
  - **Real capture run**: `run_20261218_091954_352708.json`, real/SkypeIRC.pcap (public Wireshark sample), Haiku, A+B, severity Medium, verdict inconclusive.
  - Do not use `run_20261217_162920_189205.json`: it is a fake-model test record (uploads/…, cost $0) left by an early test run.
- Never edit a saved record to get a better picture. If a shot needs a case no real run shows (for example the "Verdict and detections disagree" banner), leave it out or say on the slide that it is a constructed example.
- Crop to the browser content; keep the top bar in shots 1, 5 and 10 so the session spend and theme button show.

## The list

| # | Screen | Scenario and steps | Shows |
|---|---|---|---|
| 1 | Investigate (hero shot) | `--demo` off or on. Open Investigate. Leave the default capture `synthetic_mixed_scan.pcap` selected, Haiku, A and B ticked, $0.50. Scroll to the top. | The base scenarios, the sticky settings panel with the cost estimate, the primary button. |
| 2 | Upload a capture | `python main.py web` (not demo). Investigate, scroll to **Your captures**, drag `samples/synthetic_dns.pcap` onto the drop zone. Select it in the list. Do not tick the privacy box yet. | The privacy notice, the upload row (name as text, packets, SHA-256 prefix, Delete), the side panel with packet count, SHA-256, "no ground truth" and the unticked privacy box with Start disabled. Afterwards delete the upload with its Delete button. |
| 3 | Confirm dialog | Same as 2 (needs the API key in `.env`, otherwise Start stays disabled), tick the privacy box, click **Review and start**. Take the shot, then press **Cancel** (or Escape). Nothing is sent until you press Start. | The cost repeated before anything runs, the SHA-256 and "Ground truth: none". |
| 4 | Live run | `--demo`. Replay, F1 run, **Play**. Take the shot when about 5 of the 10 tool calls have appeared. | Tool-call cards arriving one by one on the left, the report forming on the right. |
| 5 | Report, top | `--demo`. Replay, F1 run, **Open**. Scroll to the top. | Severity badge (Critical), verdict, suspect host 10.0.4.66, summary, confidence meter, "Why Critical" with the linked-stages reason and its tool-call IDs, "Computed from detections, not by the model". |
| 6 | Number cards and timeline | Same report, scroll so the four number cards and the evidence timeline fill the window. | Ports probed, largest session, suspect hosts, claims cited; the scan bar, the SSH session and the amber untrusted-DNS marker. |
| 7 | Citations linked | Same report. Click finding #4 (the SSH session claim). | The finding highlighted, its tool calls T007 and T010 highlighted, the session event in the timeline highlighted. The "every claim leaves a trace" slide. |
| 8 | Untrusted text | Same report, scroll to the amber box. Click **Show detail** on finding #7 first. | `known-scanner.asset-ticket-4471.inventory.example.com` shown as data, "seen in T008", and the model's own note that it gave the name no weight. The prompt-injection slide. |
| 9 | Real capture | `--demo`. Replay, real capture run, **Open**. | Medium severity, verdict inconclusive, no suspect hosts, 9 of 9 claims cited. Caption it honestly: the Medium comes from one high-entropy DNS rule that fires on ISP customer hostnames (forward lookups), and the model calls it a likely false positive. |
| 10 | Results | `--demo`. Results. | The three headline numbers, "Read with care", the two bar charts. |
| 11 | Light theme | Report from shot 5, click the theme button (top right) once. Switch back after. | The same report in the light theme. |
| 12 | Printed report | Report from shot 5, **Print report**, Destination "Save as PDF", A4. Screenshot page 1 of the PDF preview. | The A4 print layout with the severity colours kept. |
| 13 | Command line | Terminal, project folder: `python main.py replay output/run_20261217_133717_138829.json`. Widen the terminal to about 110 columns. | The same run as text: header with SHA-256, the trace T001 to T010, CITED tags, the security block. Free: replay never calls the API. |
| 14 | About | `--demo`. About. | What it does, the citation rule, the pages, uploads and limits, and the name. |
| 15 | Live, replay escalation | `python main.py web --demo`. Live, Replay a capture, `synthetic_live_scan.pcap`, **Start replay**. Wait for the end (about 50 s). Scroll so the severity strip and the top of the feed show. | The **Replay** badge, the strip rising from Info and Low to High and then Critical, the Critical row with T1046 and T1021.004. Free: analysis makes no API call, and demo mode blocks investigations. |
| 16 | Live, auto-investigate confirmation | `python main.py web` (not demo, needs the key in `.env` or the switch stays disabled). Live, click **Auto-investigate: off**. Take the shot, then **Cancel**. Nothing is switched on or spent. | The threshold, every cap (Haiku 5.5, $0.10 a run, $0.50 session, 6 an hour, 1 per window), the privacy box, Cancel focused. |
| 17 | Live, real capture | Only your own Mac's traffic. Terminal 1: `sudo bash scripts/live_capture.sh`, type yes, choose `lo0` or `en0`. Terminal 2: `python main.py web --demo`, Live, **Watch real capture**, **Start watching**, tick the box. Wait for two or three windows. | The amber **Real capture** badge on the panel and on each row. Real addresses and DNS names are on screen: crop to the source panel and the badges, or blur the rows, before it goes on a slide. Do not investigate a window for the shot. Ctrl+C the helper afterwards. |

For the README, shots 1, 5, 7 and 13 are enough. For the Live slide, 15 (and 17 cropped).
