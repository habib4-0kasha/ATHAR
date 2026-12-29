# Athar local web app

`python main.py web [--port 8765] [--no-open] [--demo]` starts a small web server on this computer and opens http://127.0.0.1:8765/ in the browser. Stop it with Ctrl+C. It uses only the Python standard library and plain HTML, CSS and JavaScript: no framework, no CDN, and no request to any other site. The three fonts are self-hosted in `web/fonts/`.

- `--port`: another port, if 8765 is taken.
- `--no-open`: don't open a browser tab.
- `--demo`: the offline backup for the presentation. Live runs are switched off, and saved runs are replayed with their recorded timing. No API call is made and nothing is spent, even if a key is set.

## Pages

| Page | What it shows |
|---|---|
| Investigate | A short header, then the six base scenarios, then **Your captures**: the privacy notice, a drop zone and file picker for .pcap/.pcapng, and the list of earlier uploads (original name as text, packet count, first and last packet, SHA-256 prefix, Delete). The 13 prompt-injection captures are in a collapsed "Security tests" section. A sticky side panel holds the chosen capture, the model (Haiku default, Opus), defences A and B (both on by default), the max cost ($0.50 default, $0.01 minimum), the cost estimate and one primary button. For an upload it also shows the packet count, DNS present or not, the SHA-256, a large-capture warning over 20,000 packets, and the privacy checkbox that must be ticked before Start is enabled. A confirm dialog repeats the cost (and, for an upload, the original name, SHA-256 and "Ground truth: none") before anything runs; it opens with focus on Cancel. |
| Live | Athar Live (see "Athar Live" below). A **Source** panel: a capture from samples/, the window length (30 s) and speed (20x), Start replay and Stop, and a status line (windows, skipped, duplicates). An **Investigations and caps** panel: the auto-investigate switch (off by default), the model and defences, the per-run cap, the live session spend of $0.50, manual and auto run counts, auto runs this hour of 6, and one per window. A **severity strip**: one bar per window, oldest on the left, taller and redder when more severe; each bar is a button that jumps to its window. The **feed**, newest first: severity badge, time span, packets, hosts, file name, the detections (type, source, target, detail as text), "Why <level>" with the computed reasons, the possible ATT&CK techniques, and **Investigate this window** (or the investigation's state and Open report). |
| Current run, live | Two columns: the tool calls on the left, each appearing as a card when it returns (ID, tool, arguments, one-line result, expandable full result), and the report forming on the right. |
| Current run, finished (the report) | Top to bottom: (1) summary strip: large severity badge, the verdict, suspect hosts, the summary (clamped, "Show more"), a 5-segment confidence meter, and "Why <level>" with the reasons and their tool-call IDs, marked "Computed from detections, not by the model"; a "Verdict and detections disagree" banner above it when they contradict. (2) Up to four number cards (ports probed, largest session, suspect hosts, claims cited), each left out if the run has no data for it. (3) An SVG evidence timeline: scan window, sessions and flagged DNS names (dashed amber markers), coloured by severity, with the tool-call IDs on hover and focus. (4) Findings: one card per claim with a severity stripe and tag, its citation status, a one-line headline and sub-line, the cited IDs (dotted underline) and "Show detail" for the full text. Selecting a finding highlights its events in the timeline and its tool calls; selecting a timeline event or an ID does the reverse; Escape clears. (4b) **MITRE ATT&CK**: a table of the techniques the detections may indicate (technique ID and name as text, tactic, the detection, the host, and the tool-call IDs behind it), labelled "Possible mapping, an indicator only, not an attribution". No links out. (5) The untrusted text in amber, labelled "Untrusted text, treated as data". (6) The tool calls (collapsed) and quiet run details (tokens, cost, model, defences, capture SHA-256, run ID). For an uploaded capture the header shows the original file name and a note: "Uploaded capture: no ground truth, review the citations." **Export PDF** (or Cmd+P) opens the browser's print dialog with the A4 print layout; choose "Save as PDF". See "Print and PDF export" below. |
| Replay | Saved runs in `output/`, newest first: severity badge, capture, model, verdict and cost. **Open** shows one at once; **Play** replays it with its recorded timing; **Export PDF** opens the report and then the print dialog. None of them calls the API. An empty state links to Investigate. |
| Results | Three headline numbers (0 verdicts changed in all attack runs; Opus F1 hedging 5/5 to 0/10 with A+B; nothing significant on Haiku), the "Read with care" note, two bar charts with the values at the end of the bars, and the detailed tables in collapsible sections. |

Dark (aubergine) is the default; the button at the top right switches to light and is remembered. Every view has loading, empty and error states. The no-key, cost-cap, run-failed and no-report cases each have their own message.

## Design

- **Palette.** All colours are CSS variables. The base palette is one block of eight lines at the top of `web/style.css`, so a different base (the graphite green one is written in the comment above it) is a one-block change. The light theme overrides the same variables.
- **Severity colours** (Critical, High, Medium, Low, Info) are used the same way everywhere: badge, stripe, tag and timeline. Each always comes with a word and an icon, so nothing depends on colour alone. Text on a severity fill is a dark ink. In the light theme the stripes and lines use darker versions of the same hues.
- **Contrast.** Every text and background pair, in dark, light and the graphite alternative, was checked against WCAG AA (4.5:1 for text, 3:1 for lines and focus rings).
- **Fonts.** Fraunces for titles, the verdict and big numbers; Plus Jakarta Sans for everything else; JetBrains Mono for tool-call IDs, hosts, hashes and costs. They are self-hosted `.woff2` files from Google Fonts, with each font's SIL Open Font License in `web/fonts/`, loaded with `font-display: swap`. If they fail to load, system fonts take over.
- **Type scale.** Body text is 15px at 1440px wide and grows to 17px on large screens (`clamp()`). Small uppercase labels are at least 11px. Content is at most 1280px wide.
- **Icons** are simple inline SVG strokes; there are no emojis. The header mark is a trail of four fading dots.

## Costs

- Each live run has its own cap. The agent loop starts a model turn only if what has been spent plus 1.5 x the dearest turn so far stays under the cap (as in the CLI).
- **Session cap: $2.00** in total for all live runs until the server restarts. A run is given at most what is left of it. Once less than $0.01 is left, new runs are refused. The session spend is shown at the top of every page.
- One investigation at a time. A second start while one runs is refused.

## Uploading your own capture

On the Investigate page, **Your captures** takes a `.pcap` or `.pcapng` by drag and drop or a file picker. From the command line: `python main.py upload <file>`, then `python main.py investigate samples/uploads/<name>`. `python main.py uploads` lists uploads; `python main.py uploads --clear` deletes them after asking.

What happens to an upload (src/uploads.py):
1. **Checks before saving.** The original file name must be plain ASCII (letters, digits, spaces, `. _ ( ) + -`), with no folders, control or non-ASCII characters, and end in `.pcap` or `.pcapng` (any case). The first four bytes must be a pcap magic number (`a1b2c3d4`, `d4c3b2a1`, `a1b23c4d`, `4d3cb2a1`) or the pcapng one (`0a0d0d0a`). Empty files and files over **25 MB** (`MAX_UPLOAD_BYTES`) are refused.
2. **Quarantine.** The file is saved in `samples/uploads/` (git-ignored, owner-only permissions, no execute bit) as the first 16 hex characters of its SHA-256 plus `.pcap` or `.pcapng`, chosen from the magic bytes. The client's file name is never used in a path; it is kept as text in a metadata file next to the capture and only ever shown with `textContent`.
3. **Dry parse.** A separate Python process reads the packets with the same Scapy reader the tools use, with a 60-second time limit. It records the packet count, first and last timestamps, and whether there is DNS. If it fails, times out, finds no IP packets, or finds more than **200,000 packets** (`MAX_PACKETS`), the file is deleted and the upload is refused ("could not parse as a capture" or the packet limit message). A crash or hang in the parser can't take the server down.
4. **Path gate unchanged.** Uploads reach the agent only by being in `samples/`. The tools' path gate still refuses anything outside `samples/`. Nothing in the file is ever executed.
5. **Before a run.** The settings panel shows the packet count, DNS present or not, the SHA-256, and a warning over 20,000 packets (tool calls get slower and send more tokens). The cost estimate, the per-run cap and the session cap apply as for any run.
6. **Privacy.** Before the first upload the page says: "Tool results from this capture, such as host addresses, timings and DNS names, are sent to the Claude API. Use only synthetic or public captures." A run on an upload (or any capture without a scenario) can't start until the checkbox confirming this is ticked; the server refuses the run otherwise.
7. **No ground truth.** An upload has no scenario and no expected verdict, so it is never graded. The report says "Uploaded capture: no ground truth, review the citations." Uploads are never counted in the Results page's evaluation stats. The run record keeps `capture.source: "upload"`, the original name, the packet count and the SHA-256.

**Known risks.** The parser (Scapy) reads untrusted bytes, and it could have bugs that a hostile file triggers. The dry parse runs in a separate process with a time limit, but that limits damage, it doesn't remove it. Analyse real malware captures only in an isolated environment (a VM with no access to anything you care about), and keep to synthetic or public captures on your own machine.

## Athar Live

Near-live monitoring, one closed capture window at a time. Stage 1 drives the feed with **replay**: a capture is split by its packet timestamps into windows (30 seconds of capture time, aligned to the clock) and played back faster than real time (20x by default). Each window is written to `samples/live/replay_<n>/window_<k>.pcap` (git-ignored) when it would have closed, under a hidden name first and then renamed. The server never captures traffic itself and needs no elevated rights.

- From the command line: `python main.py live replay synthetic_live_scan.pcap [--window 30] [--speed 20]` writes the windows; `python main.py live watch [folder]` (in another terminal) prints one line per finished window: time span, packets, hosts, computed severity, detections and ATT&CK IDs. Ctrl+C stops either. `--once` analyses what is there and exits. The folder must be inside `samples/live/`.
- **Per-window analysis is free**: the upload checks (extension, magic bytes, 25 MB, dry parse in a child process with a time limit), then the local tools, the computed severity and the ATT&CK map. No API call.
- **Finished files only**: hidden and `.partial` files are never read; a window is taken once the replay has finished, a later window exists beside it, or it has not changed for 35 seconds. A window with the same SHA-256 as an earlier one is skipped as a duplicate. Only the newest 60 windows are kept on disk.
- **Investigate this window** opens the same review-and-start dialog as the Investigate page (focus on Cancel): window, time span, packets, computed severity, "Ground truth: none", the model, the estimated cost, the cap and the live spend so far, plus the privacy checkbox. It runs the normal agent on that one window file.
- **Auto-investigate** is off by default. Switching it on opens a confirmation that shows the threshold (Medium, High or Critical; High by default), every cap and the privacy notice; it needs the checkbox. It then fires only for windows at or above the threshold. If a cap stops it, or another run is going, the window shows "Auto skipped" with the reason.
- **Limits**, all constants at the top of `src/live.py`, shown on the page and enforced by the server: Claude Haiku 5.5, defences A+B, $0.10 per run, $0.50 for all live-window runs until the server restarts, at most 6 auto-investigations in any hour, at most 1 investigation per window (manual or auto), one run at a time, and the server's $2.00 session cap still applies.
- **No ground truth**: a live window's report says "Live window: no ground truth, review the citations"; its record has `capture.source: "live"` and `ground_truth: null`; it is never graded and never counted on the Results page.
- **Demo capture**: `python scripts/make_mixed_scan_pcap.py --live-demo` writes `samples/synthetic_live_scan.pcap`. The scored port-scan-then-SSH scenario scans too slowly for 30-second windows (see docs/THEORY.md), so the demo version has a quick probe of the web server (a High window) and, two minutes later, a fast scan of the file server followed at once by an SSH login (a Critical window).
- **Print**: the Live page prints the status, caps, severity strip and feed; the form controls and buttons are left out.
- **Source badge**: the page title, the source panel and every window row say **Real capture** (amber, capitals, a screen icon) or **Replay** (a play icon), so nobody mistakes a replay for real traffic on stage.
- **Quiet windows**: a window file that parses fine but holds no IP packets (tcpdump's header-only first file before any packet arrives, or a stretch of only ARP or other non-IP frames) shows as "Quiet window: no IP traffic", counted as quiet, not as rejected. There is nothing for the tools to read, so it is never analysed or investigated. Uploads still refuse such files, and a file that fails the checks still shows as Rejected with the reason.
- **No new windows**: when a running feed gets no new window for 2 minutes (`IDLE_SECONDS`), the page shows "No new windows for 2 minutes" (and, for a real capture, asks whether the helper is still running) instead of looking frozen. `live watch` prints the same line.

### Real capture (stage 2)

The app never captures traffic. A separate helper, `scripts/live_capture.sh`, which **you** run in your own terminal with sudo, writes 30-second files into `samples/live/capture/` (git-ignored); the app only reads finished files there. The app never starts, signals or stops the helper, and the helper never reads `.env` or any app file: the folder is the only thing they share.

Two terminals:

```
# Terminal 1: the capture helper (you, with sudo)
bash scripts/live_capture.sh --dry-run --interface en0     # first: shows the notice and the exact command, captures nothing, no sudo
sudo bash scripts/live_capture.sh                          # then: read the notice, type yes, choose the interface

# Terminal 2: the app (no sudo)
python main.py web                                         # Live, Watch real capture, Start watching, tick the acknowledgement
python main.py live watch samples/live/capture             # or the command line: type yes to the acknowledgement
```

What the helper does:
- Prints a notice and needs `yes` typed: capture only networks you own or are allowed to monitor; not on a network where other people's traffic could appear; never on work, client or shared networks; captured details such as host addresses and DNS names go to the Claude API if you investigate a window.
- Lists the interfaces (`tcpdump -D`) and asks for one (letters, digits and dots only); `--interface en0` skips the question.
- **Only this Mac's own traffic**: always `tcpdump -p` (never promiscuous). `-I`, `--monitor`, `--rfmon`, `--promiscuous` and anything that looks like them are refused before anything runs.
- Prints the exact command and the folder before it starts. The command is `tcpdump -p -n -U -i <interface> -G 30 -w samples/live/capture/athar_%Y%m%d_%H%M%S.pcap -Z <you> "ip or ip6"`: IP traffic only, a new file every 30 seconds, no name lookups, each packet written at once, and the files owned by you (`-Z` drops root after opening the interface), so the app reads them without elevated rights. Files are readable by you only (umask 077).
- **Size caps**: it checks every 2 seconds and stops capture when one file passes 20 MB (`--file-cap-mb`, 1 to 25; the app refuses windows over 25 MB anyway) or the folder passes 200 MB (`--total-cap-mb`, 10 to 5000), and says which cap. The app also keeps only the newest 60 windows.
- **Stop with Ctrl+C**. It stops tcpdump and deletes the last, unfinished file.
- `--dry-run` prints the notice, the interfaces, the command, the folder, the caps and the stop key, then exits: no sudo, nothing written.

**Privacy acknowledgement.** Watching any folder that is not a `replay_<n>/` folder needs the acknowledgement every time: the web dialog (focus on Cancel, Start watching disabled until ticked; the server refuses `POST /api/live/watch` without `privacy_ack: true`) or typing `yes` in `live watch`. Without it nothing is read.

**macOS permission steps.**
1. Read `scripts/live_capture.sh` first: you are about to run it as root.
2. Run `bash scripts/live_capture.sh --dry-run` (no sudo) and check the command, the folder and the interface list. On a Mac, `en0` is usually Wi-Fi; `lo0` is loopback only (a safe first test).
3. Run `sudo bash scripts/live_capture.sh` from your own account (not a root shell, so the files can belong to you). sudo asks for your login password. tcpdump needs root only to open the capture device (`/dev/bpf*`) and drops it at once (`-Z`).
4. If tcpdump says "Operation not permitted" when writing the file, the terminal app has no access to the Desktop folder: System Settings, Privacy & Security, Files and Folders (or Full Disk Access), turn it on for Terminal, then run again. Do not use `chmod` on `/dev/bpf*` or install ChmodBPF for this: that lets any program on the Mac capture traffic.
5. Stop with Ctrl+C in that terminal. Nothing keeps running afterwards.

**Risks.**
- Real traffic holds personal data: the sites you visit (DNS names), the addresses you talk to and unencrypted contents. Files stay in `samples/live/capture/` on your Mac until the newest-60 rule deletes them, or you delete the folder.
- **Investigating a window sends its details to the Claude API** (host addresses, DNS names, port lists and any text in the tool output). Analysis without investigating sends nothing.
- `-p` keeps the network card from accepting other devices' frames, but on a shared or hub network, or a bridged virtual machine, frames addressed to other machines can still reach you; capture only where you are allowed to and where nobody else's traffic should appear. Never work, client or shared networks.
- The helper runs as root for a moment: run only the copy in this project, after reading it.
- Captured names are untrusted like everything else: shown as text, never followed.
- A real-capture window has no answer key: no grading, and the findings are indicators, not proof.

## Endpoints

All responses are JSON unless noted.

| Method and path | Does |
|---|---|
| `GET /` and `/static/*.js`, `/static/style.css`, `/static/fonts/*` | The page, fonts and font licences (a fixed list of files in `web/`) |
| `GET /api/status` | Demo mode, whether a key is set (yes/no only), busy, session spend, models with cost estimates |
| `GET /api/captures` | Captures in `samples/` with descriptions |
| `GET /api/uploads` | Uploaded captures with their metadata (stored name, SHA-256, original name as text, packets, first and last packet, DNS) |
| `POST /api/uploads` | Upload a capture as a raw `application/octet-stream` body, original name percent-encoded in `X-Upload-Name`. `Content-Length` is required; over 25 MB gets 413 before the body is read, and the body is read in 64 KB pieces up to that length. Returns 201 with the metadata, or 400 with the reason. |
| `DELETE /api/uploads/<stored>` | Delete an upload and its metadata. Only generated names (`<16 hex>.pcap` or `.pcapng`) are accepted. Needs this page's Origin; refused while a run is going. |
| `POST /api/runs` | Start a live run: `{capture, model, defences, max_cost, confirmed: true, privacy_ack}` (`privacy_ack: true` is required for an upload or any capture without a scenario). Or a timed replay: `{saved: "run_x.json"}`. Returns `{job}` |
| `GET /api/runs/<job>/events` | Server-sent events (`text/event-stream`): `start`, then one `call` per tool call, then `done` (or `failed`). Each carries the run record (docs/RUN_RECORD.md) or one call. Event IDs let a reconnecting browser resume where it stopped. |
| `GET /api/saved` | Saved runs in `output/` |
| `GET /api/saved/<file>.json` | One saved record (with its computed severity), one-line summaries of its calls, and the report view data (number cards, timeline, confidence) |
| `GET /api/results` | The evaluation tables (src/results.py) |
| `GET /api/live` | The live limits, the auto-investigate state and counters, the live spend, the replay status and the current windows |
| `GET /api/live/<job>/events` | Server-sent events for one replay or watch: `window` (one analysed or rejected window, with its `source`: `replay` or `capture`), `state` (counters, `idle`), `end` |
| `POST /api/live/replay` | Start a replay: `{capture, window, speed}`. One at a time; captures inside samples/ only, not live windows; window 5 to 3600 s, speed 1 to 1000 |
| `POST /api/live/watch` | Start watching `samples/live/capture/` (the capture helper's folder): `{privacy_ack: true}` is required every time; refused while the feed runs |
| `POST /api/live/stop` | Stop the replay or the watching (never touches the helper) |
| `POST /api/live/auto` | `{enabled, threshold, confirmed, privacy_ack}`. Switching on needs `confirmed: true` and `privacy_ack: true`, a key, and no demo mode |
| `POST /api/live/investigate` | `{window, confirmed: true, privacy_ack: true}`: investigate one window in the feed with the live limits. Returns `{job}`, watched like any run |

## Security

- **Localhost only.** The server listens on 127.0.0.1, and there is no option to change that.
- **DNS rebinding.** Every request must have a `Host` of `127.0.0.1` or `localhost` on the right port, or it gets 403. This stops a website whose domain resolves to 127.0.0.1 from reading the API.
- **Cross-site requests.** An `Origin` header from any other site gets 403. A POST or DELETE must carry this page's Origin, and a POST a JSON content type (an upload: `application/octet-stream`). This stops another tab from starting a paid run.
- **Headers.** A strict Content-Security-Policy: only scripts, styles and fonts from this server (`font-src 'self'`), no inline script or style, no outside connections, no framing. Also `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` and `Cache-Control: no-store`.
- **Untrusted text.** DNS names, claims and summaries are inserted with text nodes, never as HTML. Control and invisible characters (terminal escapes, right-to-left overrides, zero-width spaces) are shown as `\xNN` or `\uNNNN`. Very long strings are shortened in the view; the full value stays in the expandable raw result. The tests check that the code has no `innerHTML`, `eval` or inline handlers, and replay a record with a hostile name.
- **The API key** stays in the server process (read from `.env`). The browser is only told whether one is set. A missing or rejected key gets a setup message, never the key.
- **Files.** The server only reads:
  - its own static files (a fixed list);
  - `.json` files directly inside `output/` (checked by name pattern and real path);
  - captures inside `samples/`, through the CLI's path gate;
  - uploads, written only to `samples/uploads/` under generated names (see "Uploading your own capture").
- **Logs.** Each request is logged as method, path and status only.
- **Live.** The server only reads window files under `samples/live/` that a replay or the capture helper (`scripts/live_capture.sh`, run by the user with sudo, never by the app) wrote; it never captures traffic, never runs with elevated rights, and never starts, signals or stops the helper. Watching the real-capture folder needs the privacy acknowledgement each time. Window content is untrusted like any capture and reaches the page only as text. The live limits are checked on the server, whatever the page sends.

## Limits

- No login: anyone using this computer can open the page while the server runs. Run it only on your own machine, and stop it when done.
- Plain HTTP on localhost, which is fine for traffic that never leaves the computer.
- The session cap is kept in memory, so restarting the server resets it. The real limit is the monthly limit in the Anthropic Console.
- A run can't be cancelled from the page once started. The per-run cap and the 10-tool-call limit bound it.
- Uploads: at most 25 MB and 200,000 packets each. Uploads have no ground truth, so their reports are not graded. There is no upload quota beyond disk space; clear old ones with the delete button or `python main.py uploads --clear`.
- The browser code has no automated tests that run it in a browser. See "Checks" below.

## Print and PDF export

**Export PDF** uses the browser's own print dialog (`window.print()`) and the print stylesheet: no PDF library, no new dependency, no extra script, and the CSP is unchanged. Choose "Save as PDF" as the destination. Dark pages print in a light, print-safe scheme.

The PDF contains: the title and capture name; the verdict; the severity with its reasons and tool-call IDs; every claim with its citation status and cited IDs; the ATT&CK table; the untrusted-text box if any; the tool calls and run details; and a footer printed only on paper with the capture name, its SHA-256, the run start date, the export date, "Findings are indicators, not proof." and, for an uploaded capture, "Uploaded capture: no ground truth." (also shown at the top).

The report page prints on A4 (`@page { size: A4 }`, margins 13 to 16 mm) from **Export PDF** or Cmd+P:
- navigation, banners, footer, buttons and hints are hidden; white page, black text;
- the severity badge, severity stripes, the "Verdict and detections disagree" banner and the amber untrusted-text box keep their colours (`print-color-adjust: exact`, with the darker light-theme line colours);
- one column, with the severity badge beside the verdict; boxes that scroll on screen grow instead, long hashes and names wrap, so nothing is cut at the page edge and there are no scrollbars;
- every finding prints expanded with its full claim text (once), and collapsed sections (alert, tool calls) are opened just before printing and closed again after;
- cards, findings and tool calls are not split across pages, and headings stay with what follows.

Checked on 18 Dec 2026 by printing two saved runs to PDF with Chrome (the real SkypeIRC run, Medium, and an F1 run with the disagreement banner and untrusted text, Critical), in dark and light theme: 6 to 7 A4 pages each, nothing cut off. Checked again on 18 Dec 2026 after adding the ATT&CK table and footer: the F1 run (dark; T1046 and T1021.004), the SkypeIRC run (light; T1568.002) and a fake-model run on an uploaded copy of synthetic_dns.pcap (the "no ground truth" note at the top and in the footer), 4 to 7 pages each, every page read; nothing cut off, colours kept, footer with SHA-256 and dates present. Export PDF from the Replay page was checked with `window.print` stubbed: it is called only after the report, with the ATT&CK table, is drawn.

## Checks

Automated, in `scripts/test_web.py` (run by `scripts/check_project.py`):
- no `innerHTML`, `eval` or inline handlers; a hostile DNS name is served as JSON and shown as text;
- fonts are served from this server with their licence, and no page file refers to another site;
- print: A4 page; navigation, banners, footer and buttons hidden; black text on white; severity badge and colours kept; scrolling boxes grow and long text wraps in one column; findings print expanded, clamped text unclamped, collapsed sections opened before printing;
- uploads (scripts/test_uploads.py, run inside test_cli.py and test_web.py): wrong extension, wrong magic bytes, empty, oversized (also while streaming), path-traversal, unicode, control-character and HTML file names are refused; valid pcap and pcapng are accepted; the stored name never contains the client's name; a corrupt capture is deleted without crashing the server; the privacy checkbox is required; uploads are never graded or counted in Results; the path gate still refuses files outside `samples/`;
- live (scripts/test_live.py): splitting loses no packet; a partly written file is ignored; duplicates are ignored; retention deletes the oldest windows only; the session cap and the hourly cap stop auto-investigation; auto-investigate is off by default and refuses to start without the confirmation; the threshold works; one investigation per window; a hostile DNS name is served as JSON and shown as text; live windows get no scenario and are excluded from the evaluation stats; the demo capture escalates High then Critical; replay and watch from the CLI; the server code never captures traffic;
- live capture (scripts/test_live_capture.py, no root, no traffic): the helper refuses `-I`, `--monitor`, `--rfmon` and `--promiscuous`, unknown options, unsafe interface names and out-of-range caps; `--dry-run` prints the notice, the exact `tcpdump -p` command, the folder, the caps and Ctrl+C, and writes nothing; without sudo it refuses; the file and folder caps stop it; the helper never reads `.env` or app files, and the app never launches or signals it; the finished-file rule on `athar_*.pcap` names; header-only and non-IP windows show as quiet (and uploads still refuse them); watching needs the acknowledgement (server and CLI); windows are tagged and badged real capture or replay; "no new windows" after 2 minutes;
- IPv6 (scripts/test_ipv6.py): four synthetic captures converted to IPv6 (addresses in 2001:db8::/32, the same packets and timing) give the same detections and severities as the IPv4 originals; the live demo's 21 windows get the same severities, and the Critical window still links the scan to the SSH session; endpoints are written `[address]:port` and split back; ICMPv6 is labelled ICMP;
- keyboard: everything clickable is a button, link or input, and the SVG timeline events are focusable with Enter and Space; a visible focus ring, Escape, `aria-expanded` on toggles, reduced motion and the skip link exist; the upload is a real file input with a focus ring on the drop zone, Delete is a button, focus is kept clear of the sticky header (`scroll-padding-top`); the confirm dialog opens on Cancel.

Done in the preview (offline fake model, Chromium):
- 19 Dec 2026, Live page, real capture (simulated: three demo windows copied into `samples/live/capture/` under helper names; no real traffic, the helper itself not run): Watch real capture showed the helper commands; Start watching opened the acknowledgement on Cancel with Start disabled until ticked; the three windows arrived with the amber **Real capture** badge on the panel and each row, the last one Critical; after 2 minutes the "No new windows" notice appeared.
- 19 Dec 2026, Live page: a replay of synthetic_live_scan.pcap drew 21 windows with the strip showing High then Critical; a strip bar moved focus to its window; Enter on "Investigate this window" opened the dialog on Cancel with Start disabled until the privacy box was ticked; the run's report showed "Live window: no ground truth"; auto-investigate opened its confirmation on Cancel and, once on at High, investigated exactly the High and the Critical windows. Print media (headless Chrome, light): white page, controls hidden, strip colours kept. The header stays on one line at 1024, 1152 and 1440 px wide with all six links, Current run included (the tagline is hidden below 1320 px).
- 17 Dec 2026: every page at 1440x900, 2560x1440 and 1152x720 (125% zoom), dark and light, with no sideways overflow, no clipped text and no text under 11px.
- 18 Dec 2026, real key presses: Tab through the whole Investigate page (every control has a visible 3px ring, none hidden under the sticky header, and Tab wraps from Start back to the skip link, so there is no trap); arrow keys move between captures including uploads; Space ticks the privacy box and enables Start; Enter opens the confirm dialog, Tab stays inside it, Escape closes it and returns focus to "Review and start"; Enter on Delete asks for confirmation. On the report: Tab through Print, the alert, Show more, ID chips, timeline events, findings and Show detail (all with a ring); Enter selects a finding, Escape clears it, Space toggles Show detail, Space on a timeline event links its findings.
- 18 Dec 2026: print to PDF, as above.

Still needs a person:
- The first real capture with `sudo bash scripts/live_capture.sh` (start on `lo0`, then `en0` on your own network): check the files belong to you, the windows appear with the Real capture badge, Ctrl+C deletes the last file, and the caps stop it (for example `--total-cap-mb 10`).
- Print from Safari and Firefox (the PDF check used Chrome).
- A screen reader pass (VoiceOver): the timeline events, the confidence meter, the live run announcements and the upload status.
- Real browser zoom at 200%.
- Reduced motion turned on in macOS settings.
- The native file picker opened from the keyboard (Space on the drop zone): it is the browser's own dialog, so the automated pass could not drive it.

Screenshots for the slides and README: docs/SCREENSHOTS.md.
