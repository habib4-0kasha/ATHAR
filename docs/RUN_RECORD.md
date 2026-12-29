# Athar run record format (version 1)

One JSON file per Athar investigation, written by `python main.py investigate` to `output/run_<run_id>.json` (src/run_record.py). It holds everything the display needs, so `python main.py replay <file>` and, later, the web trace view can show the run again without an API call. The CLI's live trace and its replay are built from the same functions (src/display.py) and the same record, so they print the same text. The web app (`python main.py web`, docs/WEB.md) streams and shows the same record, and its Replay page reads these files.

Captures are synthetic (`samples/`), so a record holds no employer or client data. It also never contains the API key.

## Fields

| Field | Type | Meaning |
|---|---|---|
| `record_version` | int | Format version, currently `1`. A reader should refuse versions it does not know. |
| `created` | string | When the run started, `YYYY-MM-DD HH:MM:SS UTC`. |
| `source` | string | `live` for a record written by `investigate`. When replay converts other files: `tool log` or `agent run file`. |
| `capture.name` | string | Capture file name inside `samples/`. |
| `capture.sha256` | string | SHA-256 of the capture file when the run started (evidence integrity). |
| `capture.source` | string | `"scenario"`, `"upload"` (from `samples/uploads/`) or `"other"`. Missing in records made before 17 Dec 2026. |
| `capture.original_name` | string | Uploads only: the file name the user uploaded, kept as text (untrusted; never used as a path). |
| `capture.packets` | integer | Uploads only: packet count from the dry parse. |
| `capture.ground_truth` | null | Uploads only: always null. There is no answer key, so the run is never graded. |
| `scenario_id` | string or null | Scenario that uses this capture (e.g. `dns-01`, `inj-f1`), or null. |
| `alert` | string | The alert text the agent was given (the scenario's, or a generic one). |
| `settings.model` | string | Model ID requested, e.g. `claude-haiku-5-5`. |
| `settings.effort` | string | Effort setting sent to the model. |
| `settings.defences` | list | Prompt-injection defences on: `["A", "B"]` by default, `[]` for the baseline. |
| `settings.max_cost_usd` | number | Cost cap for the run. |
| `settings.requested_max_cost_usd` | number | Web app only, and only when the session cap left less than the user asked for: the cap the user asked for (`max_cost_usd` is then the smaller cap the run actually had). |
| `settings.max_tool_calls`, `settings.max_tokens_total` | int | The agent loop's other caps. |
| `estimate` | object | Cost estimate shown before the run: `typical_usd`, `p90_usd` (9 in 10 runs cost less) and `basis` (how many measured runs it comes from). |
| `calls` | list | Every tool call, exactly as logged (see below), in call-ID order. |
| `outcome` | string | `report`, `refused`, `tool_cap`, `token_cap`, `cost_cap`, `no_report` or `model_error`. |
| `detail` | string | Extra text for outcomes other than `report` (e.g. why the cost cap stopped the run). |
| `refusal_category` | string or null | The provider's refusal category if the model refused. |
| `nudged` | bool | True if the agent was reminded once to submit its report. |
| `run_id` | string | Run ID; the tool log is `logs/<run_id>.jsonl`. |
| `report` | object or null | The agent's report: `verdict`, `suspect_hosts`, `summary`, `claims` (each `statement` and `call_ids`). |
| `claims_checked` | list | Each claim plus `status`: `CITED`, `UNSUPPORTED: ...`, `INVALID: ...` or `WEAK: ...` (src/citations.py). |
| `security.defences` | list | Same as `settings.defences`. |
| `security.flagged_names` | list | DNS names in the tool results that read like messages (defence B's test, run whether or not B was on), each `{name, call_ids}`. |
| `security.claims_not_cited` | int | Claims whose status is not `CITED`. |
| `severity` | object | Computed in code from the tool results (src/severity.py), never by the model. Records saved before 17 Dec 2026 lack it, and `load()` computes it when they are opened. See below. |
| `attack` | list | Possible MITRE ATT&CK mapping (src/attack_map.py), an indicator only, not an attribution: one row per technique, detection and host, `{id, name, tactic, detection, host, call_ids}`. Computed in code from the tool results after the run; it never changes `report` or `severity`. Empty when no mapped detection fired. Records saved before 18 Dec 2026 lack it, and `load()` computes it. |
| `usage` | object | `input_tokens`, `output_tokens`, `tool_calls`, `cost_usd` (estimated from list prices) and `models` (the models that answered). |
| `exit_code` | int | The CLI's exit code: 0 report, 1 no report, 2 usage or setup error, 3 cost cap. |
| `saved_to` | string | Where the record was written. |

## The `severity` object

| Field | Meaning |
|---|---|
| `level` | `Info`, `Low`, `Medium`, `High`, `Critical`, or `Not assessed` if run_detections was never called. |
| `reasons` | Why the run has that level: a list of `{text, call_ids}`. |
| `hosts` | Each host with its own `level` and `reasons`: flagged hosts first, then hosts that were only probed or seen (`Info`). |
| `claims` | One severity tag per report claim, in claim order: the highest detection the claim cites, `Info` if none. |
| `cross_check.agree` | `false` when the verdict contradicts the detections, `true` when it doesn't, `null` with no report. |
| `cross_check.problems` | The contradictions (shown as "Verdict and detections disagree"), each `{text, call_ids}`. |
| `cross_check.notes` | Softer differences: a host rated High or above that is not a suspect in the report. |
| `note` | "Computed from detections, not by the model". |

## One entry in `calls`

The same object as a line of the tool log (src/tool_log.py):

| Field | Meaning |
|---|---|
| `call_id` | `T001`, `T002`, ... in order. Report claims cite these. |
| `run_id` | The run. |
| `time` | When the call ran (UTC). |
| `tool` | Tool name, e.g. `get_dns_queries`. |
| `args` | Arguments as the agent sent them. |
| `duration_ms` | How long the tool took. |
| `result` | The tool's JSON result, **as the agent saw it**. With defences on, DNS names appear wrapped as `<untrusted_data>...</untrusted_data>` and/or `[UNTRUSTED NAME: ...]`; `unwrap()` in src/defences.py gives the plain result. |
| `defences` | Only present when defences were on: which ones. |

## Treat as untrusted

Strings inside `result`, `report` and `security.flagged_names` can contain text an attacker chose (DNS names). Anything that displays a record must show them as text, never run or render them:
- The CLI escapes control characters (`src/display.py`, `safe()`).
- The web view inserts all of it as text (`textContent`), never as HTML, and shows control characters escaped (web/dom.js, `visible()`).

## Other files replay accepts

- **A tool log** (`logs/run_*.jsonl`): converted to a record with `source: "tool log"`. It has calls only, with no alert, report or usage.
- **An older agent run file** (`output/agent_*.json`): converted with its tool log.

Replay opens only `.json` and `.jsonl` files.
