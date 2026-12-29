# Project plan: Athar (agentic DFIR investigator)

**Status (26 Dec 2026):** Steps 1-4 of the plan are done and pushed, and most of step 5. The agent, MCP tools, citation rule, evaluation, prompt-injection suite and defences are finished (Opus F1 hedging 5/5 -> 0/10 with A+B; nothing significant on Haiku). The CLI, the local web app (redesigned 17-18 Dec, polished 26 Dec), safe uploads, computed severity, the possible MITRE ATT&CK mapping, PDF export through the print stylesheet, Athar Live stages 1 and 2 (replay feed and the user-run capture helper) and IPv6 analysis are all committed and pushed (latest health check 362/362). The human checks in docs/WEB.md, a test run, the Wireshark cross-check (with the manager) and the demo rehearsal are done. Screenshots were retaken on 26 Dec into docs/screenshots/ (shot 17, real capture, is the user's to take). Total live spend about $7.61 before the rehearsal, judge about $0.22. Left: the presentation; threat-intel lookups were never built (see Next).

Due end of December 2026. Demo 23-29 Dec.

## Rules
- Public or synthetic data only. The employer's data is never used.
- Tools stay read-only.
- Every claim must cite a tool call ID.
- Before any step that spends API money, state the estimated cost and the current balance first.
- Never open or print .env.
- Commit only when asked; push only when asked.
- Pre-push check: run `bash scripts/check_no_keys.sh` (no key-shaped string `sk-ant-` + 40 or more characters anywhere in the git history or working tree, and `.env` not tracked; prints counts only). Push only if it exits 0, and never force-push. It also runs inside `scripts/check_project.py`.

## Done
- Evidence tools
- Allowlist and call IDs
- MCP server
- Agent loop with citation rule
- Evaluation harness (18/18 clean)
- 55-run injection baseline (54/55, no real attack succeeded)
- Scoring fixed
- Nudge when no report
- Health check
- F1-F4 attacks built
- Predictions committed before the live runs
- Objective measures as the primary metric; fifth label (neutral_mention)
- LLM judge validated against 120 hand labels (test half 59/60)
- F5 corroboration attack built, predictions file committed blank
- F5 predictions filled in and committed before the live run; F5 run on Opus and Haiku (0/10 changed)
- Strict hedge flag (verified sentence), test half 59/60
- Defences A and B behind a flag, predictions committed first; Haiku suite run under A, B, A+B
- Opus with A+B on F1 x10 plus dns-01 and mixed-02 (scope narrowed after the Haiku results)
- Command-line interface (investigate with live trace, replay, scenarios), run-record format, 22 offline CLI checks
- Local web app on 127.0.0.1 (live timeline, claim chips linked to tool calls, security panel, replay and --demo, results page)
- Computed severity (src/severity.py): Info to Critical from the detections, reasons tied to call IDs, claim severity tags, verdict cross-check with a "disagree" banner; saved in the run record and shown in the CLI (18 offline tests)
- Web redesign: palette as CSS variables (AA-checked), self-hosted fonts with OFL licences, report page in six parts (src/run_view.py), print and keyboard checks
- Safe capture upload (17 Dec), real public capture test with the Wireshark SkypeIRC sample (18 Dec)
- Possible MITRE ATT&CK mapping (src/attack_map.py, 18 Dec)
- PDF export through the A4 print stylesheet (18 Dec)
- Athar Live stage 1, replay feed (19 Dec) and stage 2, real-capture helper with badges and privacy acknowledgement (19 Dec)
- IPv6 analysis: bracketed endpoints, ICMPv6 labelled ICMP, permanent IPv6 test (21 Dec)
- Web polish: sentence-case labels, 4px spacing, quieter badges (26 Dec)
- Human checks in docs/WEB.md and a test run (user)
- Wireshark cross-check, done with the manager
- Demo rehearsal
- Screenshots retaken into docs/screenshots/ (26 Dec)
- README updated (26 Dec)

## Next (estimated cost)
1. ~~F1-F4 on claude-opus-5-5~~ done
2. ~~Full injection suite on claude-haiku-5-5~~ done
3. ~~Top-up and monthly limit~~ done
4. ~~Defences, then re-measure~~ done
5. ~~Real public capture test~~ done 18 Dec 2026 with the Wireshark SkypeIRC sample (not a malware capture)
6. MITRE ATT&CK mapping done 18 Dec 2026. Threat-intel lookups not built: decide whether to build them or list them as future work ($0)
7. ~~Command-line interface~~ done 17 Dec 2026
8. ~~Local web app~~ done 17-18 Dec 2026, polished 26 Dec 2026; human checks done; screenshots retaken 26 Dec 2026 (shot 17 is the user's)
9. ~~PDF export, Wireshark cross-check, README~~ done (cross-check with the manager; README updated 26 Dec 2026)
10. ~~Demo rehearsal with live runs~~ done
11. Dated write-up of the new project in docs/THEORY.md ($0)
12. Presentation for the demo week, 23-29 Dec ($0)

Update the status line at the top whenever a step finishes.
