# Run Report Template — paste this back after a Windows run

> Use this template for future captures; completed experiment reports are linked from [validation notes](VALIDATION_REAL_MEMORY.md).

Fill every field by hand from `results/run-<ts>/`. "Unknown" is an acceptable
answer; a blank is not. Attach `verdict.json` and `SUMMARY.md` alongside.

## 1. Run identity

| Field | Value |
|---|---|
| Run directory | `results/run-…` |
| Date / time zone | |
| Windows guest build (from `windows-info.log`) | |
| Analysis host OS | |
| Volatility version | Volatility 3 (volatility3 2.28.2) |
| Browser + version (guest) | |
| Playwright + Python versions (guest) | |
| Image file + size (mem.elf) | |
| Guest RAM configured | |
| Image SHA-256 | |
| Symbols: warmed / cold / failed | |
| Command line used (spike.ps1) | |
| Plugin wall time (from `glasshouse.log` / console) | |

## 2. verdict.json booleans (copy them)

| Criterion | true / false / null |
|---|---|
| windows_info_parsed | |
| pslist_rows | |
| driver_classified | |
| playwright_records_recovered | |
| cdp_commands_recovered | |
| cookie_read_recovered | |
| handle_transport_resolved | |
| netscan_listeners_found | |
| sequence_finding_emitted | |
| negative_control_clean | |

Did the run complete (`completed: true`) or fail with a named criterion?
Which criterion?

## 3. Per-parser recovery (from `--stats` lines in `glasshouse.log`)

| Parser | candidate_anchors | anchors_dropped | rejected | hits | finder/parser errors |
|---|---:|---:|---:|---:|---:|
| cdp | | | | | |
| playwright | | | | | |
| mcp | | | | | |
| yara triage (hits / errors) | | | | | |
| transports (row_errors) | | | | |

Anchor budget: exhausted? ____  unparsed bytes: ____  resume offsets: ____

Records in `glasshouse.jsonl`: ____ (by source: ____ )

## 4. Expected vs recovered

The guest agent log (`guest-agent.log`) lists the demo's actions. Table:

| Expected action | Recovered? (row offset / method) | Notes |
|---|---|---|
| page navigation | | |
| typed input (redacted) | | |
| cookie read | | |
| canary marker page | | |

## 5. Handle / network evidence

- Handle rows (`source: handles`): which claim do they make (shared debug
  transport vs `shared_pipe_handle` candidate)? Any `handle_walk_partial`?
- Netscan rows: listeners found? on the declared/ephemeral debug port?
- Was the unlabelled driver selected by evidence (`child_browser_debug_transport`
  / `child_marker:*` / handle evidence), not by name?

## 6. Negative control (separate run, `-ExpectNegative`)

| Field | Value |
|---|---|
| Negative run directory | |
| verdict: negative_control_clean | |
| Any false positives? which rows? | |

## 7. What broke

Be specific — this section is how the tool gets better:

- Script issues (PowerShell, VirtualBox CLI, paths):
- Plugin crashes / warnings (paste the exact line):
- Symbol problems:
- Anything else the run revealed:

## 8. Privacy check before sharing this report

- [ ] No real credentials/cookies/personal data in pasted excerpts
- [ ] No host/user paths that reveal identity
- [ ] Memory image itself is NOT attached — only hashes and derived counts
