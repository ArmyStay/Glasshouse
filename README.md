<div align="center">

# Glasshouse

**Browser control-plane forensics for Volatility 3.** Recover who drove the browser, what it did, and what it read — from Windows RAM, after the logs have gone quiet.

[![Tests](https://github.com/ArmyStay/Glasshouse/actions/workflows/tests.yml/badge.svg)](https://github.com/ArmyStay/Glasshouse/actions/workflows/tests.yml)
[![Volatility 3](https://img.shields.io/badge/Volatility_3-2.28.2-blue)](https://github.com/volatilityfoundation/volatility3)
[![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12-blue)](pyproject.toml)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Contest](https://img.shields.io/badge/Volatility_Plugin_Contest-14th_annual_2026-orange)](https://volatilityfoundation.org/volatility-plugin-contest/)

Submission for the [14th Annual Volatility Plugin Contest](https://volatilityfoundation.org/volatility-plugin-contest/) — deadline 31 December 2026.

</div>

> **Status: prototype, not yet Windows-validated.** Parsers, scanner, and attribution are implemented and covered by 130 synthetic tests. The plugin registers correctly against `volatility3 2.28.2` but has not been run on a Windows memory image. A supplied report describes Linux Chromium experiments; the dumps were not included and have not been reproduced here. Read [VALIDATION_REAL_MEMORY.md](docs/VALIDATION_REAL_MEMORY.md) before quoting any number.

## The problem

An agent logs in, reads a cookie, and leaves. Its log says three boring things. The next morning the cookie has been replayed from a domain that was never in the task — and nothing on disk shows when or by whom, because the driver was unlabelled and the debug channel was a pipe, not a command line.

`pslist`, `cmdline`, and `netscan` give you a browser, a Python process, and a loopback listener. They cannot tell you **which click was the agent's**. RAM can: the controller and the browser left their conversation in the heaps, whether or not anyone wrote it down.

## What it does

- Carves **CDP** commands/events, **Playwright** call records, and **MCP `tools/call`** records from process heaps — UTF-8 and UTF-16LE, including messages smuggled inside `Target.sendMessageToTarget`.
- Validates every CDP method against a table generated from the official protocol definition (681 commands / 232 events, drift-tested).
- **Attributes the controller by evidence**, not by name: shared pipe handles to the browser's debug transport, `--remote-debugging-pipe` children, `netscan` listeners, Playwright `file:line` metadata.
- **Pairs attempts with outcomes** by `(session, id)` — a denied `Storage.getCookies` is reported as an attempt, not a successful read.
- Keeps **per-hit provenance** (offset, VAD region, private vs file-backed, protection) and redacts secrets by default.
- Emits a readable table or Timesketch-compatible JSONL.

## Use case: red/purple detection-coverage validation

Red teams are building adversary-emulation tiers around `browser-use`-style agents and measuring which defenses catch them. Glasshouse gives the blue side a forensic answer: after an emulated session, the memory image shows what the control plane actually left behind — kernel-side evidence (shared handles, listener ports) and user-side protocol messages. That matters most in evasive configurations: Chrome 136+ ignores the `--remote-debugging-port` flag on default profiles (see [FALSE_POSITIVE_NOTES](docs/FALSE_POSITIVE_NOTES.md)), so a flag-only detector goes quiet while automation is live — while the handle walk still finds the pipe the driver and the browser share. That makes Glasshouse a detection-coverage validation tool, not just incident response. A plan for a scripted red-team test mode (scenario tiers + coverage scoring — plan only, not yet implemented) is in [REDTEAM_TEST_MODE_PLAN](docs/REDTEAM_TEST_MODE_PLAN.md).

## Quickstart

```bash
python -m pip install volatility3
vol -p ./plugins -f ./mem.elf glasshouse.controlplane.ControlPlane --jsonl out.jsonl
```

If the package lives under `volatility3/plugins/windows/`, the name is `windows.glasshouse.ControlPlane`. `--help` lists every option; the ones that matter are `--jsonl`, `--scope`, `--no-redact` (isolated labs only), and `--skip-net`.

On Windows, if `vol` is not on `PATH`, call the installed entry point from Python's scripts directory:

```powershell
$pythonScripts = py -c "import sysconfig; print(sysconfig.get_path('scripts'))"
& (Join-Path $pythonScripts "vol.exe") -p .\plugins -f .\mem.elf glasshouse.controlplane.ControlPlane --jsonl out.jsonl
```

No image handy:

```bash
py -m pip install -r requirements-dev.txt
py -m pytest -q    # 130 tests, seconds, no image needed
```

## Coverage

**Implemented and tested:** CDP/Playwright/MCP recovery, response pairing, redaction, provenance, handle-based transport matching.

**Implemented but unvalidated on real RAM:** VAD walk, private/shared filtering, netscan correlation.

**Not covered:** Firefox/Gecko/WebKit protocol *carving* — those sessions are identified (`-juggler-pipe`, `-marionette`, `-start-debugger-server` flags, their listeners, and handle-name hints) but their messages are not parsed; socket-handle→port mapping; recovering overwritten or paged-out bytes (reported unreadable, never "absent"); proving which human acted.

The tool finds evidence, not verdicts. A recovered message proves an attempt; the recovered response says how it ended.

## Documentation

[Write-up](docs/WRITEUP.md) · [Plain-language explainer](docs/EXPLAINER.md) · [Gap analysis](docs/GAP_ANALYSIS.md) · [Validation notes](docs/VALIDATION_REAL_MEMORY.md) · [Sequence rules](docs/SEQUENCE_RULES.md) · [False positives](docs/FALSE_POSITIVE_NOTES.md) · [Windows lab](docs/LAB_WINDOWS.md) · [Sample delivery](docs/SAMPLE_DELIVERY.md) · [Remaining work](HUMAN_TASKS.md) · [Red-team test mode plan](docs/REDTEAM_TEST_MODE_PLAN.md) (plan only) · [Scope table](docs/SCOPE_TABLE.md) · [Depth plan](docs/DEPTH_PLAN.md) (post-run, gated)

## Safety

Memory images contain credentials. Redaction is a safety default, not a guarantee — `--no-redact` is for isolated labs and refuses to run without `--confirm-no-redact`. `--yara-file` is content triage only, never protocol evidence. Keep images and reports access-controlled.

## Contest

Entry for the 14th Annual Volatility Plugin Contest (2026), judged on creativity, usefulness, effort, completeness, submission date, and clarity. Last year's results and the bar to clear are [here](https://volatilityfoundation.org/volatility-plugin-contest/). Not affiliated with the Volatility Foundation.

## License

MIT — see [LICENSE](LICENSE).
