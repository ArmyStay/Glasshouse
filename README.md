<div align="center">

# Glasshouse

**Browser control-plane forensics for Volatility 3.** Recover and correlate possible browser-automation evidence from Windows RAM.

[![Tests](https://github.com/ArmyStay/Glasshouse/actions/workflows/tests.yml/badge.svg)](https://github.com/ArmyStay/Glasshouse/actions/workflows/tests.yml)
[![Volatility 3](https://img.shields.io/badge/Volatility_3-2.28.2-blue)](https://github.com/volatilityfoundation/volatility3)
[![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12-blue)](pyproject.toml)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Contest](https://img.shields.io/badge/Volatility_Plugin_Contest-14th_annual_2026-orange)](https://volatilityfoundation.org/volatility-plugin-contest/)

Submission for the [14th Annual Volatility Plugin Contest](https://volatilityfoundation.org/volatility-plugin-contest/) — deadline 31 December 2026.

</div>

## Recovered rows from a real Windows VM capture

EX-002 captured a controlled Playwright session in the Windows 11 VM. These five rows come from its `results.jsonl` (run `run-20261215-192110`):

| PID / process | Recovered row | Risk | Offset |
|---|---|---:|---:|
| 4020 `node.exe` | `Page.navigate` → `http://10.0.2.2:8765/` | low | `0x2c9c1648660` |
| 4020 `node.exe` | `Input.insertText` → `[REDACTED:typed-input len=47]` | medium | `0x313e6490e00` |
| 4020 `node.exe` | `Storage.getCookies` (count 3) | high | `0x176fd643c5e` |
| 4020 `node.exe` | `Runtime.evaluate` (count 3; script redacted) | medium | `0x3e6827b9ee` |
| 4020 `node.exe` | `Page.captureScreenshot` (count 3) | medium | `0x176fd64c23e` |

Offsets identify locations in process memory; they do not establish event order. Untimed rows are left without `datetime` and sorted by process ID and offset. The capture recovered typed input and a cookie read; it did not recover a TCP debug listener. See the [EX-002 summary](reports/ex%20002/SUMMARY.md) and `VALIDATION_REAL_MEMORY.md`.

EX-006 is a fresh Windows 11 run against the current code. It recovered one redacted `Input.insertText`, three `Storage.getCookies` rows, navigation and screenshot CDP records, and four shared-handle rows. Two rows connect `node.exe` PID 1524 with headless Chrome PID 8392 through named pipes. The parser says these are consistent with Chrome debug transport **or a stdio capture harness**, so the handles alone are not conclusive. No sequence finding was emitted. Netscan is inconclusive: 64 objects were malformed or unreadable and no TCP debug listener was recovered. See the [EX-006 report](reports/exp%20006/FINAL_REPORT.md).

The Linux raw-process demo recovered **8/8 CDP commands and 0/13 high-level Playwright calls**. That run exercises the framework-neutral scanner over selected process heaps, not Volatility Windows process discovery. EX-002 is older and predates the current code. Its JSONL is 136 rows; the original core is absent from the checkout, so its recorded core hash cannot be independently verified here.

The EX-002 136-row JSONL is checked in at [results.jsonl](reports/ex%20002/results.jsonl). The published SHA-256 is for its CRLF working-tree bytes: `e4c82834b5eb0b35282df5b82c90923267feb2cdc050037c7611d0e949d13c4b` (142,665 bytes). The Git-stored LF blob is 142,529 bytes and hashes to `6cce8b9daa53bcdea110aa06623d8d4e1e58051f97c1897abf2b752d3e5c69b7`. Its original VM core/dump is not included, so a repeat from the original core is still pending.

## The problem

An agent logs in, reads a cookie, and leaves. Its log says three boring things. The next morning the cookie has been replayed from a domain that was never in the task — and nothing on disk shows when or by whom, because the driver was unlabelled and the debug channel was a pipe, not a command line.

`pslist`, `cmdline`, and `netscan` give you a browser, a Python process, and a loopback listener. They cannot tell you **which click was the agent's**. Memory may retain fragments of the controller–browser conversation even when no one wrote them to a log.

## What it does

- Carves **CDP** commands/events, **Playwright** call records, and **MCP `tools/call`** records from process heaps — UTF-8 and UTF-16LE, including messages smuggled inside `Target.sendMessageToTarget`.
- Validates every CDP method against a table generated from the official protocol definition (681 commands / 232 events, drift-tested).
- **Supports evidence-based attribution** using process relationships, shared handles, debug arguments, `netscan` listeners, and Playwright `file:line` metadata where available. A shared pipe can also be a capture harness.
- Attempts response pairing only when its two-sided handle-evidence gate is met; responses without that evidence are marked `response_transport_unverified`. Pipe identity and message IDs alone do not prove a command's outcome.
- Populates each record's **`corroboration`** list from independent layers (kernel handle, socket, protocol, VAD section, canary) for the same process, and derives a small confidence increment from the agreement instead of a hand-assigned guess.
- Keeps **per-hit provenance** (offset, VAD region, private vs file-backed, protection) and redacts secrets by default.
- Emits a readable table or JSONL with message fields; only recovered wall-clock event times receive `datetime`. Untimed rows are not Timesketch chronology and should not be imported with an assumed timestamp.

## Interpretation limits

- Recovered Playwright lifecycle records can link frames/pages to a browser
  context when their parents are unambiguous; missing or stale records can
  prevent or mislead correlation. A context can contain multiple pages.
  Response pairing uses a two-process handle-evidence gate; a matching message
  ID alone is not sufficient, and a shared pipe does not by itself prove its
  purpose or establish that every record belongs to that transport.
- MCP navigation-target matches without timestamps are possible leads, not proof
  that a tool call caused an action. Different processes are not joined, and two
  equally close candidates are flagged `agent_correlation_ambiguous` instead of
  being attached to a guess. Records from renderer processes are never treated
  as agent intent.
- Browser renderer hits may be page-controlled text; they are demoted and excluded
  from sequence rules, not proven to be genuine traffic. JSON framing alone does
  not establish provenance. Redaction is best-effort and is not a guarantee.
- Searches use local literal-key anchors plus escape-tolerant forms for CDP,
  Playwright and MCP; fragmented strings and other encodings are still missed.
  Each parser gets its own 1,024-anchor parse budget per region, so page text
  cannot starve the other parsers, but a parser's own spray can. Dropped anchor
  counts, unparsed bytes and resume offsets are reported in warnings, `--stats`
  and the JSONL coverage record; a negative result is not proof of absence.
- Earlier VAD gap totals in EX-005 were unreliable and should not be read as
  physical scan coverage. Mapping gaps are virtual address-space estimates and
  are excluded from the current scanned-byte totals.
  Pool-scanned processes whose VADs fall outside user space are skipped and
  warned about (possible `DirectoryTableBase` reuse) rather than trusted.
- Inside a browser, RWX pages are ordinary V8 JIT and are recorded as
  information, not risk. Unflagged listener rows skip Chrome's own service
  ports (Cast 8008/8009, mDNS 5353, SSDP 1900, XMPP 5222/5223).
- `corroboration` is layer agreement, not proof of causation: two independent
  layers can be wrong in the same direction, and the confidence increment is
  small and capped.
- Origins are compared by public-suffix registrable domain. Private-suffix
  preview hosts (for example two `*.vercel.app` deployments) therefore count
  as different sites; the apex comparison planned in `DEPTH_PLAN.md`
  is not implemented.
- BiDi command/event/response shapes have synthetic coverage, not real-image
  validation; binary CBOR transport is not carved. CBOR switch detection is a
  command-line indication, not proof of transport contents. Colliding PID
  generations are excluded conservatively; controller-owned outbound
  exfiltration is not correlated.

## Use case: red/purple detection-coverage validation

Defenders can compare a controlled browser-automation exercise with the
memory evidence recovered afterwards. Glasshouse can surface shared handles,
listeners and protocol-shaped records, but any connection to an actual action
requires corroboration. The scripted scoring mode described in
[the red-team plan](docs/REDTEAM_TEST_MODE_PLAN.md) remains a future idea.

## Quickstart

`vol -p ./plugins` is the one supported way to run the plugin: Volatility
discovers plugins only under its own `volatility3.plugins` namespace, so a
`pip install .` copy (which exposes the parsers as a top-level `glasshouse`
library for embedding and testing) is not a working `vol` plugin. Both layouts
import, and a test covers each.

```bash
python -m pip install volatility3
vol -p ./plugins -f ./mem.elf glasshouse.controlplane.ControlPlane --jsonl out.jsonl
```

To inspect selection without process-memory scanning, add `--list-processes`.
This lists active processes plus `psscan` candidates when `--dead-processes`
is enabled (the default), using image names only. Command lines, handle
correlation, and memory scanning are not attempted, so selection is provisional.
Add `--cve-context` to a normal scan for the limited
offline advisory context described in `CVE_RESEARCH.md`.

(If you copy the package under `volatility3/plugins/windows/` instead, the
plugin name becomes `windows.glasshouse.ControlPlane`; that is a footnote, not
a second install path.) `--help` lists every option; the ones that matter are
`--jsonl`, `--scope`, `--no-redact` (isolated labs only), and `--skip-net`.

On Windows, if `vol` is not on `PATH`, call the installed entry point from Python's scripts directory:

```powershell
$pythonScripts = py -c "import sysconfig; print(sysconfig.get_path('scripts'))"
& (Join-Path $pythonScripts "vol.exe") -p .\plugins -f .\mem.elf glasshouse.controlplane.ControlPlane --jsonl out.jsonl
```

### Plain-English report

After a Glasshouse JSONL run, generate a deterministic Markdown overview:

```bash
python tools/make_report.py ./out.jsonl --output ./report.md
```

Omit `--output` to print it to the terminal. The output file must not already
exist. The report summarizes selected CDP methods, risk-label counts, handle
and network rows, available coverage, and limitations, with PID/offset
references. It does not copy free-form process names, URLs, input, cookies or
details, and it does not use AI. It cannot establish scan completion, that
requests succeeded, or that absent rows mean absent activity: examine the
source JSONL and logs. Treat even the summary as potentially sensitive.

No image handy:

```bash
py -m pip install -r requirements-dev.txt
py -m pytest -q    # synthetic tests, no image needed
```

## Coverage

**Implemented and tested:** CDP/Playwright/MCP/BiDi recovery, redaction, provenance, handle-based transport matching.

**Exercised on one Windows 11 image:** VAD walk, private/shared filtering, netscan correlation. EX-006 had 64 malformed/unreadable netscan objects and no recovered TCP debug listener; netscan evidence is inconclusive on that image.

**Not covered:** Marionette, Juggler and WebKit message carving; socket-handle→port mapping; reconstructing overwritten records or reliably recovering paged-out bytes; proving which human acted.

The tool finds possible evidence, not verdicts. A protocol-shaped record is not by itself proof of execution, and responses are not automatically attributed.

## Documentation

1. [Contest write-up](docs/WRITEUP.md) - entry narrative and evidence.
2. [Usage and Windows lab](docs/LAB_WINDOWS.md) - setup and reproduction commands.
3. [Validation notes](docs/VALIDATION_REAL_MEMORY.md) - real-image results and caveats.
4. [Submission checklist](docs/SUBMISSION_CHECKLIST.md) - package contents and remaining delivery steps.
5. [Sample delivery](docs/SAMPLE_DELIVERY.md) - handling the private memory sample.
6. [Scope table](docs/SCOPE_TABLE.md) - supported evidence and limits.
7. [Plain-language explainer](docs/EXPLAINER.md) - how the tool works.
8. [Sequence rules](docs/SEQUENCE_RULES.md) - detection logic and interpretation.
9. [Remaining work](docs/internal/HUMAN_TASKS.md) - internal follow-up notes.

## Safety

Memory images contain credentials. Redaction is a safety default, not a guarantee — `--no-redact` is for isolated labs and refuses to run without `--confirm-no-redact`. `--yara-file` is content triage only, never protocol evidence. Keep images and reports access-controlled.

## Contest

Entry for the 14th Annual Volatility Plugin Contest (2026), judged on creativity, usefulness, effort, completeness, submission date, and clarity. Last year's results and the bar to clear are [here](https://volatilityfoundation.org/volatility-plugin-contest/). Not affiliated with the Volatility Foundation.

Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement.

# License
MIT — see [LICENSE](LICENSE).

Third-party dependencies and generated protocol data are documented in [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).

## AI assistance disclosure
Designed and built by Naeha, with AI coding assistance.



