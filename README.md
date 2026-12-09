# Glasshouse

Glasshouse is a Volatility 3 plugin prototype for recovering browser automation control-plane traces from Windows memory. It normalizes Chrome DevTools Protocol (CDP), Playwright, and MCP tool-call records into a shared action timeline. **Read [the write-up](docs/WRITEUP.md) for the story, the before-and-after, and the ten-minute quickstart. New to the project or explaining it to someone? Start with [the plain-language explainer](docs/EXPLAINER.md).**

> **Prototype status:** protocol parsers and a synthetic-memory scanner are implemented. The adapter has been checked for discovery and CLI option registration against Volatility 3 (volatility3 2.28.2), but has not been run against a Windows memory image. Its optional `netscan` correlation is best-effort and depends on image/symbol support. A supplied report describes Linux process-memory experiments, but the raw dumps were not included and have not been independently rerun here; this is not Windows image validation. See [the validation notes](docs/VALIDATION_REAL_MEMORY.md) and [gap analysis](docs/GAP_ANALYSIS.md).

## What it looks for

- Browser-driving clients and browser processes, with a default bias toward private process memory.
- CDP commands/events and Playwright API records that survive in process heaps, including UTF-16LE (.NET/Java/PowerShell) heaps, unicode-escaped keys, and messages smuggled inside `Target.sendMessageToTarget` payloads.
- MCP tool-call records (`tools/call`) recovered from agent memory — which click was the agent's — correlated with the Playwright/CDP actions that executed them.
- Kernel handle-table evidence: shared pipe objects and debug-pipe handles (`windows.handles` work) resolve the debug transport itself — "PID 4412 holds handle 0x1c to the browser's debug pipe" — complementing netscan's port-level view.
- Navigation, input, script evaluation, cookie/storage access, page reads, screenshots, interception, permissions, and related actions. Recovered responses are paired with their commands by (session, id), so a denied command is reported as an attempt, not a success.
- Cautious sequence/co-occurrence rules for sensitive access followed by cross-site activity, with state kept per process and session. Timestamp- or message-id-based findings claim only that ordering; offset-only findings explicitly do not claim chronology. See [the rule's limits](docs/SEQUENCE_RULES.md).

Secret redaction is enabled by default. All typed input (CDP or Playwright) is represented as a redacted marker and length, whatever the target field is called; known credential-shaped strings (including Stripe, Google OAuth and Basic-auth formats), sensitive key/value pairs in JSON/JS-object form, sensitive URL query and fragment values, and local directory paths are masked. Control characters (ESC/OSC sequences) recovered from memory are neutralised before output. Disabling redaction with `--no-redact` is dangerous and intended only for isolated, authorized lab analysis; it can expose credentials and private data in reports. Because of that, `--no-redact` alone **refuses to run** — it requires the explicit companion flag `--confirm-no-redact` (a non-interactive confirmation that the output will be treated as sensitive evidence). For lab verification without leaking canary plaintext, `--canary-file` (a lab-validation helper, not part of the evidence pipeline) locates planted canary content by salted hashes — reports carry digests and offsets only, and the canary must be high-entropy because the salt is published with the report (`lab/spike.ps1 -CanaryFile` generates one). `--yara-file` adds content triage that is explicitly labelled as triage signal, never protocol evidence. Forensic output remains incomplete by nature: a memory scan can miss overwritten, compressed, fragmented, or non-JSON records (pages that cannot be read are reported as *unreadable*, not absent), and recovery does not by itself prove which human or agent initiated an action.

## Repository layout

```text
plugins/glasshouse/controlplane.py  Volatility 3 plugin
plugins/glasshouse/parsers/         Framework-neutral parsers and scanner
tools/gen_cdp_protocol.py           Regenerates the CDP method table from the official protocol definition
tests/                              Synthetic parser/scanner tests
docs/WRITEUP.md                     Contest write-up: story, before/after, negative control, limits
```

## Development checks

From the repository root:

```powershell
python -m pip install -r requirements-dev.txt
python -m pytest -q
python -m compileall plugins
```

The parser modules have no Volatility dependency and can be exercised independently. No captured memory sample is included yet. CI runs these checks on pushes and pull requests.

## Volatility usage (once validated)

Install Volatility 3, then use the repository's `plugins` directory as an additional plugin path:

```powershell
vol -p .\plugins -f .\mem.elf glasshouse.controlplane.ControlPlane
```

Use `--help` for plugin options. `--max-region-mb` marks large VADs in diagnostics; it no longer drops them. `--max-scan-mb` bounds unique bytes scanned per VAD, and any unscanned remainder is reported by byte count. `--all-hits` retains each instance and offset; the default aggregates duplicate actions. `--stats` logs candidate anchors, finder failures, parser rejections, and hits. The intended 14-column output includes process, role, role evidence, time, protocol, action, target, risk, flags, count, and memory offset. A time is shown only when it is present in a recovered record; otherwise it is unavailable. Memory offsets are not timestamps. Netscan observations have no memory offset. `--jsonl` can write full records to a JSON Lines file.

## Windows lab workflow

The Windows run has not yet been performed. To run the first end-to-end spike from a Windows host with a running VM and Guest Additions, follow [the lab prerequisites](lab/README.md), then use one invocation (adjust the VM and shared guest paths):

```powershell
.\lab\spike.ps1 -VmName "Glasshouse-Win11" -GuestRepoPath "C:\Glasshouse" -GuestPython "C:\Python311\python.exe" -CanaryUrl "http://10.0.2.2:8765/"
```

This creates `results/run-<timestamp>/` with the memory core, JSONL, summary, and logs. Do not describe Windows recovery as validated until a successful run directory has been reviewed. See [false-positive notes](docs/FALSE_POSITIVE_NOTES.md) and [the Windows lab guide](docs/LAB_WINDOWS.md). The install pin is `volatility3==2.28.2` — the framework is **Volatility 3 (volatility3 2.28.2)**: "Volatility 3" is the product name, "2.28.2" is the PyPI distribution version, and it is not "Volatility 2" or "3.28.2".

## Safety and privacy

Memory images can contain credentials and private data. Keep images and reports access-controlled. Redaction is a safety default, not a guarantee that all sensitive content is removed. Only analyze systems and memory images you are authorized to examine.
