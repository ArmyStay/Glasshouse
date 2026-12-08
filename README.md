# Glasshouse

Glasshouse is a Volatility 3 plugin prototype for recovering browser automation control-plane traces from Windows memory. It normalizes Chrome DevTools Protocol (CDP) and Playwright records into a shared action timeline.

> **Prototype status:** protocol parsers and a synthetic-memory scanner are implemented. The adapter has been checked for discovery and CLI option registration against Volatility 3.28.2, but has not been run against a Windows memory image. Its optional `netscan` correlation is best-effort and depends on image/symbol support. The Linux feasibility spike and original research files referenced by the handoff were not included in this checkout.

## What it looks for

- Browser-driving clients and browser processes, with a default bias toward private process memory.
- CDP commands/events and Playwright API records that survive in process heaps.
- Navigation, input, script evaluation, cookie/storage access, page reads, screenshots, interception, permissions, and related actions.

Secret redaction is enabled by default. CDP text input is represented as a redacted marker and length; known credential-shaped strings and sensitive URL query values are masked. Forensic output remains incomplete by nature: a memory scan can miss overwritten, compressed, fragmented, or non-JSON records, and recovery does not by itself prove which human or agent initiated an action.

## Repository layout

```text
plugins/glasshouse/controlplane.py  Volatility 3 plugin
plugins/glasshouse/parsers/         Framework-neutral parsers and scanner
tests/                              Synthetic parser/scanner tests
```

## Development checks

From the repository root:

```powershell
python -m pip install -r requirements-dev.txt
python -m pytest -q
python -m compileall plugins
```

The parser modules have no Volatility dependency and can be exercised independently. No captured memory sample is included yet.

## Volatility usage (once validated)

Install Volatility 3, then use the repository's `plugins` directory as an additional plugin path:

```powershell
vol -p .\plugins -f .\mem.elf glasshouse.controlplane.ControlPlane
```

Use `--help` for plugin options. The intended output includes process, role, time, protocol, action, target, risk, flags, count, and memory offset. `--jsonl` can write full records to a JSON Lines file.

## Safety and privacy

Memory images can contain credentials and private data. Keep images and reports access-controlled. Redaction is a safety default, not a guarantee that all sensitive content is removed. Only analyze systems and memory images you are authorized to examine.
