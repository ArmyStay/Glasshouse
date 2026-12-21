# Reported real-memory validation

**Status:** The following results were reported by the user. The images and raw output are not included in this checkout and have not been independently reproduced here.

## First Windows image run: Cridex

A reported run used the 512 MiB Windows XP SP3 32-bit Cridex image with Volatility 3 2.28.2. The image is not a purpose-built browser-automation sample. `windows.info`, `windows.pslist`, and standalone `windows.cmdline` worked; `windows.info` also reported a missing VMEM metadata warning.

Glasshouse registered and ran. A `--scope all --stats` run scanned some process memory (for example, about 6.6 MB for explorer.exe), while some process-layer attempts failed with `TypeError`. Command-line lookups reported `SymbolError`. The plugin now passes the kernel symbol-table name instead of the kernel module name; this change has a synthetic regression test but has **not yet been retested on Cridex**. XP `netscan` correlation was skipped after `NotImplementedError`. An earlier default-scope run produced an empty JSONL file; its cause has not been established. No browser-automation artifacts were demonstrated.

The reported environment passed 173 synthetic tests; its exact repository revision was not established. These results do not establish end-to-end Windows validation. Next, rerun the command-line fix and use the new failure diagnostics (process source and parent layer/type) to inspect failing active and pool-scanned process objects before changing layer handling. A controlled modern Windows browser-automation image is still needed.

This checkout also includes EX-006, a fresh controlled Windows 11 run using
the current code. Volatility read the 4,438,817,548-byte image; the default
Glasshouse scan recovered one redacted `Input.insertText`, three
`Storage.getCookies` rows, CDP navigation/screenshot records, and four shared
named-pipe rows. The `node.exe` / headless Chrome pipe pairing is consistent
with debug transport or a stdio capture harness, not conclusive by itself.
The run emitted no sequence finding. Netscan was attempted but inconclusive:
64 objects were malformed/unreadable and no TCP debug listener was recovered.
See [`reports/exp 006/FINAL_REPORT.md`](../reports/exp%20006/FINAL_REPORT.md)
for commands, exit codes, process tree, hashes, logs, and exact row counts.

The EX-003 JSONL is a historical artifact whose `msedgewebview2` rows use
the older `browser` role label; it predates the `embedded_browser` role
split and should not be read as output from the current classifier.

The original EX-002 core is still absent. Its recorded digest therefore cannot
be independently verified from this checkout. Its 136-row JSONL is available;
the summary records separate hashes for the CRLF working-tree bytes and LF
Git-stored bytes.

## Earlier Linux process-memory report

The report supplied on 8 Dec 2026 describes Linux headless Chromium process-memory scans, **not** a Volatility run against a Windows memory image.

## Reported experiment

The supplied report describes scanning concatenated readable memory regions from Chromium 153 processes after two controlled activities: a Playwright-driven browser session and a raw CDP client. The framework-neutral scanner/parsers were run directly over those buffers; VAD classification, Windows process discovery, and Volatility `netscan` were not exercised.

Reported results from the initial code under test:

| Process dump | Approx. size | Reported recovery |
|---|---:|---|
| Raw CDP attacker client | 7 MiB | 8 of 8 commands; 14 total hits including events |
| Playwright Node driver | 121 MiB | 13 distinct API calls with wall-clock times and source locations; repeated hits de-duplicated |
| Browser / renderer | about 220 MiB each | No controller commands; a few browser events and a static JSON-like template |

The report also describes fixes tested against the same Linux dumps in a **separate working copy**: all 8 CDP commands and 13 Playwright calls remained recoverable, and nested Playwright CDP payloads were no longer counted as standalone CDP events. Those reported post-fix counts and results belong to that separate revision; they are not a claim that this checkout has been rerun against those dumps.

## Findings applied to this checkout

The supplied report identified concrete implementation risks. This checkout now includes corresponding code changes and synthetic tests for:

- **Short password field names:** `pw` is recognized in URL query keys and field hints, so a Playwright fill into `#pw` is masked.
- **Nested Playwright/CDP payloads:** the scanner parses Playwright frames first and suppresses nested CDP-shaped objects from being double-counted.
- **Python Playwright API names:** snake_case names such as `new_context` and `new_cdp_session` normalize to the common classification table.
- **Nested event data:** navigation URLs and `Target.attachedToTarget` target details are extracted.
- **Socket classification:** TCP endpoints are excluded from the listener pass; unconfirmed browser listeners are not labeled as debug ports. This has stand-in unit tests, not real-image validation.
- **Wall-clock time:** CDP `wallTime` is converted to milliseconds when it looks like epoch seconds. Monotonic CDP timestamps are not presented as wall-clock time.
- **Evidence offsets:** `Hit.offset` now identifies the opening brace of the recovered JSON record, rather than the anchor keyword.
- **Evaluation and privacy:** JavaScript in `functionDeclaration` and `scriptSource` is examined for sensitive API indicators; selectorless typed text is masked; extra HTTP header values are not copied into action details; Playwright `storageState` is classified as a storage read.

These changes pass local synthetic tests, but only a fresh run against the supplied original dumps could establish whether they reproduce the reported post-fix results.

## Sequence-rule caution

The current implementation has a timestamp-supported `new_origin_after_sensitive` rule and an address-co-occurrence fallback. The timestamp rule requires actual recovered wall-clock timestamps; the fallback explicitly does not infer chronology from memory offsets. Neither proves causation or that data was transmitted. See [SEQUENCE_RULES.md](SEQUENCE_RULES.md).

## Still unvalidated

- The reported Cridex run is partial and contains no browser; it does not validate browser recovery.
- VAD and Windows private/shared-region paths were exercised in EX-006 on one image. Its process scan covered 129 MiB with zero reported unreadable bytes; this is selected-process scan coverage, not full physical-image coverage.
- Netscan ran in EX-006 but was inconclusive: 64 malformed/unreadable objects and no recovered TCP debug listener.
- The Linux results cannot be generalized automatically to Windows Chrome/Edge or real AI browser extensions.

The Windows result demonstrates recovery on this controlled image; it does not establish general Windows coverage or prove that unrecovered actions did not occur.
