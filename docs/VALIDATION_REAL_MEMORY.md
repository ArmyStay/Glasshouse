# Real-memory validation and interpretation

The experiment reports describe results supplied from the capture host. The
EX-002 JSONL is included for review; the Windows images and EX-005/EX-006 raw
outputs are retained locally and were not independently rerun in this checkout.

## Controlled Windows 11 runs

[EX-006](../reports/exp%20006/FINAL_REPORT.md) exercised default-scope
selection, VAD scanning and handle correlation against a controlled 4 GiB
Windows 11 VM image. Its final-code repeat used revision `e29d6ac` and the
same image, rather than a second independent capture. It emitted 124 rows:
86 CDP, 33 lifecycle, four shared-handle and one coverage row. These included
one redacted `Input.insertText` and three `Storage.getCookies` records;
multiple memory occurrences do not prove multiple user actions. No high-level
Playwright API row or sequence finding was recovered. The named-pipe evidence
is consistent with debug transport or a stdio capture harness. Netscan was
inconclusive: 64 malformed/unreadable objects and no TCP debug listener.

[EX-005](../reports/exp%20005/FINAL_REPORT.md) used ordinary Chrome browsing
without a running Playwright controller. It reported no high/critical or
sequence findings, but did report an informational WebView2 event and two
low-risk shared-handle rows. It did not start from a restored clean snapshot;
its very large mapping-gap and reservation estimates are not reliable
physical coverage measurements.

[EX-002](../reports/ex%20002/SUMMARY.md) predates the current code. Its
136-row JSONL is available in the repository with separate Git LF and Windows
CRLF hashes. Its original VM core is not in this checkout; its reported hash
cannot be independently verified here. [EX-003](../reports/ex%20003/SUMMARY.md)
did not establish a usable positive validation; its JSONL uses an older role
label and should not be treated as current classifier output.

## Cridex compatibility check

[EX-004](../reports/exp%20004/FINAL_REPORT.md) used Windows XP SP3 Cridex
with Volatility 3 2.28.2. `windows.pslist` and `windows.pstree` listed 17
active processes and no browser. Default scope selected none and emitted a
coverage row explaining the exclusions. A supplemental `--scope all` scan
reported 23 MiB scanned and no recovered browser-automation artifacts. This
image is not a browser-automation validation sample. One command-line read
reported a paged address followed by a fallback `SymbolError`; the VMEM
metadata warning also remains relevant.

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
