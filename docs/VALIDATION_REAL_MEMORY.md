# Reported real-process-memory validation

**Status:** This is a carefully qualified summary of the validation report supplied with the project on 8 Dec 2026. The underlying `.mem` dumps and raw output were not included in this checkout, so this agent has not independently rerun those experiments. They were Linux headless Chromium process-memory scans, **not** a Volatility run against a Windows memory image.

## Reported experiment

The supplied report describes scanning concatenated readable memory regions from Chromium 153 processes after two controlled activities: a Playwright-driven browser session and a raw CDP client. The framework-neutral scanner/parsers were run directly over those buffers; VAD classification, Windows process discovery, and Volatility `netscan` were not exercised.

Reported results from the initial code under test:

| Process dump | Approx. size | Reported recovery |
|---|---:|---|
| Raw CDP attacker client | 7 MB | 8 of 8 commands; 14 total hits including events |
| Playwright Node driver | 121 MB | 13 distinct API calls with wall-clock times and source locations; repeated hits de-duplicated |
| Browser / renderer | about 220 MB each | No controller commands; a few browser events and a static JSON-like template |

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

- No Windows memory image has been analyzed by this plugin.
- No VAD walk, Windows private/shared-region filtering, or full Volatility run has been validated end-to-end.
- The `netscan` path has only stand-in unit tests; socket behavior in a real dump remains to be checked.
- The Linux results cannot be generalized automatically to Windows Chrome/Edge or real AI browser extensions.

A controlled Windows VM experiment remains necessary before describing Glasshouse as validated for Windows memory forensics.
