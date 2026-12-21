# Linux raw-dump demo

## Result

Ran on 2026-12-21 in the user-provisioned `glasshouse-lab` Ubuntu 24.04 Docker container. The demo created an ephemeral loopback canary page, exercised Playwright Chromium, captured writable private anonymous mappings from the live Playwright controller and Chromium browser processes through `/proc/<pid>/mem`, and scanned those concatenated process heaps with Glasshouse's framework-neutral `MemoryScanner`.

The scanner recovered all **8/8 explicitly issued CDP commands** from the Playwright controller heap. It recovered **0/13 expected high-level Playwright API calls**. Chromium contributed three additional `Page.lifecycleEvent` rows. The 457 JSONL rows therefore comprise parser findings, not 457 unique user actions: they include CDP events, CDP responses, lifecycle events, and the eight requested commands. No high-level Playwright call row supports claims about typed input, cookie retrieval, or screenshot API calls in this run.

The zero Playwright API result is a real miss. The current scanner's Playwright parser expects serialized objects containing `metadata.apiName`; this Node Playwright run did not expose such records in either captured heap. This experiment does not validate Windows process discovery, Volatility, full system-memory coverage, or recovery from a complete RAM image. The files are partial process heaps containing writable private anonymous mappings only.

## Reproduction

The source files are `demo/linux_raw_dump.py` and `demo/linux_raw_session.cjs`. The container had Python 3.12.3, Node 22.24.0, Playwright 1.66.1, and its matching Chromium installed. From the repository root, after provisioning those dependencies and copying the project and demo files into `/opt/glasshouse` in the container, the exact run command was:

```sh
docker exec glasshouse-lab sh -lc 'cd /opt/glasshouse && /opt/ghvenv/bin/python demo/linux_raw_dump.py --output /tmp/glasshouse-raw-demo-5'
```

Exit code: **0**. Stdout:

```text
CDP recovered: 8/8
Playwright calls recovered: 0/13
playwright-controller PID 10256: 162406400 bytes -> playwright-controller.raw.gz
chromium-browser PID 10268: 259969024 bytes -> chromium-browser.raw.gz
Results: /tmp/glasshouse-raw-demo-5/results.json
```

The `results.jsonl` file has **457 rows**. Scanner reports show zero read errors for both processes. The 8/8 command set is `Page.enable`, `Runtime.enable`, `Network.enable`, `Runtime.evaluate`, `Storage.getCookies`, `Browser.getVersion`, `Page.captureScreenshot`, and `Page.navigate`. The recovered high-level Playwright call list is empty.

## Artifacts

- `playwright-controller.raw.gz`: 14,139,128-byte compressed partial heap.
- `chromium-browser.raw.gz`: 1,043,198-byte compressed partial heap.
- `results.json`: scanner output and summary included in the repository. The 457-row `results.jsonl` is referenced from the local run and is not included in the repository.

SHA-256:

```text
D1C09C9D92B39BEBA29A518ECB80D50B4088A234E40229B2E47E46F645EE0024  playwright-controller.raw.gz
9D89FB3DC89A78CB81344FFDC91E1A8B0C01B47F8B3BA4CCE13D9694FC9440AE  chromium-browser.raw.gz
```

These are reported as controlled demo heaps containing a generated canary and demo cookie, rather than a user's browsing profile. The scanner output applies its normal redaction, which is best-effort. Treat the compressed heaps as sensitive memory artifacts.

## Publication review

The two heap files were intentionally published as reproducibility artifacts
for this controlled demo. A decompression-level text scan found no email
addresses or secret/password-label indicators. The controller heap contained
the generated `glasshouse-raw-*` marker and `raw-demo-only-*` cookie; the
browser heap contained loopback-demo and runtime strings. They should still
be handled as memory artifacts, and the report identifies them as demo-process heaps rather than full snapshots.
A text scan alone cannot guarantee that memory contains no private data.
