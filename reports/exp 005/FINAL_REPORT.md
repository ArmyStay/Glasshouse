# EX-005: Windows Chrome negative control

## Result

This is a local negative-control run from the current Windows 11 VM state. The requested live reset snapshot did not complete earlier (`VERR_VM_UNEXPECTED_UNSTABLE_STATE`), and the old clean baseline was not restored so the installed Python environment would remain intact. Therefore this run is **not** a fresh-snapshot control. Before the test Chrome launch, tasklist already showed 11 Chrome processes and no Python process; a new Chrome window was opened with an isolated temporary profile. No Playwright/controller process was running at capture.

The capture contains no high or critical rows and no sequence-rule rows. It has no typed-input row and no `Storage.getCookies` row. It does contain one informational `Page.loadEventFired` row for `msedgewebview2` PID 4176, plus two low-risk shared-handle rows from Chrome processes. Those handle rows name `iprt-pipe` objects shared with `VBoxService`; they are not debug-shaped and do not establish an automation transport. The WebView2 event does not identify the test Chrome as automated, so this run does not demonstrate recovered browser automation.

## Guest and capture

- VM: `Glasshouse-Win11`, Windows 11, build 26100; Volatility reports capture time `2026-12-20 20:51:56+00:00`.
- Guest Python 3.12.10, Playwright 1.66.0; Chromium cache directories `chromium-1259` and `chromium_headless_shell-1259`.
- Guest canary request to `http://10.0.2.2:8765/`: HTTP 200 and expected title, exit 0.
- Normal Chrome launch used a separate temporary profile and no debugging or automation flags. Launch exit 0. `tasklist` immediately before capture showed Chrome processes and no `python.exe`.
- Dump: `negative-control/mem.elf`, 4,438,817,548 bytes.
- SHA-256: `6D30853F9AF6B88BCE601FD279B21E82DDBCC7B31BDDDA57C0D5FBC833773E76`.
- No submission archive was created, so there is no archive hash.

## Browser process evidence

`windows.pslist` and `windows.pstree` agree on these roots and parents:

| Root PID | Parent PID | Parent process | Child Chrome/WebView PIDs |
|---:|---:|---|---|
| 4552 (`chrome.exe`) | 4480 | `explorer.exe` | 7920, 2964, 3972, 7880, 3832, 5728, 5160, 7896, 4680, 8240, 6956 |
| 8376 (`chrome.exe`, isolated negative profile) | 8788 | `VBoxService.ex` | 864, 5812, 4780, 5188, 7976, 6628, 8184 |
| 6460 (`msedgewebview2`) | 5552 | `SearchHost.exe` | 7144, 6540, 7120, 4176, 5660 |

The single CDP-shaped event is from WebView2 PID 4176, a child of WebView2 PID 6460. The Glasshouse rows do not tie it to the test Chrome or a controller.

## Selection, findings, and coverage

The list-only JSONL has **148 `candidate-selection` rows**: 23 selected and 125 excluded. The 20 Chrome rows were selected by browser-image and parent/child evidence. Three contextual rows were also selected: PID 2016 (`updater.exe`, parent is Chrome PID 8376), PID 4480 (`explorer.exe`, parent of Chrome PID 4552), and PID 8788 (`VBoxService.ex`, parent of Chrome PID 8376). The 125 excluded uncertain rows carry `no_role_evidence`, `cmdline_not_attempted_listing_only`, `active_process_list_only`, and `scope_no_matching_signal`. Listing mode did not attempt command lines.

The normal default-scope `glasshouse.jsonl` has **4 rows**: one `scan-coverage` row and three recovered-artifact rows (one informational WebView2 event and two low-risk handle rows). It has zero high/critical rows, zero sequence-rule rows, zero typed-input rows, zero cookie-read rows, and zero `TCP.debug_listener` rows. Scope was left at its default (`auto`); no `--scope all` was used. Because netscan reported 107 malformed/unreadable objects, the absence of a listener row is inconclusive.

### Coverage and netscan limitations

Coverage accounting needs qualification. The JSONL records 405,245,952 bytes (386 MiB) actually scanned and 0 bytes classified as unreadable. It also reports 76,910,115,454,976 bytes (about 73,347,202 MiB) of unclassified mapping gaps and 4,659,544 MiB as reserved-but-uncommitted. These two very large totals are **suspect and must not be treated as accurate image coverage or measured guest memory**. They are derived by summing per-process VAD sizes against layer mapping segments and VAD commit metadata; the run did not independently validate those estimates, and the aggregate gap is far larger than the 4 GiB VM allocation. The counters may reflect virtual-address reservations/accounting behavior and mapping semantics rather than missing physical dump bytes. The defensible observation is that the scanner read 386 MiB across selected process regions with no read failures classified; the run does not establish broad or complete memory coverage. No anchor budget was exhausted and no truncated regions were reported.

Netscan was attempted, not skipped, but emitted `Glasshouse ignored 107 malformed/unreadable netscan objects`. The implementation aggregates per-object exceptions without recording their exception types or object identities, so the run cannot establish what those 107 objects were or whether relevant socket evidence was among them. The lack of a listener row is therefore inconclusive; it is not evidence that no debug-port activity existed.

Diagnostics include 13 command-line-unavailable warnings for PIDs `4, 100, 828, 2152, 540, 3960, 2016, 9036, 5100, 7024, 8296, 6616, 5656`, each due to `PagedInvalidAddressException; kernel:SymbolError`. PID 596 had two process generations; ambiguous pool remnants were excluded. Netscan was attempted, not skipped; it ignored 107 malformed/unreadable objects. No listener row was emitted, but this is inconclusive given the object errors.

## Commands and exit codes

All command stdout, stderr, and exit-code files are in `reports/exp 005/negative-control/`. Passwords were supplied through a temporary password file and are not recorded here.

| Command | Exit |
|---|---:|
| `py -m pytest -q` | 0 (220 passed in 6.37s) |
| `py -m compileall -q plugins` | 0 |
| `VBoxManage guestcontrol Glasshouse-Win11 start --exe "C:\Program Files\Google\Chrome\Application\chrome.exe" --username <guest-user> --passwordfile <temporary> --timeout 30000 -- --user-data-dir=C:\Users\<guest-user>\AppData\Local\Temp\GlasshouseExp005Negative --no-first-run --new-window http://10.0.2.2:8765/` | 0 |
| `VBoxManage guestcontrol Glasshouse-Win11 run --exe C:\Windows\System32\tasklist.exe --username <guest-user> --passwordfile <temporary> --timeout 30000 -- /FO CSV /NH` | 0 |
| `VBoxManage debugvm Glasshouse-Win11 dumpvmcore --filename "reports\exp 005\negative-control\mem.elf"` | 0 |
| `vol.exe --cache-path "reports\exp 004\vol-cache" -q -f "reports\exp 005\negative-control\mem.elf" windows.info` | 0 |
| `vol.exe --cache-path "reports\exp 004\vol-cache" -q -f "reports\exp 005\negative-control\mem.elf" windows.pslist` | 0 |
| `vol.exe --cache-path "reports\exp 004\vol-cache" -q -f "reports\exp 005\negative-control\mem.elf" windows.pstree` | 0 |
| `vol.exe --cache-path "reports\exp 004\vol-cache" -q -f "reports\exp 005\negative-control\mem.elf" -p plugins glasshouse.controlplane.ControlPlane --stats --jsonl "reports\exp 005\negative-control\glasshouse.jsonl"` | 0 |
| `vol.exe --cache-path "reports\exp 004\vol-cache" -p plugins -q -f "reports\exp 005\negative-control\mem.elf" glasshouse.controlplane.ControlPlane --list-processes --jsonl "reports\exp 005\negative-control\process-listing.jsonl"` | 0 |
| `Get-FileHash "reports\exp 005\negative-control\mem.elf" -Algorithm SHA256` | 0 |

The guest `py -m pip install playwright` output said Playwright 1.66.0 was already satisfied; `py -m playwright install chromium` returned without an error message. Their exact exit codes were not captured. `VBoxManage debugvm --help` returned 2 because no debug subcommand was supplied; its usage showed `debugvm <vm> dumpvmcore --filename=...`, which was then used successfully.

## Retained files

The dump, JSONL, stdout/stderr, exit-code files, and hash text are local under `reports/exp 005/negative-control/` and ignored by Git. This report is the only EX-005 file intended for Git. At the time of EX-005, no upload or external sharing had been performed and a positive spike had not yet been run. The later [EX-006 report](../exp%20006/FINAL_REPORT.md) documents a positive capture.\n