# EX-006: Windows 11 positive Playwright capture

> Controlled-image report. For submission packaging and remaining checks, see the [submission checklist](../../docs/SUBMISSION_CHECKLIST.md).

## Result

Captured the user-provisioned `Glasshouse-Win11` VM while its controlled Playwright agent was held open. The agent displayed the local canary page, filled the dummy marker, clicked the canary button, read the result/title, set/read the demo-only cookie, and requested a screenshot. The captured controller PID was 4676.

After Defender quarantine was cleared by the user and the exact dump restored, Volatility read the image and Glasshouse's default-scope scan recovered protocol evidence. Do not interpret this as 13 high-level Playwright API records: the trace contains CDP records and `playwright_lifecycle` records, and no `framework=playwright` rows.

## Environment and image

- Host Windows build: 10.0.26300; PowerShell 5.1.26100.10248.
- Guest: Windows 11 build 26100, 2 vCPU, 4096 MiB configured RAM.
- VirtualBox: 7.2.22 r175245; Guest Additions 7.2.22 r175245.
- Volatility distribution/framework: 2.28.2.
- Host Python used for Volatility: 3.14.5.
- Guest Python: 3.13; Playwright Chromium headless shell revision 1260.
- Dump size: 4,438,817,548 bytes.
- Dump SHA-256: `4E11D717EE8C6C36799A89AC3CF52F111C740CB1E2CCCC369618F2778B276F5C`.
- Dump and all run outputs remain in this ignored `results/` tree. No image or result was uploaded.

## Commands and exit codes

Preflight and capture command:

```powershell
.\lab\spike.ps1 -Python py -VmName 'Glasshouse-Win11' -GuestRepoPath 'C:\Glasshouse' -GuestPython '<guest Python 3.13 executable>' -CanaryUrl 'http://10.0.2.2:8765/' -ManualAgent
```

The guest agent was run from the shared folder:

```powershell
py -3.13 "\\VBOXSVR\GlasshouseRepo\demo\agent_session.py" --url http://10.0.2.2:8765/ --wait-for-enter
```

The first automated attempt stopped at `windows.info` because Defender blocked reads of the newly captured core. Defender identified it as `Backdoor:Linux/GetShell.I!MTB` (Severe) and quarantined it. The user restored the exact `mem.elf` from Protection History. No Defender setting or exclusion was changed. The runbook command itself therefore has a failed initial attempt; its first attempt's `verdict.json` is preserved and says `failed_criterion=windows.info`.

After restoration, the actual Volatility commands (separate stdout, stderr, and exit-code files for each) were:

```powershell
vol.exe -p .\plugins -f .\results\run-20261221-124341\mem.elf windows.info
vol.exe -p .\plugins -f .\results\run-20261221-124341\mem.elf windows.pslist
vol.exe -p .\plugins -f .\results\run-20261221-124341\mem.elf windows.pstree
vol.exe -p .\plugins -f .\results\run-20261221-124341\mem.elf glasshouse.controlplane.ControlPlane --stats --jsonl .\results\run-20261221-124341\glasshouse-fixed.jsonl
vol.exe -p .\plugins -f .\results\run-20261221-124341\mem.elf glasshouse.controlplane.ControlPlane --list-processes --jsonl .\results\run-20261221-124341\retry-selection.jsonl
```

The exact expanded invocation paths and raw stdout/stderr remain in the ignored run logs. Exit codes: `windows.info=0`, `windows.pslist=0`, `windows.pstree=0`, corrected default Glasshouse scan `=0`, process listing `=0`. The first default Glasshouse attempt exited `1` due to `KeyError: 'vad_commit_charge_bytes'` in coverage rendering. `coverage_record()` was corrected to return the VAD charge values separately from physical scan coverage; the same image then completed.

Validation commands after the code correction:

```powershell
py -m pytest -q
py -m compileall -q plugins
```

Results: **223 passed in 7.60s**; compileall exit **0**.

## Process tree and Glasshouse selection

`windows.pslist` and `windows.pstree` show:

| PID | Parent | Image | Evidence |
|---:|---:|---|---|
| 9008 | 7788 | `py.exe` | Guest launch wrapper for the shared-folder agent |
| 4676 | 9008 | `python.exe` | Playwright controller; held-open PID printed by guest |
| 1524 | 4676 | `node.exe` | Playwright's bundled `run-driver` process |
| 8392 | 1524 | `chrome-headless-shell.exe` | Browser main process; Volatility truncates displayed image name to `chrome-headles` |
| 3364 | 8392 | `chrome-headless-shell.exe` | GPU child |
| 4280 | 8392 | `chrome-headless-shell.exe` | Utility/network child |
| 8124 | 8392 | `chrome-headless-shell.exe` | Renderer child |

The Glasshouse scan ran with default `--scope auto` and no `--scope all`. Normal-run recovered rows are from controller PIDs 4676 and 1524, browser PIDs 8392 and 8124, plus handle rows attributed to PID 1524. It scanned the agent, driver, browser main/renderer, and six Edge WebView processes. Glasshouse assigned controller roles to the Python agent and Node driver and browser roles to PIDs 8392 and 8124. `node.exe` was identified as Playwright's bundled driver by its process relationship and recovered protocol data, not merely by filename.

The separate `--list-processes` mode emitted 141 JSONL rows, including a summary and 140 process classifications, but marked zero selected. For this mode it records `cmdline_not_attempted_listing_only`; it is a names-only provisional listing. In that listing PID 4676 (`python.exe`) and 1524 (`node.exe`) are labelled runtime and selected=false with `runtime_image_name,parent_is_runtime,no_controller_marker,cmdline_not_attempted_listing_only,active_process_list_only,scope_no_matching_signal`. Browser PIDs 8392, 3364, 4280 and 8124 are selected=false/uncertain with `cmdline_not_attempted_listing_only,active_process_list_only,scope_no_matching_signal` (PID 8392 additionally has `parent_is_runtime`). This listing does not represent normal-scan selection; the full scan did select and scan the demonstrated processes. Treat the listing mismatch as a limitation of the provisional mode.

## Findings and coverage

The corrected default run emitted **124 JSONL rows**:

- 86 `cdp` rows.
- 33 `playwright_lifecycle` rows.
- 4 shared-handle transport rows.
- 1 scan-coverage row.
- 0 `framework=playwright` rows and 0 sequence-rule rows.

Concrete recovered examples from Node PID 1524:

- `Input.insertText`, action `type`, medium risk, value `[REDACTED:typed-input len=47]`.
- `Storage.getCookies`, action `read_cookies`, high risk (3 rows; duplicate in-memory occurrences do not establish three separate user reads).
- `Page.navigate` to `http://10.0.2.2:8765/` (1 row).
- `Page.captureScreenshot` (3 rows). Python PID 4676 also had one screenshot CDP row.

Four handle rows connect Node PID 1524 and Chromium PID 8392 through named `uv\\...-1524` pipes. They support a shared debug-pipe transport claim, with the parser's explicit caveat that the pattern is consistent with Chrome's remote-debugging pipe **or a stdio capture harness**. This is handle evidence; it does not prove a user action by itself.

The scan-coverage row reports **129 MiB scanned, 0 MiB unreadable**, zero scan truncations, 31 VADs with unknown commit charge, and 246,697,984 bytes of summed VAD commit charge. Commit charge is separate virtual VAD accounting and is not a scan-byte denominator. There were 64 malformed/unreadable netscan objects. Netscan was attempted, not skipped; the warning is `Glasshouse ignored 64 malformed/unreadable netscan objects`.

Other warnings: seven ambiguous PID generations were conservatively excluded; 25 process command-line reads were unavailable (paged or swapped memory). Selected-process scanner warnings show zero invalid-region bytes, read-error bytes, empty-read bytes, parser errors, and finder errors. The command-line warnings concern additional system processes and do not negate the recovered session processes.

## Artifact index

- `mem.elf`: original captured image, user-restored after Defender quarantine.
- `retry-commands.txt`: retry command lines.
- `retry-*.stdout.log`, `retry-*.stderr.log`, `retry-*.exit-code.txt`: outputs and statuses for help, Volatility, and selection commands.
- `glasshouse-fixed-command.txt`, `glasshouse-fixed.stdout.log`, `glasshouse-fixed.stderr.log`, `glasshouse-fixed.exit-code.txt`, `glasshouse-fixed.jsonl`: corrected full default-scope run.
- `retry-selection.*`: provisional process-list output.
- `retry-run.py`, `selection-run.py`, `glasshouse-after-fix.py`, `plugin-help.py`: exact Python subprocess wrappers used to keep stdout/stderr separate on Windows PowerShell 5.1.
- Original `console.log`, `windows-info.log`, and failed `verdict.json`: Defender-blocked first attempt.

The image and outputs contain memory-resident system data and remain local. No claim is made that absent Playwright API rows or sequence findings prove those operations did not occur.

## Final-code repeat (2026-12-21)

The EX-002 core is not present in the checkout, so the final-code repeat used
the existing EX-006 `mem.elf` again. The source revision was
`e29d6ac187ee5e5b3110e489f21cee7d11193970` (`Positive Windows run completed`).
No code was changed after this scan. The dump was 4,438,817,548 bytes with
SHA-256 `4E11D717EE8C6C36799A89AC3CF52F111C740CB1E2CCCC369618F2778B276F5C`.

From the repository root, using the installed Volatility entry point:

```powershell
vol.exe -p .\plugins -f .\results\run-20261221-124341\mem.elf glasshouse.controlplane.ControlPlane --stats --jsonl .\results\run-20261221-124341\recheck-e29d6ac\glasshouse.jsonl
```

Exit code: **0**. Stdout, stderr, exit code, and the exact expanded command
are retained in the ignored
`results/run-20261221-124341/recheck-e29d6ac/` directory. The repeat emitted
124 rows: 86 CDP, 33 `playwright_lifecycle`, four kernel shared-handle rows,
and one coverage row. It recovered one redacted `Input.insertText`, three
`Storage.getCookies` rows, one `Page.navigate`, and four handle rows. There
were zero `framework=playwright` rows and zero sequence findings. Netscan
remained inconclusive: 64 malformed/unreadable objects and no recovered TCP
debug listener. The four named-pipe rows remain consistent with debug
transport or a stdio capture harness, not conclusive proof of transport use.

