# EX-004: Cridex default-scope validation

> Historical experiment record; commands, branch names and environment describe the run at that time. See [validation notes](../../docs/VALIDATION_REAL_MEMORY.md) for the current summary.

## Result

The requested branch changes are present in the checked-out history: `c16e5bd` and `89a2f67` are ancestors of `HEAD` (`1e8bac0`); `origin/arena/6af40e93-glasshouse` points to `89a2f67`. The local branch is `main`, one commit ahead of `origin/main`.

The Cridex image was not present in the repository or the checked Downloads/Desktop locations, so the public [Volatility Foundation sample mirror](https://huggingface.co/datasets/jhenning/dfir-validation-data/blob/main/cridex.vmem) was downloaded to `reports/exp 004/cridex.vmem`. Size: 536,870,912 bytes (512 MiB). SHA-256: `02a63be2fcf3a63446c3c8ca9151aff963f888204d141e46c6be60ddde7c3e8d` (matches the mirror's published digest). The image, `.txt` logs, JSONL results, and symbol cache are excluded by `.gitignore`; Markdown reports remain trackable.

Volatility identified 32-bit Windows XP SP3 (build 2600). `windows.pslist` and `windows.pstree` show no browser processes. The sample has 17 active process rows; the only interactive user process in the listing is `reader_sl.exe` PID 1640, parent PID 1484 (`explorer.exe`). The list-only ControlPlane run selected none, and the normal default-scope run consequently scanned no processes and recovered no browser automation artifacts.

## Checks and commands

| Command | Exit | Result |
|---|---:|---|
| `py -m pytest -q` | 0 (final rerun) | 220 passed in 4.30s (an earlier successful rerun took 7.69s) |
| `py -m compileall -q plugins` | 0 | Completed |
| `vol.exe -h` | 1 (initial PATH lookup) | `vol.exe` was not on PATH; rerun with its installed full path. |
| `py -m glasshouse.controlplane --help` | 1 | `ModuleNotFoundError: No module named 'glasshouse'`; ControlPlane is a Volatility plugin, not a standalone module CLI. |
| `vol.exe -p plugins glasshouse.controlplane.ControlPlane --help` | 0 | Confirmed plugin syntax/options. |
| `vol.exe -f cridex.vmem windows.info` | 0 | Windows XP SP3, 32-bit, PAE. |
| `vol.exe -f cridex.vmem windows.pslist` | 0 | 17 active process rows. |
| `vol.exe -f cridex.vmem windows.pstree` | 0 | Same active processes and parent relationships. |
| `vol.exe -f cridex.vmem glasshouse.controlplane.ControlPlane --list-processes --jsonl process-listing.jsonl` | 0 | 17 process classification rows plus one coverage row. |
| `vol.exe -f cridex.vmem glasshouse.controlplane.ControlPlane --stats --jsonl results-default.jsonl` | 0 | Default `scope=auto`; one coverage row, no artifact rows. |

The first pytest attempt was blocked by sandbox access errors under pytest's default temp directory (six setup errors). A workspace-local `--basetemp` retry still hit Windows `WinError 5` during cleanup. The exact requested command was then rerun with approved access and passed. The first Volatility attempts could not write symbol files to the default cache; the final successful runs used `--cache-path reports/exp 004/vol-cache` with approved access. The VMEM lacks accompanying `.vmss`/`.vmsn` metadata, which Volatility warns may be required for some VMEM captures; all three requested Windows plugins nevertheless completed successfully.

The installed executable is `C:\Users\NAEHA\AppData\Local\Python\pythoncore-3.14-64\Scripts\vol.exe` (Volatility 3 Framework 2.28.2). The plugin was loaded with `-p plugins`. Each command's final stdout, stderr, and exit code is retained in this directory. The two ControlPlane commands omitted `--scope`, so the default `auto` scope was used; `--scope all` was not used.

The successful Volatility invocations (stdout/stderr redirected to the matching files listed below, with `$LASTEXITCODE` retained in each `.exit.txt`) were:

```powershell
& 'C:\Users\NAEHA\AppData\Local\Python\pythoncore-3.14-64\Scripts\vol.exe' --cache-path 'reports\exp 004\vol-cache' -q -f 'reports\exp 004\cridex.vmem' windows.info
& 'C:\Users\NAEHA\AppData\Local\Python\pythoncore-3.14-64\Scripts\vol.exe' --cache-path 'reports\exp 004\vol-cache' -q -f 'reports\exp 004\cridex.vmem' windows.pslist
& 'C:\Users\NAEHA\AppData\Local\Python\pythoncore-3.14-64\Scripts\vol.exe' --cache-path 'reports\exp 004\vol-cache' -q -f 'reports\exp 004\cridex.vmem' windows.pstree
& 'C:\Users\NAEHA\AppData\Local\Python\pythoncore-3.14-64\Scripts\vol.exe' --cache-path 'reports\exp 004\vol-cache' -p plugins -q -f 'reports\exp 004\cridex.vmem' glasshouse.controlplane.ControlPlane --list-processes --jsonl 'reports\exp 004\process-listing.jsonl'
& 'C:\Users\NAEHA\AppData\Local\Python\pythoncore-3.14-64\Scripts\vol.exe' --cache-path 'reports\exp 004\vol-cache' -p plugins -q -f 'reports\exp 004\cridex.vmem' glasshouse.controlplane.ControlPlane --stats --jsonl 'reports\exp 004\results-default.jsonl'
```

## Process evidence and selection

The `windows.pslist` PID/PPID pairs, corroborated by the tree output, are:

| PID | PPID | Process | Listed selected | List-only exclusion reasons |
|---:|---:|---|:---:|---|
| 4 | 0 | System | false | `no_role_evidence`; `cmdline_not_attempted_listing_only`; `active_process_list_only`; `scope_no_matching_signal` |
| 368 | 4 | smss.exe | false | `no_role_evidence`; `cmdline_not_attempted_listing_only`; `active_process_list_only`; `scope_no_matching_signal` |
| 584 | 368 | csrss.exe | false | `no_role_evidence`; `cmdline_not_attempted_listing_only`; `active_process_list_only`; `scope_no_matching_signal` |
| 608 | 368 | winlogon.exe | false | `no_role_evidence`; `cmdline_not_attempted_listing_only`; `active_process_list_only`; `scope_no_matching_signal` |
| 652 | 608 | services.exe | false | `no_role_evidence`; `cmdline_not_attempted_listing_only`; `active_process_list_only`; `scope_no_matching_signal` |
| 664 | 608 | lsass.exe | false | `no_role_evidence`; `cmdline_not_attempted_listing_only`; `active_process_list_only`; `scope_no_matching_signal` |
| 824 | 652 | svchost.exe | false | `no_role_evidence`; `cmdline_not_attempted_listing_only`; `active_process_list_only`; `scope_no_matching_signal` |
| 908 | 652 | svchost.exe | false | `no_role_evidence`; `cmdline_not_attempted_listing_only`; `active_process_list_only`; `scope_no_matching_signal` |
| 1004 | 652 | svchost.exe | false | `no_role_evidence`; `cmdline_not_attempted_listing_only`; `active_process_list_only`; `scope_no_matching_signal` |
| 1056 | 652 | svchost.exe | false | `no_role_evidence`; `cmdline_not_attempted_listing_only`; `active_process_list_only`; `scope_no_matching_signal` |
| 1220 | 652 | svchost.exe | false | `no_role_evidence`; `cmdline_not_attempted_listing_only`; `active_process_list_only`; `scope_no_matching_signal` |
| 1484 | 1464 | explorer.exe | false | `no_role_evidence`; `cmdline_not_attempted_listing_only`; `active_process_list_only`; `scope_no_matching_signal` |
| 1512 | 652 | spoolsv.exe | false | `no_role_evidence`; `cmdline_not_attempted_listing_only`; `active_process_list_only`; `scope_no_matching_signal` |
| 1640 | 1484 | reader_sl.exe | false | `no_role_evidence`; `cmdline_not_attempted_listing_only`; `active_process_list_only`; `scope_no_matching_signal` |
| 788 | 652 | alg.exe | false | `no_role_evidence`; `cmdline_not_attempted_listing_only`; `active_process_list_only`; `scope_no_matching_signal` |
| 1136 | 1004 | wuauclt.exe | false | `no_role_evidence`; `cmdline_not_attempted_listing_only`; `active_process_list_only`; `scope_no_matching_signal` |
| 1588 | 1004 | wuauclt.exe | false | `no_role_evidence`; `cmdline_not_attempted_listing_only`; `active_process_list_only`; `scope_no_matching_signal` |

There are **no actual browser PIDs or browser parent PIDs** in either Volatility process output. The list-only reasons above reflect that listing mode deliberately does not inspect command lines. In the normal run, pool scanning found a second generation for each of these 17 PIDs; all ambiguous remnants were excluded. The 34-generation inventory then had 17 `pid_collision_excluded` entries and 17 active rows with `no_role_evidence` and `scope_no_matching_signal`.

Exact empty-scope warning from the normal run:

```text
WARNING volatility3.plugins.glasshouse.controlplane: Glasshouse no candidates: scope=auto total_processes=34 cmdline_unavailable=1 reasons={'pid_collision_excluded': 17, 'no_role_evidence': 17, 'scope_no_matching_signal': 17}
```

The associated command-line/process-layer warning was:

```text
WARNING volatility3.plugins.glasshouse.controlplane: Glasshouse PID 4 command line unavailable (symbol_table_name1:PagedInvalidAddressException; kernel:SymbolError)
```

The process-listing JSONL has **18 rows**: 17 `candidate-selection` process classification rows (all `selected=false`) and one `candidate-selection` coverage row (`candidate_selection.empty`). The default-scope JSONL has **1 row**, the `candidate_selection.empty` coverage row. It has **zero recovered artifact rows**. Thus neither file contains evidence that browser automation was recovered.

Netscan was skipped because the ControlPlane only invokes its netscan correlation when there are selected candidates; there were zero candidates in default scope. No netscan-derived rows were emitted. This is a candidate-selection skip, not evidence that the image contained no network sockets.

## Supplemental scan requested after EX-004

To check whether the empty default scope was hiding data in non-browser processes, a separate `--scope all --stats` scan was run against the same Cridex image. This was supplemental; the primary run above remains default `scope=auto`.

```powershell
& 'C:\Users\NAEHA\AppData\Local\Python\pythoncore-3.14-64\Scripts\vol.exe' --cache-path 'reports\exp 004\vol-cache' -p plugins -q -f 'reports\exp 004\cridex.vmem' glasshouse.controlplane.ControlPlane --scope all --stats --jsonl 'reports\exp 004\cridex-scope-all-supplemental.jsonl'
```

Exit code: **0**. The JSONL contains **1 `scan-coverage` row and 0 recovered artifact rows**. Its coverage detail is `scanned 23 MiB; 0 MiB unreadable (no classified unreadable pages); 20 MiB unclassified mapping gaps (may include reserved space); 568 MiB reserved but never committed (cannot contain data)`. It emitted no CDP, Playwright, BiDi, MCP, handle, netscan, or sequence-rule rows. This confirms the scanner ran across the selected processes; it does not establish browser activity in Cridex.

An existing, separate Windows 11 raw capture (`reports/ex 003/GH-EX003.raw`) was also checked with Volatility. `windows.info`, `windows.pslist`, and `windows.pstree` exited 0, but the process output contained no Chrome or Edge rows. It is not the Cridex image and does not change the Cridex result.

## Retained outputs

- `windows.info.stdout.txt`, `windows.info.stderr.txt`, `windows.info.exit.txt`
- `windows.pslist.stdout.txt`, `windows.pslist.stderr.txt`, `windows.pslist.exit.txt`
- `windows.pstree.stdout.txt`, `windows.pstree.stderr.txt`, `windows.pstree.exit.txt`
- `process-listing.stdout.txt`, `process-listing.stderr.txt`, `process-listing.exit.txt`, `process-listing.jsonl`
- `results-default.stdout.txt`, `results-default.stderr.txt`, `results-default.exit.txt`, `results-default.jsonl`
- `cridex-scope-all-supplemental.stdout.txt`, `cridex-scope-all-supplemental.stderr.txt`, `cridex-scope-all-supplemental.exit.txt`, `cridex-scope-all-supplemental.jsonl`
- `existing-win11-windows.*.stdout.txt`, `existing-win11-windows.*.stderr.txt`, `existing-win11-windows.*.exit.txt`
- `cridex.vmem` and downloaded symbols are local evidence files excluded from Git.
