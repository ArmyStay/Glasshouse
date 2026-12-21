# EX-004 report: Cridex ControlPlane run

> Historical compatibility record; see [validation notes](../../docs/VALIDATION_REAL_MEMORY.md) for the current submission evidence.

## Outcome

The analysis completed successfully, but Cridex contains no active browser process. The default ControlPlane command exited 0 and emitted a single candidate-selection coverage row; it recovered no browser automation artifacts. A supplemental all-process scan also exited 0, scanned 23 MiB, and emitted a single scan-coverage row with no protocol artifacts.

No Chrome, Edge, Firefox, or Internet Explorer PID or browser parent PID appears in `windows.pslist` or `windows.pstree`. The list-only run classified 17 processes and marked every one `selected=false`. The full per-process evidence, exact warning, process-layer error, and logs are in [FINAL_REPORT.md](FINAL_REPORT.md).

## Validation

| Check | Exit | Result |
|---|---:|---|
| `py -m pytest -q` | 0 | 220 passed |
| `py -m compileall -q plugins` | 0 | Completed |
| `windows.info` | 0 | Windows XP SP3, 32-bit, build 2600 |
| `windows.pslist` | 0 | 17 active processes; no browser |
| `windows.pstree` | 0 | No browser process or browser parent |
| ControlPlane `--list-processes --jsonl ...` | 0 | 18 rows: 17 candidate-selection rows and one empty-scope coverage row |
| ControlPlane default `--stats --jsonl ...` | 0 | One candidate-selection coverage row; zero artifact rows |
| Supplemental ControlPlane `--scope all --stats --jsonl ...` | 0 | One scan-coverage row; zero artifact rows |

Cridex is a 536,870,912-byte local image with SHA-256 `02a63be2fcf3a63446c3c8ca9151aff963f888204d141e46c6be60ddde7c3e8d`. The image, raw command logs, symbol cache, and JSONL results are ignored by Git; these two Markdown reports remain committable.
