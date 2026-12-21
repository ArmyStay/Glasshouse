# EXP-002 report

> Historical positive run; the later [EX-006 report](../exp%20006/FINAL_REPORT.md) describes a separate Windows image and final-code repeat.

- Run: `run-20261215-192110`
- VM: `Glasshouse-Win11`
- Driver/controller: unlabelled `python.exe`, PID 3736
- Browser/controller runtime: `node.exe`, PID 4020
- Canary marker: `glasshouse-0d14f1e9-81ff-440b-b1cc-5d5cc9b4487f`
- JSONL records: 136
- Canary matches: 6
- Recovered fill/input: `Input.insertText` (1)
- Recovered `Runtime.evaluate`: 2
- Recovered `Storage.getCookies`: 3
- Recovered `Page.captureScreenshot`: 4
- Shared named-pipe transport evidence: 4 handle rows
- Socket-pair gate: not recovered (`debug_client_pairing` rows: 0)
- TCP debug-listener gate: not recovered (`TCP.debug_listener` rows: 0)
- Scanner stats: `read_error_bytes=0`, `empty_read_bytes=0`, `finder_errors=0`, `parser_errors=0`
- Scan coverage: 108 MiB scanned, 0 MiB unreadable

## Artifact provenance

- The checked-in 136-row JSONL is
  `reports/ex 002/results.jsonl`.
- Published JSONL SHA-256 is for the Windows working-tree CRLF bytes (142,665 bytes):
  `e4c82834b5eb0b35282df5b82c90923267feb2cdc050037c7611d0e949d13c4b`.
- The Git-stored LF blob is 142,529 bytes and has this SHA-256:
  `6cce8b9daa53bcdea110aa06623d8d4e1e58051f97c1897abf2b752d3e5c69b7`.
- Original EX-002 core from `run-20261215-192110`:
  `EE4F48F4455AAE3C8EFD5C1F4FAAB62E7987A3349AD2A583186898394C098811`
  (4,438,817,548 bytes).
- The original VM core/dump file is not present in this checkout, so it cannot
  be hashed or reproduced locally here. Preserve the original core before
  moving or deleting the VM evidence.
- The exact Glasshouse invocation shape recorded by the lab is:

```powershell
vol.exe -p .\plugins -f <core-path> glasshouse.controlplane.ControlPlane --jsonl <run-dir>\results.jsonl --stats --canary-file <canary-path> --image-capture-time <utc-iso>
```

Repeat this run only with the original core and a matching checkout. Record
the core SHA-256, Volatility version, plugin Git commit, Python version,
browser version, and guest OS build beside the resulting JSONL.

The run recovered the controller, browser, form input, CDP evaluate/cookie/screenshot actions, salted canary matches, and shared debug transport handles. The TCP socket-pair/listener gate remains unavailable in this capture.
