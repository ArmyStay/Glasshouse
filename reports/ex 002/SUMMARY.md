# EXP-002 report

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

The run recovered the controller, browser, form input, CDP evaluate/cookie/screenshot actions, salted canary matches, and shared debug transport handles. The TCP socket-pair/listener gate remains unavailable in this capture.
