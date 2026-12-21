# EX-003 report

> Historical experiment record. For the current submission evidence, see [validation notes](../../docs/VALIDATION_REAL_MEMORY.md).

- Capture method: WinPmem full physical memory (`GH-EX003.raw`)
- Dump size: 4,831,838,208 bytes
- Debug port: 9222
- Canary marker: `glasshouse-0b8dff79-62a9-42cc-ad88-5ee163bdcbc9`
- Controller PID: 7544
- Windows.info: parsed successfully
- windows.pslist: no process rows recovered
- windows.netscan: no socket rows recovered
- Control-plane JSONL records: 5
- Canary matches: 0
- `Input.insertText`: 0
- `Storage.getCookies`: 0
- `Runtime.evaluate`: 0
- `Page.captureScreenshot`: 0
- `socket_pair_resolved`: false
- `netscan_listeners_found`: false
- Verdict: capture is not usable for EX-003 gate validation

The raw image was recognized as the Windows 11 memory image, but process and network structures were not recovered. The VirtualBox ELF core route remains the usable fallback.
