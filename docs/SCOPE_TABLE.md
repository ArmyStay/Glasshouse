# Glasshouse — Supported / Not-covered scope table

> **Status honesty:** every capability below is implemented and covered by the
> synthetic test suite. EX-006 exercises the Windows VAD, process selection,
> and handle paths on one controlled Windows 11 image; it does not establish
> general Windows coverage. See [`internal/HUMAN_TASKS.md`](internal/HUMAN_TASKS.md)
> and [`EX-006`](../reports/exp%20006/FINAL_REPORT.md).

## Supported

| Capability | What it delivers | State |
|---|---|---|
| CDP session recovery | commands, events, cookies (`Storage.getCookies`), response-shaped records (pairing is conditional on transport evidence), typed-PII leak flags | implemented, synthetic-suite covered |
| Playwright call records | framework records with `file:line`; env/source-path leaks flagged | implemented, synthetic-suite covered |
| MCP tool calls | `tools/call` records; argv/source-path leaks flagged | implemented, synthetic-suite covered |
| Transport evidence (kernel) | handle walks resolve shared pipe/file objects (`shared_debug_transport_handle`, `shared_pipe_handle`); netscan listeners scored against declared debug ports; **client↔listener pairing from TCP endpoint structures** (`TCP.debug_client` rows name both owners — "PID A is the client of PID B's debug port") | handle path exercised in EX-006; network result inconclusive |
| Scan coverage accounting | reports bytes actually scanned and read failures classified by page state; virtual-address mapping gaps and reservations are excluded from physical coverage totals; `paged-out` pages can be recovered by attaching the pagefile as a swap layer (`--single-swap-locations`) | implemented (synthetic tests); reason taxonomy unvalidated on live Windows |
| Attribution & selection | conservative role classification; kernel/PEB image-name cross-checks; parent-child evidence | implemented, synthetic-suite covered |
| Sequence rules | process-relationship findings with confidence bounded per corroborating region | implemented, synthetic-suite covered |
| YARA content triage | `yara.content_triage` hits labelled "TRIAGE SIGNAL ONLY — not evidence" | implemented; triage is never evidence |
| Canary verification | salted digests support verification of recovered canary forms; protect canary files and output | implemented |
| Redaction | on by default; `--no-redact` requires `--confirm-no-redact` | implemented |
| Timesketch-shaped JSONL | `message`/`timestamp_desc` on every row; `datetime` only when recovered from the protocol record | implemented; a real Timesketch import has not been performed |
| Gecko/WebKit session identification | `-juggler-pipe`/`-juggler=PORT`, `-marionette`, `-start-debugger-server [port]`, their listeners, and pipe-name hints | identification only — protocol messages are not parsed |

## Not covered — known evasions and limitations

| Gap | Consequence | Kind |
|---|---|---|
| Renamed driver whose only link is a shared pipe | handle walks cover browser-shaped processes, their parents, and processes with real role evidence; a renamed binary reachable only through a pipe handle is outside the walk scope | **known evasion** |
| Anonymous pipe *end* pairing | the file-object join finds duplicated/inherited handles and named pipes; the two ends of a `CreatePipe` pipe are two distinct `_FILE_OBJECT`s and need a `FsContext2` data-queue join (planned, mechanism unverified — see `DEPTH_PLAN.md` item 3) | scope limit |
| Gecko/WebKit protocol carving (Marionette / Juggler) | BiDi-shaped records are supported, but Marionette and Juggler messages are not parsed | scope limit |
| Windows 10+ memory compression | idle browser pages may be compressed and read back as **unreadable — never "absent"**. Capture while the agent session is live (the lab harness does) | platform limitation |
| Overwritten / paged-out bytes | same: unreadable is not absent | platform limitation |
| Socket handle → port mapping | needs AFD internals; TCP transports stay `netscan`'s evidence | scope limit |
| Proving which human acted | attributing actions to a person is out of scope | scope limit |
| Post-session memory lifetime | residue survival after session end is planned as scenario RT-4, not yet measured | unmeasured |
| Full TSF memory carve (UTF-16 secrets) | linger-in-memory secrets need low-anchor parser work, deferred by decision | deferred |

## Timesketch timestamps

JSONL rows carry `message`, `timestamp_desc`, and `time_source`. `datetime` is
emitted only when a wall-clock timestamp was recovered from the protocol
record. Process creation and image capture times are not assigned to actions.
Rows without event time say so explicitly and the file is sorted by process ID
and memory offset; this order is not event chronology.

`--image-capture-time` remains available for capture-level context such as
offline CVE comparisons. It is never used as an event timestamp. Timesketch
imports that require a non-null datetime cannot treat untimed rows as
chronological events; their offsets remain useful for within-process carving
review only.
