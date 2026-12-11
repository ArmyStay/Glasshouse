# Post-run depth plan — selection, specs, and the gate

> **Status (10 Dec 2026): the selection below is IMPLEMENTED on this branch** (user
> directive "Ok implement these" — the code-ordering part of the earlier rule is
> superseded for these items): socket-pair rework, coverage-as-data, and the
> driver-script join are in `plugins/glasshouse/controlplane.py`, and
> `spike.ps1` writes `socket_pair_resolved`, `driver_script_resolved`, and
> top-level `coverage` into `verdict.json`. **The claim gate is NOT superseded:**
> each item's docs paragraph may still only be written with the number from a real
> Windows run (`results/run-<ts>/verdict.json` from the spike run). **No paragraph,
> no claim in the write-up.** Item 3 stays stretch — CreatePipe verification first.

## Selection (decided 10 Dec 2026)

| # | Item | Verdict | Verdict.json field (planned) |
|---|------|---------|------------------------------|
| 1 | Socket-pair rework: 4-tuple primary, cmdline ports as corroboration | **Keep** (bug-fix framing) | `socket_pair_resolved` |
| 2 | Unreadable bytes by page-state reason, emitted as data | **Keep** (refined) | `coverage` |
| — | **VAD → `_CONTROL_AREA` → `_FILE_OBJECT` → `FileName` (script-path join)** + `_EPROCESS.CreateTime` deltas + real parent pointer + Token/SID/IL/Session bundle | **Take** (replaces 4 and 5) | `driver_script_resolved` |
| 3 | Anonymous-pipe end pairing via `FsContext2` | **Stretch only if it lands early** | `anonymous_pipe_pair_resolved` |
| 4 | WebSocket frame unmasking (masked client frames) | **Dropped** | — |
| 5 | `_EPROCESS.Token` → SID / IntegrityLevel / Session | **Bundled** with the script-path join (~3 h, not a day) | rides on `driver_script_resolved` |

## 1. Socket-pair rework (4-tuple as the gate)

Today `expected_ports` comes from a cmdline regex. That stays, but only as
**corroboration**. The primary evidence becomes the socket 4-tuple itself:

- find the browser-owned listener (`_TCP_LISTENER` / LISTEN endpoint),
- find the non-browser client endpoint and the accepted server endpoint that
  form one connection: client local port == server remote port and client
  remote port == server local port,
- match on `_TCP_ENDPOINT` **field values**, never object identity,
- require ESTABLISHED on **both** ends for the strong pair; a half-open /
  TIME_WAIT / SYN pair is weaker and must say so in `flags`
  (e.g. `connection_state_weak`) with the state named in the detail,
- emit the pair with both PIDs ("PID A is the client of PID B's debug port"),
  declared-port agreement adds a corroboration flag, never gates the row.

**Fact-check note (10 Dec 2026):** the port-0 configuration is not broken in
the current tree — `dynamic_port_pids` routes `--remote-debugging-port=0` to
the ephemeral-matching path and
`test_ephemeral_debug_port_zero_correlates_actual_loopback_listener` covers
it. The rework is still right: the cmdline-regex gate is brittle against
truncated PEB command lines (a documented issue), and the 4-tuple is the
kernel evidence judges care about. If the real run shows missing netscan rows
on a `-BrowserDebugPort` run, this item jumps the queue as a run-serving bug
fix. Required test: the pair with the port **deliberately absent** from the
command line.

## 2. Coverage as data, not just a log line

The reason mapping is already by exception **type** (never string matching):
`SwappedInvalidAddressException` → paged-out,
`PagedInvalidAddressException` entry 0 → demand-zero / non-zero → transition,
`InvalidAddressException` → unmapped. What is still missing and lands with
this item: `coverage` must be emitted **in the record set** (a
`{"source": "scan-coverage", ...}` JSONL row) **and in `verdict.json`**, e.g.

```text
scanned 412 MiB; 88 MiB unreadable (paged-out 61, transition 19, unmapped 8)
```

Docs must state plainly: **paged-out bytes are recoverable if the analyst
supplies the pagefile** (volatility3 `--single-swap-locations` swap layers) —
which is what makes the count honest rather than decorative. Compressed-store
pages remain unreadable.

## Script-path join (the headline item)

VAD → `_CONTROL_AREA` → `_FILE_OBJECT` → `FileName`: recover the driver's
script path from the **section object**, not from a heap string.

```text
driver script: C:\Users\x\AppData\Local\ms-playwright\...\driver.js  (mapped from disk, VAD 0x7ff6a0000)
```

One line, un-fakeable by a string scanner. Pair it with `_EPROCESS.CreateTime`
deltas and the real parent pointer and the report has a launch chain in
kernel timestamps. The Token bundle rides on the same objects:
`_EPROCESS.Token` → `TokenUser` SID, `IntegrityLevel`, `Session`
(`windows.getsids` already does the SID half — this is a column, not a
feature; budget ~3 hours).

## 3. Anonymous-pipe end pairing (stretch — verify first)

Mechanism correction (the earlier note had it inverted): `FsContext` points at
the NPFS client control block (**per-end**); `FsContext2` points at the data
queue (**shared by both ends of one instance**). The join key is therefore
**`FsContext2` equality with `FsContext` inequality**.

Important honesty note for the current walk: matching on the file-object body
address only finds **duplicated/inherited** handles. Anonymous pipe ends are
two different `_FILE_OBJECT`s, so the object-address join cannot see them at
all today.

**Verify before building** (lab task in `HUMAN_TASKS.md`): in the VM,
`CreatePipe`, hold both ends, dump, and check whether the two file objects
share `FsContext2`. If yes — the join is a four-line comparison. If no — fall
back to `_OBJECT_HEADER.NameInformation` (both ends of a `CreatePipe` pipe
reference the same `\Device\NamedPipe\<name>`), which is cheaper and still
object-header work rather than heap strings. Only then does this item move
above "stretch".

## 4. WebSocket unmasking — dropped

Correct in substance (masked client frames leave JSON a carver cannot see;
Chrome's WebSocket path serves Selenium and `ws://` debugger URLs) but it is
protocol work with no kernel structure in it, and Playwright uses the pipe —
it does not help the primary demo. If ever revisited, gate hard: unmask, then
require the payload to parse **and** the method to exist in the generated CDP
table before emitting — a random 4-byte key "successfully" un masks any
buffer, so the protocol table is the only thing standing between this and
noise.

## The gate (applies to every item)

1. A `verdict.json` field named above.
2. One short paragraph in `docs/` carrying the number from the real image.
3. No paragraph → no claim in the write-up.
4. Ordering: **the run first.** Then items land in the table's order, each
   gated individually.
