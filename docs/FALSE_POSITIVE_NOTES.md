# False-positive notes and scanner blind spots

Glasshouse does not treat a protocol method name by itself as an action. Chromium-family binaries contain many CDP method strings as NUL-separated string-table entries, for example:

```text
Page.navigate\0Input.insertText\0Runtime.evaluate\0Network.requestWillBeSent\0
```

Those bytes are ordinary static strings. The scanner first looks for a quoted JSON `method`/Playwright API anchor, locates a containing object, decodes it as JSON, and asks the relevant parser to validate its message shape. A string-table hit without a well-formed enclosing record is rejected. This lowers false positives; it does not prove every accepted record is genuine or complete. Scanner `--stats` counts candidate anchors (including repeated observations in overlapping chunks), finder failures, parser rejections, and accepted hits per parser. These are diagnostic counts, not unique-message counts.

## What the first Windows run is expected to get wrong

Naming expected failures in advance stops a bad run from reading as a broken
tool. The first run is **expected** to show some of the following; each is a
known limitation, not a regression:

- **Firefox is identified, not parsed:** `firefox.exe` is classified as a
  browser (`browser_unparsed:firefox`) and its automation *sessions* are
  identified — `-juggler-pipe`/`-juggler=PORT` (Playwright's Firefox build),
  `-marionette` (geckodriver), `-start-debugger-server [port]` (RDP), their
  listeners, and Juggler/Marionette pipe-name hints. Its protocol *messages*
  are not carved: Firefox rows will be transport-level, controller-side, or
  effect-only. (The Playwright/MCP records recovered from the controller
  heap are browser-agnostic and cover Firefox-driven sessions too.)
- **Pipe transport invisible to netscan:** `--remote-debugging-pipe`
  sessions use a handle, not a TCP socket. `netscan` correlation reports
  nothing for them by design; the handle walk (`source: handles`) is the
  only witness. Absence of netscan rows is not evidence of absence.
- **Pairing requires proven transport:** a response is matched to a command
  only when the process's handle walk found a debug pipe (one pipe object, so
  its CDP ids are not shared with another client) or the caller proved a single
  connection. Everything else is flagged `response_transport_unverified`; a
  matching id is never enough on its own.
- **`corroboration` is layer agreement:** entries list other layers of the same
  process (kernel handle, socket, protocol, VAD section, canary). It raises
  confidence slightly and never lowers it; agreement is not causation.
- **RWX inside a browser is JIT:** `rwx_region_browser_jit` is information.
  Only non-browser RWX pages raise risk to medium.
- **Unflagged listeners on Chrome service ports are skipped:** Cast
  (8008/8009), mDNS (5353), SSDP (1900) and XMPP (5222/5223) are ordinary
  browser services; the skip is counted and logged.
- **Pool-scanned ghosts are sanity-checked:** a `psscan` process whose VADs
  start outside user space is skipped with a warning, because a reused
  `DirectoryTableBase` would otherwise lend it another process's memory.
- **Renderer hits are excluded from agent-intent correlation:** a renderer can
  contain page-controlled copies of protocol shapes, so its rows are never
  matched to an MCP tool call.
- **Renderer processes produce effects-only rows:** browser *renderers* hold
  the page content, not the control messages; rows carved from them describe
  effects (URLs, DOM text) with weaker attribution than controller rows.
- **Symbol download stalls:** a cold symbol cache downloads from Microsoft on
  first use; a slow or blocked network makes `windows.info` hang or fail.
  That is an environment problem — re-run with a warmed cache, and never
  read a symbol failure as "no evidence".
- **Handle walks can be partial:** large tables are truncated at
  `HANDLE_ENTRY_CAP` (pipe-shaped file handles are kept first, so the debug
  pipe usually survives), time-boxed per process, and budget-limited across
  processes (`--handle-walk-timeout`, default 120 s); affected rows carry
  `handle_walk_partial`.
- **The unlabelled driver may need its evidence chain intact:** if the
  driver's browser child dies before capture or its handle table is paged
  out, selection falls back to weaker signals. A run that does not recover
  the driver is a data point about the image, not proof the method fails.

## Known blind spots

- **CDP pipe transport:** `--remote-debugging-pipe` produces explicit process-role evidence (`debug_pipe_transport`), but pipes are not visible to `netscan`. Absence of socket evidence says nothing about whether a pipe session existed.
- **The debug-port flag is not required, and its absence rules out nothing:** tools can enable CDP inside a running browser with no `--remote-debugging-port` on any command line (CDP-Enable-BOF; Chrome 136+ ignores the flag for the default profile). A browser-owned listener reported with `no_debug_port_flag` is therefore a **weak signal** (confidence 0.45) — consistent with in-process CDP enablement, but also with an unrelated local listener. Never read the *absence* of the flag as the absence of CDP activity, and never read a `no_debug_port_flag` row as proof of one.
- **Offsets are per-image evidence, not stable addresses:** every reported offset is `vol.offset` inside the specific memory image (ASLR and build differences move everything). Structure layouts are resolved through Volatility's symbol tables rather than hardcoded, but the handle/network struct shapes vary across Windows builds — a build not tested in `HUMAN_TASKS.md` is an untested build, and offsets from one image mean nothing in another.
- **Firefox:** the process can be identified by image name and is labeled with `browser_unparsed:firefox`; Glasshouse currently parses CDP and Playwright formats and does not claim Firefox automation-protocol coverage.
- **Extensions without a debugger session:** an extension may automate or observe a browser without a persistent/visible CDP debugger session. Missing recovered protocol events do not establish that no extension activity occurred.
- **Ephemeral CDP ports:** with `--remote-debugging-port=0`, the command line does not disclose the chosen port. Netscan correlation can identify a browser-owned listener and loopback clients to its discovered port, but this is weaker attribution than a fixed command-line port and may include another listener owned by that process.
- **Memory recovery limits:** overwritten, paged-out, compressed, fragmented, or short-lived records may not be recovered. Pages that could not be read are reported as *unreadable*, never as absent: they may still hold evidence in the pagefile or compressed store. The installed Volatility 3 (volatility3 2.28.2) stack has no Windows memory-compression support; `--single-swap-locations` can make pagefile-resident pages readable. Parseable records do not prove who initiated the action, and offsets are not timestamps.
- **Parent process and command-line attribution:** these are leads, not proof of intent. Parentage can change across launchers, wrappers, and broker processes; command lines may be unavailable or truncated. The PEB command line is writable by the process itself, so kernel `ImageFileName` and command-line argv[0] are cross-checked and a mismatch (`cmdline_image_mismatch`) is itself evidence. Kernel image names are truncated to 15 bytes; classification therefore also uses argv[0]/the full image path.
- **Hostile page content can plant protocol-shaped JSON (evidence poisoning).** An LLM agent that ingests an attacker-controlled page can leave convincing Playwright/CDP-shaped records in its own memory. Hits record the VAD region and protection they came from; file-backed provenance (`file_backed_evidence`) lowers confidence, and rule confidence is scored on corroboration (independent regions) rather than on "the method name is known". This reduces, but does not eliminate, the poisoning risk — judge provenance and offset clustering when reviewing findings.
- **Recovered strings are hostile input.** Control characters (ESC/OSC sequences) are neutralised before they can reach a terminal grid or the JSONL export, and redaction masks known secret formats, sensitive key/value pairs (including JSON/JS-object forms), and every typed value. Redaction is a best-effort mask, not a guarantee: unknown secret formats pass through — a bare unformatted secret (say, a password passed verbatim to `Runtime.evaluate`) has no shape to match — and `--no-redact` disables masking entirely. Formula injection through Volatility's `-r csv` renderer was not verified and is not defended against beyond control-character sanitising.
- **Name-based triage limits:** renamed binaries, Go/Rust controllers, and beacons injected into legitimate processes can evade name/marker-based selection. VAD provenance flags (`rwx_region`) are a first content-based signal; yara-based content triage (`windows.vadyarascan`-style, `--yara-file`) is triage-only and never evidence.
- **Handle-walk transport resolution is kernel-object evidence, not omniscience:** the handle walk proves shared pipe objects and debug-shaped pipe names (anonymous/inherited pipes included), but mapping a socket *handle* to its port needs AFD internals and is not attempted — TCP transports stay `netscan`'s evidence. False positives learned from clean Chrome are excluded by policy: browser-internal `mojo.*`/`crashpad_*` pipes never match, debug-name hints must appear as whole name segments (`x_aBcDpq` is not `cdp`), browser-to-browser sharing is not reported, and an unnamed shared object without `--remote-debugging-pipe`/debug-name evidence is suppressed (inherited stdio handles look identical) — a *named* cross-role pipe without debug shape is only a `shared_pipe_handle` candidate. The handle walk runs after classification and only for plausible link ends (classified candidates, browser/runtime-shaped processes, and the parents of browsers) — each walk time-boxed — so a renamed binary whose only evidence is a shared pipe handle is outside that scope. Handle-table walks can also be truncated (`HANDLE_ENTRY_CAP`) or unreadable, and — like netscan and VAD work — are unvalidated against a live Windows image until the lab run in `HUMAN_TASKS.md`.
- **Other browser protocols:** browsers and automation frameworks can use internal APIs or proprietary transports that are not represented by the supported parsers. The CDP method table is now generated from the official protocol definition (`cdp_protocol.py`, protocol 1.3, 681 commands / 232 events) and a test keeps the hand-tuned risk table from drifting off real method names; methods newer than the vendored revision are rejected until the table is regenerated (`tools/gen_cdp_protocol.py`), and official methods outside the risk table are classified by name heuristics with the `heuristic_classification` flag at reduced confidence.

- **Windows memory compression (10+):** idle pages may be compressed by the
  memory manager and read back as unreadable bytes — reported "unreadable",
  never "absent". Capture while the automation session is live (the lab
  harness captures mid-session by design) and say so in any report; otherwise
  a judge will blame the plugin for platform-level misses. The `--stats`
  coverage line attributes unreadable bytes to a page-state reason (paged-out,
  transition, demand-zero, unmapped) so a miss can be explained: pages
  reported `paged-out` live in the pagefile and are recoverable **if the
  analyst supplies the pagefile** (volatility3 `--single-swap-locations`
  swap layers); compressed-store pages remain unreadable.

A negative result is not proof the action never happened. Interpret Glasshouse output alongside process, socket, acquisition, and independent timeline evidence. Keep the caveats in [the sequence-rule notes](SEQUENCE_RULES.md) intact when reporting findings.
