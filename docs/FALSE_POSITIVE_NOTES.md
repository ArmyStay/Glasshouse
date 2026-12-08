# False-positive notes and scanner blind spots

Glasshouse does not treat a protocol method name by itself as an action. Chromium-family binaries contain many CDP method strings as NUL-separated string-table entries, for example:

```text
Page.navigate\0Input.insertText\0Runtime.evaluate\0Network.requestWillBeSent\0
```

Those bytes are ordinary static strings. The scanner first looks for a quoted JSON `method`/Playwright API anchor, locates a containing object, decodes it as JSON, and asks the relevant parser to validate its message shape. A string-table hit without a well-formed enclosing record is rejected. This lowers false positives; it does not prove every accepted record is genuine or complete. Scanner `--stats` counts candidate anchors (including repeated observations in overlapping chunks), finder failures, parser rejections, and accepted hits per parser. These are diagnostic counts, not unique-message counts.

## Known blind spots

- **CDP pipe transport:** `--remote-debugging-pipe` produces explicit process-role evidence (`debug_pipe_transport`), but pipes are not visible to `netscan`. Absence of socket evidence says nothing about whether a pipe session existed.
- **Firefox:** the process can be identified by image name and is labeled with `browser_unparsed:firefox`; Glasshouse currently parses CDP and Playwright formats and does not claim Firefox automation-protocol coverage.
- **Extensions without a debugger session:** an extension may automate or observe a browser without a persistent/visible CDP debugger session. Missing recovered protocol events do not establish that no extension activity occurred.
- **Ephemeral CDP ports:** with `--remote-debugging-port=0`, the command line does not disclose the chosen port. Netscan correlation can identify a browser-owned listener and loopback clients to its discovered port, but this is weaker attribution than a fixed command-line port and may include another listener owned by that process.
- **Memory recovery limits:** overwritten, paged-out, compressed, fragmented, or short-lived records may not be recovered. Parseable records do not prove who initiated the action, and offsets are not timestamps.
- **Parent process and command-line attribution:** these are leads, not proof of intent. Parentage can change across launchers, wrappers, and broker processes; command lines may be unavailable or truncated.
- **Other browser protocols:** browsers and automation frameworks can use internal APIs or proprietary transports that are not represented by the supported parsers.

A negative result is not proof the action never happened. Interpret Glasshouse output alongside process, socket, acquisition, and independent timeline evidence. Keep the caveats in [the sequence-rule notes](SEQUENCE_RULES.md) intact when reporting findings.
