# Glasshouse — who controlled the browser, what it did, and what it saw

*Contest write-up: motivation and why this should win. Keep this document
tired-proof: read it top to bottom in ten minutes.*

> **Scope — keep this the headline:** the core claim is CDP, Playwright and MCP
> recovery from a Windows memory image. The Gecko/WebKit session
> identification and the red/purple detection-coverage use case are secondary
> capabilities: mention them, do not let them lead. The supported/not-covered
> table (including the known evasion — a renamed driver reachable only through
> a shared pipe) is [`docs/SCOPE_TABLE.md`](SCOPE_TABLE.md). Capture while the
> agent is active: Windows 10+ memory compression can make idle browser pages
> read back as unreadable (unreadable, never absent), and a judge must not
> read a platform-level miss as a plugin miss.

> **Current validation status:** the current-code EX-006 Windows 11 run
> recovered redacted typed input, cookie-read CDP records, navigation and
> screenshot records, and shared named-pipe rows. It recovered no high-level
> Playwright API rows, TCP debug listener, or sequence finding. Netscan was
> inconclusive because 64 objects were malformed/unreadable. The Linux raw
> process demo recovered 8/8 CDP commands and 0/13 high-level Playwright calls.
> Raw Playwright API timestamps and `file:line` provenance remain unproven.

## What the Windows capture actually recovered

The current-code positive run is EX-006, a controlled Playwright session in
the Windows 11 VM. The guest agent visited a local canary page, entered a
dummy marker, used a demo cookie and requested a screenshot. Glasshouse ran
with default `auto` scope against the captured memory image. It emitted 124
JSONL rows: 86 CDP records, 33 `playwright_lifecycle` records, four
shared-handle rows and one coverage row.

Examples from the recovered CDP records:

| Evidence | Recovered detail |
|---|---|
| `Input.insertText` | One row; input redacted as `[REDACTED:typed-input len=47]` |
| `Storage.getCookies` | Three rows; repeated memory occurrences do not establish three separate user reads |
| `Page.navigate` | Canary URL `http://10.0.2.2:8765/` |
| `Page.captureScreenshot` | Three rows |

The run recovered **zero `framework=playwright` rows** and no sequence
finding. The 33 lifecycle rows are not evidence of recovered Playwright API
calls. Four handle rows connect `node.exe` PID 1524 and headless Chrome PID
8392 through named pipes. This is consistent with Chrome debug transport or
a stdio capture harness; the rows do not distinguish those explanations or
prove a user action by themselves. Netscan did not recover a TCP debug
listener and is inconclusive because 64 objects were malformed or unreadable.
Full commands, process tree, exit codes and counts are in
[`reports/exp 006/FINAL_REPORT.md`](../reports/exp%20006/FINAL_REPORT.md).

The captured input and cookie method show that those protocol-shaped records
were recovered from this controlled session. They do not prove page-level
completion or identify a human actor. Glasshouse is evidence-finding, not a
verdict engine.

## Why not just read the agent's logs?

Because logs are written by the very component under suspicion. They can be
missing (crash before flush), deleted (routine rotation, or deliberate
cleanup), or tampered with (that is often the point). And large classes of
activity never reach a logger at all: a script driving a raw DevTools
session, an extension holding the `debugger` permission, a post-compromise
`Storage.getCookies` — none of these pass through the agent's task log. RAM
is a second witness. It records what the controller and the browser actually
said to each other, regardless of what anyone chose to write down. When the
two witnesses disagree, that disagreement is itself evidence.

## The negative control and misses

EX-005 is a qualified negative control: it captured ordinary Chrome browsing
without a running Playwright/controller process, but it did not start from a
clean VM snapshot. Its default-scope output had no high/critical rows, no
sequence rows, no `Input.insertText` and no `Storage.getCookies`. It did
contain one informational WebView2 event and two low-risk `iprt-pipe` handle
rows shared with `VBoxService`; those do not establish browser automation.
Netscan reported 107 malformed/unreadable objects, so no listener row is
inconclusive. The reported VAD mapping-gap and reserved-memory totals were
implausibly large and are explicitly unreliable, not coverage measurements.
See [`reports/exp 005/FINAL_REPORT.md`](../reports/exp%20005/FINAL_REPORT.md).

Other misses constrain the claim. Cridex is Windows XP SP3 with 17 listed
processes and no browser, so its empty default-scope output says nothing
about browser recovery. A separate WinPmem Windows 11 image yielded no
`pslist` or `netscan` rows and no demonstrated typed input or cookie read;
it is not usable positive validation. The local Linux raw-process demo
recovered 8/8 CDP commands but 0/13 high-level Playwright calls. The EX-006
Windows run likewise recovered no high-level Playwright rows or TCP debug
listener. These are recorded misses, not evidence that the actions never
occurred.

## What it does, briefly

- **Recovers** CDP commands/events, Playwright call records and MCP tool
  calls from process heaps — UTF-8 and UTF-16LE, unicode-escaped, even
  messages smuggled inside `Target.sendMessageToTarget` — by carving complete
  JSON objects around known anchors and validating their shape against the
  **official protocol definition** (681 commands / 232 events, generated
  table, drift-tested).
- **Normalises** recovered records with per-hit provenance (offset, VAD
  region, private/file-backed, protection). Untimed rows are ordered by process
  and offset; that order is not event chronology. Typed input and secrets are
  redacted by default.
- **Attributes** the controller from process relationships, command-line markers,
  listeners and Playwright `file:line` metadata, without using process name
  alone. The handle walk can find processes opening the same named pipe. In
  EX-006, the Node and headless Chrome handles are consistent with debug
  transport or a stdio capture harness; that pairing does not establish which
  protocol used it.
- **Avoids guessing outcomes.** Recovered response-shaped records are not
  automatically paired with commands: heap data alone does not reliably prove
  that a command and response belong to the same transport and lifetime.
- **Weighs sequences carefully.** Sensitive access followed by a new origin
  raises a finding only with real ordering signals (timestamps, or CDP
  message ids), state kept per process and session, and caveats printed with
  every finding. Offset-only co-location is labelled as exactly that.

## Easy to run

```bash
pip install volatility3
cp -r plugins/glasshouse <volatility-plugins-dir>/
vol -f mem.elf windows.glasshouse.ControlPlane --jsonl out.jsonl
```

A judge should see output in minutes without a memory image at hand:

```bash
pytest -q            # 100+ tests, under two seconds, no image needed
```

Lab validation, not evidence: the spike can generate a high-entropy canary
(`-CanaryFile`) and `--canary-file` proves scanner coverage over it via
salted digests, without writing the plaintext anywhere.  YARA (`--yara-file`)
is content triage only; for general YARA scanning Volatility's
`windows.vadyarascan` already exists.

The local demo (`demo/`, `lab/spike.ps1`) drives a real browser through the
same flows and captures a disposable VM memory image end-to-end; the sample
workflow is written down step by step in `internal/HUMAN_TASKS.md`. The JSONL output
carries `message`/`timestamp_desc` fields, with `datetime` only for wall-clock
values recovered from the protocol record. Untimed rows remain untimed; offsets
are locations, not event timestamps. The table output is readable as-is.

## Getting the sample

The EX-006 VirtualBox ELF core (4,438,817,548 bytes) is retained locally and
its SHA-256 is recorded in the EX-006 report. No transfer archive or private
link has been created. The dump contains unrelated guest memory. Any delivery
must be private to the contest organiser, after the recipient and destination
are confirmed. See `docs/SAMPLE_DELIVERY.md` for the hash workflow and
sanitisation limits.

## What this does not prove

Up front, because it matters: recovery of a protocol message is not proof
that the action completed in the page, nor who was sitting at the keyboard.
Glasshouse reports *attempts with recovered outcomes* and *ordering signals*,
and every rule finding carries its caveat and confidence. The plugin is
evidence-finding, not verdict-finding.

## Honest limits

- The EX-005 sample archive has not been delivered. Its Windows guest used
  account `naeha`, not the planned `labuser` account; this account difference
  must be noted before reproducing or publishing the run.

- EX-006 exercised VAD scanning, process selection, handle correlation, and
  netscan on a live Windows 11 VM image. Netscan was inconclusive: 64
  malformed/unreadable objects and no recovered TCP debug listener. The
  Linux process-memory report's 13 high-level Playwright calls were not
  reproduced by the local demo, which recovered 0/13.
- A memory scan sees what is still resident. Overwritten, freed, compressed
  or pagefile-resident bytes are reported **unreadable**, never "absent".
  Timing reconstruction is best-effort: wall-clock times come only from
  records that carried them.
- Redaction is on by default and can hide analyst-relevant context;
  `--no-redact` is dangerous outside isolated labs and refuses to run
  without an explicit `--confirm-no-redact` companion flag.
- The CDP method table is generated from the protocol definition at a pinned
  revision; methods newer than that revision are rejected until the table is
  regenerated (`tools/gen_cdp_protocol.py`).
- YARA integration is **content triage only** — a rule hit is labelled
  `triage_only_not_evidence` and never stands as proof of an action.
- Canary matching is a lab-validation helper: the salt is published with the
  report so anyone holding the canary file can verify digests offline — which
  also means the canary must be **high-entropy** (the lab script generates
  one); for a guessable phrase, offline dictionary attacks against the
  published digests recover the plaintext even though it is never written.
- Attribution is evidence-weighted, not certain: a compromised legitimate
  driver is indistinguishable in the protocol stream from a malicious one.
- The handle walk resolves shared pipe objects and debug-shaped pipe names;
  mapping a socket *handle* to its port needs AFD internals and is not
  attempted (TCP transports stay `netscan`'s evidence), and a shared
  anonymous pipe can also be a stdio capture harness — the detail string
  says which claim is being made.

## Why it should win

- **Creativity:** it targets a layer nobody else carves — the browser
  automation control plane — and answers the question the field itself
  flagged as unexamined: which click was the agent's.
- **Usefulness:** agent incidents and CDP-based post-compromise tradecraft
  (cookie theft past App-Bound Encryption, fileless CDP reverse shells) make
  this an incident-response question today, not next year.
- **Effort:** a full normalization pipeline, attribution heuristics, response
  pairing, sequence rules with honest statistics, redaction, a Windows lab
  kit, and a test suite that keeps every claim honest.
- **Completeness:** plugin, docs, demo, negative control, sample workflow,
  and an honest limits section — including the things it cannot do.
- **Clarity:** the recovered-evidence rows are the product. Ten minutes from
  install to first output.
