# Glasshouse: what the agent did, when the logs say nothing

*Naeha S. — third-year computer science, Rajalakshmi Engineering College,
Chennai, India.*

## What the Windows run recovered

EX-006 is a controlled Playwright session captured in the Windows 11 VM. The
guest visited the local canary page, entered a dummy marker, used a demo
cookie and requested a screenshot. Glasshouse ran with default `auto` scope.
The current repository's plugin files are unchanged from the code used for
this scan; the same captured image was rescanned once, so this is one capture
with a repeat analysis, not two independent captures.

The default-scope JSONL has 124 rows: 86 CDP records, 33
`playwright_lifecycle` records, four kernel handle records and one coverage
record. It labels three rows high risk and none critical; the three high-risk
rows are `Storage.getCookies` records. The recovered records include:

- One `Input.insertText` row. The typed value is redacted.
- Three `Storage.getCookies` rows. Repeated memory records do not prove three
  distinct user reads.
- One `Page.navigate` row and four `Page.captureScreenshot` rows. Repeated
  records do not establish distinct user actions.
- Two `Runtime.evaluate` records. These are records, not a count of unique
  evaluations.

There are no `framework=playwright` rows. The 33 lifecycle rows are not
recovered Playwright API calls. No sequence finding, debug-client socket pair or TCP debug listener was
recovered. Netscan was attempted but 64 objects were malformed or unreadable,
so the listener miss is inconclusive. Four named-pipe handle rows connect
`node.exe` PID 1524 with headless Chrome PID 8392. The parser describes these
as consistent with debug transport **or a stdio capture harness**; they do not
establish which protocol used the pipe or prove a page action. The detailed
commands, process tree, counts and logs are in the
[EX-006 report](../reports/exp%20006/FINAL_REPORT.md).

## What the other runs did not establish

EX-005 is an ordinary-browsing negative control, but it was not captured from
a restored clean snapshot. It had no high/critical rows, no sequence rows, no
`Input.insertText` and no `Storage.getCookies`. It did contain one informational
WebView2 event and two low-risk `iprt-pipe` handles shared with `VBoxService`;
those rows do not establish automation. Netscan reported 107 malformed or
unreadable objects, and its very large VAD gap and reservation totals are
unreliable. The missing listener is inconclusive. See the
[EX-005 report](../reports/exp%20005/FINAL_REPORT.md).

Cridex is a Windows XP SP3 image with 17 active processes and no browser. Its
empty default-scope result is not evidence about browser recovery. A separate
WinPmem Windows 11 image failed to recover `pslist` and `netscan` rows; it had
zero canary, `Input.insertText` and `Storage.getCookies` hits. It is not positive
validation.
The older EX-002 Windows JSONL contains 136 rows, but its original core is
unavailable and the run predates current code. The Linux process-heap demo
recovered 8/8 CDP commands and 0/13 high-level Playwright calls; it does not
exercise Windows process discovery. These are limitations and misses, not
proof that unrecovered actions did not occur.

## Limits

Redaction is best-effort. Coverage accounting is unreliable — the VAD gap
counters are virtual-address estimates and currently come out far larger than
guest RAM, so treat them as indicative. Untimed rows are ordered by process and
offset, and that order is not chronology. No sequence rule has fired on a real
image yet. Firefox protocol messages, Marionette, Juggler, WebKit and
socket-handle-to-port mapping are not covered at all.

The tool finds possible evidence. It does not find verdicts.

## What it does

Glasshouse is a Volatility 3 plugin. It carves Chrome DevTools Protocol
commands and events, Playwright call records and MCP `tools/call` records out of
process heaps, in UTF-8 and UTF-16LE, validates them against the official
protocol definition, and normalises them into one table with per-hit provenance:
offset, VAD region, protection, private or file-backed. It does not recover
high-level Playwright API records from the EX-006 capture.

It attributes controller candidates using process relationships, command-line
markers, listeners, Playwright metadata and handle evidence. A shared named
pipe can support a transport hypothesis, but EX-006's parser explicitly allows
a stdio capture harness as another explanation. Process names and handle rows
alone do not establish who acted.

## The hard part isn't finding the strings

Anyone can run `strings` over a browser heap and get a hundred
`"method":"Page.navigate"` lines back. Almost none of them are commands. They
may be page text, cached scripts, framework source, or repeated copies of a
buffer.

So most of the work is deciding what a recovered string is allowed to mean:

- Every CDP method is checked against a table generated from the official
  protocol definition: 681 commands and 232 events, drift-tested.
- Hits inside a renderer are demoted because a page controls its own bytes and
  can plant protocol-shaped text.
- Response pairing needs transport evidence. A matching message id and nearby
  bytes are not enough; where transport evidence is absent, rows remain
  flagged `response_transport_unverified`.
- Sequence findings require ordering evidence. Offsets identify memory
  locations and do not establish event chronology.

Chrome 136 changed the remote-debugging switches for the default Chrome data
directory: `--remote-debugging-port` and `--remote-debugging-pipe` require a
non-default `--user-data-dir` in ordinary Chrome. Chrome for Testing retains
the prior automation behavior. That makes a flag-only detector incomplete in
some configurations, but does not make the handle rows conclusive. See the
[Chrome for Developers explanation](https://developer.chrome.com/blog/remote-debugging-port?hl=en).

## Why RAM, and why not the log

The log is written by the component under suspicion. It may be missing after a
crash, rotated, deleted or edited. A clean agent log still records the agent's
intent, not necessarily every protocol request. A raw DevTools client or an
extension using the debugger permission may also generate activity outside an
agent's task log.

Network monitoring sees bytes, but a named pipe is not a network connection.
A debug port bound to loopback is visible only to sensors on the host. In-page
instrumentation must be installed in advance and may be disabled. RAM can
preserve protocol-shaped records that were not written to an application log;
recovery still depends on what remained resident and readable at acquisition.

Chrome 127 introduced App-Bound Encryption for cookies on Windows, binding the
cookie encryption key to Chrome's application identity. That strengthens
protection of cookies at rest; it does not mean CDP is the only way to access
them, and a recovered `Storage.getCookies` request does not prove that the
request succeeded or that cookie plaintext was recovered. See Google's
[description of App-Bound Encryption](https://security.googleblog.com/2024/07/improving-security-of-chrome-cookies-on.html).

A reboot or process exit can remove useful resident data. A memory dump only
preserves what the acquisition collected; this plugin does not automatically
recover pages from a pagefile or hibernation file.

## Two scenes

**A company testing its own agent.** In an authorized lab, operators can capture
while the session is active and compare recovered protocol evidence with their
agent's log. That can help find behavior the log did not record, with the
coverage and attribution limits above.

**Live incident response.** When an organization chooses to preserve a running
system, restarting it may discard volatile evidence. The correct acquisition
steps depend on its response policy and legal authority; Glasshouse analyzes a
memory image after acquisition and does not replace that process.

## How this started

I build things constantly, and a lot of it is vibe coding. Recently I made an
app and was amazed that an AI could push buttons for me. Around the same time I
tried Comet, Perplexity's browser. It made me ask what an agent might do in the
background when I was not watching. I realised I had no way to check what the
browser control protocol had recorded, and that became the idea for Glasshouse.

## What was hard

I'm a third-year student, this was my first Windows VM, and it was my first time
anywhere near this layer of the stack. I'd worked with Kali and Ubuntu before;
Windows was new, and so was everything under it. I learned that browsers ship an
entire control protocol, and that getting Volatility to run against a VM core
dump is a completely different skill from writing the parser. Setup ate days,
most of them on things that had nothing to do with forensics.

The lab scripts exist because of that. `check.ps1` preflights a machine, and
`spike.ps1` writes `verdict.json` even when a run fails, naming the criterion
that stopped it — because a symbol failure that looks like "nothing found" is
worse than no tool at all.

## Why it should win

**Creativity.** Glasshouse focuses on recovering browser control-protocol evidence
from memory, a useful complement to browser history and application logs.

**Usefulness.** The recovered control-protocol records can complement browser
history and application logs during authorized incident response and agent
validation. CDP evidence is relevant to browser-context investigations, but it
does not prove cookie decryption, page completion or exfiltration.

**Effort.** A protocol table generated from the spec, a handle walk, response
pairing, sequence rules, redaction, a Windows lab kit, and a 230-test suite
that passed in the Ubuntu lab container.

**Completeness.** The package includes the plugin, usage instructions, a
controlled Windows positive report, a qualified ordinary-browsing control, a
process-heap demo and explicit gaps. The memory sample remains a separate
private-delivery item.

**Clarity.** The included process-heap demo runs without a full Windows image;
it recovered 8/8 CDP commands and 0/13 high-level Playwright calls in the
reported run.
