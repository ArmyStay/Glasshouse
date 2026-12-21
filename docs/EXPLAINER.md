# Glasshouse: a plain-language guide

Glasshouse helps an investigator look for traces of browser automation in a
memory image. It is a Volatility 3 plugin: it selects relevant Windows
processes, searches their memory for recognizable protocol records, and
reports the process, address, and other available context.

## Why memory?

An automation tool may not write a complete activity log. A memory image can
retain parts of its conversations with the browser even when no useful log is
available. Those fragments are investigative evidence, not a complete
recording: some may have disappeared, be unreadable, or be data supplied by a
web page rather than an authentic message.

## What a real test showed

In [EX-006](../reports/exp%20006/FINAL_REPORT.md), a controlled Windows 11
VM ran a Playwright agent against a local test page. A default-scope scan of
the captured image recovered a redacted `Input.insertText` record,
`Storage.getCookies` records, navigation and screenshot records, and four
shared named-pipe handle rows. The pipe rows are consistent with debug
transport **or** a standard-I/O capture harness; they do not establish which
one was used. Memory offsets are locations, not event times.

The scan also recovered lifecycle records, but no high-level Playwright API
rows or sequence finding. Netscan was inconclusive because 64 objects could
not be interpreted. Repeated memory occurrences are not necessarily repeated
user actions. See the [validation notes](VALIDATION_REAL_MEMORY.md) for the
exact revision and coverage limits.

[EX-005](../reports/exp%20005/FINAL_REPORT.md) is a qualified negative control:
it used ordinary browsing with no running Playwright controller, but not a
freshly restored snapshot. It produced no high-risk or sequence rows; it did
produce an informational WebView2 event and two low-risk shared-handle rows.
It is useful context, not proof that false positives cannot occur.

## How the evidence is handled

- **Selection:** browser images, command-line evidence and process
  relationships help choose candidates. A listing without command lines is
  provisional and can differ from a full scan.
- **Recovery:** the scanner looks for recognizable CDP, Playwright, MCP and
  BiDi record shapes. A supported parser may still miss a particular session.
- **Context:** a record may have a process, address, memory-region metadata,
  and kernel-handle or network context. A shared handle alone does not prove
  what passed through it.
- **Timing:** only recovered wall-clock times are used as event timestamps;
  ordering by memory address is not chronology.
- **Privacy:** redaction is enabled by default and is best-effort, not a
  guarantee. Memory images and derived reports can contain sensitive data.

## A short presentation

> Glasshouse is a Volatility 3 plugin for finding possible browser-automation
> evidence in Windows memory. In a controlled Windows 11 capture, it recovered
> protocol-shaped records for typed input, a cookie-read request, navigation
> and screenshots, along with shared pipe handles. It reports where records
> were found and preserves limitations: those records do not prove a page
> action completed, the pipe could also be a capture harness, and network
> correlation was inconclusive. A separate browsing control produced no
> high-risk or sequence findings, although it was not a fresh-snapshot test.

For setup and commands, see the [README](../README.md) and
[Windows lab guide](LAB_WINDOWS.md). For the submission package and private
sample handling, see [sample delivery](SAMPLE_DELIVERY.md).
