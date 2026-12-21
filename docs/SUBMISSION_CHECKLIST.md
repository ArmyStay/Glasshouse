# Submission review and remaining actions

This checklist summarizes the repository's reported evidence as of the
EX-006 report and generated summary. It is a handoff for the author; it does
not assert that the organizer has received or accepted the submission.

## Current package check

- The package is one entry: Glasshouse's `ControlPlane` plugin and its support
  parsers, not multiple contest entries.
- The current tree's tests passed in the Ubuntu lab container: 230 passed;
  `compileall` exited 0. Running pytest on the Windows host was blocked by
  `WinError 5` when pytest accessed its temporary directory.
- `py tools\\make_report.py .\\results\\glasshouse.jsonl --output
  .\\results\\report.md` exited 0 and summarized the 124-row EX-006 JSONL.
  The generated report and source are included in the local package archive.
- The archive excludes memory images and compressed process dumps. EX-006's
  raw image remains local and has not been delivered privately; that transfer
  still needs a confirmed organizer destination.

## Evidence to present

| Evidence | Reported result | Interpretation |
|---|---|---|
| [EX-006 Windows 11 positive](../reports/exp%20006/FINAL_REPORT.md) | Default-scope scan: redacted `Input.insertText`, `Storage.getCookies`, navigation and screenshot CDP records; four shared-handle rows. The scan was repeated on the **same** image with code revision `e29d6ac`. | Controlled example, not a second independent capture. Pipe evidence is consistent with debug transport **or** a stdio capture harness. No high-level Playwright API rows or sequence finding; netscan inconclusive. |
| [EX-005 Windows negative control](../reports/exp%20005/FINAL_REPORT.md) | No high/critical or sequence findings; one informational event and two low-risk handle rows. | No running Playwright controller, but not a fresh-snapshot control. Netscan and reported virtual-gap estimates have limitations. |
| [EX-004 Cridex](../reports/exp%20004/FINAL_REPORT.md) | No active browser in the process list; default scope explained its empty selection. Supplemental all-scope scan recovered no browser-automation artifacts. | XP compatibility/selection check, not a positive browser-recovery test. |
| [EX-002 Windows](../reports/ex%20002/SUMMARY.md) | Historical 136-row JSONL is included, with separately documented CRLF and LF hashes. | Predates current code; original core is not in this checkout. |
| [Linux partial-process demo](../reports/exp%20006/linux-raw/README.md) | Reported 8/8 issued CDP commands and 0/13 high-level Playwright API calls. | Selected process heaps, not a Windows Volatility or full-memory test. The published demo heaps are sensitive artifacts. |

## Before sending

1. **Preserve the evidence:** on the capture host, verify that EX-006's local
   core matches its recorded SHA-256 and preserve its output, command logs,
   code revision and tool versions. The dump and EX-006 JSONL are not in Git.
2. **Prepare the sample:** review the image for privacy risks; create a private,
   encrypted archive after confirming the organizer's preferred delivery
   method. Hash the finished archive and record both its hash and the raw
   dump's hash. Do not publish the core, credentials, or private results.
3. **Assemble the entry:** include the source and its exact revision, [usage
   instructions](../README.md#quickstart), the [contest write-up](WRITEUP.md),
   the evidence summary and reproduction commands, and the signed ICLA when
   available. Confirm the receiving address and deadline with the organizer.
4. **Check the final revision:** run `python -m pytest -q` and
   `python -m compileall -q plugins`. Record the results and revision. Check
   the output and links, and ensure no unintended sensitive files are staged.
5. **Optional, if time permits:** acquire a second positive image and a fresh
   snapshot negative control; investigate EX-006's provisional listing and
   malformed netscan objects. Record all results, including misses.

## Changes to consider after this documentation review

- Process-list mode selected zero processes in EX-006 despite the normal scan
  selecting and scanning the demonstrated browser and controller. Its
  image-name-only results are provisional; improving that diagnostic is a
  separate code task.
- EX-005's very large virtual-gap/reservation totals should not be used as
  physical coverage. Review coverage accounting and investigate unreadable
  netscan objects before making stronger claims.
- `lab/spike.ps1 -ExpectNegative` evaluates findings but does not prevent the
  positive agent from running. Capture a normal-browsing control separately.
- An actual Timesketch import and wider Windows/browser coverage remain to be
  evaluated. Untimed records must not be represented as chronological events.
- The repository includes intentionally published compressed Linux demo
  heaps. Reconfirm that their privacy review is appropriate for the intended
  release; a text scan cannot guarantee a memory dump contains no secrets.
- Git history before the latest main-line root is separate. Preserve existing
  copies and coordinate history changes rather than rewriting branches blindly.
