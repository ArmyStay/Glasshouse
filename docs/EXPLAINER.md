# Glasshouse — The Simple Explanation

*This document explains the whole project in plain language, so you can
explain it to anyone — a teacher, a guide, a friend. Read it top to bottom
once. At the end there is a 2-minute script you can just say out loud.*

---

## 1. The one-sentence version

> **Glasshouse is a tool that looks inside a computer's short-term memory and
> finds out what software was doing with the web browser — even if no log
> file recorded any of it.**

## 2. The story that explains why this exists

Imagine this: an AI assistant runs overnight on a computer. Its job was
simple — open the company portal, check a report, close it. In the morning,
its log file says exactly that. Boring. Done.

But something is wrong: the portal login was later used from a website that
was never part of the task. Nobody can say what happened, because the log
file only records what the software *chose* to write down.

Now take a **photograph of the computer's short-term memory** (its RAM) at
that moment. Everything the computer was doing is still sitting there — like
a desk photographed before anyone cleaned it. And in that photograph we find:
the browser opening the login page… someone typing a password… a request to
read the saved cookies… and then a visit to a suspicious website. All of it,
in order, with timestamps where available.

That photograph is called a **memory image**. Glasshouse is the tool that
reads it and writes the story.

## 3. Why look at memory? Why not just read the log files?

Because logs are written by the very software you are investigating. Logs can
be **missing** (the program crashed before saving), **deleted** (cleaned up on
purpose), or **faked**. And some activity is never logged at all — a hacker's
script talking directly to the browser never writes a polite log line.

Memory is a **second witness**. It records what really passed through the
computer, whether or not anyone logged it. When the log and the memory
disagree, that disagreement is itself evidence.

## 4. What the tool actually does (step by step)

1. **Find the interesting processes.** On the memory image there are hundreds
   of programs. Glasshouse finds the web browser and the programs that
   control it (the "drivers" — AI assistants, test scripts, or attack tools).
   It decides by **evidence** — for example "this program launched a browser
   with a debugging channel" — never just by the file name.
2. **Carve out the messages.** When software drives a browser, it sends
   instruction messages through the computer ("open this page", "click here",
   "read the cookies"). Those messages float through memory as text. The tool
   cuts out every such message it can find — even if it is damaged, split, or
   hidden inside another message.
3. **Order the evidence carefully.** Records with recovered wall-clock times
   carry them; untimed records are ordered by process and memory offset. An
   offset is a location, not an event time.
4. **Say who is who.** For each action, the tool shows its evidence: which
   process, which memory location the message came from, and how sure it is.
5. **Redact secrets.** Typed passwords and secret values are replaced with
   things like `[REDACTED:typed-input len=12]` — our own report never leaks
   the password it found.
6. **Stay honest.** When the tool is not sure, it says so. "These two things
   sit next to each other in memory" is not the same as "one caused the
   other", and the tool never pretends otherwise.

## 5. The clever parts (what makes this project special)

**a. It reads the kernel's phone directory (handles).**
Windows keeps a list of everything each program is connected to — like a
telephone exchange that records who holds which line. Glasshouse reads that
list and can say: *"program 4412 is holding line 0x1c — the exact same line
the browser's debug channel runs on."* That is hard proof of a connection,
not a guess based on "somebody was listening on the network".

**b. It checks requests AND answers (attempts vs outcomes).**
Finding a message "read the cookies" only proves someone *asked*. Glasshouse
also finds the reply, so it can tell: *the request succeeded* — or *it was
denied*. A denied request is reported as an attempt, not as a theft.

**c. It knows when to stay quiet (the negative control).**
We ran it on a memory image of completely ordinary browsing — no AI, no
debugging, nothing suspicious. Result: **zero findings**. A tool that always
finds something is useless; ours says "nothing to report" when there is
nothing to report. This is one of the strongest trust signals we have, and
we test for it.

**d. It never leaks secrets in its own output.** Everything the tool prints
is safe to show a class or put in a report.

**A use case: checking your own detectors.** Red-teamers and "purple" teams already practice attacks where an AI-style agent drives a real browser. Glasshouse can act as the referee: after a practice attack, it looks at the memory image and reports what the attack actually left behind — then you compare that with what your security tools noticed. If your tools only look for the browser's debug flag, they will miss the newest Chrome, which ignores that flag on normal profiles — but the shared pipe between the driver and the browser is still sitting in memory, and Glasshouse finds it. (A plan for a scripted version of this "test mode" — practice scenarios plus a coverage scorecard — is written up in `docs/REDTEAM_TEST_MODE_PLAN.md`. It is a plan, not yet built.)

## 6. What is already done

- The tool is **written and tested**: automated checks run in a few
  seconds and all pass, on three different versions of Python.
- It understands three "remote control" languages for browsers (CDP,
  Playwright, and MCP — the common ways AI tools drive browsers).
- It has survived several rounds of expert review: every bug that was found
  was fixed and given its own regression test (a test that stays forever to
  make sure the bug never returns).
- The contest write-up (`docs/WRITEUP.md`), the sample-delivery plan
  (`docs/SAMPLE_DELIVERY.md`), and the do-this checklist (`internal/HUMAN_TASKS.md`)
  are ready.

## 7. What is left to do (the honest gap)

**The key gap is breadth and delivery.** EX-006 demonstrates recovery from one
controlled Windows 11 image; it does not establish support across Windows
builds, and netscan was inconclusive on that capture. See
[validation notes](VALIDATION_REAL_MEMORY.md). The Linux raw-process demo
recovered 8/8 CDP commands and 0/13 high-level Playwright calls.

The remaining submission work is to package a judge-safe memory sample, request
and sign the ICLA, and submit to the Volatility Plugin Contest before the
deadline.

## 8. The 2-minute script (say this out loud)

> "My project is called Glasshouse. It answers one question: **what did
> software do with the web browser — and can we prove it?**
>
> The problem: AI assistants and attack tools now drive browsers through
> hidden 'remote control' channels. When something goes wrong, the log files
> only show what the software chose to write. So we look at the computer's
> short-term memory instead — a photograph of everything the machine was
> doing at one moment. Memory is a second witness: it can't be deleted like a
> log.
>
> My tool reads that photograph and rebuilds the story: which program drove
> the browser, which pages it opened, what it typed — with passwords hidden —
> and whether requests like 'read the saved cookies' actually succeeded. It
> can surface kernel handle evidence linking a controller and browser; each
> transport claim still carries the limits shown in the run report.
>
> Two things make it trustworthy. First, when we ran it on ordinary,
> innocent browsing, it reported **nothing** — it stays quiet when there is
> nothing to say. Second, it never overclaims: it separates what it *saw*
> from what it *guesses*, and says which is which.
>
> What's done: the tool, passing tests, several expert reviews with every
> bug fixed, and the write-up. What remains: broader Windows validation,
> private sample delivery, and submitting to the Volatility Plugin Contest."

## 9. Questions you may be asked — simple answers

**Q: Is this like an antivirus?**
No. Antivirus looks for *known bad files*. We look for *what happened* — the
actions and conversations inside memory — so an investigator can reconstruct
events, whoever caused them.

**Q: Can it see my passwords?**
It finds them in the memory image — that is the point — but our reports
automatically hide them (`[REDACTED:…]`). And the memory image itself stays
locked away and private.

**Q: What if the computer was turned off?**
RAM vanishes when power is lost. Then this approach does not work — memory
forensics is for machines that were captured while running (a snapshot, a
crash dump, a live capture).

**Q: Could it be wrong?**
It can miss things (memory gets overwritten), and it separates "saw" from
"guessed". That is why the negative control matters: on innocent input it
reports nothing, and every claim in a report points back to a memory
location anyone can re-check.

**Q: What is a "memory image", exactly?**
A single file containing a copy of everything in the computer's RAM at one
moment — here created safely from a disposable Windows virtual machine using
VirtualBox.

**Q: What is "Volatility"?**
The standard free framework that forensic investigators use to read memory
images. We plug into it, so anyone who already uses Volatility can use our
tool.

**Q: Why is this worth a contest prize?**
Nobody else carves the *browser-control layer* out of memory. It answers the
question investigators are asking right now — "which click was the AI's?" —
and it comes with honest limits and proof of good behaviour (the negative
control), not just features.

## 10. Glossary (jargon → plain words)

| Term | Plain meaning |
|---|---|
| RAM / memory image | The computer's working desk; a photograph of it in a file |
| Volatility | The standard tool for reading memory photographs |
| CDP / Playwright / MCP | The three "remote control" languages software uses to drive a browser |
| Controller / driver | The program that steers the browser (an AI assistant, a test script, or an attack tool) |
| Handle / pipe | A line connecting two programs; the kernel's directory of who holds which line |
| Kernel | The core of Windows — its records are trusted facts, not guesses |
| Redaction | Replacing secrets in our own reports with `[REDACTED:…]` |
| Salted hash | A fingerprint that can only be checked with a secret key file — used to prove a test marker was present without printing it |
| Negative control | A deliberate test on innocent input that must produce zero findings |
| SHA-256 | The standard fingerprint of a file — proves a download is exactly the file we sent |
| ICLA | The license agreement you sign before submitting to the contest |
