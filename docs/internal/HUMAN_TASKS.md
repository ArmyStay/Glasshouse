# Human Tasks — Everything You Need To Do, In Simple Steps

This is a historical lab checklist. For the current submission priorities,
see [SUBMISSION_CHECKLIST.md](../SUBMISSION_CHECKLIST.md); some older phases
below predate the recorded EX-005 and EX-006 runs.

**Where the project stands today:** EX-006 records a fresh positive run on the
controlled Windows 11 VM with the current code. The default Glasshouse scan
recovered typed input, cookie-read CDP records, navigation, screenshots, and
shared-pipe evidence. Netscan was inconclusive (64 malformed/unreadable
objects), and no sequence finding or high-level Playwright API row was
recovered. See [validation notes](../VALIDATION_REAL_MEMORY.md) and the
[EX-006 report](../../reports/exp%20006/FINAL_REPORT.md). A judge-safe memory
sample remains a **required submission artifact**; the local core must not be
committed or publicly shared.

**Current priorities:**

0. Preserve EX-006 outputs and the local image; prepare a sanitized, private
   judge delivery only after reviewing its contents and arranging the ICLA.
1. Rerun the negative control once against the current code from a clean VM
   snapshot, then compare it with EX-006.
2. Inspect the 64 malformed/unreadable netscan objects if time permits; do not
   describe the missing listener as a clean negative.
3. Treat Cridex compatibility and broader Windows build coverage as follow-up
   work; Cridex is not a browser-automation sample.

The go/no-go was met on one controlled Windows image: Glasshouse recovered
a redacted typed-input row and cookie-read CDP records. That is a positive
example, not general validation across Windows builds. No sequence finding
was emitted, and no high-level Playwright API rows were recovered.

**Deadline:** 31 December 2026 — plan to submit around **21–24 December**,
not on the last day.

**Need to explain the project to someone?** Read `docs/EXPLAINER.md` first. It
explains everything in plain language.

---

## Phase 0 — Paperwork and environment (do this now, before anything else)

1. [ ] **Email the contest organizers** (`contest@volatilityfoundation.org`) and ask for:
   - the ICLA (the license agreement you must sign before submitting — the
     contest rules require a signed copy with the entry and ask you to
     request a copy *prior* to submitting),
   - the exact list of files they expect,
   - how they want the big memory sample delivered (link? size limit?),
   - the deadline in their time zone.
   Keep your personal, banking, and ID details out of the repository and out
   of public pull requests — only send them directly to the organizers.
2. [ ] **Read the official contest page** and re-check the rules. Notes in this
   repository can go stale; the contest page is the truth.
3. **Check your Windows machine** (a Windows 10/11 PC or VM) has:
   - [x] VirtualBox installed.
   - [x] The `py` launcher available on the host.
   - [ ] Internet access to the Windows symbol server (needed once, for
     debugging symbols — see step 5).
   Verified 9 December 2026: VirtualBox is installed and the host `py`
   launcher can run the project checks.

## Phase 1 — Build the lab VM (one-time setup)

1. [x] Create and configure a **disposable Windows 10/11 VM** in VirtualBox.
   Verified 10 December 2026: `Glasshouse-Win11` is registered with a
   Windows 11 ISO attached, a 64 GB virtual disk, and 4 GB RAM.
2. [ ] Install Windows in the VM and take a clean snapshot. (Everything in
   the VM is test data only.) The VM is currently powered off; guest
   installation and the snapshot are still pending.
3. [ ] Install **VirtualBox Guest Additions** in the VM.
4. [ ] Share this repository into the VM (a shared folder), so the guest can
   read it at a path like `C:\Glasshouse`.
5. [ ] Inside the VM, install Python, then install Playwright **and** its
   Chromium browser into that same Python.
6. [ ] On the host, warm the Windows symbol cache if you can (or just make
   sure the machine can reach the symbol server). The lab script accepts a
   cold cache (`-AllowColdSymbols`) but symbol failures must stay visible —
   a symbol failure must never look like "nothing found".
7. [x] On the host, from the repository root, run the checks:
   ```powershell
   py -m pip install -r requirements-dev.txt
   py -m pytest -q
   py -m compileall -q plugins
   ```
   All tests must pass on the exact branch you are about to test.
   Verified 9 December 2026: the then-current tests passed and plugin compilation
   passed. This host needed the Hypothesis package installed from PyPI because
   its configured package index did not provide it.
8. [x] Run the preflight script and fix **every** problem it reports (do not
   skip any):
   ```powershell
   $env:PATH = "C:\Program Files\Oracle\VirtualBox;$env:PATH"
   .\lab\check.ps1 -SelfCheck -Python py   # proves the adapter loads, no image needed
   .\lab\check.ps1 -Python py -AllowColdSymbols
   ```
   Verified 9 December 2026: both checks passed after adding the installed
   VirtualBox directory to this PowerShell session's `PATH`. Symbols were
   uncached; `-AllowColdSymbols` kept that warning visible.
   `VBoxManage list vms` now lists `Glasshouse-Win11`; Windows installation
   and guest configuration are tracked in the following steps. Keep the
   console transcript.
9. [ ] Confirm the canary web page is reachable from the VM:
   `http://10.0.2.2:8765/` (the host runs the canary server on port 8765).
   Check the host firewall allows **only** this disposable lab traffic. Never
   expose that server to a real network.

10. [ ] **(Pre-work for `DEPTH_PLAN.md` item 3 — stretch.)** In the VM, run a
    `CreatePipe` probe: hold both ends in one process, dump, and check
    whether the two `_FILE_OBJECT`s share `FsContext2` (the NPFS data queue,
    shared per instance) while `FsContext` differs (per-end). This settles
    the join mechanism before any code exists. If they share it, the join is
    a four-line comparison; if not, fall back to `_OBJECT_HEADER.NameInformation`
    (both ends reference the same `\Device\NamedPipe\<name>`).

## Phase 2 — Do the first test run (THIS WEEK, not 28 Dec)

1. [ ] From the repository root on the **host**, run:
   ```powershell
   $env:PATH = "C:\Program Files\Oracle\VirtualBox;$env:PATH"
   $pythonScripts = py -c "import sysconfig; print(sysconfig.get_path('scripts'))"
   $env:PATH = "$pythonScripts;$env:PATH"
   .\lab\spike.ps1 -Python py -VmName "Glasshouse-Win11" -GuestRepoPath "C:\Glasshouse" -GuestPython "C:\Python311\python.exe" -CanaryUrl "http://10.0.2.2:8765/" -CanaryFile ".\results\canary.txt"
   ```
   (Adjust the VM name and paths to yours. `-CanaryFile` generates a random
   high-entropy canary file for later verification.)
2. [ ] When asked, type the VM's guest account password (used by VirtualBox
   to run things inside the VM; it is not saved).
3. [ ] Wait. The script starts a test agent in the VM, lets it drive a
   browser on the canary page, then dumps the VM's memory. It writes
   everything into `results\run-<timestamp>\` — including `verdict.json`,
   which is written **even if the run fails** and names the criterion that
   stopped it.

## Phase 3 — Check the results (this is the important part)

0. [ ] **Go/no-go, decided this week.** If you recover a Playwright fill
   (typed input row) and a `Storage.getCookies` row from the Windows core →
   you have a submission: continue to Phase 4–6. If you recover **nothing**
   → stop adding anything else and budget ~3 weeks of **parser** work; write
   down which of the four zero-hit reasons (a–d, step 6) it was and fix
   THAT. Either outcome is fine to learn now; neither is fine to learn on
   28 December.

1. [ ] Check the dump happened: `windows-info.log` and `windows-pslist.log`
   exist and look sane, and you can see both a `python.exe` (the agent) and a
   `chrome.exe`/`msedge.exe` (the browser) in the process list.
2. [ ] Read `verdict.json` first: its booleans say exactly which acceptance
   criteria this run met (driver classified, Playwright/CDP recovered, cookie
   read, handle transport, listeners, sequence finding). Then fill in
   `docs/RUN_REPORT_TEMPLATE.md` and send it back.
3. [ ] Open `SUMMARY.md`, `glasshouse.log`, `guest-agent.log`, and
   `glasshouse.jsonl`. You should see the demo actions recovered: the page
   navigation, the typing (shown as `[REDACTED:typed-input len=…]`, never the
   real text), a cookie read, and the canary marker from the page.
   - Remember: a process name, or a network listener, or a page effect alone
     is **not** proof. The proof is the recovered protocol messages.
4. [ ] **Check the controller was found by evidence, not by name.** The agent
   runs unlabelled (no special command line). In `glasshouse.jsonl`, the
   agent's process should show evidence like `child_browser_debug_transport`
   or `child_marker:…` — i.e. "this process launched a browser with a debug
   pipe". If it is only found because of its file name, something is wrong.
5. [ ] **Check the handle rows** (source `handles`, methods
   `HANDLE.shared_file_object` / `HANDLE.shared_pipe_name` /
   `HANDLE.debug_pipe`). You want a row like
   *PID 4412 holds handle 0x1c … same pipe object … chrome.exe PID 6104
   handle 0x2b4* — proof at the kernel level that the agent and the browser
   shared the debug pipe. (A shared anonymous pipe can also be a
   output-capture pipe; each row says which claim it is making. This feature
   has been exercised in EX-006; transport interpretation remains qualified.)
6. [ ] **Verify the canary (optional but recommended):** the run used
   `--canary-file`. Check `canary.match` rows in the JSONL: they show only
   salted digests and offsets, never the canary text. Anyone with the canary
   file can verify the digests offline. (If you ever make your own canary, it
   must be random/long — a guessable word could be brute-forced from the
   published digests. Forms under 8 characters are dropped with a warning.)
7. [ ] **Compare with what the demo actually did.** The guest agent's log
   lists the actions it performed. Make a small table: expected vs recovered.
   Write down anything missing and anything extra. If there are **zero** hits,
   find out which reason it was: (a) no candidate messages found,
   (b) candidates found but rejected, (c) the process was not selected for
   scanning, or (d) memory/symbols could not be read. Each is different, and
   "zero hits" never proves the activity did not happen.
8. [ ] **Keep everything private.** The memory dump contains everything that
   was in the VM's RAM. Keep `results\run-…\` and `mem.elf` access-controlled.
   Never commit them, never upload them to a public issue/PR, never put real
   passwords or personal data in the demo.
9. [ ] **If it worked: do it again** from the clean snapshot (at least one
   repeat run). Write a short lab note: Windows build, tool versions, the
   exact commands, the image SHA-256, date/time zone, whether symbols
   worked, and your expected-vs-recovered table.

## Phase 4 — Do the negative run (prove the tool stays quiet)

1. [ ] From a **clean snapshot**, use the browser normally for a few minutes
   (browse ordinary websites). No automation tools, no debugging.
2. [ ] Dump the memory the same way and run Glasshouse on it.
3. [ ] Expected result: **no** high-risk findings and no sequence findings.
   If this run also reports agent activity, the tool has false positives and
   you must investigate before submitting. Write down the result either way.

## Phase 5 — Package and send the memory sample

Full details in `docs/SAMPLE_DELIVERY.md`. Short version:

1. [ ] Immediately after the dump, compute the hash:
   ```powershell
   Get-FileHash .\mem.elf -Algorithm SHA256 | Tee-Object mem.elf.sha256
   ```
2. [ ] Compress the dump (7z or xz). Compute the archive's SHA-256 too.
   Put **both** hashes in `SUMMARY.md`.
3. [ ] Check the sanitisation list first: dummy data only, generic guest
   user/hostname (`labuser`, `win-lab`), no real cookies or accounts.
4. [ ] Upload the archive to a **private** link (OneDrive/Google Drive/
   SwissTransfer-style) restricted to the contest organizers. Never a public
   link.
5. [ ] In the submission email, quote the archive SHA-256 in plain text. Send
   the archive password in a **separate** message. Offer SFTP or post if they
   prefer.

## Phase 6 — Finish the submission and send it early

1. [ ] Make sure the signed ICLA is done (Phase 0).
2. [ ] The submission needs: source code, the memory sample (Phase 5),
   usage instructions (README), and a write-up (use `docs/WRITEUP.md` — it
   already has the story, the before/after, the negative control, and the
   honest limits).
3. [ ] In the write-up and email, state **exactly** which Windows build and
   tool versions were tested, and what the runs showed. If the Windows run
   did not recover the demo session, say so honestly and narrow the claims —
   never claim Windows support from tests alone.
4. [ ] Final checks on the exact commit you submit:
   ```powershell
   py -m pytest -q
   py -m compileall -q plugins
   ```
   Then check `git status` is clean of memory images, credentials, generated
   JSONL, and private logs.
5. [ ] **Send the submission around 21–24 December.** Keep 25–30 December as
   spare time for problems (rejected attachment, transfer issue, questions).
   Do not wait for the 31st.

## Phase 7 — Only after the first run lands, and only if time remains

Features are frozen until Phase 2–4 are done. After that, at most **one**
feature PR if the calendar allows. In priority order:

1. [ ] **Ground-truth benchmark:** keep the positive run (Phase 2/3) and the
   negative run (Phase 4); write expected-vs-recovered for both, including
   false positives. Do not tune the tool to only look good on the positive
   run.
2. [ ] **Explainable findings:** for every high-risk row, record which
   offsets support it and whether the order came from timestamps or only
   from memory positions. Never call co-location "exfiltration" or "proof".
3. [ ] **Evidence bundle:** add a small `manifest` file to each run directory
   (image hash, versions, options, which PIDs were scanned, output hashes) —
   with no secrets or private paths inside it.
4. [ ] **Scope table:** a short "supported / partially supported / not
   covered" table in the docs (Firefox not parsed, extensions without a
   debugger session, TCP handle-to-port mapping not attempted, and so on).

## Suggested calendar

| Dates | Do |
|---|---|
| Now | Phase 0 (email + rules + machine check) |
| **This week** | Phase 1–2 (lab + first run), fix what breaks — features frozen |
| **This week** | Phase 3–4 (go/no-go + negative run), repeat runs |
| 16–20 Dec | Phase 5–6 (package + write-up + peer review) |
| 21–24 Dec | Send the submission |
| 25–30 Dec | Spare time only |

## Hard rules (never break these)

- Never publish the memory dump or anything from it. It is private evidence.
- Never claim something works on Windows before a real Windows run says so.
- Never present a listener, process name, page effect, or protocol-shaped
  memory record alone as conclusive proof of an action.
- Keep redaction on. `--no-redact` is for isolated labs only and refuses to
  run without `--confirm-no-redact`.
- A "nothing found" result is honest output, not a failure — say what was
  scanned and what could not be read.
