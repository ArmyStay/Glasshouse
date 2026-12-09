# Human Tasks — First Windows Run, Contest Delivery, and High-Value Improvements

**Current reality:** Glasshouse has synthetic tests and an automated lab workflow, but no Windows memory image has been analyzed. A successful script run is not proof that recovery works. Keep Windows support claims out of the README until you have reviewed a real run directory and its evidence.

**Deadline in the project plan:** 31 Dec 2026. Start the contest/ICLA work now, and aim to submit early rather than on the final day. Re-check dates, eligibility, required files, and submission instructions on the official contest page; repository notes can go stale.

## Do these first — blockers before trusting the first run

- [ ] **Request the contest ICLA and confirm the submission checklist.** Ask the organizer how to obtain/sign the Individual Contributor License Agreement and confirm the accepted sample format, size/transfer method, deadline/time zone, and write-up requirements. Keep personal/banking/identity information out of the repository and public PRs.
- [ ] **Verify first-run symbol handling.** `lab/spike.ps1` now calls preflight with `-AllowColdSymbols`, so an empty cache warns rather than blocking and `windows.info` can warm it after capture. Ensure the host can reach the symbol server; if not, warm the cache from an authorized compatible Windows image first. Confirm symbol failures remain visible and are not mistaken for a zero-hit scan.
- [ ] **Verify automatic selection of the unlabelled Python driver.** The spike runs `agent_session.py` with no planted markers and no debugging flags: selection must come from process relationships (a child browser with `--remote-debugging-pipe`/`--remote-debugging-port`, or a child controller carrying framework markers) and from recovered protocol evidence. Check that the driver PID appears among scanned processes (evidence `child_browser_debug_transport` / `child_marker:*`) and inspect `glasshouse.log`/JSONL. Do not infer controller recovery from browser effects alone. The earlier `playwright-glasshouse-<GUID>` command-line marker was removed precisely because it made a successful run prove less than it appeared to.
- [ ] **Check the PowerShell scripts on the actual Windows host.** PowerShell was not available in the development environment, so `lab/check.ps1` and `lab/spike.ps1` have not been parsed or executed here. Run the preflight, fix any syntax/VirtualBox CLI issues, and keep the console transcript.
- [ ] **Verify the installed Volatility package version.** The installable PyPI distribution is `volatility3==2.28.2`; `volatility3==3.28.2` is not published. Confirm that the Python environment used by the preflight and the `vol.exe` you invoke are the same intended installation (`python -m pip show volatility3`, `vol.exe --help`).

## Set up a safe, reproducible Windows lab

- [ ] Use a disposable, supported Windows 10/11 VM. Take a clean snapshot. Install VirtualBox Guest Additions and ensure the VM is running before the spike.
- [ ] Create a shared folder so the guest account can read the repository at the path passed as `-GuestRepoPath`. Install Python in the guest; install Playwright and its Chromium browser in that same guest Python environment.
- [ ] Confirm guest-to-host canary connectivity. The example uses `http://10.0.2.2:8765/` and binds the server to `0.0.0.0`; verify the host firewall permits only the intended disposable lab traffic. Do not expose the canary server to an untrusted network.
- [ ] Warm Windows symbols if possible, run `python -m pip install -r requirements-dev.txt`, and run `python -m pytest -q` plus `python -m compileall -q plugins` on the same branch you plan to test.
- [ ] Run `.\lab\check.ps1` from PowerShell after setup. Resolve each reported prerequisite instead of skipping it.

## Run and assess the first Windows capture

Use this command from the repository root on the Windows **host**, adjusting VM and guest paths:

```powershell
.\lab\spike.ps1 -VmName "Glasshouse-Win11" -GuestRepoPath "C:\Glasshouse" -GuestPython "C:\Python311\python.exe" -CanaryUrl "http://10.0.2.2:8765/"
```

The script prompts for the guest account used by VirtualBox Guest Additions. It should create `results/run-<timestamp>/` containing the core, JSONL, summary, and logs.

- [ ] Check that the VM dump completed and that `windows.info` and `windows.pslist` succeeded. Confirm the expected guest OS/build and that the Python driver and Chromium processes appear in process output.
- [ ] Read `SUMMARY.md`, `glasshouse.log`, `guest-agent.log`, and `glasshouse.jsonl`. Confirm that the dummy canary marker, expected Playwright/CDP calls, source/role evidence, offsets, timestamps (only where recovered), listener/client observations, and scanner stats make sense. A listener, browser effect, or process name alone is not proof that a protocol action was recovered.
- [ ] Optionally verify canary placement without unredacting anything: rerun with `--canary-file <marker file>` (or generate one with `lab/spike.ps1 -CanaryFile <path>`) and check that `canary.match` rows land at plausible offsets. Reports carry only salted digests; the salt is logged once per run (and recorded in the JSONL header), so anyone holding the canary file can recompute the digests offline. **The canary must be high-entropy** (GUID/random): the published salt + digests make a guessable phrase brute-forceable offline even though plaintext is never written. Forms under 8 characters or beyond 256 are dropped with a warning — dropped forms match nothing. Pass `--canary-salt <hex>` to reproduce the exact digests of a previous run.
- [ ] Compare recovered records against the known demo actions. Record missing actions and false positives; inspect whether the driver PID was scanned. If there are zero hits, use the diagnostics to distinguish “no candidate anchors,” “finder/parser rejected candidates,” “process not selected,” and “memory read/symbol failure.” A negative result does **not** prove the action never happened.
- [ ] Keep the raw image and complete run directory private and access-controlled. The dump can contain unrelated guest memory. Do not commit it, upload it to a public issue/PR, or include real credentials, cookies, personal data, or private memory in a demo.
- [ ] If recovery succeeds, rerun from a clean snapshot at least once. Preserve a short lab note with VM OS/build, Volatility/package version, browser/Playwright versions, plugin command/options, image SHA-256, run timestamp/time zone, symbol outcome, and expected-vs-recovered actions. Hashes and metadata are safe to share only after checking they reveal no sensitive host details.
- [ ] Check the handle-level transport rows (`HANDLE.shared_file_object` / `HANDLE.shared_pipe_name` / `HANDLE.debug_pipe`, source `handles`). The controller row should name the shared pipe object and both handle values (for example `PID 4412 handle 0x1c … same pipe object … chrome.exe PID 6104 handle 0x2b4`). A shared anonymous pipe can also be a stdio capture harness — the row's wording says which claim is made. Remember the handle walk is unvalidated against a live image until this run.

## Deliver the sample before anyone asks

Follow `docs/SAMPLE_DELIVERY.md`. In short:

- [ ] `Get-FileHash .\mem.elf -Algorithm SHA256` immediately after the dump; write `mem.elf.sha256`.
- [ ] Compress (xz/7z), hash the archive too, and put both hashes in `SUMMARY.md`.
- [ ] Upload to a private link restricted to the contest organiser; quote the archive SHA-256 in the submission email; send the archive password in a **separate** message. Offer SFTP/post on request. Never publicly host the image.
- [ ] Run the sanitisation checklist in the delivery plan (dummy data only, generic guest names, no real cookies) before hashing.

## Improve the project so it stands out for useful reasons

These ideas aim for a result investigators can trust and reproduce—not just a larger feature list.

### 1. Build a small ground-truth benchmark with negative controls

- [ ] Create a **positive** synthetic run (the existing Playwright/CDP canary) and a **negative** run (ordinary browser use without an automation driver/debugging session) from clean VM snapshots.
- [ ] Write down expected actions before scanning, then compare recovered action, process, role evidence, timestamp, and offset. Include a static-string/no-JSON negative fixture and a benign normal-browser capture.
- [ ] Report what was recovered, what was missed, and what false positives appeared. Do not tune the rules only to the positive sample.
- [ ] If time permits, add a second supported Windows build or Chromium version as a separate compatibility result. Do not generalize beyond tested combinations.

**Why this helps:** a modest honest benchmark with a negative control is more useful than a broad unsupported “AI browser detection” claim. It demonstrates effort, completeness, and limitations in a way a reviewer can reproduce.

### 2. Make every finding explainable

- [ ] For each high-risk finding, show the exact supporting records/offsets, the attribution evidence, and whether the order came from wall-clock timestamps or only memory co-location.
- [ ] Keep the sequence-rule caveats in `docs/SEQUENCE_RULES.md` unchanged unless new real evidence justifies an update. Never describe co-location as exfiltration, causation, or proof of intent.
- [ ] Document the role model plainly: browser evidence, controller evidence, parent evidence, uncertain attribution, and unsupported/unparsed formats should remain distinguishable.
- [ ] Have a forensic practitioner or technically literate peer review a sample report: can they tell what is observed versus inferred without reading the source?

**Why this helps:** investigation tools are judged by defensibility and clarity, not by how severe their alert labels sound.

### 3. Ship a privacy-safe evidence bundle

- [ ] Add a compact run manifest to the output directory: input image hash, tool/framework versions, plugin options, symbol status, selected process PIDs/roles, scan budgets, and output file hashes.
- [ ] Ensure the manifest never copies secrets or unnecessary host/user paths. Keep redaction on; treat `--no-redact` as dangerous and lab-only.
- [ ] Include the synthetic trace’s expected action list and a short explanation of how to verify the JSONL. Keep the raw memory image separate and access-controlled unless the contest organizer explicitly accepts its secure transfer.

**Why this helps:** another analyst can reproduce and audit the result while the project minimizes accidental exposure of sensitive memory.

### 4. Focus the final scope

- [ ] Prioritize the one core contribution: recovering and cautiously attributing browser-control actions from process memory. Defer Plugin B, an HTML dashboard, and broad browser/extension claims until the core Windows run is real and repeatable.
- [ ] Add a concise “supported / partially supported / not covered” table. At minimum disclose the pipe-transport netscan blind spot, Firefox’s `browser_unparsed` status, extension activity without a visible debugger session, and the limits of process-parent attribution.
- [ ] Keep performance expectations visible: per-VAD budget, bytes skipped, read failures, parser rejections, and per-parser candidate/hit counts. A scan that completed with zero hits must be distinguishable from one that did not scan the intended process.

## Suggested schedule to the 31 Dec deadline

- **8–10 Dec:** request ICLA, confirm current rules, prepare VM/Guest Additions/shared path, resolve the cold-symbol and process-scope blockers, and make the first capture attempt.
- **11–15 Dec:** debug and repeat the positive run; add at least one benign negative control and record expected-versus-recovered results.
- **16–20 Dec:** finish the evidence manifest, supported/unsupported table, instructions, and concise write-up. Ask a peer to review the result for overclaims and usability.
- **21–24 Dec:** clean checkout test, verify submission files and sample privacy, send the submission if the evidence is sufficient. Keep 25–30 Dec as contingency, not the planned submission window.

## Contest package and final review

- [ ] Verify current official contest rules and request/sign the ICLA before submission. Confirm how the memory sample should be delivered and whether private/synthetic VM images are acceptable.
- [ ] Prepare the required source, memory sample, usage instructions, and a short write-up explaining the problem, what is novel/useful, the tested environment, expected/recovered evidence, limitations, and why the work matters to investigators.
- [ ] Make sure the write-up says exactly which Windows image/build and tool versions were actually tested. If the Windows spike does not recover the Playwright session, describe the result honestly and revise scope; do not claim Windows support based on Linux or synthetic tests.
- [ ] Run the full test/compile checks on the final commit, verify README commands from a clean environment, and check that no memory images, credentials, generated JSONL, or private logs are staged.
- [ ] Submit early enough to handle a rejected attachment, transfer issue, ICLA question, or final test failure; do not wait until 31 Dec.
