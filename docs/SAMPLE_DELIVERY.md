# Sample delivery plan (memory image)

The EX-006 Windows 11 VirtualBox core is retained locally under the ignored
`results/` directory. It is 4,438,817,548 bytes and its SHA-256 is recorded in
`reports/exp 006/FINAL_REPORT.md`. No compressed memory archive has been made
and the image has not been uploaded or shared. It contains unrelated guest
memory, so private delivery requires a confirmed contest-organiser recipient
and destination.

## What ships

| Item | Notes |
|---|---|
| `mem.elf` | VirtualBox ELF core (`VBoxManage debugvm "<vm>" dumpvmcore`), the demo capture |
| `mem.elf.sha256` | Sidecar: SHA-256 of the raw core |
| `mem.elf.xz` | Transfer archive (xz/7z; typically 25–40% of raw size) + its own SHA-256 |
| `run-<timestamp>/` | `SUMMARY.md`, `glasshouse.jsonl`, `glasshouse.log`, `guest-agent.log`, exact commands, OS/build/browser/Playwright/Volatility versions |
| `canary.txt` | The planted canary file, for `--canary-file` digest verification |

The archive hash is the transfer hash (what the judge verifies after
download); the inner `mem.elf` hash is what the analysis run is anchored to.

## Integrity, in this order

1. On the capture host, immediately after the dump:
   `Get-FileHash .\mem.elf -Algorithm SHA256 | Tee-Object mem.elf.sha256`.
2. Compress (`7z a -t7z -m0=lzma2 mem.elf.7z mem.elf ...` or `xz -9`), then
   hash the archive the same way and record both hashes in `SUMMARY.md`.
3. The **submission email quotes the archive SHA-256 in plain text**; the
   same values live in `SUMMARY.md` inside the archive.  A judge can verify
   the transfer before ever mounting the image.
4. After delivery, re-hash on the receiving side and compare; a mismatch
   means re-transfer, not analysis.

## How it gets to the judges

The image contains unrelated guest memory, so it is shared **privately with
the contest organiser only** — never publicly hosted, never in a PR or issue.

- **Primary:** a private link (OneDrive / Google Drive / SwissTransfer-style
  service) restricted to the organiser's address, sent with the submission.
  The archive password travels in a **separate follow-up message**, not in the
  same email as the link.
- **On request, alternatives:** SFTP to an organiser-supplied endpoint, or an
  encrypted USB drive posted to an address the organiser provides.  Say
  plainly in the submission email that the sample is available and how.
- **Retention:** the sample stays access-controlled on our side (per
  `internal/HUMAN_TASKS.md`); it is deleted on request after judging.

## Sanitisation checklist (before hashing)

- Disposable VM from a clean snapshot; no real accounts, cookies, or personal
  data in the guest — the canary page and dummy credentials only.
- Guest hostname/user name generic (`win-lab`, `labuser`).
- Demo runs only: the unlabelled `python.exe` agent, one negative-control
  browsing capture (kept separate), no host-folder sharing of real data.
- `SUMMARY.md` states what is synthetic so nothing is mistaken for a real
  incident.

## One-paragraph statement for the submission email / write-up

> A memory sample demonstrating the capability (VirtualBox ELF core,
> compressed ~N GB, SHA-256 of the archive quoted below and of the raw core
> inside `SUMMARY.md`) is available to the judges via a private link with the
> submission; password on request in a separate message, SFTP or post on
> request.  Delivery details, hashes and the sanitisation checklist are in
> `docs/SAMPLE_DELIVERY.md`, so nothing about the transfer needs to be
> negotiated ad hoc.
