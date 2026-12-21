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
| Encrypted transfer archive | Encrypt the core with a suitable archive tool; record archive size and SHA-256 |
| `run-<timestamp>/` | `SUMMARY.md`, `glasshouse.jsonl`, `glasshouse.log`, `guest-agent.log`, exact commands, OS/build/browser/Playwright/Volatility versions |
| `canary.txt` | The planted canary file, for `--canary-file` digest verification |

The archive hash is the transfer hash (what the judge verifies after
download); the inner `mem.elf` hash is what the analysis run is anchored to.

## Integrity, in this order

1. On the capture host, immediately after the dump:
   `Get-FileHash .\mem.elf -Algorithm SHA256 | Tee-Object mem.elf.sha256`.
2. Create an encrypted archive using a tool and password-sharing method agreed
   with the organizer. Compression alone (including plain `xz`) is not
   encryption. Hash the finished archive and record both hashes in `SUMMARY.md`.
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

## Privacy review (before delivery)

- Review the capture environment and any available logs for personal data,
  real accounts, cookies, shared-folder content and other sensitive material.
  A memory image cannot be assumed clean just because the demo used dummy data.
- EX-005 was not taken from a restored clean snapshot and used a non-generic
  guest account. Document the actual capture conditions; do not describe an
  existing image as clean or sanitized without supporting evidence.
- Keep the negative-control image separate from the positive sample.
- State which demo values are synthetic in `SUMMARY.md`, and get the
  organizer's agreement before transferring any sensitive memory image.

## One-paragraph statement for the submission email / write-up

> A memory sample demonstrating the capability (VirtualBox ELF core,
> compressed ~N GB, SHA-256 of the archive quoted below and of the raw core
> inside `SUMMARY.md`) is available to the judges via a private link with the
> submission; password on request in a separate message, SFTP or post on
> request.  Delivery details, hashes and the sanitisation checklist are in
> `docs/SAMPLE_DELIVERY.md`, so nothing about the transfer needs to be
> negotiated ad hoc.
