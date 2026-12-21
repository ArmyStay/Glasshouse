# Windows lab: validating Glasshouse against a real memory image

This guide is for a Windows analysis laptop and a disposable Windows guest VM. Do not use a computer or image you are not authorized to examine. A full memory image can contain passwords, browser sessions, private messages, and other sensitive data. The supported one-command host workflow is documented in [lab/README.md](../lab/README.md); it launches the demo inside the guest via Guest Additions so its process memory is actually present in the captured VM core.

## 1. Prepare the analysis host

Open **PowerShell** in the project directory. Create an isolated Python environment and install the development/test dependencies:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

This installs **Volatility 3 (volatility3 2.28.2)** — "Volatility 3" is the framework's product name, "2.28.2" is the published PyPI distribution version (it is not "Volatility 2", and there is no "3.28.2"). Every result note should name this exact version.

If PowerShell blocks activation, either use `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` (only if appropriate for your machine) or invoke `.\.venv\Scripts\python.exe` directly without activation.

Install VirtualBox and create a **disposable** Windows 10/11 VM. Allocate about 6–8 GB RAM and sufficient disk space; keep the host comfortable under its 16 GB RAM limit. Take a clean VM snapshot before the experiment. Install Google Chrome or Microsoft Edge in the guest.

Install Python in the guest, then install Playwright and its Chromium browser into the same Python environment:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install playwright
python -m playwright install chromium
```

The repository includes a local-only harmless demo. In one PowerShell window, start the canary server:

```powershell
python .\demo\canary_server.py
```

In a second PowerShell window, run the Playwright scenario:

```powershell
.\.venv\Scripts\Activate.ps1
python .\demo\agent_session.py
```

Expected output includes the page title `Glasshouse Local Canary`, a generated `glasshouse-<GUID>` marker in the result, and a cookie name `glasshouse_canary`. The cookie is dummy-only. The screenshot is written to the system temporary folder. The demo holds the browser/controller open for three minutes by default; use `--wait-for-enter` for a manual capture hold, or `--hold-seconds 0` to disable holding. The marker is printed for correlation and is never a real credential. If you use an existing Chrome/Edge installation instead, retain the exact version and executable path in your lab notes. This prototype's parser tests do not require a browser installation.

## 2. First go/no-go: verify that the driver retains protocol records

Before building a sample image, confirm that your actual Windows driver process contains useful records. Make a small local test page with dummy data only; do not enter a real password or account. Run a short Playwright script that visits the page, fills a field with a harmless canary such as `glasshouse-demo-42`, clicks a button, and reads the page title. Keep the Node process alive briefly after the actions so the buffers have a chance to remain resident.

Acquire a VM memory image as described below. On the analysis host, first use Volatility's `windows.vadregexscan` (the exact plugin options vary by Volatility release) to search the likely Node process for the literal `apiName` marker. A useful initial check is whether any `apiName` strings appear in private Node VADs. Then run the Glasshouse parser/scanner on those recovered bytes. The go/no-go result is:

- **Go:** at least one well-formed Playwright record is recovered with `metadata.apiName`, and the canary operation can be recognized.
- **No-go / adjust scope:** no record is found. Repeat with a longer-lived process and test whether the installed Playwright version stores protocol payloads in a different format. Do not claim support for that driver based only on Linux results.

This is an early feasibility check, not a proof that a negative result means the trace never existed. VAD contents can be overwritten, paged out, or represented in an unsupported format.

## 3. Generate a safe demo trace

Use a local-only canary page served inside the guest. The demo should contain no external analytics, real credentials, or real personal data. The trace should demonstrate these harmless actions:

1. Navigate to the canary page.
2. Fill a normal text field with a unique dummy value.
3. Click a button that updates a visible result.
4. Read the result and capture a screenshot.
5. In a separate, explicitly labeled experiment, issue a raw CDP request to the same test browser and read only a dummy cookie created for the canary page.

Record the exact guest OS build, browser version, Node/Python version, Playwright version, VM RAM, and command lines. Keep the experiment short and deterministic. Avoid publishing a raw image if it contains anything other than the disposable test data.

## 4. Acquire the VM image

Keep the guest and demo processes running while capturing with `dumpvmcore`; power off only after the capture has completed. From the host, locate `VBoxManage.exe` (commonly under `C:\Program Files\Oracle\VirtualBox`) and run:

```powershell
& "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" list vms
& "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" debugvm "Glasshouse-Windows" dumpvmcore --filename="C:\Glasshouse\mem.elf"
```

Replace the VM name and output path with your own. Confirm the command exits successfully and that the output file is non-empty. A VM core can be very large; ensure adequate free space, protect it as sensitive data, and do not add it to Git. VirtualBox core-dump support and Volatility layer compatibility must be verified against the exact versions in use; do not assume every VBox release produces an identical ELF layout.

If `debugvm dumpvmcore` is unavailable for your VirtualBox/guest combination, stop and choose a documented acquisition method you can legally and safely operate. Do not improvise a live system dump on your everyday laptop.

## 5. Validate the image and plugin

On the analysis host, run Volatility's basic Windows checks first:

```powershell
vol -f .\mem.elf windows.info
vol -f .\mem.elf windows.pslist
```

If symbols are requested, allow Volatility to retrieve its supported symbols or follow its documented offline symbol procedure. If the image fails these checks, resolve the acquisition/layer issue before diagnosing Glasshouse.

Check plugin discovery:

```powershell
vol -p .\plugins --help | Select-String -Pattern "glasshouse"
vol -p .\plugins -h glasshouse.controlplane.ControlPlane
```

Then run a default-scope scan and keep JSONL output outside the repository. `--max-region-mb` marks large regions; it is not a scan cap. To cap unique bytes per VAD, use `--max-scan-mb` and report the resulting coverage limitation:

```powershell
vol -p .\plugins -f .\mem.elf glasshouse.controlplane.ControlPlane `
  --scope auto --max-scan-mb 128 --jsonl C:\Glasshouse\glasshouse-results.jsonl
```

Use `--skip-net` while debugging parser/process scanning. Once that works, repeat without it to exercise the best-effort `netscan` attribution. The plugin is a prototype: test its exact options using `-h`, as Volatility command-line rendering can differ by release. Protect the JSONL file as sensitive evidence.

## 6. Expected checks and reporting

For each recovered record, compare the process, API/method, page/URL, ordering, and source location (when available) against the known test actions. Confirm the test value is redacted by default. Use `--no-redact` only on dummy data in the disposable lab, and never include secrets in screenshots or contest materials.

A successful validation report should include:

- Acquisition and software versions, exact commands, image size, and hash (for example `Get-FileHash .\mem.elf -Algorithm SHA256`).
- Expected actions versus recovered actions, including misses and false positives.
- Whether findings were from the controller process, browser process, or netscan correlation.
- Parser/scanner test results and any changes needed for the observed Windows trace format.
- A clear statement that absent artifacts do not prove absent activity.

## 7. Clean up

Keep the original image read-only and access-controlled. Store working copies separately. When no longer needed, securely remove the memory image, derived JSONL, VM snapshot, and any temporary files according to your data-handling policy. Do not commit raw images or private evidence. The repository includes explicitly reviewed historical demo JSONL exceptions; review any derived output before sharing.

## Notes

- **Capture timing:** capture while the agent session is live. Windows 10+
  memory compression can make idle browser pages unreadable, and session
  residue decays with time; `spike.ps1` captures mid-session by design.
- **Guest password handling:** the guest password is never placed on a
  `VBoxManage` command line (where it would be visible in the host process
  list for the length of the run). It is held in a per-run temp file
  (`%TEMP%\glasshouse-guest-*.tmp`) for the lifetime of the guest job and
  deleted as soon as the job ends. Treat the run directory as sensitive
  evidence regardless.
