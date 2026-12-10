# One-command Windows lab spike

The spike runs the browser driver **inside** a running Windows guest, then captures that VM. Running the Playwright process only on the host would not put its memory in the VM core.

## Prerequisites (one-time)

- Windows host with Python, `vol.exe`, VirtualBox `VBoxManage.exe`, and the Glasshouse repository.
- A running Windows VM with Guest Additions, Python, Playwright plus its Chromium installation, and this repository available at a shared path.
- A Windows symbol table already present in the Volatility cache is recommended. The preflight checks this by default; `spike.ps1` allows a cold cache for a first capture and then relies on `windows.info` to fetch/build symbols, so symbol-server access is required when the cache is empty.
- Guest-to-host HTTP access to the canary address. With the default VirtualBox NAT adapter, `http://10.0.2.2:8765/` commonly reaches a host service bound to `0.0.0.0`; host firewall policy may need a narrowly scoped lab rule.

Install the package versions in the repository environment. The PyPI distribution is version `volatility3==2.28.2` (the Volatility 3 framework release is commonly referred to as 2.28.2); there is no PyPI distribution version 3.28.2. The scripts check/pin the real distribution version to avoid a guaranteed install failure.

If VirtualBox and the Volatility scripts directory are installed but not on
`PATH`, add them for the current PowerShell session. Use the actual install
locations if they differ:

```powershell
$env:PATH = "C:\Program Files\Oracle\VirtualBox;$env:PATH"
$pyScripts = py -c "import sysconfig; print(sysconfig.get_path('scripts'))"
$env:PATH = "$pyScripts;$env:PATH"
```

Run preflight (use `-AllowColdSymbols` if the Windows symbol cache is not
warmed yet):

```powershell
.\lab\check.ps1 -AllowColdSymbols
```

Then invoke the complete capture and analysis from the host (replace VM/path values):

```powershell
.\lab\spike.ps1 -Python py -VmName "Glasshouse-Win11" -GuestRepoPath "C:\Glasshouse" -GuestPython "C:\Python311\python.exe" -CanaryUrl "http://10.0.2.2:8765/"
```

The script prompts for the guest's Windows account used by `VBoxManage guestcontrol`; it does not save the password. The guest path must be accessible to that account, typically through a VirtualBox shared folder. The driver runs **unlabelled** (`agent_session.py --url ... --hold-seconds ...` only): no planted command-line markers and no debugging flags, so a successful run must prove controller selection through process relationships (a child browser with Playwright's own `--remote-debugging-pipe`, or a child controller carrying framework markers) and recovered protocol evidence. The agent-generated canary marker is entered into the page for ground truth and captured from the agent's output, never placed on a command line. The browser is held open while `VBoxManage debugvm ... dumpvmcore` captures the guest. Pass `-BrowserDebugPort <port>` only if you deliberately want to exercise the netscan listener correlation with a browser-side `--remote-debugging-port`. The script then runs `windows.info`, `windows.pslist`, and Glasshouse.

Each invocation creates `results/run-<timestamp>/` with `mem.elf`, `glasshouse.jsonl`, `SUMMARY.md`, and console/Volatility/guest/canary logs. Treat the directory as sensitive forensic evidence. It is ignored by Git; do not attach private memory images to a public issue or PR.

The first run may fail because host/guest networking, Guest Additions, symbols, or Windows symbols are not ready. Read the one-line preflight failures and logs in the run directory. A run directory proves that the workflow executed, not that Glasshouse recovered actions: inspect JSONL and scanner stats. A negative result is not proof the activity never happened. The generated sample is still not validated until the commands run successfully on a real Windows VM.
