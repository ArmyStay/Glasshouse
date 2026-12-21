[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$VmName,
    [Parameter(Mandatory = $true)][string]$GuestRepoPath,
    [Parameter(Mandatory = $true)][string]$GuestPython,
    [Parameter(Mandatory = $true)][string]$CanaryUrl,
    [string]$Python = "py",
    [string]$Volatility = "vol.exe",
    [int]$CanaryPort = 8765,
    [int]$CaptureDelaySeconds = 15,
    [int]$HoldSeconds = 180,
    [int]$BrowserDebugPort = 0,
    [string]$CanaryFile = "",
    [switch]$ExpectNegative,
    [PSCredential]$GuestCredential,
    [switch]$ManualAgent
)
$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$ResultsRoot = Join-Path $RepoRoot "results"
$RunName = "run-" + (Get-Date -Format "yyyyMMdd-HHmmss")
$RunDir = Join-Path $ResultsRoot $RunName
New-Item -ItemType Directory -Path $RunDir -Force | Out-Null

# Self-reporting run: verdict.json is written on success AND failure, and a
# failure names the single criterion that stopped the run.
$currentCriterion = "startup"
$verdict = [ordered]@{
    run = $RunName
    vm = $VmName
    completed = $false
    failed_criterion = $null
    error = $null
    expect_negative = [bool]$ExpectNegative
    criteria = [ordered]@{
        windows_info_parsed = $null
        pslist_rows = $null
        driver_classified = $null
        playwright_records_recovered = $null
        cdp_commands_recovered = $null
        cookie_read_recovered = $null
        handle_transport_resolved = $null
        netscan_listeners_found = $null
        sequence_finding_emitted = $null
        negative_control_clean = $null
    }
    note = "Booleans are derived from this run's artifacts only. negative_control_clean is set by a -ExpectNegative run; it is null for a driver run."
}
$ConsoleLog = Join-Path $RunDir "console.log"
Start-Transcript -Path $ConsoleLog -Force | Out-Null
$canaryPath = $null
if ($CanaryFile) {
    $canaryPath = $CanaryFile
    if (-not (Test-Path $canaryPath)) {
        # High-entropy on purpose: canary digests are published with the
        # report (salted, plaintext never written), so a guessable phrase
        # could still be brute-forced offline from salt + digests.
        $entropy = [Guid]::NewGuid().ToString("N") + [Guid]::NewGuid().ToString("N")
        Set-Content -Path $canaryPath -Value $entropy -Encoding ascii -NoNewline
        Write-Host "Generated a high-entropy canary (64 hex chars) at the -CanaryFile path you supplied. Keep it private."
    }
}
$canaryProcess = $null
$agentJob = $null
$exitCode = 0

function Invoke-LoggedNative {
    param([string]$FilePath, [string[]]$Arguments, [string]$LogPath)
    Write-Host "> $FilePath $($Arguments -join ' ')"
    $previousErrorActionPreference = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & $FilePath @Arguments 2>&1 | Tee-Object -FilePath $LogPath
    } finally {
        $ErrorActionPreference = $previousErrorActionPreference
    }
    if ($LASTEXITCODE -ne 0) { throw "$FilePath failed with exit code $LASTEXITCODE; see $LogPath" }
}

try {
    $currentCriterion = "preflight"
    $powerShellHost = (Get-Process -Id $PID).Path
    & $powerShellHost -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot "check.ps1") -Python $Python -CanaryPort $CanaryPort -AllowColdSymbols
    if ($LASTEXITCODE -ne 0) { throw "Lab preflight failed." }
    $currentCriterion = "tool-discovery"
    $vboxCommand = Get-Command VBoxManage.exe -ErrorAction SilentlyContinue
    if (-not $vboxCommand) {
        foreach ($candidate in @(
            "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe",
            "C:\Program Files (x86)\Oracle\VirtualBox\VBoxManage.exe"
        )) {
            if (Test-Path -LiteralPath $candidate) {
                $vboxCommand = Get-Item -LiteralPath $candidate
                break
            }
        }
    }
    if (-not $vboxCommand) { throw "SETUP MISSING: VBoxManage.exe was not found." }
    $vbox = if ($vboxCommand.Source) { $vboxCommand.Source } else { $vboxCommand.FullName }
    $pythonCommand = Get-Command $Python -ErrorAction SilentlyContinue
    if (-not $pythonCommand) {
        throw "SETUP MISSING: '$Python' not found on PATH. Install Python or pass -Python <path> (on Windows the 'py' launcher is the usual default)."
    }
    $pythonExe = $pythonCommand.Source
    $volCommand = Get-Command $Volatility -ErrorAction SilentlyContinue
    if (-not $volCommand) {
        $pythonScripts = (& $pythonExe -c "import sysconfig; print(sysconfig.get_path('scripts'))" 2>$null | Out-String).Trim()
        $volCandidate = Join-Path $pythonScripts "vol.exe"
        if (Test-Path -LiteralPath $volCandidate) {
            $volCommand = Get-Item -LiteralPath $volCandidate
        }
    }
    if (-not $volCommand) {
        throw "SETUP MISSING: '$Volatility' not found on PATH. Install Volatility 3 (vol.exe) or pass -Volatility <path>."
    }
    $vol = if ($volCommand.Source) { $volCommand.Source } else { $volCommand.FullName }
    $pluginPath = Join-Path $RepoRoot "plugins"
    $corePath = Join-Path $RunDir "mem.elf"
    $jsonlPath = Join-Path $RunDir "glasshouse.jsonl"
    $canaryStdout = Join-Path $RunDir "canary.stdout.log"
    $canaryStderr = Join-Path $RunDir "canary.stderr.log"
    $agentLog = Join-Path $RunDir "guest-agent.log"

    $canaryUri = [Uri]$CanaryUrl
    if ($canaryUri.Scheme -ne "http" -or $canaryUri.Port -ne $CanaryPort) {
        throw "CanaryUrl must be an http URL using the selected canary port $CanaryPort."
    }
    $currentCriterion = "canary-server"
    $canaryScript = Join-Path $RepoRoot "demo\canary_server.py"
    $hostCanaryUrl = "http://127.0.0.1:$CanaryPort/"
    $reuseCanary = $false
    try {
        $existingCanary = Invoke-WebRequest -UseBasicParsing -Uri $hostCanaryUrl -TimeoutSec 2
        $reuseCanary = ($existingCanary.StatusCode -eq 200 -and
            $existingCanary.Content -match '<title>Glasshouse Local Canary</title>' -and
            $existingCanary.Content -match 'id="note"' -and $existingCanary.Content -match 'id="update"')
    } catch { }
    if ($reuseCanary) {
        Write-Host "Reusing the existing Glasshouse canary server on port $CanaryPort."
    } else {
        $canaryProcess = Start-Process -FilePath $pythonExe -ArgumentList "`"$canaryScript`" --host 0.0.0.0 --port $CanaryPort" `
            -WorkingDirectory $RepoRoot -PassThru -RedirectStandardOutput $canaryStdout -RedirectStandardError $canaryStderr
    }
    $canaryReady = $false
    # The guest URL is a VirtualBox NAT gateway address, which the host may
    # not be able to route to itself. Verify the server on loopback instead.
    for ($i = 0; $i -lt 30; $i++) {
        try {
            $response = Invoke-WebRequest -UseBasicParsing -Uri $hostCanaryUrl -TimeoutSec 2
            if ($response.StatusCode -eq 200 -and $response.Content -match '<title>Glasshouse Local Canary</title>' -and
                $response.Content -match 'id="note"' -and $response.Content -match 'id="update"') {
                $canaryReady = $true
                break
            }
        } catch { }
        Start-Sleep -Seconds 1
    }
    if (-not $canaryReady) { throw "Canary did not become reachable at $CanaryUrl; configure a guest-reachable host URL/firewall rule." }

    if ($ManualAgent) {
        $currentCriterion = "manual-agent"
        Write-Host "MANUAL AGENT MODE"
        Write-Host "On the guest, launch:"
        Write-Host "& `"$GuestPython`" `"$GuestRepoPath\demo\agent_session.py`" --wait-for-enter"
        if ($BrowserDebugPort -gt 0) {
            Write-Host "    --browser-debug-port $BrowserDebugPort"
        }
        Write-Host "    --url `"$CanaryUrl`""
        $manualMarker = (Read-Host "Paste the Canary marker printed by the guest agent").Trim()
        if (-not $manualMarker) { throw "A Canary marker is required in manual-agent mode." }
        if ($canaryPath) { Set-Content -Path $canaryPath -Value $manualMarker -Encoding ascii -NoNewline }
        $manualControllerPid = (Read-Host "Paste the Controller PID printed by the guest agent (or press Enter)").Trim()
        $manualLogLines = @("Canary marker: $manualMarker")
        if ($manualControllerPid) { $manualLogLines += "Controller PID: $manualControllerPid" }
        $manualLogLines | Set-Content -Path $agentLog -Encoding utf8
        Read-Host "When the guest agent says Capture now, press Enter on this host to dump memory"
    } else {
        $currentCriterion = "guest-credentials"
        $credential = if ($GuestCredential) { $GuestCredential } else { Get-Credential -Message "Credentials for VBox Guest Additions to run the demo inside $VmName" }
        $passwordPtr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($credential.Password)
        try { $guestPassword = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($passwordPtr) }
        finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($passwordPtr) }
        $guestDomain = ""
        $guestUser = $credential.UserName
        if ($credential.UserName.Contains("\")) {
            $guestDomain, $guestUser = $credential.UserName.Split("\", 2)
        }
        $passwordFile = Join-Path ([System.IO.Path]::GetTempPath()) ("glasshouse-guest-" + [Guid]::NewGuid().ToString("N") + ".tmp")
        Set-Content -Path $passwordFile -Value $guestPassword -NoNewline
        $guestAgent = "$GuestRepoPath\demo\agent_session.py"

        $currentCriterion = "guest-agent"
        $agentJob = Start-Job -ArgumentList @($vbox, $VmName, $guestPython, $guestDomain, $guestUser, $passwordFile, $guestAgent, $CanaryUrl, $HoldSeconds, $agentLog, $BrowserDebugPort) -ScriptBlock {
            param($VBox, $VM, $GuestPy, $Domain, $User, $PasswordFile, $Agent, $Url, $Hold, $Log, $DebugPort)
            $agentArgs = @("--url", $Url, "--hold-seconds", $Hold)
            if ($DebugPort -gt 0) { $agentArgs += @("--browser-debug-port", $DebugPort) }
            $guestControlArgs = @("guestcontrol", $VM, "run", "--exe", "C:\Windows\System32\cmd.exe", "--username", $User)
            if ($Domain) { $guestControlArgs += @("--domain", $Domain) }
            $guestControlArgs += @("--passwordfile", $PasswordFile, "--wait-stdout", "--wait-stderr", "--", "/c", $GuestPy, $Agent)
            $guestControlArgs += $agentArgs
            $output = & $VBox @guestControlArgs 2>&1
            $code = $LASTEXITCODE
            $output | Out-File -FilePath $Log -Encoding utf8
            if ($code -ne 0) { throw "Guest agent failed with exit code $code" }
        }
        Start-Sleep -Seconds $CaptureDelaySeconds

        # Prove the capture window still contains both the Python controller
        # and its Chromium child. Keep only the relevant process rows in the
        # evidence file so unrelated guest process details are not collected.
        $currentCriterion = "guest-process-verification"
        $tasklistArgs = @("guestcontrol", $VmName, "run", "--exe", "C:\Windows\System32\tasklist.exe", "--username", $guestUser)
        if ($guestDomain) { $tasklistArgs += @("--domain", $guestDomain) }
        $tasklistArgs += @("--passwordfile", $passwordFile, "--timeout", "30000", "--", "/FO", "CSV", "/NH")
        $tasklistOutput = & $vbox @tasklistArgs 2>&1
        $tasklistExit = $LASTEXITCODE
        $relevantProcesses = @($tasklistOutput | Where-Object { "$_" -match '"(?:python|chrome)\.exe"' })
        $processEvidencePath = Join-Path $RunDir "guest-processes-before-capture.txt"
        $relevantProcesses | Out-File -FilePath $processEvidencePath -Encoding utf8
        if ($tasklistExit -ne 0) { throw "Guest process verification failed with exit code $tasklistExit; see $processEvidencePath" }
        if (-not ($relevantProcesses -match '"python\.exe"') -or -not ($relevantProcesses -match '"chrome\.exe"')) {
            throw "Python controller or Chromium was not running before capture; see $processEvidencePath"
        }
        Write-Host "Verified live Python and Chromium processes before capture: $($relevantProcesses -join '; ')"
    }

    $currentCriterion = "vm-state-and-dump"
    $vmInfo = & $vbox showvminfo $VmName --machinereadable 2>&1
    if ($LASTEXITCODE -ne 0 -or ($vmInfo -join "`n") -notmatch 'VMState="running"') {
        throw "VirtualBox VM '$VmName' is not running; no guest process can be captured."
    }
    Invoke-LoggedNative -FilePath $vbox -Arguments @("debugvm", $VmName, "dumpvmcore", "--filename", $corePath) -LogPath (Join-Path $RunDir "dumpvmcore.log")
    $vmInfo = & $vbox showvminfo $VmName --machinereadable 2>&1
    if (($vmInfo -join "`n") -match 'VMState="paused"') {
        Invoke-LoggedNative -FilePath $vbox -Arguments @("controlvm", $VmName, "resume") -LogPath (Join-Path $RunDir "resume.log")
        Start-Sleep -Seconds 2
        $vmInfo = & $vbox showvminfo $VmName --machinereadable 2>&1
        if (($vmInfo -join "`n") -match 'VMState="paused"') {
            Invoke-LoggedNative -FilePath $vbox -Arguments @("controlvm", $VmName, "savestate") -LogPath (Join-Path $RunDir "savestate.log")
            Invoke-LoggedNative -FilePath $vbox -Arguments @("startvm", $VmName, "--type", "headless") -LogPath (Join-Path $RunDir "startvm.log")
        }
    }
    $captureIso = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ")

    if (-not $ManualAgent) {
        $currentCriterion = "agent-completion"
        if ((Wait-Job -Job $agentJob -Timeout ($HoldSeconds + 120)) -eq $null) {
            Stop-Job $agentJob -ErrorAction SilentlyContinue
            throw "Guest agent did not finish within the expected time; see $agentLog"
        }
        Receive-Job $agentJob | Out-File -FilePath (Join-Path $RunDir "guest-agent-job.log") -Encoding utf8
        if ($agentJob.State -ne "Completed") { throw "Guest agent failed; see $agentLog" }
        if ($passwordFile -and (Test-Path $passwordFile)) { Remove-Item $passwordFile -Force }
    }

    if ($canaryPath -and (Test-Path $agentLog)) {
        $markerLine = @(Get-Content $agentLog | Where-Object { $_ -match '^Canary marker:' }) | Select-Object -First 1
        if ($markerLine) {
            $marker = "$markerLine" -replace '^Canary marker:\s*', ''
            Set-Content -Path $canaryPath -Value $marker -Encoding ascii -NoNewline
        }
    }

    $currentCriterion = "windows.info"
    Invoke-LoggedNative -FilePath $vol -Arguments @("-p", $pluginPath, "-f", $corePath, "windows.info") -LogPath (Join-Path $RunDir "windows-info.log")
    $currentCriterion = "windows.pslist"
    Invoke-LoggedNative -FilePath $vol -Arguments @("-p", $pluginPath, "-f", $corePath, "windows.pslist") -LogPath (Join-Path $RunDir "windows-pslist.log")
    $currentCriterion = "glasshouse-run"
    $glasshouseArgs = @("-p", $pluginPath, "-f", $corePath, "glasshouse.controlplane.ControlPlane", "--jsonl", $jsonlPath, "--stats")
    if ($captureIso) { $glasshouseArgs += @("--image-capture-time", $captureIso) }
    if ($canaryPath) { $glasshouseArgs += @("--canary-file", $canaryPath) }
    Invoke-LoggedNative -FilePath $vol -Arguments $glasshouseArgs -LogPath (Join-Path $RunDir "glasshouse.log")

    $records = @()
    if (Test-Path $jsonlPath) {
        $records = @(Get-Content $jsonlPath | Where-Object { $_.Trim() } | ForEach-Object { $_ | ConvertFrom-Json })
    }
    $currentCriterion = "verdict-and-report"
    # Explicit booleans per acceptance criterion, derived from this run's
    # artifacts only.  $null means the artifact was not available to decide.
    $count = { param($filter) @($records | Where-Object $filter).Count }
    $verdict.criteria.windows_info_parsed = ((Test-Path (Join-Path $RunDir "windows-info.log")) -and ((Get-Item (Join-Path $RunDir "windows-info.log")).Length -gt 0))
    $pslistLines = 0
    if (Test-Path (Join-Path $RunDir "windows-pslist.log")) { $pslistLines = @(Get-Content (Join-Path $RunDir "windows-pslist.log") | Where-Object { $_.Trim() }).Count }
    $verdict.criteria.pslist_rows = ($pslistLines -gt 1)
    $verdict.criteria.driver_classified = ((& $count { $_.role -eq "controller" }) -gt 0)
    $verdict.criteria.playwright_records_recovered = ((& $count { $_.framework -eq "playwright" }) -gt 0)
    $verdict.criteria.cdp_commands_recovered = ((& $count { $_.framework -eq "cdp" }) -gt 0)
    $verdict.criteria.cookie_read_recovered = ((& $count { $_.action -eq "read_cookies" -or "$($_.method)" -match "cookies" }) -gt 0)
    $verdict.criteria.handle_transport_resolved = ((& $count { $_.source -eq "handles" }) -gt 0)
    $verdict.criteria.netscan_listeners_found = ((& $count { $_.method -eq "TCP.debug_listener" }) -gt 0)
    $verdict.criteria.sequence_finding_emitted = ((& $count { $_.source -eq "sequence-rules" }) -gt 0)
    # Depth-plan verdict fields (socket pair gate + driver-script join).
    # New [ordered] keys must use indexer syntax — property syntax only sets
    # existing keys.
    $verdict.criteria["socket_pair_resolved"] = ((& $count { $_.flags -contains "debug_client_pairing" }) -gt 0)
    $verdict.criteria["driver_script_resolved"] = ((& $count { $_.method -eq "VAD.mapped_script" }) -gt 0)
    # Scan coverage as data: carried on the scan-coverage record and mirrored
    # into verdict.json so the docs paragraph can quote the real number.
    $coverageRecord = @($records | Where-Object { $_.source -eq "scan-coverage" }) | Select-Object -First 1
    if ($coverageRecord -and $coverageRecord.coverage) {
        $verdict["coverage"] = $coverageRecord.coverage
    }
    if ($ExpectNegative) {
        $unexpected = (& $count { $_.framework -in @("cdp", "playwright") -or $_.source -eq "handles" })
        $verdict.criteria.negative_control_clean = ($unexpected -eq 0)
    }
    $bySource = $records | Group-Object source | Sort-Object Name
    $byRole = $records | Group-Object role | Sort-Object Name
    $markerText = "(not recovered from agent output)"
    if (Test-Path $agentLog) {
        $markerLine = @(Get-Content $agentLog | Where-Object { $_ -match '^Canary marker:' }) | Select-Object -First 1
        if ($markerLine) { $markerText = ("$markerLine" -replace '^Canary marker:\s*', '') }
    }
    $summary = [System.Collections.Generic.List[string]]::new()
    $summary.Add("# Glasshouse Windows validation run")
    $summary.Add("")
    $summary.Add("- Run: $RunName")
    $summary.Add("- VM: $VmName")
    $summary.Add("- Controller: unlabelled python.exe agent (no planted markers or debugging flags on its command line)")
    $summary.Add("- Canary marker (entered into the page only; never on a command line): $markerText")
    if ($canaryPath) { $summary.Add("- Canary verification: enabled (high-entropy file; `canary.match` rows carry salted digests only; the canary file path is deliberately not recorded in shareable output)") }
    $summary.Add("- Core: mem.elf")
    $summary.Add("- JSONL records: $($records.Count)")
    if ($coverageRecord -and $coverageRecord.detail) { $summary.Add("- Scan coverage: $($coverageRecord.detail)") }
    $summary.Add("- Caveat: a negative recovery result does not prove that the activity never occurred.")
    $summary.Add("")
    $summary.Add("## Counts by source")
    $summary.Add("")
    $summary.Add("| Source | Records |`n|---|---:|")
    foreach ($group in $bySource) { $summary.Add("| $($group.Name) | $($group.Count) |") }
    $summary.Add("")
    $summary.Add("## Counts by role")
    $summary.Add("")
    $summary.Add("| Role | Records |`n|---|---:|")
    foreach ($group in $byRole) { $summary.Add("| $($group.Name) | $($group.Count) |") }
    $summary.Add("")
    $summary.Add("See the adjacent console and Volatility logs for plugin diagnostics. A Windows memory run was attempted; assess the recovered protocol evidence before making any support claim.")
    $summary | Set-Content -Path (Join-Path $RunDir "SUMMARY.md") -Encoding utf8
    $verdict.completed = $true
    Write-Host "Run artifacts written to $RunDir"
} catch {
    $exitCode = 1
    $verdict.failed_criterion = $currentCriterion
    $verdict.error = "$_"
    Write-Error $_
    "ERROR: $_ (criterion: $currentCriterion)" | Add-Content -Path $ConsoleLog -ErrorAction SilentlyContinue
} finally {
    # verdict.json exists either way — success, failure, or a named criterion.
    try {
        $verdict | ConvertTo-Json -Depth 6 | Set-Content -Path (Join-Path $RunDir "verdict.json") -Encoding utf8
        Write-Host "verdict.json written (completed=$($verdict.completed); failed_criterion=$($verdict.failed_criterion))"
    } catch {
        Write-Warning "could not write verdict.json: $_"
    }
    if ($agentJob -and $agentJob.State -eq "Running") { Stop-Job $agentJob -ErrorAction SilentlyContinue }
    if ($agentJob) { Remove-Job $agentJob -Force -ErrorAction SilentlyContinue }
    if ($passwordFile -and (Test-Path $passwordFile)) { Remove-Item $passwordFile -Force -ErrorAction SilentlyContinue }
    if ($canaryProcess -and -not $canaryProcess.HasExited) { Stop-Process -Id $canaryProcess.Id -Force -ErrorAction SilentlyContinue }
    Stop-Transcript | Out-Null
}
exit $exitCode
