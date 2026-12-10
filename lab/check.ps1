[CmdletBinding()]
param(
    [string]$Python = "py",
    [int]$CanaryPort = 8765,
    [switch]$AllowColdSymbols,
    [switch]$SelfCheck
)
$ErrorActionPreference = "Stop"
$failures = [System.Collections.Generic.List[string]]::new()
$pythonUsable = $false

if ($SelfCheck) {
    # Prove the adapter still loads WITHOUT an image: import volatility3,
    # call ControlPlane.get_requirements(), instantiate the config.
    $selfCheckScript = Join-Path (Split-Path $PSScriptRoot -Parent) "tools\adapter_self_check.py"
    $pythonCommand = Get-Command $Python -ErrorAction SilentlyContinue
    if (-not $pythonCommand) {
        Write-Error "SELF-CHECK FAILED: Python executable '$Python' was not found."
        exit 1
    }
    & $pythonCommand.Source $selfCheckScript
    if ($LASTEXITCODE -ne 0) {
        Write-Error "SELF-CHECK FAILED: the Glasshouse adapter does not load without an image."
        exit 1
    }
    Write-Host "Self-check passed."
    exit 0
}

$pythonCommand = Get-Command $Python -ErrorAction SilentlyContinue
if (-not $pythonCommand) {
    $failures.Add("MISSING: Python executable '$Python' was not found.")
} else {
    $versionOutput = $null
    $versionExitCode = 1
    $versionError = $null
    try {
        $versionOutput = & $pythonCommand.Source -c "import volatility3, volatility3.framework; from importlib.metadata import version; print(version('volatility3'))" 2>$null
        $versionExitCode = $LASTEXITCODE
    } catch {
        $versionError = $_.Exception.Message
    }
    $version = ($versionOutput | Out-String).Trim()
    if ($versionExitCode -ne 0 -or $version -ne "2.28.2") {
        $detail = if ($versionError) { " $versionError" } else { "" }
        $failures.Add("MISSING: Python cannot import volatility3 distribution 2.28.2 (the PyPI package version corresponding to Volatility 3 framework 2.28.2).$detail")
    } else {
        $pythonUsable = $true
        Write-Host "OK: volatility3 2.28.2 importable (Volatility 3 framework release 2.28.2)."
    }
}

if (-not (Get-Command VBoxManage.exe -ErrorAction SilentlyContinue)) {
    $failures.Add("MISSING: VBoxManage.exe is not on PATH (install VirtualBox from virtualbox.org, or add its install folder to PATH).")
} else {
    Write-Host "OK: VBoxManage.exe found."
}

$listener = $null
try {
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, $CanaryPort)
    $listener.Start()
    Write-Host "OK: Canary port $CanaryPort is free."
} catch {
    $failures.Add("MISSING: Canary port $CanaryPort is not free; stop the process using it.")
} finally {
    if ($listener) { $listener.Stop() }
}

if ($pythonUsable) {
    $symbols = & $pythonCommand.Source -c "from volatility3.framework import constants; import os; print(os.path.join(constants.CACHE_PATH, 'symbols', 'windows'))" 2>$null
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $symbols)) {
        if ($AllowColdSymbols) {
            Write-Warning "COLD CACHE: Windows symbols are not cached yet; spike will try windows.info after capture and requires symbol-server access."
        } else {
            $failures.Add("MISSING: Volatility symbols cache directory is unavailable; run Volatility once against a compatible Windows image to warm it, or use -AllowColdSymbols for a first capture with network access.")
        }
    } else {
        $cachedFiles = Get-ChildItem -Path $symbols -File -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $cachedFiles) {
            if ($AllowColdSymbols) {
                Write-Warning "COLD CACHE: Windows symbols are not cached yet; spike will try windows.info after capture and requires symbol-server access."
            } else {
                $failures.Add("MISSING: Volatility symbols cache is empty; run Volatility once against a compatible Windows image to warm it, or use -AllowColdSymbols for a first capture with network access.")
            }
        } else {
            Write-Host "OK: Volatility symbols cache contains cached files."
        }
    }
}

if ($failures.Count) {
    foreach ($failure in $failures) { Write-Error $failure -ErrorAction Continue }
    exit 1
}
Write-Host "Preflight passed."
