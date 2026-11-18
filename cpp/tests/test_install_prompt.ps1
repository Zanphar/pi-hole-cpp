# The existing-installation prompt of `zanhole install`.
# Copyright (C) 2026 Pi-hole, LLC
# Licensed under the EUPL 1.2 - see LICENSE
#
# A plain interactive install over an existing installation must not decide for
# the user. This seeds a temporary installation root, answers "No" (must change
# nothing and exit 0) and then "Repair" (must enter the in-place install), which
# is stopped as soon as its banner appears so no install work runs. Only the
# temporary root and this process' environment are touched; the service name and
# task suffix are private, and the root is removed in `finally`.

[CmdletBinding()]
param(
    [string]$CliExe = ''
)

$ErrorActionPreference = 'Stop'

if (-not $CliExe) {
    $scriptRoot = if ($PSScriptRoot) { $PSScriptRoot } else {
        Split-Path -Parent $MyInvocation.MyCommand.Path
    }
    $CliExe = Join-Path $scriptRoot '..\build\zanhole.exe'
}
if (-not (Test-Path -LiteralPath $CliExe)) {
    Write-Host "FAIL: CLI binary not found: $CliExe"
    exit 1
}

$failures = 0
function Write-Ok([string]$message) { Write-Host "[ok] $message" }
function Write-Fail([string]$message) { Write-Host "[fail] $message"; $script:failures++ }
function Check([bool]$condition, [string]$message) {
    if ($condition) { Write-Ok $message } else { Write-Fail $message }
}
function Show-Output([string]$text, [string]$label) {
    Write-Host "  --- $label ---"
    foreach ($line in ($text -split "`r?`n")) {
        if ($line.Trim()) { Write-Host "  $line" }
    }
}

$helperDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
. (Join-Path $helperDir 'installer_test_helpers.ps1')

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'SKIP: requires an elevated shell (run ctest from an Administrator prompt)'
    exit 77
}
if ($env:OS -ne 'Windows_NT') {
    Write-Host 'SKIP: the installer prompt is exercised on Windows'
    exit 77
}

$root = Join-Path $env:TEMP ('zan-hole-prompt-' + [guid]::NewGuid().ToString('N'))
$binDir = Join-Path $root 'bin'
$etcDir = Join-Path $root 'etc'
$runDir = Join-Path $root 'run'
$logDir = Join-Path $root 'logs'
$wwwDir = Join-Path $root 'www'
$installDir = Join-Path $root 'opt'
$repoDir = Join-Path $root 'repo'
$serviceName = 'zanhole-FTL-prompttest'
$taskSuffix = '-prompttest'
$noLog = Join-Path $root 'answer-no.txt'
$repairLog = Join-Path $root 'answer-repair.txt'
$repairIn = Join-Path $root 'answer-repair.in'
$repairErr = Join-Path $root 'answer-repair.err'

$envNames = @(
    'ZANHOLE_ROOT', 'ZANHOLE_DATA_DIR', 'ZANHOLE_CONFIG_DIR', 'ZANHOLE_BIN_DIR',
    'ZANHOLE_LOG_DIR', 'ZANHOLE_RUN_DIR', 'ZANHOLE_WEB_ROOT', 'ZANHOLE_INSTALL_DIR',
    'ZANHOLE_REPO_DIR', 'ZANHOLE_SERVICE_NAME', 'ZANHOLE_LEGACY_SERVICE_NAME',
    'ZANHOLE_TASK_SUFFIX'
)
$savedEnv = @{}
foreach ($name in $envNames) { $savedEnv[$name] = [Environment]::GetEnvironmentVariable($name) }

$repairProcess = $null
$repairPid = 0

# The installer is started as its own process, so this PID is the installer and
# not a shell around it. Waiting for it to disappear matters: a survivor keeps
# writing into the temporary root and would recreate it after the cleanup.
function Stop-RepairRun {
    param($Process)
    if (-not $Process) { return }
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'SilentlyContinue'
    if (-not $Process.HasExited) {
        & taskkill.exe /PID $Process.Id /T /F 2>$null | Out-Null
    }
    $ErrorActionPreference = $previous
    for ($i = 0; $i -lt 40 -and -not $Process.HasExited; $i++) {
        Start-Sleep -Milliseconds 250
    }
    # Releasing the object closes the handles Start-Process opened for the
    # redirected streams, so the files under the temporary root can be removed.
    $Process.Dispose()
}

try {
    foreach ($dir in @($root, $binDir, $etcDir, $runDir, $logDir, $wwwDir, $installDir, $repoDir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    # Any content in the configuration directory is enough evidence for the
    # installer to call this an existing installation.
    Set-Content -LiteralPath (Join-Path $etcDir 'zanhole.toml') -Value @(
        '[dns]',
        'upstreams = ["1.1.1.1"]'
    ) -Encoding ASCII

    $env:ZANHOLE_ROOT = $root
    $env:ZANHOLE_DATA_DIR = $root
    $env:ZANHOLE_CONFIG_DIR = $etcDir
    $env:ZANHOLE_BIN_DIR = $binDir
    $env:ZANHOLE_LOG_DIR = $logDir
    $env:ZANHOLE_RUN_DIR = $runDir
    $env:ZANHOLE_WEB_ROOT = $wwwDir
    $env:ZANHOLE_INSTALL_DIR = $installDir
    $env:ZANHOLE_REPO_DIR = $repoDir
    $env:ZANHOLE_SERVICE_NAME = $serviceName
    $env:ZANHOLE_LEGACY_SERVICE_NAME = 'pihole-prompttest'
    $env:ZANHOLE_TASK_SUFFIX = $taskSuffix

    # --- No ---------------------------------------------------------------
    Write-Stage 'answering No (the installer must change nothing)'
    & cmd.exe /c "echo 3| `"$CliExe`" install > `"$noLog`" 2>&1"
    $noCode = $LASTEXITCODE
    $noText = if (Test-Path -LiteralPath $noLog) { Get-Content -LiteralPath $noLog -Raw } else { '' }

    Check ($noText -match 'Existing Zan-hole installation detected') 'the installer finds the seeded installation'
    Check ($noText -match 'What do you want to do\?') 'it asks what to do'
    Check (($noText -match 'Repair it in place') -and ($noText -match 'install Zan-hole from scratch') -and
           ($noText -match 'quit without changing anything')) 'the choices are Repair, Yes and No'
    Check ($noCode -eq 0) "answering No exits 0 (got $noCode)"
    Check ($noText -match 'Nothing was changed') 'answering No says nothing was changed'
    Check (-not (Test-Path -LiteralPath (Join-Path $etcDir 'install.log'))) `
        'answering No creates no install log'
    if (-not ($noText -match 'Nothing was changed')) { Show-Output $noText 'answer No' }

    # --- Repair -----------------------------------------------------------
    # The installer is started directly, with the answer on its own stdin, so
    # the PID stopped below is the installer itself rather than a shell that can
    # exit first and leave the installer running. The banner appears before the
    # first change, so the run is stopped there instead of letting a full
    # isolated install happen.
    Set-Content -LiteralPath $repairIn -Value '1' -Encoding ASCII
    Write-Stage 'answering Repair and waiting for its banner'
    $repairProcess = Start-Process -FilePath $CliExe -ArgumentList 'install' -WindowStyle Hidden `
        -RedirectStandardInput $repairIn -RedirectStandardOutput $repairLog `
        -RedirectStandardError $repairErr -PassThru
    $repairPid = $repairProcess.Id
    $banner = $false
    $shown = 0
    for ($i = 0; $i -lt 60 -and -not $banner; $i++) {
        Start-Sleep -Milliseconds 250
        $partial = if (Test-Path -LiteralPath $repairLog) {
            Get-Content -LiteralPath $repairLog -Raw -ErrorAction SilentlyContinue
        } else { '' }
        # Echo the installer's output as it appears; the file is reread whole, so
        # remember how many lines have already been shown.
        $lines = @($partial -split "`r?`n" | Where-Object { $_.Trim() })
        for (; $shown -lt $lines.Count; $shown++) { Write-Host "    $($lines[$shown])" }
        if ($partial -match 'Repairing the existing installation in place') { $banner = $true }
    }
    Stop-RepairRun $repairProcess
    $repairProcess = $null
    Start-Sleep -Milliseconds 500
    $repairText = if (Test-Path -LiteralPath $repairLog) {
        Get-Content -LiteralPath $repairLog -Raw -ErrorAction SilentlyContinue
    } else { '' }

    Check $banner 'answering Repair enters the in-place install'
    Check ($repairText -match 'The configuration and the entries in gravity\.db are kept') `
        'the repair banner promises the configuration is kept'
    if (-not $banner) { Show-Output $repairText 'answer Repair' }
}
finally {
    Stop-RepairRun $repairProcess
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'SilentlyContinue'
    # Nothing should have been registered this early, but the names are private
    # so cleaning them cannot touch the real installation.
    foreach ($base in 'Zan-hole Gravity', 'Zan-hole Update', 'Zan-hole Flush',
                   'Zan-hole Boot Check') {
        & schtasks.exe /Delete /TN ($base + $taskSuffix) /F 2>$null | Out-Null
    }
    if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) {
        Stop-Service -Name $serviceName -Force -ErrorAction SilentlyContinue
        & sc.exe delete $serviceName 2>$null | Out-Null
    }
    if ($repairPid -gt 0) {
        Check (-not (Get-Process -Id $repairPid -ErrorAction SilentlyContinue)) `
            'the repair run is gone'
    }
    # Removal can still race a handle that has not been released yet, so retry
    # briefly and then assert: a surviving root means the test leaked.
    for ($i = 0; $i -lt 20 -and (Test-Path -LiteralPath $root); $i++) {
        Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath $root) { Start-Sleep -Milliseconds 250 }
    }
    Check (-not (Test-Path -LiteralPath $root)) 'the temporary root is gone'
    $ErrorActionPreference = $previous
    foreach ($name in $envNames) {
        [Environment]::SetEnvironmentVariable($name, $savedEnv[$name])
    }
}

if ($failures -gt 0) {
    Write-Host "FAIL: $failures prompt check(s) failed"
    exit 1
}
Write-Host 'PASS: an existing installation is offered Repair, Yes and No, and No changes nothing'
exit 0
