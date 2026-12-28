# `zanhole install --check` and the SYSTEM scheduled tasks.
# Copyright (C) 2026 Pi-hole, LLC
# Licensed under the EUPL 1.2 - see LICENSE
#
# A task registered to run as SYSTEM cannot be queried from a normal user
# account: schtasks answers "Access is denied", which is not the same as a
# missing task. The check used to report it as missing and called a healthy
# machine one that needs repair. This test installs three real SYSTEM tasks with
# a private suffix, runs the check elevated (they must be found) and again
# through a scheduled task that runs as LOCAL SERVICE without administrator
# rights (they must not be reported as missing). Deleting one task
# afterwards proves the elevated run still reports a task that is really gone.
# Needs an elevated shell and a logged-on user; exits 77 otherwise.

[CmdletBinding()]
param(
    [string]$CliExe = '',
    [string]$FtlExe = ''
)

$ErrorActionPreference = 'Stop'

if (-not $CliExe -or -not $FtlExe) {
    $scriptRoot = if ($PSScriptRoot) { $PSScriptRoot } else {
        Split-Path -Parent $MyInvocation.MyCommand.Path
    }
    if (-not $CliExe) { $CliExe = Join-Path $scriptRoot '..\build\zanhole.exe' }
    if (-not $FtlExe) { $FtlExe = Join-Path $scriptRoot '..\build\zanhole-FTL.exe' }
}
foreach ($exe in @($CliExe, $FtlExe)) {
    if (-not (Test-Path -LiteralPath $exe)) {
        Write-Host "FAIL: binary not found: $exe"
        exit 1
    }
}

$failures = 0
function Write-Ok([string]$message) { Write-Host "[ok] $message" }
function Write-Fail([string]$message) { Write-Host "[fail] $message"; $script:failures++ }
function Check([bool]$condition, [string]$message) {
    if ($condition) { Write-Ok $message } else { Write-Fail $message }
}

$helperDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
. (Join-Path $helperDir 'installer_test_helpers.ps1')

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'SKIP: requires an elevated shell (run ctest from an Administrator prompt)'
    exit 77
}

$suffix = '-taskchecktest'
$service = "zanhole-FTL$suffix"
$runnerTask = "zanhole-check-unelevated$suffix"
$root = Join-Path $env:TEMP ('zan-hole-taskcheck-' + [guid]::NewGuid().ToString('N'))
$binDir = Join-Path $root 'bin'
$etcDir = Join-Path $root 'etc'
$runDir = Join-Path $root 'run'
$logDir = Join-Path $root 'logs'
$wwwDir = Join-Path $root 'www'
$installDir = Join-Path $root 'opt'
$repoDir = Join-Path $root 'repo'
$childOut = Join-Path $root 'unelevated-check.txt'
$childCode = Join-Path $root 'unelevated-code.txt'
$childAdmin = Join-Path $root 'unelevated-admin.txt'
$runnerScript = Join-Path $root 'unelevated-check.cmd'

$envNames = @(
    'ZANHOLE_ROOT', 'ZANHOLE_DATA_DIR', 'ZANHOLE_CONFIG_DIR', 'ZANHOLE_BIN_DIR',
    'ZANHOLE_LOG_DIR', 'ZANHOLE_RUN_DIR', 'ZANHOLE_WEB_ROOT', 'ZANHOLE_INSTALL_DIR',
    'ZANHOLE_REPO_DIR', 'ZANHOLE_SERVICE_NAME', 'ZANHOLE_LEGACY_SERVICE_NAME',
    'ZANHOLE_TASK_SUFFIX'
)
$savedEnv = @{}
foreach ($name in $envNames) { $savedEnv[$name] = [Environment]::GetEnvironmentVariable($name) }

$taskBases = 'Zan-hole Gravity', 'Zan-hole Update', 'Zan-hole Flush', 'Zan-hole Boot Check'

function Remove-Tasks {
    # Deleting a task that the test already removed is not an error, and native
    # stderr would otherwise terminate the script with ErrorActionPreference Stop.
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'SilentlyContinue'
    foreach ($base in $taskBases) {
        & schtasks.exe /Delete /TN ($base + $suffix) /F 2>$null | Out-Null
    }
    & schtasks.exe /Delete /TN $runnerTask /F 2>$null | Out-Null
    $ErrorActionPreference = $previous
}

try {
    foreach ($dir in @($root, $binDir, $etcDir, $runDir, $logDir, $wwwDir, $installDir, $repoDir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    # A complete-enough installation for the check to call it installed.
    Copy-Item -LiteralPath $CliExe -Destination (Join-Path $binDir 'zanhole.exe')
    Copy-Item -LiteralPath $FtlExe -Destination (Join-Path $binDir 'zanhole-FTL.exe')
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
    $env:ZANHOLE_SERVICE_NAME = $service
    $env:ZANHOLE_LEGACY_SERVICE_NAME = "pihole$suffix"
    $env:ZANHOLE_TASK_SUFFIX = $suffix

    # --- Three tasks the way the installer registers them --------------------
    Write-Stage 'creating the three SYSTEM tasks'
    foreach ($base in $taskBases) {
        & schtasks.exe /Create /TN ($base + $suffix) /TR 'cmd /c exit 0' /SC ONCE /ST 23:59 `
            /RU SYSTEM /RL HIGHEST /F 2>&1 | Out-Null
        Check ($LASTEXITCODE -eq 0) "created the SYSTEM task $base$suffix"
    }

    # --- Elevated: the check finds them --------------------------------------
    Write-Stage 'install --check as administrator (the SYSTEM tasks must be found)'
    $elevatedRun = Invoke-Streamed -Exe $CliExe -Arguments @('install', '--check')
    $elevated = $elevatedRun.Text
    foreach ($base in $taskBases) {
        Check ($elevated -match [regex]::Escape("scheduled task $base$suffix")) `
            "the elevated check lists $base$suffix"
    }
    Check (-not ($elevated -match 'missing scheduled task')) `
        'the elevated check reports no task as missing'

    # --- Unelevated: it must stay quiet about tasks it cannot read -----------
    # A scheduled task running as LOCAL SERVICE has no administrator token even
    # on a runner where the logged-on user is always elevated. Grant that account
    # access to the private root so it can run the installed CLI and write the
    # markers beside it.
    & icacls.exe $root /grant "*S-1-5-19:(OI)(CI)F" /T /Q | Out-Null
    $runner = @(
        '@echo off',
        "set ZANHOLE_ROOT=$root",
        "set ZANHOLE_DATA_DIR=$root",
        "set ZANHOLE_CONFIG_DIR=$etcDir",
        "set ZANHOLE_BIN_DIR=$binDir",
        "set ZANHOLE_LOG_DIR=$logDir",
        "set ZANHOLE_RUN_DIR=$runDir",
        "set ZANHOLE_WEB_ROOT=$wwwDir",
        "set ZANHOLE_INSTALL_DIR=$installDir",
        "set ZANHOLE_REPO_DIR=$repoDir",
        "set ZANHOLE_SERVICE_NAME=$service",
        "set ZANHOLE_LEGACY_SERVICE_NAME=pihole$suffix",
        "set ZANHOLE_TASK_SUFFIX=$suffix",
        # The marker is written before the check so it cannot be lost if the
        # task is removed the moment the check's exit code appears.
        "powershell -NoProfile -Command `"([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)`" > `"$childAdmin`" 2>&1",
        "`"$(Join-Path $binDir 'zanhole.exe')`" install --check > `"$childOut`" 2>&1",
        "echo %ERRORLEVEL%> `"$childCode`""
    )
    Set-Content -LiteralPath $runnerScript -Value $runner -Encoding ASCII
    & icacls.exe $runnerScript /grant "*S-1-5-19:F" /Q | Out-Null

    $created = & schtasks.exe /Create /TN $runnerTask /TR "`"$runnerScript`"" /SC ONCE /ST 23:59 `
        /RU "NT AUTHORITY\LOCAL SERVICE" /F 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) {
        Write-Host "SKIP: cannot create the limited task for the unelevated run: $($created.Trim())"
        exit 77
    }
    Write-Stage 'running install --check as LOCAL SERVICE (up to a minute)'
    & schtasks.exe /Run /TN $runnerTask 2>&1 | Out-Null
    for ($i = 0; $i -lt 60 -and -not ((Test-Path -LiteralPath $childCode) -and
             (Test-Path -LiteralPath $childAdmin)); $i++) {
        Start-Sleep -Seconds 1
        if (($i + 1) % 10 -eq 0) {
            Write-Host "    still waiting for the unelevated check (+$($i + 1)s)"
        }
    }
    & schtasks.exe /Delete /TN $runnerTask /F 2>&1 | Out-Null

    $ran = Test-Path -LiteralPath $childCode
    Check $ran 'the unelevated check ran to completion'
    if ($ran) {
        $admin = if (Test-Path -LiteralPath $childAdmin) {
            Get-Content -LiteralPath $childAdmin -Raw -ErrorAction SilentlyContinue
        } else { '' }
        if ($admin) { $admin = $admin.Trim() }
        Check ($admin -match 'False') "the second run really was unelevated (admin=$admin)"

        $unelevated = Get-Content -LiteralPath $childOut -Raw
        Check (-not ($unelevated -match 'missing scheduled task')) `
            'the unelevated check does not report the SYSTEM tasks as missing'
    }

    # --- The elevated run still reports a task that is really gone -----------
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'SilentlyContinue'
    & schtasks.exe /Delete /TN "Zan-hole Update$suffix" /F 2>$null | Out-Null
    $ErrorActionPreference = $previous
    Write-Stage 'install --check after deleting one task (it must be reported missing)'
    $afterDeleteRun = Invoke-Streamed -Exe $CliExe -Arguments @('install', '--check')
    $afterDelete = $afterDeleteRun.Text
    Check ($afterDelete -match [regex]::Escape("missing scheduled task Zan-hole Update$suffix")) `
        'the elevated check reports a task that no longer exists'
}
finally {
    Remove-Tasks
    foreach ($name in $envNames) {
        [Environment]::SetEnvironmentVariable($name, $savedEnv[$name])
    }
    if (Test-Path -LiteralPath $root) {
        Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
    }
}

if ($failures -gt 0) {
    Write-Host "FAIL: $failures scheduled task check(s) failed"
    exit 1
}
Write-Host 'PASS: unelevated checks ignore SYSTEM tasks it cannot read, elevated checks find them'
exit 0
