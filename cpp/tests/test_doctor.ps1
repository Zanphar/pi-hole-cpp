# `zanhole doctor`: one read-only pass over an installation, so a broken machine
# can be diagnosed from a single paste.
# Copyright (C) 2026 Pi-hole, LLC
# Licensed under the EUPL 1.2 - see LICENSE
#
# Two states are exercised against a temporary root: nothing installed (exit 1,
# and a missing log reported instead of aborting the report) and an installation
# that needs repair (exit 2), with a 220-line FTL.log that must be shown by its
# tail only. The machine-wide names carry a private suffix and the report only
# reads, so a real installation is never touched.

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

$testDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
. (Join-Path $testDir 'installer_test_helpers.ps1')

$suffix = '-doctortest'
$root = Join-Path $env:TEMP ('zan-hole-doctor-' + [guid]::NewGuid().ToString('N'))
$binDir = Join-Path $root 'bin'
$etcDir = Join-Path $root 'etc'
$logDir = Join-Path $root 'logs'
$envNames = @(
    'ZANHOLE_ROOT', 'ZANHOLE_DATA_DIR', 'ZANHOLE_CONFIG_DIR', 'ZANHOLE_BIN_DIR',
    'ZANHOLE_LOG_DIR', 'ZANHOLE_RUN_DIR', 'ZANHOLE_WEB_ROOT', 'ZANHOLE_INSTALL_DIR',
    'ZANHOLE_REPO_DIR', 'ZANHOLE_PKG_DIR', 'ZANHOLE_SERVICE_NAME',
    'ZANHOLE_LEGACY_SERVICE_NAME', 'ZANHOLE_TASK_SUFFIX'
)
$savedEnv = @{}
foreach ($name in $envNames) { $savedEnv[$name] = [Environment]::GetEnvironmentVariable($name) }

try {
    foreach ($dir in @($root, $binDir, $etcDir, $logDir, (Join-Path $root 'run'),
                      (Join-Path $root 'www'), (Join-Path $root 'opt'), (Join-Path $root 'repo'))) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }

    $env:ZANHOLE_ROOT = $root
    $env:ZANHOLE_DATA_DIR = $root
    $env:ZANHOLE_CONFIG_DIR = $etcDir
    $env:ZANHOLE_BIN_DIR = $binDir
    $env:ZANHOLE_LOG_DIR = $logDir
    $env:ZANHOLE_RUN_DIR = Join-Path $root 'run'
    $env:ZANHOLE_WEB_ROOT = Join-Path $root 'www'
    $env:ZANHOLE_INSTALL_DIR = Join-Path $root 'opt'
    $env:ZANHOLE_REPO_DIR = Join-Path $root 'repo'
    $env:ZANHOLE_PKG_DIR = Join-Path $root 'pkg'
    $env:ZANHOLE_SERVICE_NAME = "zanhole-FTL$suffix"
    $env:ZANHOLE_LEGACY_SERVICE_NAME = "pihole$suffix"
    $env:ZANHOLE_TASK_SUFFIX = $suffix

    $logFile = Join-Path $logDir 'FTL.log'

    # --- Nothing installed ----------------------------------------------------
    Write-Stage 'doctor on a root with nothing installed'
    $empty = Invoke-Streamed -Exe $CliExe -Arguments @('doctor')
    Check ($empty.Code -eq 1) "an empty root is reported as not installed (exit $($empty.Code))"
    Check ($empty.Text -match 'Zan-hole doctor') 'the report names itself'
    Check ($empty.Text -match 'installation check') 'the report carries the check'
    Check ($empty.Text -match 'not installed') 'the report says Zan-hole is not installed'
    Check ($empty.Text -match 'Shortcuts') 'the report has a shortcut section'
    Check ($empty.Text -match 'Service events since the last boot') `
        'the report has a service event section'
    Check ($empty.Text -match 'Defender detections') 'the report has a Defender section'
    Check ($empty.Text -match 'FTL\.log \(last 20 lines\)') 'the report has a log section'
    Check ($empty.Text -match 'empty or not there yet') `
        'a log that is not there is reported, not fatal'
    # It only reads: a diagnosis must not change the machine it describes.
    Check (-not (Test-Path -LiteralPath (Join-Path $etcDir 'install.log'))) `
        'the report did not run the installer'
    Check (-not (Test-Path -LiteralPath (Join-Path $root 'opt\bin.manifest'))) `
        'the report did not write the installed-file record'

    # --- An installation that needs repair, with a log to read ----------------
    Copy-Item -LiteralPath $CliExe -Destination (Join-Path $binDir 'zanhole.exe')
    Copy-Item -LiteralPath $FtlExe -Destination (Join-Path $binDir 'zanhole-FTL.exe')
    Set-Content -LiteralPath (Join-Path $etcDir 'zanhole.toml') -Value @(
        '[dns]',
        'upstreams = ["1.1.1.1"]'
    ) -Encoding ASCII
    $logLines = 1..220 | ForEach-Object { "ftl line $_" }
    Set-Content -LiteralPath $logFile -Value $logLines -Encoding ASCII

    Write-Stage 'doctor on an installation that needs repair'
    $half = Invoke-Streamed -Exe $CliExe -Arguments @('doctor')
    Check ($half.Code -eq 2) "an incomplete installation is reported as such (exit $($half.Code))"
    Check ($half.Text -match 'installed, but it needs repair') `
        'the report repeats the check verdict'
    Check ($half.Text -match 'Next step: repair') 'the report keeps the next step of the check'
    # The log path is built from the log directory and a forward slash, so accept
    # either separator rather than pinning the shape of the report.
    Check ($half.Text -match ([regex]::Escape($logDir) + '[/\\]FTL\.log')) `
        'the report names the log it read'
    Check ($half.Text -match 'ftl line 220') 'the newest log line is in the report'
    Check (-not ($half.Text -match 'ftl line 100')) 'only the tail of the log is shown'
}
finally {
    foreach ($name in $envNames) {
        [Environment]::SetEnvironmentVariable($name, $savedEnv[$name])
    }
    if (Test-Path -LiteralPath $root) {
        Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
    }
}

if ($failures -gt 0) {
    Write-Host "FAIL: $failures doctor check(s) failed"
    exit 1
}
Write-Host 'PASS: doctor reports the verdict and the log tail in one read-only pass'
exit 0
