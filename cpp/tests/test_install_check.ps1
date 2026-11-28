# `zanhole install --check`: reports whether Zan-hole is installed and what is
# missing, without changing anything and without needing administrator rights.
# Copyright (C) 2026 Pi-hole, LLC
# Licensed under the EUPL 1.2 - see LICENSE
#
# Two states are exercised against a temporary root: a computer with nothing on
# it (exit 1, "not installed") and one carrying the files but no service, tasks
# or firewall rules (exit 2, "needs repair", naming the missing service).  The
# machine-wide names carry a private suffix, so a real installation is never
# touched.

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
$suffix = '-checktest'
$service = "zanhole-FTL$suffix"
$root = Join-Path $env:TEMP ('zan-hole-check-' + [guid]::NewGuid().ToString('N'))
$binDir = Join-Path $root 'bin'
$etcDir = Join-Path $root 'etc'
$runDir = Join-Path $root 'run'
$logDir = Join-Path $root 'logs'
$wwwDir = Join-Path $root 'www'
$installDir = Join-Path $root 'opt'
$repoDir = Join-Path $root 'repo'

$envNames = @(
    'ZANHOLE_ROOT', 'ZANHOLE_DATA_DIR', 'ZANHOLE_CONFIG_DIR', 'ZANHOLE_BIN_DIR',
    'ZANHOLE_LOG_DIR', 'ZANHOLE_RUN_DIR', 'ZANHOLE_WEB_ROOT', 'ZANHOLE_INSTALL_DIR',
    'ZANHOLE_REPO_DIR', 'ZANHOLE_SERVICE_NAME', 'ZANHOLE_LEGACY_SERVICE_NAME',
    'ZANHOLE_TASK_SUFFIX'
)
$savedEnv = @{}
foreach ($name in $envNames) { $savedEnv[$name] = [Environment]::GetEnvironmentVariable($name) }

$helperDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
. (Join-Path $helperDir 'installer_test_helpers.ps1')

function Invoke-Check([string]$label) {
    Write-Stage "install --check: $label"
    $run = Invoke-Streamed -Exe $CliExe -Arguments @('install', '--check')
    return @{ Code = $run.Code; Text = $run.Text }
}

try {
    foreach ($dir in @($root, $binDir, $etcDir, $runDir, $logDir, $wwwDir, $installDir, $repoDir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }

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

    # --- Nothing installed ---------------------------------------------------
    $empty = Invoke-Check 'nothing installed'
    Check ($empty.Code -eq 1) "an empty root is reported as not installed (exit $($empty.Code))"
    Check ($empty.Text -match 'not installed') 'the report says Zan-hole is not installed'
    Check ($empty.Text -match 'Next step: install') 'the report recommends installing'
    Check (-not (Test-Path -LiteralPath (Join-Path $etcDir 'install.log'))) `
        'the check did not run the installer'

    # --- Files but no service, tasks or firewall rules -----------------------
    Copy-Item -LiteralPath $CliExe -Destination (Join-Path $binDir 'zanhole.exe')
    Copy-Item -LiteralPath $FtlExe -Destination (Join-Path $binDir 'zanhole-FTL.exe')
    Set-Content -LiteralPath (Join-Path $etcDir 'zanhole.toml') -Value @(
        '[dns]',
        'upstreams = ["1.1.1.1"]'
    ) -Encoding ASCII

    $broken = Invoke-Check 'files but no service, tasks or firewall rules'
    Check ($broken.Code -eq 2) "an incomplete installation needs repair (exit $($broken.Code))"
    Check ($broken.Text -match 'installed, but it needs repair') `
        'the report says the installation needs repair'
    Check ($broken.Text -match [regex]::Escape($service)) `
        'the report names the missing Windows service'
    Check ($broken.Text -match 'Next step: repair') 'the report recommends a repair'
    Check (-not (Test-Path -LiteralPath (Join-Path $etcDir 'install.log'))) `
        'the check did not run the repair'

    # A gravity database that exists but cannot be blocked from is a repair case:
    # this was reported as healthy with exit 0 when only the files were looked at.
    $gravityDb = Join-Path $etcDir 'gravity.db'
    Set-Content -LiteralPath $gravityDb -Value '' -Encoding ASCII
    $emptyDb = Invoke-Check 'empty gravity database'
    Check ($emptyDb.Code -eq 2) "an empty gravity database needs repair (exit $($emptyDb.Code))"
    Check ($emptyDb.Text -match 'gravity database') 'the report names the gravity database'
    Check ($emptyDb.Text -match 'has no Zan-hole schema') `
        'the report says the database has no Zan-hole schema'

    # Not SQLite at all, which is what a half-written or foreign file looks like.
    Set-Content -LiteralPath $gravityDb -Value 'not a database' -Encoding ASCII
    $garbageDb = Invoke-Check 'unreadable gravity database'
    Check ($garbageDb.Code -eq 2) "an unreadable gravity database needs repair (exit $($garbageDb.Code))"
    Check ($garbageDb.Text -match 'has no Zan-hole schema') `
        'an unreadable gravity database is reported as having no schema'

    # The same installation with the shipped schema is not reported for it, so
    # the problems above come from the database and nothing else.
    $schemaFile = Join-Path $testDir '..\templates\gravity.db.sql'
    if (Test-Path -LiteralPath $schemaFile) {
        $schemaPath = (Resolve-Path -LiteralPath $schemaFile).Path.Replace('\', '/')
        # sqlite reports "file is not a database" on stderr for the file above,
        # which would end the test under ErrorActionPreference Stop; start from a
        # fresh file and let the seeding decide separately.
        $previous = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            Remove-Item -LiteralPath $gravityDb -Force -ErrorAction SilentlyContinue
            & $FtlExe sqlite3 -batch $gravityDb ".read '$schemaPath'" 2>&1 | Out-Null
        } finally {
            $ErrorActionPreference = $previous
        }
        $seeded = Invoke-Check 'gravity database from the shipped schema'
        Check (-not ($seeded.Text -match 'gravity database')) `
            'a gravity database with the shipped schema is not reported'
    } else {
        Write-Host "SKIP: gravity schema not found: $schemaFile"
    }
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
    Write-Host "FAIL: $failures install check(s) failed"
    exit 1
}
Write-Host 'PASS: install --check reports a missing and an incomplete installation'
exit 0
