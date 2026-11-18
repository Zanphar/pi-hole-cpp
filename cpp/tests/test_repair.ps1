# `zanhole repair`: restores a binary that is gone from the bin directory from
# the package beside the executable, and does not claim to fix what a local
# repair cannot.
# Copyright (C) 2026 Pi-hole, LLC
# Licensed under the EUPL 1.2 - see LICENSE
#
# The Desktop icons and the service are drawn from the bin directory, so a
# binary that disappears from it leaves shortcuts pointing at nothing. This
# seeds a temporary root with the files an installation carries but no binaries,
# runs the real repair, and requires the three binaries to come back byte for
# byte from the build tree. Machine-wide names carry a private suffix, and the
# shortcuts are skipped for a temporary root, so a real installation is never
# touched. Needs an elevated shell, like the other installer tests.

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

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'SKIP: the repair writes into the bin directory; run this test elevated'
    exit 77
}

$failures = 0
function Write-Ok([string]$message) { Write-Host "[ok] $message" }
function Write-Fail([string]$message) { Write-Host "[fail] $message"; $script:failures++ }
function Check([bool]$condition, [string]$message) {
    if ($condition) { Write-Ok $message } else { Write-Fail $message }
}

$testDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
. (Join-Path $testDir 'installer_test_helpers.ps1')

$suffix = '-repairtest'
$root = Join-Path $env:TEMP ('zan-hole-repair-' + [guid]::NewGuid().ToString('N'))
$binDir = Join-Path $root 'bin'
$etcDir = Join-Path $root 'etc'
$envNames = @(
    'ZANHOLE_ROOT', 'ZANHOLE_DATA_DIR', 'ZANHOLE_CONFIG_DIR', 'ZANHOLE_BIN_DIR',
    'ZANHOLE_LOG_DIR', 'ZANHOLE_RUN_DIR', 'ZANHOLE_WEB_ROOT', 'ZANHOLE_INSTALL_DIR',
    'ZANHOLE_REPO_DIR', 'ZANHOLE_SERVICE_NAME', 'ZANHOLE_LEGACY_SERVICE_NAME',
    'ZANHOLE_TASK_SUFFIX'
)
$savedEnv = @{}
foreach ($name in $envNames) { $savedEnv[$name] = [Environment]::GetEnvironmentVariable($name) }

try {
    foreach ($dir in @($root, $binDir, $etcDir, (Join-Path $root 'opt'), (Join-Path $root 'logs'),
                      (Join-Path $root 'run'), (Join-Path $root 'www'), (Join-Path $root 'repo'))) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    # An installation is recognised by its configuration, and the gravity
    # database is copied from the shipped schema so the only faults are the
    # binaries and the service.
    Set-Content -LiteralPath (Join-Path $etcDir 'zanhole.toml') -Value @(
        '[dns]',
        'upstreams = ["1.1.1.1"]'
    ) -Encoding ASCII
    $schema = Join-Path $testDir '..\templates\gravity.db.sql'
    if (Test-Path -LiteralPath $schema) {
        $schemaPath = (Resolve-Path -LiteralPath $schema).Path.Replace('\', '/')
        $previous = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            & $FtlExe sqlite3 -batch (Join-Path $etcDir 'gravity.db') ".read '$schemaPath'" 2>&1 | Out-Null
        } finally {
            $ErrorActionPreference = $previous
        }
    }

    $env:ZANHOLE_ROOT = $root
    $env:ZANHOLE_DATA_DIR = $root
    $env:ZANHOLE_CONFIG_DIR = $etcDir
    $env:ZANHOLE_BIN_DIR = $binDir
    $env:ZANHOLE_LOG_DIR = Join-Path $root 'logs'
    $env:ZANHOLE_RUN_DIR = Join-Path $root 'run'
    $env:ZANHOLE_WEB_ROOT = Join-Path $root 'www'
    $env:ZANHOLE_INSTALL_DIR = Join-Path $root 'opt'
    $env:ZANHOLE_REPO_DIR = Join-Path $root 'repo'
    $env:ZANHOLE_SERVICE_NAME = "zanhole-FTL$suffix"
    $env:ZANHOLE_LEGACY_SERVICE_NAME = "pihole$suffix"
    $env:ZANHOLE_TASK_SUFFIX = $suffix

    Write-Stage 'repair over a bin directory with no binaries'
    $first = Invoke-Streamed -Exe $CliExe -Arguments @('repair')
    foreach ($name in @('zanhole.exe', 'zanhole-FTL.exe', 'zanhole-gui.exe')) {
        $installed = Join-Path $binDir $name
        $shipped = Join-Path (Split-Path -Parent $CliExe) $name
        Check (Test-Path -LiteralPath $installed) "the repair restored $name"
        if ((Test-Path -LiteralPath $installed) -and (Test-Path -LiteralPath $shipped)) {
            $mine = (Get-FileHash -LiteralPath $installed -Algorithm SHA256).Hash
            $theirs = (Get-FileHash -LiteralPath $shipped -Algorithm SHA256).Hash
            Check ($mine -eq $theirs) "$name is byte for byte the packaged copy"
        }
    }
    Check ($first.Text -match 'Restored zanhole-gui\.exe') 'the repair says what it restored'

    # The terms, the readme and the changelog belong beside the installed files,
    # not only in the tree the installer was built in.
    $installDir = $env:ZANHOLE_INSTALL_DIR
    foreach ($document in @('README.md', 'CHANGES.md', 'LICENSE')) {
        Check (Test-Path -LiteralPath (Join-Path $installDir $document)) `
            "the install directory carries $document"
    }
    foreach ($document in @('README.md', 'LICENSE')) {
        $path = Join-Path $installDir $document
        if (Test-Path -LiteralPath $path) {
            Check ((Get-Item -LiteralPath $path).Length -gt 0) "$document is copied with its content"
        }
    }
    # The service does not exist in this root, and a local repair does not
    # install one: it must say so rather than report a healthy machine.
    Check ($first.Code -eq 2) "a problem the repair cannot fix exits 2 (got $($first.Code))"
    Check ($first.Text -match 'Problems that remain') 'the repair lists what is still wrong'
    Check ($first.Text -match 'install --repair') 'the repair points at the full repair'

    Write-Stage 'repair again, with nothing missing'
    $second = Invoke-Streamed -Exe $CliExe -Arguments @('repair')
    Check (-not ($second.Text -match 'Restored ')) 'nothing is copied twice'
    Check ($second.Text -match 'zanhole-gui\.exe is in place') 'the repair reports the binary in place'
    Check ($second.Code -eq 2) "an unfixed problem still exits 2 (got $($second.Code))"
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
    Write-Host "FAIL: $failures repair check(s) failed"
    exit 1
}
Write-Host 'PASS: repair restores a missing binary from the package beside the executable'
exit 0
