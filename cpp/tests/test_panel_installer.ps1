# Elevated test for the separate Control Panel installer.
# Copyright (C) 2026 Pi-hole, LLC
# Licensed under the EUPL 1.2 - see LICENSE
#
# Assembles the panel installer the way package.ps1 does (stub, payload ZIP and
# trailer), then runs it twice against a private root: once on a machine with no
# Zan-hole installation and once after seeding one.  Both runs are unattended
# (ZANHOLE_SETUP_QUIET=1), so no dialog is involved, and the shortcuts are
# skipped because the installer runs against a temporary root.  Needs an
# elevated shell and exits 77 (CTest SKIP_RETURN_CODE) when it cannot run.

[CmdletBinding()]
param(
    [string]$StubExe = '',
    [string]$PanelExe = ''
)

$ErrorActionPreference = 'Stop'

if (-not $StubExe -or -not $PanelExe) {
    $scriptRoot = if ($PSScriptRoot) { $PSScriptRoot } else {
        Split-Path -Parent $MyInvocation.MyCommand.Path
    }
    if (-not $StubExe) { $StubExe = Join-Path $scriptRoot '..\build\zanhole-panel-setup-stub.exe' }
    if (-not $PanelExe) { $PanelExe = Join-Path $scriptRoot '..\build\zanhole-gui.exe' }
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'SKIP: requires an elevated shell (run ctest from an Administrator prompt)'
    exit 77
}
foreach ($exe in @($StubExe, $PanelExe)) {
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

$suffix = '-paneltest'
$root = Join-Path $env:TEMP ('zan-hole-panel-' + [guid]::NewGuid().ToString('N'))
$binDir = Join-Path $root 'bin'
$etcDir = Join-Path $root 'etc'
$setupExe = Join-Path $root 'Zan-hole-ControlPanel-Setup-test.exe'

$envNames = @(
    'ZANHOLE_ROOT', 'ZANHOLE_DATA_DIR', 'ZANHOLE_CONFIG_DIR', 'ZANHOLE_BIN_DIR',
    'ZANHOLE_SERVICE_NAME', 'ZANHOLE_LEGACY_SERVICE_NAME', 'ZANHOLE_SETUP_QUIET'
)
$savedEnv = @{}
foreach ($name in $envNames) { $savedEnv[$name] = [Environment]::GetEnvironmentVariable($name) }

# Builds the self-extracting installer from a stub and a payload directory.
function New-PanelInstaller([string]$Destination) {
    $payloadRoot = Join-Path $root 'payload'
    $payloadBin = Join-Path $payloadRoot 'bin'
    New-Item -ItemType Directory -Path $payloadBin -Force | Out-Null
    Copy-Item -LiteralPath $PanelExe -Destination (Join-Path $payloadBin 'zanhole-gui.exe')

    $payloadZip = Join-Path $root 'payload.zip'
    if (Test-Path -LiteralPath $payloadZip) { Remove-Item -LiteralPath $payloadZip -Force }
    Compress-Archive -Path (Join-Path $payloadRoot '*') -DestinationPath $payloadZip `
        -CompressionLevel Optimal

    $stubBytes = [IO.File]::ReadAllBytes($StubExe)
    $payloadBytes = [IO.File]::ReadAllBytes($payloadZip)
    if (Test-Path -LiteralPath $Destination) { Remove-Item -LiteralPath $Destination -Force }
    $stream = [IO.File]::Create($Destination)
    try {
        $stream.Write($stubBytes, 0, $stubBytes.Length)
        $stream.Write($payloadBytes, 0, $payloadBytes.Length)
        $trailer = [BitConverter]::GetBytes([UInt64]$stubBytes.Length) +
            [BitConverter]::GetBytes([UInt64]$payloadBytes.Length)
        $stream.Write($trailer, 0, $trailer.Length)
    }
    finally {
        $stream.Dispose()
    }
}

function Invoke-PanelSetup([string]$logName, [string]$stage) {
    $log = Join-Path $root $logName
    Write-Stage $stage
    $run = Invoke-Streamed -Exe $setupExe -Arguments @() -LogPath $log
    return [pscustomobject]@{ Code = $run.Code; Output = $run.Text }
}

try {
    New-Item -ItemType Directory -Path $root -Force | Out-Null
    New-Item -ItemType Directory -Path $binDir -Force | Out-Null
    New-Item -ItemType Directory -Path $etcDir -Force | Out-Null

    $env:ZANHOLE_ROOT = $root
    $env:ZANHOLE_DATA_DIR = $root
    $env:ZANHOLE_CONFIG_DIR = $etcDir
    $env:ZANHOLE_BIN_DIR = $binDir
    $env:ZANHOLE_SERVICE_NAME = "zanhole-FTL$suffix"
    $env:ZANHOLE_LEGACY_SERVICE_NAME = "pihole$suffix"
    # No dialog: the installer reports the detection and continues.
    $env:ZANHOLE_SETUP_QUIET = '1'

    Write-Stage 'assembling the panel installer (stub, payload and trailer)'
    New-PanelInstaller $setupExe
    Check ((Get-Item -LiteralPath $setupExe).Length -gt (Get-Item -LiteralPath $StubExe).Length) `
        'assembled a panel installer with an appended payload'

    # --- No Zan-hole installation ------------------------------------------
    $first = Invoke-PanelSetup 'setup-first.log' 'running the installer on a machine without Zan-hole'
    Check ($first.Code -eq 0) "the installer succeeded without Zan-hole (exit $($first.Code))"
    Check ($first.Output -match 'does not appear to be installed') `
        'the installer reported that Zan-hole is not installed'
    $panel = Join-Path $binDir 'zanhole-gui.exe'
    Check (Test-Path -LiteralPath $panel) 'the control panel was installed'
    $installedHash = if (Test-Path -LiteralPath $panel) { (Get-FileHash -LiteralPath $panel).Hash } else { '' }
    Check ($installedHash -eq (Get-FileHash -LiteralPath $PanelExe).Hash) `
        'the installed control panel matches the packaged binary'

    # --- Existing Zan-hole installation ------------------------------------
    Copy-Item -LiteralPath $PanelExe -Destination (Join-Path $binDir 'zanhole.exe')
    Set-Content -LiteralPath (Join-Path $etcDir 'zanhole.toml') -Value "[dns]`r`n" -Encoding ASCII

    $second = Invoke-PanelSetup 'setup-second.log' 'running the installer over an existing installation'
    Check ($second.Code -eq 0) "the installer succeeded over the installation (exit $($second.Code))"
    Check ($second.Output -match 'Existing Zan-hole installation detected') `
        'the installer detected the existing installation'
    Check ($second.Output -match 'zanhole\.exe') `
        'the detection listed the installed binary'
    Check ($second.Output -match 'already up to date') `
        'an unchanged panel is reported as up to date'

    # A missing panel is put back over the existing installation.
    Remove-Item -LiteralPath $panel -Force
    $third = Invoke-PanelSetup 'setup-third.log' 'running the installer with the panel missing'
    Check ($third.Code -eq 0) "the installer repaired the missing panel (exit $($third.Code))"
    Check (Test-Path -LiteralPath $panel) 'the control panel was restored'
    Check ((Get-FileHash -LiteralPath $panel).Hash -eq (Get-FileHash -LiteralPath $PanelExe).Hash) `
        'the restored control panel matches the packaged binary'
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
    Write-Host "FAIL: $failures control panel installer check(s) failed"
    exit 1
}
Write-Host 'PASS: the standalone control panel installer detects installations and deploys the panel'
exit 0
