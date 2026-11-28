# `install --check` and a service that runs but does not answer.
# Copyright (C) 2026 Pi-hole, LLC
# Licensed under the EUPL 1.2 - see LICENSE
#
# A running service is not a working resolver: FTL can lose the DNS port to
# another program and stay up. The check probes the configured port, so an
# isolated configuration that names a port nothing listens on must be reported
# as a repair case, even though the real service on its real port is healthy.
# The real installation and its service are left untouched: only the
# ZANHOLE_CONFIG_DIR override changes, and it is removed in `finally`.
# Exits 77 when the machine has no running installation to check.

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

if ($env:OS -ne 'Windows_NT') {
    Write-Host 'SKIP: the check for this fault uses the Windows service state'
    exit 77
}

$serviceName = if ($env:ZANHOLE_SERVICE_NAME) { $env:ZANHOLE_SERVICE_NAME } else { 'zanhole-FTL' }
$service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if (-not $service -or $service.Status -ne 'Running') {
    Write-Host "SKIP: $serviceName is not running, so there is nothing to check"
    exit 77
}

# The fault only means something on an otherwise healthy machine; anything else
# would make the isolated run fail for reasons of its own.
$baseline = & $CliExe install --check 2>&1 | Out-String
if ($LASTEXITCODE -ne 0) {
    Write-Host 'SKIP: the installation is not healthy before the test; run install --repair first'
    Write-Host $baseline
    exit 77
}
Write-Ok 'the installation is healthy before the test'

# A port nothing listens on, chosen rather than assumed so the test cannot
# collide with whatever else this machine runs.
$probe = [System.Net.Sockets.UdpClient]::new(0)
$deadPort = ([System.Net.IPEndPoint]$probe.Client.LocalEndPoint).Port
$probe.Close()
Check ($deadPort -gt 0) "found a closed UDP port ($deadPort)"

$dir = Join-Path $env:TEMP ('zan-hole-answer-' + [guid]::NewGuid().ToString('N'))
$savedConfigDir = $env:ZANHOLE_CONFIG_DIR

function Restore-ConfigDir {
    if ($savedConfigDir) {
        $env:ZANHOLE_CONFIG_DIR = $savedConfigDir
    } else {
        Remove-Item Env:ZANHOLE_CONFIG_DIR -ErrorAction SilentlyContinue
    }
}

try {
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $dir 'zanhole.toml') -Value @(
        '[dns]',
        "port = $deadPort"
    ) -Encoding ASCII

    $env:ZANHOLE_CONFIG_DIR = $dir
    $text = & $CliExe install --check 2>&1 | Out-String
    $code = $LASTEXITCODE
    $problem = "Zan-hole does not answer on 127.0.0.1:$deadPort although the service is running"
    Check ($code -eq 2) "install --check reports a repair case (exit $code)"
    Check ($text -match [regex]::Escape($problem)) "the problem names the silent port ($deadPort)"
    if (-not ($text -match [regex]::Escape($problem))) {
        foreach ($line in ($text -split "`r?`n")) {
            if ($line.Trim()) { Write-Host "  $line" }
        }
    }

    # The isolated configuration is the only difference, so the same check must
    # be clean again once the real one is back.
    Restore-ConfigDir
    $restored = & $CliExe install --check 2>&1 | Out-String
    Check ($LASTEXITCODE -eq 0) "the real configuration checks clean again (exit $LASTEXITCODE)"
}
finally {
    Restore-ConfigDir
    if (Test-Path -LiteralPath $dir) {
        Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

if ($failures -gt 0) {
    Write-Host "FAIL: $failures answering check(s) failed"
    exit 1
}
Write-Host 'PASS: a service that runs without answering is reported as needing repair'
exit 0
