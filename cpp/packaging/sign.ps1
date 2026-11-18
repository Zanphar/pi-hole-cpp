# Signs Zan-hole executables with Authenticode and verifies the result.
# Copyright (C) 2026 Pi-hole, LLC
# Licensed under the EUPL 1.2 - see LICENSE
#
# Defenders and SmartScreen treat an unsigned executable from an unknown
# publisher as a likely unwanted program, and this product installs itself into a
# bin directory and registers scheduled tasks -- the shape their machine-learning
# heuristics score highest. A valid signature says who wrote the file.
#
# The certificate comes from either
#   $env:ZANHOLE_SIGN_THUMBPRINT   a certificate in a store (CurrentUser\My, or
#                                  LocalMachine\My when it is only there)
#   $env:ZANHOLE_SIGN_PFX          a PFX file, with ZANHOLE_SIGN_PFX_PASSWORD
# With neither set nothing is signed and the script succeeds, so a machine
# without the certificate still builds; -RequireSignature turns that into an
# error. -SkipTimestamp signs offline; otherwise a timestamp is added so the
# signature outlives the certificate.

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string[]]$Path,
    [string]$Thumbprint = $env:ZANHOLE_SIGN_THUMBPRINT,
    [string]$PfxPath = $env:ZANHOLE_SIGN_PFX,
    [string]$PfxPassword = $env:ZANHOLE_SIGN_PFX_PASSWORD,
    [string]$TimestampUrl = $(if ($env:ZANHOLE_SIGN_TIMESTAMP_URL) {
            $env:ZANHOLE_SIGN_TIMESTAMP_URL
        } else { 'http://timestamp.digicert.com' }),
    [switch]$SkipTimestamp,
    [switch]$RequireSignature
)

$ErrorActionPreference = 'Stop'

function Find-SignTool {
    if ($env:SIGNTOOL -and (Test-Path -LiteralPath $env:SIGNTOOL)) {
        return (Resolve-Path -LiteralPath $env:SIGNTOOL).Path
    }
    # signtool ships with the Windows SDK, one directory per SDK version; the
    # newest is the one that knows /fd and /tr.
    $roots = @("${env:ProgramFiles(x86)}\Windows Kits\10\bin",
        "$env:ProgramFiles\Windows Kits\10\bin")
    $found = @()
    foreach ($root in $roots) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        $found += @(Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue |
            ForEach-Object { Join-Path $_.FullName 'x64\signtool.exe' } |
            Where-Object { Test-Path -LiteralPath $_ })
    }
    if ($found.Count -gt 0) {
        return ($found | Sort-Object -Descending | Select-Object -First 1)
    }
    $command = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($command) { return $command.Source }
    return ''
}

if (-not $Thumbprint -and -not $PfxPath) {
    if ($RequireSignature) {
        throw 'No code-signing certificate configured: set ZANHOLE_SIGN_THUMBPRINT or ZANHOLE_SIGN_PFX'
    }
    Write-Host 'No code-signing certificate configured; the files were left unsigned.'
    exit 0
}

$signtool = Find-SignTool
if (-not $signtool) {
    throw 'signtool.exe was not found: install the Windows SDK or set SIGNTOOL'
}

# signtool takes the store as /s, and only a machine-scoped certificate that is
# not also in the user store needs /sm.
$signArgs = @('sign', '/fd', 'SHA256')
if ($Thumbprint) {
    if (-not (Test-Path -LiteralPath "Cert:\CurrentUser\My\$Thumbprint") -and
        (Test-Path -LiteralPath "Cert:\LocalMachine\My\$Thumbprint")) {
        $signArgs += @('/sm')
    }
    $signArgs += @('/s', 'My', '/sha1', $Thumbprint)
    $label = "certificate $Thumbprint"
} else {
    $signArgs += @('/f', (Resolve-Path -LiteralPath $PfxPath).Path)
    if ($PfxPassword) { $signArgs += @('/p', $PfxPassword) }
    $label = "PFX $PfxPath"
}
$baseArgs = @($signArgs)
if (-not $SkipTimestamp) { $signArgs += @('/tr', $TimestampUrl, '/td', 'SHA256') }

$failed = $false
foreach ($file in $Path) {
    if (-not (Test-Path -LiteralPath $file)) {
        Write-Host "FAIL: no such file: $file"
        $failed = $true
        continue
    }
    Write-Host "Signing $file ($label)"
    & $signtool @signArgs $file | Out-Host
    if ($LASTEXITCODE -ne 0 -and -not $SkipTimestamp) {
        # A build machine without a route to the timestamp server still has to
        # produce a signed binary: the signature is valid, it just stops being
        # valid when the certificate expires.
        Write-Host '  timestamp server unreachable; signing without one'
        & $signtool @baseArgs $file | Out-Host
    }
    if ($LASTEXITCODE -ne 0) {
        Write-Host "FAIL: could not sign $file"
        $failed = $true
        continue
    }
    $signature = Get-AuthenticodeSignature -LiteralPath $file
    if ($signature.Status -ne 'Valid') {
        Write-Host "FAIL: $file is not signed by a trusted certificate ($($signature.Status))"
        $failed = $true
    }
}

if ($failed) { exit 1 }
Write-Host "Signed and verified: $($Path -join ', ')"
exit 0
