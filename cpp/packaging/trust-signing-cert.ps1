# Trusts the Zan-hole code-signing certificate on this machine.
# Copyright (C) 2026 Pi-hole, LLC
# Licensed under the EUPL 1.2 - see LICENSE
#
# Two stores, two jobs. TrustedPublisher is the one that says "this publisher's
# signed binaries are allowed to run and install": it is what an administrator
# accepts when Windows asks whether to trust a publisher. Trusted Root is only
# needed for a self-signed certificate, which has no other CA to chain to; a
# certificate from a public CA already chains and should NOT be added here.
#
# This is a machine-wide trust decision, so it needs an elevated prompt and
# applies to every account. Nothing here weakens Defender: no exclusion is
# added, and a binary that is tampered with no longer verifies.

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$CerPath,
    [switch]$SkipRoot
)

$ErrorActionPreference = 'Stop'

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Installing a certificate into the machine stores needs an elevated prompt'
}
if (-not (Test-Path -LiteralPath $CerPath)) {
    throw "No certificate file at $CerPath"
}

$cert = Get-PfxCertificate -FilePath $CerPath
if (-not $cert) {
    throw "Could not read a certificate from $CerPath"
}

$stores = @('Cert:\LocalMachine\TrustedPublisher')
if (-not $SkipRoot) { $stores = @('Cert:\LocalMachine\Root') + $stores }
foreach ($store in $stores) {
    Import-Certificate -FilePath $CerPath -CertStoreLocation $store | Out-Null
    Write-Host "Installed $($cert.Thumbprint) into $store"
}

Write-Host ''
Write-Host "Publisher:   $($cert.Subject)"
Write-Host "Thumbprint:  $($cert.Thumbprint)"
Write-Host "Expires:     $($cert.NotAfter.ToString('yyyy-MM-dd'))"
Write-Host ''
Write-Host 'A signed binary is now reported as Valid by Get-AuthenticodeSignature on this machine.'
exit 0
