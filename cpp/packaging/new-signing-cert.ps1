# Creates the Zan-hole code-signing certificate.
# Copyright (C) 2026 Pi-hole, LLC
# Licensed under the EUPL 1.2 - see LICENSE
#
# This creates a SELF-SIGNED certificate. It makes the signature valid on the
# machines that trust it (see trust-signing-cert.ps1), which is what an internal
# or development build needs -- Defender can then tell the file is the one this
# team built instead of a dropped payload. It does not build reputation anywhere
# else: for a release that strangers can install without a SmartScreen warning,
# use a certificate from a public CA, or Microsoft Trusted Signing.
#
# The private key stays in the certificate store (CurrentUser\My by default) so
# the build can sign by thumbprint without a key file on disk. Export a PFX only
# when a build machine needs the key without this profile.

[CmdletBinding()]
param(
    [string]$Subject = 'CN=Zan-hole Code Signing',
    [int]$Years = 3,
    [string]$CerPath = '',
    [string]$PfxPath = '',
    [string]$PfxPassword = '',
    [switch]$MachineKey
)

$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrEmpty($CerPath)) {
    $CerPath = Join-Path $env:LOCALAPPDATA 'Zan-hole\signing\zanhole-codesign.cer'
}
$cerDir = Split-Path -Parent $CerPath
if (-not (Test-Path -LiteralPath $cerDir)) {
    New-Item -ItemType Directory -Path $cerDir -Force | Out-Null
}

$store = if ($MachineKey) { 'Cert:\LocalMachine\My' } else { 'Cert:\CurrentUser\My' }
if ($MachineKey) {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'A machine-scoped key needs an elevated prompt; drop -MachineKey to keep it in your own store'
    }
}

$cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $Subject `
    -KeyUsage DigitalSignature -KeySpec Signature -KeyExportPolicy Exportable `
    -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 `
    -NotAfter (Get-Date).AddYears($Years) -CertStoreLocation $store

Export-Certificate -Cert $cert -FilePath $CerPath -Type CERT | Out-Null

$pfxNote = ''
if (-not [string]::IsNullOrEmpty($PfxPath)) {
    if ([string]::IsNullOrEmpty($PfxPassword)) {
        throw 'A PFX export needs -PfxPassword: the key must not leave the machine unprotected'
    }
    $secure = ConvertTo-SecureString -String $PfxPassword -AsPlainText -Force
    Export-PfxCertificate -Cert $cert -FilePath $PfxPath -Password $secure | Out-Null
    $pfxNote = "PFX written to $PfxPath (keep it off the repository and out of chat)"
}

$signer = Get-AuthenticodeSignature -LiteralPath $CerPath -ErrorAction SilentlyContinue

Write-Host ''
Write-Host "Subject:      $($cert.Subject)"
Write-Host "Thumbprint:   $($cert.Thumbprint)"
Write-Host "Valid until:  $($cert.NotAfter.ToString('yyyy-MM-dd'))"
Write-Host "Private key:  $store"
Write-Host "Public half:  $CerPath"
if ($pfxNote) { Write-Host $pfxNote }
Write-Host ''
Write-Host 'Next steps:'
Write-Host "  1. Trust the certificate on this machine (elevated):"
Write-Host "       powershell -File cpp\packaging\trust-signing-cert.ps1 -CerPath `"$CerPath`""
Write-Host "  2. Build with it signed:"
Write-Host "       cmake -DZANHOLE_SIGN_THUMBPRINT=$($cert.Thumbprint) <build dir>"
Write-Host "     or set ZANHOLE_SIGN_THUMBPRINT=$($cert.Thumbprint) for a shell"
Write-Host '  3. Check an installed binary:'
Write-Host '       Get-AuthenticodeSignature C:\ProgramData\Zan-hole\bin\zanhole.exe'
exit 0
