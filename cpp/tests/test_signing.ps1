# Signing is opt-in: a machine without the certificate still has to build. The
# build and the packager both call sign.ps1 with -RequireSignature only when a
# certificate is configured, so the contract to hold is that sign.ps1 stays
# quiet and successful when none is, and refuses when one is demanded.
# Continue, not Stop: a child PowerShell that fails on purpose writes to stderr,
# and with 2>&1 captured that would end the test instead of being checked.
$ErrorActionPreference = 'Continue'

$repo = Split-Path -Parent $PSScriptRoot
$signScript = Join-Path $repo 'packaging\sign.ps1'
$failures = 0

function Check([bool]$Condition, [string]$What) {
    if ($Condition) {
        Write-Host "  [ok] $What"
    } else {
        Write-Host "  [FAIL] $What"
        $script:failures++
    }
}

# PowerShell drops empty arguments passed through -File, so the absence of a
# certificate is expressed the way the build expresses it: in the environment.
$env:ZANHOLE_SIGN_THUMBPRINT = ''
$env:ZANHOLE_SIGN_PFX = ''
$env:ZANHOLE_SIGN_PFX_PASSWORD = ''

$root = Join-Path $env:TEMP ('zanhole-sign-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root -Force | Out-Null
try {
    # A file to sign, and an environment with no certificate in it. The
    # variables are passed as empty so an operator's own shell cannot supply one.
    $target = Join-Path $root 'unsigned.exe'
    [IO.File]::WriteAllBytes($target, [byte[]](0x4D, 0x5A, 0x90, 0x00))
    $before = (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash

    Write-Host 'without a certificate'
    $output = & powershell -NoProfile -ExecutionPolicy Bypass -File $signScript `
        -Path $target
    Check ($LASTEXITCODE -eq 0) 'sign.ps1 succeeds when nothing is configured'
    Check (($output -join "`n") -match 'left unsigned') 'it says the files were left unsigned'
    Check ((Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash -eq $before) `
        'the bytes of the file are untouched'
    Check ((Get-AuthenticodeSignature -LiteralPath $target).Status -ne 'Valid') `
        'it is not reported as validly signed'

    Write-Host 'with -RequireSignature'
    $output = & powershell -NoProfile -ExecutionPolicy Bypass -File $signScript `
        -Path $target -RequireSignature 2>&1
    Check ($LASTEXITCODE -ne 0) 'sign.ps1 fails when a signature is required but no certificate is set'
    Check (($output -join "`n") -match 'ZANHOLE_SIGN_THUMBPRINT') `
        'the error names the variable to set'

    Write-Host 'with a missing file'
    $output = & powershell -NoProfile -ExecutionPolicy Bypass -File $signScript `
        -Path (Join-Path $root 'not-there.exe') 2>&1
    Check ($LASTEXITCODE -eq 0) 'a missing file is not an error when nothing is configured'
}
finally {
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}

if ($failures -ne 0) {
    Write-Host "$failures signing check(s) failed"
    exit 1
}
Write-Host 'signing checks passed'
exit 0
