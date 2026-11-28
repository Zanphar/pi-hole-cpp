[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$BinDir,
    [Parameter(Mandatory = $true)][string]$StubExe,
    [string]$PanelStubExe = '',
    [string]$OutputDir = '',
    # Authenticode. Defaults come from the environment so build.sh/build.bat
    # sign without having to pass anything; see the Signing section of README.md.
    [string]$SignThumbprint = $env:ZANHOLE_SIGN_THUMBPRINT,
    [string]$SignPfx = $env:ZANHOLE_SIGN_PFX,
    [string]$SignPfxPassword = $env:ZANHOLE_SIGN_PFX_PASSWORD
)

$ErrorActionPreference = 'Stop'

$packagingDir = $PSScriptRoot
$cppDir = Split-Path -Parent $packagingDir
$repoDir = Split-Path -Parent $cppDir
if ([string]::IsNullOrEmpty($OutputDir)) {
    $OutputDir = Join-Path $repoDir 'dist'
}

$bin = (Resolve-Path -LiteralPath $BinDir).Path
$stub = (Resolve-Path -LiteralPath $StubExe).Path
if ([string]::IsNullOrEmpty($PanelStubExe)) {
    $PanelStubExe = Join-Path (Split-Path -Parent $stub) 'zanhole-panel-setup-stub.exe'
}
if (-not (Test-Path -LiteralPath $PanelStubExe)) {
    throw "Missing control panel setup stub: $PanelStubExe"
}
$panelStub = (Resolve-Path -LiteralPath $PanelStubExe).Path
if (-not (Test-Path -LiteralPath $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
}
$output = (Resolve-Path -LiteralPath $OutputDir).Path

$cmakeText = Get-Content -LiteralPath (Join-Path $cppDir 'CMakeLists.txt') -Raw
$versionMatch = [regex]::Match(
    $cmakeText, 'project\s*\(\s*zanhole_cpp\s+VERSION\s+([0-9]+\.[0-9]+\.[0-9]+)')
$version = if ($versionMatch.Success) { $versionMatch.Groups[1].Value } else { '6.156.24' }

$required = @('zanhole.exe', 'zanhole-FTL.exe', 'zanhole-gui.exe',
    'zanhole-hotspot.exe')
foreach ($name in $required) {
    $path = Join-Path $bin $name
    if (-not (Test-Path -LiteralPath $path)) {
        throw "Missing build output: $path"
    }
}
$templates = Join-Path $bin 'templates'
if (-not (Test-Path -LiteralPath $templates)) {
    throw "Missing templates directory: $templates"
}

# Authenticode. Packages are signed when a certificate is configured (see the
# Signing section of README.md); sign.ps1 succeeds quietly when none is, so a
# package built without one still works.
$signScript = Join-Path $packagingDir 'sign.ps1'
function Test-AlreadySigned([string]$File) {
    if (-not (Test-Path -LiteralPath $File)) { return $false }
    return (Get-AuthenticodeSignature -LiteralPath $File).Status -eq 'Valid'
}
# One file per child process: -File passes every argument as a string, so an
# array would spill into the next parameter instead of filling -Path.
function Sign-Paths([string[]]$Paths) {
    $configured = -not [string]::IsNullOrEmpty($SignThumbprint) -or
        -not [string]::IsNullOrEmpty($SignPfx)
    foreach ($file in $Paths) {
        if ($configured -and (Test-AlreadySigned $file)) { continue }
        $arguments = @('-Path', $file)
        if ($SignThumbprint) { $arguments += @('-Thumbprint', $SignThumbprint) }
        if ($SignPfx) { $arguments += @('-PfxPath', $SignPfx) }
        if ($SignPfxPassword) { $arguments += @('-PfxPassword', $SignPfxPassword) }
        if ($configured) { $arguments += '-RequireSignature' }
        & powershell -NoProfile -ExecutionPolicy Bypass -File $signScript @arguments
        if ($LASTEXITCODE -ne 0) {
            throw "Authenticode signing failed for: $file"
        }
    }
}
function Sign-Directory([string]$Directory) {
    $files = @(Get-ChildItem -LiteralPath $Directory -Filter '*.exe' -File |
        ForEach-Object { $_.FullName })
    Sign-Paths $files
}

# Both installers are a stub executable with a ZIP payload appended, followed by
# a 16-byte trailer holding the payload's offset and length.
function New-PayloadInstaller {
    param(
        [Parameter(Mandatory = $true)][string]$StubPath,
        [Parameter(Mandatory = $true)][string]$PayloadDir,
        [Parameter(Mandatory = $true)][string]$Destination
    )
    $root = Join-Path $env:TEMP ("zanhole-payload-" + [guid]::NewGuid().ToString('N'))
    $payloadZip = Join-Path $root 'payload.zip'
    New-Item -ItemType Directory -Path $root -Force | Out-Null
    try {
        Compress-Archive -Path (Join-Path $PayloadDir '*') -DestinationPath $payloadZip `
            -CompressionLevel Optimal
        $stubBytes = [IO.File]::ReadAllBytes($StubPath)
        $payloadBytes = [IO.File]::ReadAllBytes($payloadZip)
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
    finally {
        Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
    }
}

$stage = Join-Path $output "Zan-hole-$version-windows-x64"
if (Test-Path -LiteralPath $stage) {
    Remove-Item -LiteralPath $stage -Recurse -Force
}
New-Item -ItemType Directory -Path $stage | Out-Null
$stageBin = Join-Path $stage 'bin'
New-Item -ItemType Directory -Path $stageBin | Out-Null
foreach ($name in $required) {
    Copy-Item -LiteralPath (Join-Path $bin $name) -Destination $stageBin
}
# Signed before the zip is written, so the executables a user unpacks carry a
# signature that names their publisher.
Sign-Directory $stageBin
Copy-Item -LiteralPath $templates -Destination $stage -Recurse
Copy-Item -LiteralPath (Join-Path $repoDir 'LICENSE') -Destination $stage
Copy-Item -LiteralPath (Join-Path $cppDir 'README.md') -Destination (Join-Path $stage 'README.md')
# The installer copies these three into the install directory, so the package
# has to carry them or an install from the zip ships no changelog.
Copy-Item -LiteralPath (Join-Path $cppDir 'CHANGES.md') -Destination (Join-Path $stage 'CHANGES.md')
Copy-Item -LiteralPath (Join-Path $repoDir 'FILE_ID.DIZ') -Destination $stage

$zip = Join-Path $output "Zan-hole-$version-windows-x64.zip"
if (Test-Path -LiteralPath $zip) {
    Remove-Item -LiteralPath $zip -Force
}
Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip -CompressionLevel Optimal

$payloadRoot = Join-Path $env:TEMP ("zanhole-payload-" + [guid]::NewGuid().ToString('N'))
$payloadDir = Join-Path $payloadRoot 'payload'
$setup = Join-Path $output "Zan-hole-Setup-$version.exe"
New-Item -ItemType Directory -Path $payloadDir -Force | Out-Null
$payloadBin = Join-Path $payloadDir 'bin'
New-Item -ItemType Directory -Path $payloadBin | Out-Null
try {
    foreach ($name in $required) {
        Copy-Item -LiteralPath (Join-Path $bin $name) -Destination $payloadBin
    }
    Sign-Directory $payloadBin
    Copy-Item -LiteralPath $templates -Destination $payloadDir -Recurse
    # The payload is unpacked to a temporary directory and `bin\zanhole.exe
    # install` runs from it; the documents sit beside bin/ so the installer
    # finds them there and copies them into the install directory.
    Copy-Item -LiteralPath (Join-Path $repoDir 'LICENSE') -Destination $payloadDir
    Copy-Item -LiteralPath (Join-Path $cppDir 'README.md') -Destination (Join-Path $payloadDir 'README.md')
    Copy-Item -LiteralPath (Join-Path $cppDir 'CHANGES.md') -Destination (Join-Path $payloadDir 'CHANGES.md')
    New-PayloadInstaller -StubPath $stub -PayloadDir $payloadDir -Destination $setup
    # The installer itself is not signed. Its payload is located by the 16 bytes
    # at the end of the file, and signtool appends its certificate table there,
    # so signing after the payload is appended makes extract_payload read the
    # signature as a trailer. Signing before appending would invalidate the
    # signature instead. Lifting this needs a trailer the stub can find by
    # scanning backwards, which is a change to the installer format.
}
finally {
    Remove-Item -LiteralPath $payloadRoot -Recurse -Force -ErrorAction SilentlyContinue
}

# The control panel is also distributed on its own, both as a zip to copy onto a
# machine that already runs Zan-hole and as an installer that checks for an
# existing installation and asks before it continues.
$panelStage = Join-Path $output "Zan-hole-ControlPanel-$version-windows-x64"
if (Test-Path -LiteralPath $panelStage) {
    Remove-Item -LiteralPath $panelStage -Recurse -Force
}
$panelStageBin = Join-Path $panelStage 'bin'
New-Item -ItemType Directory -Path $panelStageBin -Force | Out-Null
Copy-Item -LiteralPath (Join-Path $bin 'zanhole-gui.exe') -Destination $panelStageBin
Sign-Directory $panelStageBin
Copy-Item -LiteralPath (Join-Path $repoDir 'LICENSE') -Destination $panelStage
Copy-Item -LiteralPath (Join-Path $cppDir 'README.md') `
    -Destination (Join-Path $panelStage 'README.md')
# The panel package describes the panel, not the full product, so it carries its
# own FILE_ID.DIZ instead of the repository's.
Copy-Item -LiteralPath (Join-Path $packagingDir 'FILE_ID.DIZ') -Destination $panelStage

$panelZip = Join-Path $output "Zan-hole-ControlPanel-$version-windows-x64.zip"
if (Test-Path -LiteralPath $panelZip) {
    Remove-Item -LiteralPath $panelZip -Force
}
Compress-Archive -Path (Join-Path $panelStage '*') -DestinationPath $panelZip `
    -CompressionLevel Optimal

$panelPayloadRoot = Join-Path $env:TEMP ("zanhole-panel-payload-" + [guid]::NewGuid().ToString('N'))
$panelPayloadDir = Join-Path $panelPayloadRoot 'payload'
$panelSetup = Join-Path $output "Zan-hole-ControlPanel-Setup-$version.exe"
New-Item -ItemType Directory -Path (Join-Path $panelPayloadDir 'bin') -Force | Out-Null
try {
    Copy-Item -LiteralPath (Join-Path $bin 'zanhole-gui.exe') `
        -Destination (Join-Path $panelPayloadDir 'bin')
    Sign-Directory (Join-Path $panelPayloadDir 'bin')
    New-PayloadInstaller -StubPath $panelStub -PayloadDir $panelPayloadDir `
        -Destination $panelSetup
}
finally {
    Remove-Item -LiteralPath $panelPayloadRoot -Recurse -Force -ErrorAction SilentlyContinue
}

# The distribution also ships the sources it was built from. The working tree
# is packed as it stands, so uncommitted changes are included; generated output
# (dist, build trees, the agent workspace marker and the downloaded test
# libraries) is left out.
$buildDirs = @(Get-ChildItem -LiteralPath $cppDir -Directory -Force |
    Where-Object { $_.Name -like 'build*' } | ForEach-Object { $_.FullName })
$sourceStageRoot = Join-Path $env:TEMP ("zanhole-source-" + [guid]::NewGuid().ToString('N'))
$sourceStage = Join-Path $sourceStageRoot "Zan-hole-$version-source"
$sourceZip = Join-Path $output "Zan-hole-$version-source.zip"
try {
    New-Item -ItemType Directory -Path $sourceStage -Force | Out-Null
    # The web interface is a nested checkout, so every .git directory is left
    # out, not only the one at the repository root.
    $nestedRepos = @(Get-ChildItem -LiteralPath $repoDir -Directory -Recurse -Depth 3 -Force `
        -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq '.git' } |
        ForEach-Object { $_.FullName })
    $excludeDirs = @((Join-Path $repoDir '.git'), (Join-Path $repoDir 'dist'),
        (Join-Path $repoDir '.freebuff'), (Join-Path $repoDir 'test\libs')) +
        $buildDirs + $nestedRepos
    $robocopyArgs = @($repoDir, $sourceStage, '/E', '/R:2', '/W:2', '/NFL', '/NDL',
        '/NJH', '/NJS', '/NP', '/XD') + $excludeDirs
    robocopy @robocopyArgs | Out-Null
    if ($LASTEXITCODE -ge 8) { throw "robocopy failed with exit code $LASTEXITCODE" }
    if (Test-Path -LiteralPath $sourceZip) {
        Remove-Item -LiteralPath $sourceZip -Force
    }
    Compress-Archive -Path $sourceStage -DestinationPath $sourceZip -CompressionLevel Optimal
}
finally {
    Remove-Item -LiteralPath $sourceStageRoot -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host "Distribution archive: $zip"
Write-Host "Windows installer:    $setup"
Write-Host "Control panel zip:    $panelZip"
Write-Host "Control panel setup:  $panelSetup"
Write-Host "Source archive:       $sourceZip"
