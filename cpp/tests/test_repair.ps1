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
    'ZANHOLE_REPO_DIR', 'ZANHOLE_PKG_DIR', 'ZANHOLE_SERVICE_NAME',
    'ZANHOLE_LEGACY_SERVICE_NAME', 'ZANHOLE_TASK_SUFFIX'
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
    $env:ZANHOLE_PKG_DIR = Join-Path $root 'pkg'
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
    # The licence keeps the repository's name. LICENSE.md would make the terms
    # read as documentation, and the name is a decision, not an accident of the
    # tree the installer happened to run from.
    Check (Test-Path -LiteralPath (Join-Path $installDir 'LICENSE')) `
        'the licence is installed as LICENSE'
    Check (-not (Test-Path -LiteralPath (Join-Path $installDir 'LICENSE.md'))) `
        'the licence is not also installed as LICENSE.md'

    Write-Stage 'install --check names a document that is missing'
    # The terms and the changelog are part of the installation, not decoration:
    # a copy without them is a repair case, and the verdict has to say so.
    $documented = Invoke-Streamed -Exe $CliExe -Arguments @('install', '--check')
    Check (-not ($documented.Text -match 'missing .*LICENSE')) `
        'a documented installation reports no missing licence'
    Remove-Item -LiteralPath (Join-Path $installDir 'LICENSE') -Force
    Remove-Item -LiteralPath (Join-Path $installDir 'CHANGES.md') -Force
    $undocumented = Invoke-Streamed -Exe $CliExe -Arguments @('install', '--check')
    Check ($undocumented.Code -eq 2) `
        "a missing document needs repair (exit $($undocumented.Code))"
    Check ($undocumented.Text -match 'missing .*LICENSE') 'the check names the missing licence'
    Check ($undocumented.Text -match 'missing .*CHANGES\.md') 'the check names the missing changelog'
    Check (-not ($undocumented.Text -match 'missing .*README\.md')) `
        'the check leaves the readme that is present alone'

    $redocumented = Invoke-Streamed -Exe $CliExe -Arguments @('repair')
    Check ($redocumented.Text -match 'LICENSE') 'the repair reports the licence it restored'
    Check (Test-Path -LiteralPath (Join-Path $installDir 'LICENSE')) 'the repair restores the licence'
    Check (Test-Path -LiteralPath (Join-Path $installDir 'CHANGES.md')) 'the repair restores the changelog'
    $restored = Invoke-Streamed -Exe $CliExe -Arguments @('install', '--check')
    Check (-not ($restored.Text -match 'missing .*LICENSE')) 'the restored licence is no longer a fault'
    Check (-not ($restored.Text -match 'missing .*CHANGES\.md')) `
        'the restored changelog is no longer a fault'

    # The last-known-good record of the bin directory. A file at the right path
    # is not a working file, so the check compares against this: every installed
    # binary with the size and SHA-256 it had when it was put there.
    function Read-BinRecord([string]$path) {
        $map = @{}
        if (-not (Test-Path -LiteralPath $path)) { return $map }
        foreach ($line in Get-Content -LiteralPath $path) {
            if (-not $line.Trim() -or $line.TrimStart().StartsWith('#')) { continue }
            if ($line -match '^(\d+) ([0-9a-f]{64}) (.+)$') {
                $map[$matches[3].Trim()] = @{ Size = [int64]$matches[1]; Hash = $matches[2] }
            }
        }
        return $map
    }

    $record = Join-Path $installDir 'bin.manifest'
    Check (Test-Path -LiteralPath $record) 'the repair recorded the installed files'
    $recorded = Read-BinRecord $record
    foreach ($name in @('zanhole.exe', 'zanhole-FTL.exe', 'zanhole-gui.exe')) {
        $entry = $recorded[$name]
        Check ($null -ne $entry) "the record lists $name"
        if ($null -ne $entry) {
            $file = Join-Path $binDir $name
            Check ((Get-Item -LiteralPath $file).Length -eq $entry.Size) `
                "the record has the size of $name"
            Check ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLower() -eq $entry.Hash) `
                "the record has the SHA-256 of $name"
        }
    }

    # The copy the boot task restores from. It starts with no build tree and no
    # network, so the package has to live beside the installation.
    $pkgDir = $env:ZANHOLE_PKG_DIR
    foreach ($name in @('zanhole.exe', 'zanhole-FTL.exe', 'zanhole-gui.exe')) {
        $copy = Join-Path $pkgDir $name
        Check (Test-Path -LiteralPath $copy) "the repair kept a copy of $name in pkg"
        if (Test-Path -LiteralPath $copy) {
            Check ((Get-FileHash -LiteralPath $copy -Algorithm SHA256).Hash -eq
                   (Get-FileHash -LiteralPath (Join-Path $binDir $name) -Algorithm SHA256).Hash) `
                "the copy of $name is the installed file"
        }
    }
    # The documents are kept beside the images, or a machine whose build tree is
    # gone has nothing to restore a missing term or changelog from, and the check
    # would report a fault a repair cannot clear.
    foreach ($document in @('README.md', 'CHANGES.md', 'LICENSE')) {
        $kept = Join-Path $pkgDir $document
        Check (Test-Path -LiteralPath $kept) "the repair kept $document in pkg"
        if (Test-Path -LiteralPath $kept) {
            Check ((Get-Item -LiteralPath $kept).Length -gt 0) "the kept $document has its content"
        }
    }

    Write-Stage 'the boot check restores from pkg, with no build tree'
    $gui = Join-Path $binDir 'zanhole-gui.exe'
    # The task runs the installed copy, whose directory has no package beside it,
    # so the copy under pkg is the only place left to restore the panel from.
    Remove-Item -LiteralPath $gui -Force
    $bootLog = Join-Path $env:ZANHOLE_LOG_DIR 'boot-repair.log'
    $linesBefore = @(Get-Content -LiteralPath $bootLog -ErrorAction SilentlyContinue).Count
    $boot = Invoke-Streamed -Exe (Join-Path $binDir 'zanhole.exe') `
        -Arguments @('repair', '--boot-check')
    Check ($boot.Code -eq 2) `
        "the boot check exits with the problems it cannot fix (got $($boot.Code))"
    Check (Test-Path -LiteralPath $gui) 'the boot check restored the panel'
    if (Test-Path -LiteralPath $gui) {
        Check ((Get-FileHash -LiteralPath $gui -Algorithm SHA256).Hash -eq
               (Get-FileHash -LiteralPath (Join-Path $pkgDir 'zanhole-gui.exe') -Algorithm SHA256).Hash) `
            'the restored panel is the copy kept in pkg'
    }
    $bootLines = @(Get-Content -LiteralPath $bootLog -ErrorAction SilentlyContinue)
    Check ($bootLines.Count -eq $linesBefore + 1) `
        "the boot check wrote one line (before $linesBefore, after $($bootLines.Count))"
    if ($bootLines.Count -gt 0) {
        Check ($bootLines[-1] -match
               '^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}  needs attention: \d+ problems? (remain|remains) \(exit 2\)$') `
            "the line records the verdict (last: $($bootLines[-1]))"
    }
    # One line and nothing else: the boot log is a verdict, not a transcript.
    $printed = @($boot.Text -split "`r?`n" | Where-Object { $_.Trim() })
    Check ($printed.Count -eq 1) "the boot check printed only its line (got $($printed.Count))"

    Write-Stage 'install --check names a binary that is present but damaged'
    $gui = Join-Path $binDir 'zanhole-gui.exe'
    $shippedGui = Join-Path (Split-Path -Parent $CliExe) 'zanhole-gui.exe'
    $goodLength = (Get-Item -LiteralPath $gui).Length
    # A copy cut short by a stopped install: the path is there, the image is not.
    [System.IO.File]::WriteAllBytes($gui, [byte[]]::new(64))
    $truncated = Invoke-Streamed -Exe $CliExe -Arguments @('install', '--check')
    Check ($truncated.Code -eq 2) "a truncated binary needs repair (exit $($truncated.Code))"
    Check ($truncated.Text -match 'zanhole-gui\.exe is 64 bytes') 'the check names the truncated size'
    Check ($truncated.Text -match 'truncated') 'the check says the file is truncated'

    # Same length, other bytes: a binary of another build, which a size alone
    # cannot tell from the installed one.
    [System.IO.File]::WriteAllBytes($gui, [byte[]]::new($goodLength))
    $replaced = Invoke-Streamed -Exe $CliExe -Arguments @('install', '--check')
    Check ($replaced.Code -eq 2) "a replaced binary needs repair (exit $($replaced.Code))"
    Check ($replaced.Text -match 'zanhole-gui\.exe no longer matches the installed copy') `
        'the check names a file whose contents changed'

    Write-Stage 'repair puts a damaged binary back from the package'
    $repaired = Invoke-Streamed -Exe $CliExe -Arguments @('repair')
    Check ($repaired.Text -match 'Restored zanhole-gui\.exe') 'the repair restores the damaged binary'
    if (Test-Path -LiteralPath $shippedGui) {
        Check ((Get-FileHash -LiteralPath $gui -Algorithm SHA256).Hash -eq
               (Get-FileHash -LiteralPath $shippedGui -Algorithm SHA256).Hash) `
            'the restored panel is byte for byte the packaged copy'
    }
    $afterRepair = Read-BinRecord $record
    $guiEntry = $afterRepair['zanhole-gui.exe']
    Check ($null -ne $guiEntry) 'the record lists the panel after the repair'
    if ($null -ne $guiEntry) {
        Check ((Get-FileHash -LiteralPath $gui -Algorithm SHA256).Hash.ToLower() -eq $guiEntry.Hash) `
            'the record was rewritten with the restored panel'
    }

    Write-Stage 'a record that is out of date with the package is corrected'
    # An install that replaced the images but not the record leaves the file and
    # the record disagreeing. The repair restores from a source it trusts and the
    # record has to follow, or the machine can never be healthy again.
    $staleLines = @(Get-Content -LiteralPath $record | ForEach-Object {
        if ($_ -match '^(?<size>\d+) (?<hash>[0-9a-f]{64}) zanhole-gui\.exe$') {
            '1 ' + $matches['hash'] + ' zanhole-gui.exe'
        } else { $_ }
    })
    Set-Content -LiteralPath $record -Value $staleLines -Encoding ASCII
    $stale = Invoke-Streamed -Exe $CliExe -Arguments @('install', '--check')
    Check ($stale.Text -match 'zanhole-gui\.exe is \d+ bytes, but the installation recorded 1 bytes') `
        'the check reports the size the record disagrees with'
    $corrected = Invoke-Streamed -Exe $CliExe -Arguments @('repair')
    Check ($corrected.Text -match 'Restored zanhole-gui\.exe') `
        'the repair restores the file the record disagrees with'
    Check ($corrected.Text -match 'Recorded the installed files') `
        'the repair rewrites the record it found out of date'
    $fixed = Read-BinRecord $record
    Check ($null -ne $fixed['zanhole-gui.exe'] -and
           $fixed['zanhole-gui.exe'].Size -eq (Get-Item -LiteralPath $gui).Length) `
        'the record has the size now installed'

    Write-Stage 'install --check wants a record when there is none'
    Remove-Item -LiteralPath $record -Force
    $unrecorded = Invoke-Streamed -Exe $CliExe -Arguments @('install', '--check')
    Check ($unrecorded.Code -eq 2) "an unrecorded installation needs repair (exit $($unrecorded.Code))"
    Check ($unrecorded.Text -match 'last-known-good record') 'the check names the missing record'

    Write-Stage 'repair again, with nothing missing'
    $second = Invoke-Streamed -Exe $CliExe -Arguments @('repair')
    Check (-not ($second.Text -match 'Restored ')) 'nothing is copied twice'
    Check ($second.Text -match 'zanhole-gui\.exe is in place') 'the repair reports the binary in place'
    Check ($second.Text -match 'Recorded the installed files') 'the repair records the files it verified'
    Check (Test-Path -LiteralPath $record) 'the record exists again after the repair'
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
