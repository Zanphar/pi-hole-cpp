# Elevated CTest runner for the Windows installer tests.
# Copyright (C) 2026 Pi-hole, LLC
# Licensed under the EUPL 1.2 - see LICENSE
#
# Most of the suite needs an administrator shell. Start this script in one:
#
#     powershell -NoProfile -ExecutionPolicy Bypass -File cpp\tests\run_elevated.ps1
#
# It prints what it is about to run, streams CTest's output (including every
# test's [ok]/[..] lines) into the window as it arrives, and leaves the same
# text in build/elevated-ctest.log so a finished run can still be read back.
# It exits with CTest's status, so a failed test also fails this script.

[CmdletBinding()]
param(
    # CTest -R pattern; the default runs the whole suite.
    [string]$Pattern = '.',
    [string]$LogPath = '',
    # Logs to keep in ctest-logs; older runs are removed so repeated suites do
    # not fill the build directory. The run doing the pruning always survives.
    [ValidateRange(1, 1000)][int]$KeepLogs = 10
)

$ErrorActionPreference = 'Stop'

$testDir = if ($PSScriptRoot) { $PSScriptRoot } else {
    Split-Path -Parent $MyInvocation.MyCommand.Path
}
$buildDir = Join-Path (Split-Path -Parent $testDir) 'build'

# Every run keeps its own log, so a long suite is still readable after the next
# run; latest.txt always names the newest one. Two runs started at the same
# second must not land on the same name, so the file is created exclusively and
# a taken name gets a suffix: no run can ever truncate another's log.
$logDir = Join-Path $buildDir 'ctest-logs'
$latestPointer = Join-Path $logDir 'latest.txt'
New-Item -ItemType Directory -Path $logDir -Force | Out-Null

function New-RunLogPath {
    $tag = ($Pattern -replace '[^A-Za-z0-9_.-]', '_')
    if ($tag.Length -gt 40) { $tag = $tag.Substring(0, 40) }
    $stamp = '{0}-{1}' -f (Get-Date -Format 'yyyyMMdd-HHmmss'), $PID
    for ($attempt = 1; $attempt -le 100; $attempt++) {
        $candidate = Join-Path $logDir ('ctest-{0}-{1}{2}.log' -f $stamp, $tag,
            $(if ($attempt -eq 1) { '' } else { "-$attempt" }))
        try {
            # CreateNew is atomic: it fails instead of overwriting a file that
            # another run already claimed.
            [IO.File]::Open($candidate, [IO.FileMode]::CreateNew,
                [IO.FileAccess]::Write, [IO.FileShare]::Read).Dispose()
            return $candidate
        } catch [System.IO.IOException] {
        }
    }
    throw "could not find an unused log name in $logDir"
}

if (-not $LogPath) { $LogPath = New-RunLogPath }

function Remove-OldRunLogs([int]$keep) {
    # $keep counts the run doing the pruning as well, so keep one less of the
    # earlier logs than the limit.
    $keepEarlier = $keep - 1
    $logs = @(Get-ChildItem -LiteralPath $logDir -Filter '*.log' -File -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -ne $LogPath } |
        Sort-Object LastWriteTime -Descending)
    if ($logs.Count -le $keepEarlier) { return }
    foreach ($file in ($logs | Select-Object -Skip $keepEarlier)) {
        # A run started before this one may still be appending; those logs are
        # the most recent and stay inside the window. A file that is locked right
        # now fails to delete and is left for the next run.
        try { Remove-Item -LiteralPath $file.FullName -Force -ErrorAction Stop } catch { }
    }
}

if (-not (Test-Path -LiteralPath (Join-Path $buildDir 'CTestTestfile.cmake'))) {
    Write-Host "FAIL: no configured build in $buildDir"
    Write-Host '      run: cmake -S cpp -B cpp/build && cmake --build cpp/build'
    exit 1
}

$ctest = (Get-Command ctest -ErrorAction SilentlyContinue).Source
if (-not $ctest) {
    $installed = Join-Path $env:ProgramFiles 'CMake\bin\ctest.exe'
    if (Test-Path -LiteralPath $installed) { $ctest = $installed }
}
if (-not $ctest) {
    Write-Host 'FAIL: ctest was not found'
    Write-Host '      add the CMake bin directory to PATH (or install CMake) and retry'
    exit 1
}

$elevated = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()
    ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
# A default log name was created exclusively above, so a default run never
# touches a file that already exists. A -LogPath the caller chose is truncated
# here: it names where this run's log goes, and appending to a file an earlier
# run wrote would leave two runs stacked in one log.
Set-Content -LiteralPath $LogPath -Value '' -Encoding utf8
# The header goes into the log as well, so a run read back later says what it
# was: CTest's own output does not name the filter or the time it started.
$start = Get-Date
@(
    '=== Zan-hole Windows test suite ==='
    "started:  $($start.ToString('yyyy-MM-dd HH:mm:ss'))"
    "build:    $buildDir"
    "filter:   $(if ($Pattern -eq '.') { 'all tests' } else { $Pattern })"
    "ctest:    $ctest"
    "log:      $LogPath"
    "latest:   $latestPointer"
    "keep:     the newest $KeepLogs runs"
    "elevated: $(if ($elevated) { 'yes' } else { 'no - the installer tests will skip' })"
) | ForEach-Object {
    Write-Host $_
    Add-Content -LiteralPath $LogPath -Value $_ -Encoding utf8
}
Write-Host ''
Add-Content -LiteralPath $LogPath -Value '' -Encoding utf8

# Every run points latest.txt at itself, so two starting at once can hold the
# file at the same time. It is a convenience pointer, not the result: retry
# briefly and never fail the run over it. [IO.File] writes no byte-order mark,
# so the file is just the path.
$pointerUpdated = $false
for ($attempt = 1; $attempt -le 20 -and -not $pointerUpdated; $attempt++) {
    try {
        [IO.File]::WriteAllText($latestPointer, $LogPath)
        $pointerUpdated = $true
    } catch [System.IO.IOException] {
        Start-Sleep -Milliseconds 50
    }
}
if (-not $pointerUpdated) {
    Write-Host "note: another run holds $latestPointer; this run's log is $LogPath"
}

Remove-OldRunLogs -keep $KeepLogs
# CTest reports warnings such as a missing executable or "No tests were found!!!"
# on stderr. Merged under ErrorActionPreference=Stop they would abort the run
# with a NativeCommandError mid-way, so let them flow into the log instead; the
# exit status below is what says whether the run failed.
$ErrorActionPreference = 'Continue'
$noTests = $false
& $ctest --test-dir $buildDir -R $Pattern -V 2>&1 | ForEach-Object {
    Write-Host $_
    Add-Content -LiteralPath $LogPath -Value $_ -Encoding utf8
    if ($_ -match 'No tests were found') { $noTests = $true }
}
$code = $LASTEXITCODE
# CTest reports a filter that matched nothing with exit 0, which would look like
# a clean run; a mistyped -Pattern is not a passing suite.
if ($code -eq 0 -and $noTests) {
    Write-Host "FAIL: no test matches the filter '$Pattern'"
    $code = 1
}
$elapsed = (Get-Date) - $start

Write-Host ''
$footer = @(
    ''
    ("=== finished in {0:mm\:ss}: exit {1} ===" -f $elapsed, $code)
    "full log: $LogPath"
)
$footer | ForEach-Object {
    Write-Host $_
    Add-Content -LiteralPath $LogPath -Value $_ -Encoding utf8
}
exit $code
