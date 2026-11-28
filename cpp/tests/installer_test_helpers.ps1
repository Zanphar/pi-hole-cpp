# Shared helpers for the elevated installer tests.
# Copyright (C) 2026 Pi-hole, LLC
# Licensed under the EUPL 1.2 - see LICENSE
#
# An interrupted run leaves its private service behind, and New-Service then
# fails with "the specified service already exists" before the test can do
# anything. A deletion only completes once the service process and the other
# handles are gone, so wait for the service to disappear rather than for the
# command that asked for it.
#
# Dot-source this file from a test that defines Check() itself, so a leftover
# that cannot be removed counts as a failure of that test.

# Progress for steps that take minutes: a native command's output is only
# printed once it has finished, which leaves the test looking hung. These show
# the phase being entered and echo each line as the command writes it (CTest
# shows the lines live when it runs with -V, and always on failure).
$script:stageStart = Get-Date

function Write-Stage([string]$message) {
    $elapsed = [int]((Get-Date) - $script:stageStart).TotalSeconds
    Write-Host ("[..] {0} (+{1}s)" -f $message, $elapsed)
}

function Invoke-Streamed {
    param(
        [Parameter(Mandatory = $true)][string]$Exe,
        [string[]]$Arguments = @(),
        [string]$LogPath = ''
    )
    $lines = [System.Collections.Generic.List[string]]::new()
    & $Exe @Arguments 2>&1 | ForEach-Object {
        $line = [string]$_
        $lines.Add($line)
        Write-Host "    $line"
    }
    $code = $LASTEXITCODE
    $text = $lines -join [Environment]::NewLine
    if ($LogPath) { Set-Content -LiteralPath $LogPath -Value $text -Encoding utf8 }
    return [pscustomobject]@{ Code = $code; Text = $text }
}

# A repair's output is only interesting when a check failed; printing it then
# keeps a passing run readable and a failing one diagnosable.
function Show-Output([string]$text, [string]$label) {
    Write-Host "  --- $label ---"
    foreach ($line in ($text -split "`r?`n")) {
        if ($line.Trim()) { Write-Host "  $line" }
    }
}

function Remove-LeftoverService([string]$name) {
    $existing = Get-Service -Name $name -ErrorAction SilentlyContinue
    if (-not $existing) { return }
    Write-Host "[i] removing the leftover $name service from an earlier run"
    if ($existing.Status -ne 'Stopped') {
        Stop-Service -Name $name -Force -ErrorAction SilentlyContinue
        try { $existing.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30)) } catch { }
    }
    & sc.exe delete $name 2>&1 | Out-Null
    $deadline = (Get-Date).AddSeconds(30)
    while ((Get-Date) -lt $deadline) {
        if (-not (Get-Service -Name $name -ErrorAction SilentlyContinue)) { break }
        Start-Sleep -Milliseconds 300
    }
    Check ($null -eq (Get-Service -Name $name -ErrorAction SilentlyContinue)) `
        "the leftover $name service is gone"
    if (Get-Service -Name $name -ErrorAction SilentlyContinue) {
        throw "the leftover $name service could not be removed, so the test cannot seed its own"
    }
}
