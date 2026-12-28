# Deploy the rebuilt Zan-hole binaries into the installation.
# Copyright (C) 2026 Pi-hole, LLC
# Licensed under the EUPL 1.2 - see LICENSE
#
# Copies zanhole.exe, zanhole-FTL.exe, zanhole-gui.exe and the installer stub
# from build\ into the installed bin directory and restarts the service, so the
# whole installation can be refreshed in one run. The dashboard, its assets and
# the DNS monitor are compiled into zanhole-FTL.exe, so a source change is only
# visible once this has run.
#
# The service holds its own executable open, so the swap has two races: the file
# stays locked while the old process is still shutting down, and `sc start` fails
# while the service is still in STOP_PENDING. Both are waits, not errors, and no
# failure here may leave Zan-hole stopped:
#
#   * the service is stopped once and its process waited for, with a timeout;
#   * every binary that is replaced is copied aside first, and each copy is
#     retried with backoff; those copies are deleted again once the deploy is
#     verified, so the install does not fill up with old binaries (use
#     -KeepBackups to keep them). A full run also sweeps the *.previous files
#     an earlier interrupted or failed run left in the install directory;
#   * on any failure every binary is put back, files that were not installed
#     before are removed again, and the service is started, so a failed deploy
#     leaves the previous installation running;
#   * a binary that another program is holding (an open control panel, for
#     instance) is left alone and reported, instead of failing the whole run.
#
# It needs an elevated shell, because it writes to ProgramData and controls the
# service.
#
#   .\deploy_dashboard.ps1                        deploy all four binaries
#   .\deploy_dashboard.ps1 -Binaries zanhole-gui.exe
#                                                 deploy only the control panel
#   .\deploy_dashboard.ps1 -BuildDir <path>       use another build directory
#   .\deploy_dashboard.ps1 -KeepBackups           keep the .previous copies
#   .\deploy_dashboard.ps1 -DryRun                report what would happen only
#                                                 (no elevation needed, nothing
#                                                 is stopped, copied or removed)
#
# Exit codes: 0 everything was deployed and Zan-hole is running, 1 nothing was
# touched (bad input or no elevation), 2 some or all binaries were not deployed
# but Zan-hole is running, 3 Zan-hole could not be started at all and needs
# attention.

[CmdletBinding()]
param(
    [string[]]$Binaries = @('zanhole.exe', 'zanhole-FTL.exe', 'zanhole-gui.exe', 'zanhole-setup-stub.exe'),
    [string]$BuildDir = '',
    [string]$ServiceName = 'zanhole-FTL',
    [int]$StopTimeoutSeconds = 60,
    [int]$StartTimeoutSeconds = 60,
    [switch]$KeepBackups,
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'

# Running this with `powershell -File script.ps1 -Binaries a,b` hands the list
# over as one comma-separated string instead of an array, so split it here.
$Binaries = @($Binaries | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } |
    Where-Object { $_ })
if ($Binaries.Count -eq 0) {
    Write-Host 'FAIL: no binaries were named.'
    exit 1
}

function Write-Say([string]$message) { Write-Host $message }

# A dry run only reads, so it works without elevation.
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $DryRun -and -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'FAIL: deploying the installed binaries needs an elevated PowerShell.'
    exit 1
}

$scriptRoot = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $BuildDir) { $BuildDir = Join-Path $scriptRoot '..\build' }
$BuildDir = [System.IO.Path]::GetFullPath($BuildDir)
if (-not (Test-Path -LiteralPath $BuildDir)) {
    Write-Host "FAIL: the build directory $BuildDir does not exist - build first (cmake --build build)."
    exit 1
}

$service = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'" -ErrorAction SilentlyContinue
if (-not $service) {
    Write-Host "FAIL: the service $ServiceName is not installed."
    exit 1
}

# The service knows where it lives; the registry value is authoritative when the
# install was moved somewhere other than the default directory.
$serviceExe = $null
$pathName = $service.PathName
if ($pathName -match '^\s*"([^"]+)"') {
    $serviceExe = $matches[1]
} elseif ($pathName -match '^\s*(\S+\.exe)') {
    $serviceExe = $matches[1]
}
if (-not $serviceExe) {
    $serviceExe = Join-Path $env:ProgramData 'Zan-hole\bin\zanhole-FTL.exe'
}
$serviceExe = [System.IO.Path]::GetFullPath($serviceExe)
$installDir = Split-Path -Parent $serviceExe
if (-not (Test-Path -LiteralPath $installDir)) {
    Write-Host "FAIL: the install directory $installDir does not exist."
    exit 1
}

$plan = @()
foreach ($name in $Binaries) {
    $source = Join-Path $BuildDir $name
    $plan += [pscustomobject]@{
        Name        = $name
        Source      = $source
        Dest        = Join-Path $installDir $name
        Buildable   = (Test-Path -LiteralPath $source)
        HadOriginal = $false
        Backup      = ''
        Replaced    = $false
        Skipped     = ''
    }
}
if (-not ($plan | Where-Object { $_.Buildable })) {
    Write-Host ("FAIL: none of the requested binaries exist in {0} - build them first." -f $BuildDir)
    exit 1
}

function Get-ServiceState {
    $found = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if (-not $found) { return 'Missing' }
    return [string]$found.Status
}

function Wait-ServiceState([string]$state, [int]$seconds) {
    $deadline = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $deadline) {
        if ((Get-ServiceState) -eq $state) { return $true }
        Start-Sleep -Milliseconds 300
    }
    return ((Get-ServiceState) -eq $state)
}

function Wait-ProcessExit([string]$processName, [int]$seconds) {
    $deadline = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $deadline) {
        if (-not (Get-Process -Name $processName -ErrorAction SilentlyContinue)) {
            return $true
        }
        Start-Sleep -Milliseconds 300
    }
    return $false
}

# Only a writable destination means the old process really let go of its image.
function Test-Replaceable([string]$path) {
    try {
        $stream = [System.IO.File]::Open($path, 'Open', 'ReadWrite', 'None')
        $stream.Dispose()
        return $true
    } catch {
        return $false
    }
}

function Copy-WithRetry([string]$from, [string]$to, [int]$attempts = 20) {
    for ($attempt = 0; $attempt -lt $attempts; $attempt++) {
        try {
            Copy-Item -LiteralPath $from -Destination $to -Force -ErrorAction Stop
            return $true
        } catch [System.IO.IOException] {
            Start-Sleep -Milliseconds (200 + 200 * $attempt)
        } catch [System.UnauthorizedAccessException] {
            Start-Sleep -Milliseconds (200 + 200 * $attempt)
        }
    }
    return $false
}

function Start-Zanhole([int]$seconds) {
    for ($attempt = 0; $attempt -lt 5; $attempt++) {
        try {
            Start-Service -Name $ServiceName -ErrorAction Stop
        } catch {
            # The service is often still STOP_PENDING from the stop above; a
            # moment later the same call succeeds.
            Start-Sleep -Milliseconds 500
        }
        if (Wait-ServiceState 'Running' $seconds) { return $true }
    }
    return $false
}

function Get-ListeningPorts([int]$seconds) {
    $deadline = (Get-Date).AddSeconds($seconds)
    $processName = [System.IO.Path]::GetFileNameWithoutExtension($serviceExe)
    while ((Get-Date) -lt $deadline) {
        $process = Get-Process -Name $processName -ErrorAction SilentlyContinue
        if ($process) {
            $ports = Get-NetTCPConnection -State Listen -OwningProcess $process.Id -ErrorAction SilentlyContinue
            if ($ports) { return @($ports | Sort-Object LocalPort -Unique | ForEach-Object { $_.LocalPort }) }
        }
        Start-Sleep -Milliseconds 300
    }
    return @()
}

# Removes one rollback copy, returning the reason it could not be removed (or
# $null on success) so a file another process still holds is reported instead of
# being skipped without a word.
function Remove-BackupCopy([string]$path) {
    try {
        Remove-Item -LiteralPath $path -Force -ErrorAction Stop
        return $null
    } catch {
        return $_.Exception.Message
    }
}

function Restore-Previous {
    foreach ($item in $plan) {
        if (-not $item.Replaced) { continue }
        if ($item.HadOriginal -and (Test-Path -LiteralPath $item.Backup) -and
            (Copy-WithRetry $item.Backup $item.Dest)) {
            Write-Host ("  restored {0}" -f $item.Name)
        } elseif (-not $item.HadOriginal) {
            Remove-Item -LiteralPath $item.Dest -Force -ErrorAction SilentlyContinue
            Write-Host ("  removed {0} (it was not installed before)" -f $item.Name)
        } else {
            Write-Host ("  could not restore {0}" -f $item.Name)
        }
    }
}

# The service binary is covered by the stop below; every other binary is only
# left alone when a running program is holding it, so the rest still deploys.
foreach ($item in $plan) {
    if (-not $item.Buildable) {
        $item.Skipped = 'not built'
        continue
    }
    if ($item.Dest -eq $serviceExe) { continue }
    $processName = [System.IO.Path]::GetFileNameWithoutExtension($item.Name)
    $running = Get-Process -Name $processName -ErrorAction SilentlyContinue
    if ($running) {
        $item.Skipped = ('in use by pid {0}' -f ($running | Select-Object -First 1).Id)
    }
}

$deployable = @($plan | Where-Object { $_.Buildable -and -not $_.Skipped })
$needsService = [bool]($deployable | Where-Object { $_.Dest -eq $serviceExe })

if ($DryRun) {
    Write-Say 'Dry run: nothing is stopped, copied or removed.'
    Write-Say ("Deploying from {0}" -f $BuildDir)
    Write-Say ("Install:    {0} (service {1}, currently {2})" -f $installDir, $ServiceName, (Get-ServiceState))
    foreach ($item in $plan) {
        if ($item.Skipped) {
            Write-Say ("  {0}: skipped ({1})" -f $item.Name, $item.Skipped)
        } else {
            $buildTime = (Get-Item -LiteralPath $item.Source).LastWriteTime
            $state = if (Test-Path -LiteralPath $item.Dest) { 'would replace' } else { 'would install' }
            Write-Say ("  {0}: {1} (build {2})" -f $item.Name, $state, $buildTime)
        }
    }
    if ($deployable.Count -eq 0) {
        Write-Host 'FAIL: nothing could be deployed; close the programs above and run again.'
        exit 1
    }
    if ($needsService) {
        Write-Say 'The service would be stopped and started again.'
    } else {
        Write-Say 'The service would not be touched.'
    }
    $partial = [bool]($plan | Where-Object { $_.Skipped })
    if ($KeepBackups) {
        Write-Say 'Rollback copies would be kept (-KeepBackups).'
    } else {
        $stale = @(Get-ChildItem -LiteralPath $installDir -Filter '*.previous' -File -ErrorAction SilentlyContinue)
        $names = ($stale | ForEach-Object { $_.Name }) -join ', '
        $suffix = $(if ($stale.Count -eq 1) { 'y' } else { 'ies' })
        if ($stale.Count -eq 0) {
            Write-Say 'No rollback copies would be removed.'
        } elseif ($partial) {
            # A partial run cleans up only the copies it makes itself, so the
            # files already there stay.
            Write-Say ("{0} rollback cop{1} would stay in place (partial run): {2}" -f $stale.Count, $suffix, $names)
        } else {
            Write-Say ("{0} rollback cop{1} would be removed: {2}" -f $stale.Count, $suffix, $names)
        }
    }
    exit 0
}

if ($deployable.Count -eq 0) {
    foreach ($item in $plan) {
        if ($item.Skipped) { Write-Host ("skipped {0}: {1}" -f $item.Name, $item.Skipped) }
    }
    Write-Host 'FAIL: nothing could be deployed; close the programs above and run again.'
    exit 2
}

$wasRunning = (Get-ServiceState) -eq 'Running'

Write-Say (("Deploying from {0}" -f $BuildDir))
Write-Say (("Install:    {0} (service {1}, currently {2})" -f $installDir, $ServiceName, (Get-ServiceState)))
foreach ($item in $plan) {
    if ($item.Skipped) { Write-Say ("  {0}: skipped ({1})" -f $item.Name, $item.Skipped) }
}

try {
    if ($needsService) {
        if ($wasRunning) {
            Stop-Service -Name $ServiceName -Force -ErrorAction Stop
            if (-not (Wait-ServiceState 'Stopped' $StopTimeoutSeconds)) {
                throw "the service did not stop within $StopTimeoutSeconds seconds"
            }
            Write-Say 'Service stopped.'
        }
        if (-not (Wait-ProcessExit ([System.IO.Path]::GetFileNameWithoutExtension($serviceExe)) $StopTimeoutSeconds)) {
            throw 'the service process is still running, so its binary cannot be replaced'
        }
    }

    foreach ($item in $deployable) {
        # Keep the binary that is in place so a failed start can put it back.
        if (Test-Path -LiteralPath $item.Dest) {
            $item.HadOriginal = $true
            $item.Backup = "$($item.Dest).previous"
            if (-not (Copy-WithRetry $item.Dest $item.Backup 10)) {
                Write-Say ("  warning: no rollback copy of {0}; continuing without one" -f $item.Name)
                $item.HadOriginal = $false
            }
        }

        $deadline = (Get-Date).AddSeconds($StopTimeoutSeconds)
        while ((Test-Path -LiteralPath $item.Dest) -and -not (Test-Replaceable $item.Dest)) {
            if ((Get-Date) -gt $deadline) {
                throw ("{0} stayed locked after the service stopped" -f $item.Name)
            }
            Start-Sleep -Milliseconds 300
        }
        if (-not (Copy-WithRetry $item.Source $item.Dest)) {
            throw ("{0} could not be overwritten" -f $item.Name)
        }
        $item.Replaced = $true
        Write-Say ("  {0} deployed ({1})" -f $item.Name, (Get-Item -LiteralPath $item.Dest).LastWriteTime)
    }

    if ($needsService) {
        if (-not (Start-Zanhole $StartTimeoutSeconds)) {
            throw "the service did not reach the Running state within $StartTimeoutSeconds seconds"
        }
        $ports = Get-ListeningPorts 30
        if ($ports.Count -eq 0) {
            throw 'the service is running but holds no listening port'
        }
        Write-Say ("Service running, listening on: {0}" -f (($ports | ForEach-Object { ":$($_)" }) -join ', '))
    } elseif ((Get-ServiceState) -eq 'Running') {
        Write-Say 'Service left running (its binary was not part of this deploy).'
    }

    $missing = @($plan | Where-Object { $_.Skipped })

    # The deploy is verified, so the copies kept for a rollback are no longer
    # needed. A full run also clears whatever an earlier interrupted or failed
    # run left behind; a partial run only clears the copies it made itself.
    if (-not $KeepBackups) {
        if ($missing.Count -eq 0) {
            $targets = @(Get-ChildItem -LiteralPath $installDir -Filter '*.previous' -File -ErrorAction SilentlyContinue |
                ForEach-Object { $_.FullName })
        } else {
            $targets = @($deployable |
                Where-Object { $_.Replaced -and $_.Backup -and (Test-Path -LiteralPath $_.Backup) } |
                ForEach-Object { $_.Backup })
        }
        $removed = 0
        $left = @()
        foreach ($path in $targets) {
            $reason = Remove-BackupCopy $path
            if ($reason) {
                $left += ('{0}: {1}' -f (Split-Path -Leaf $path), $reason)
            } else {
                $removed++
            }
        }
        if ($removed -gt 0) {
            Write-Say ("Removed {0} rollback cop{1}." -f $removed, $(if ($removed -eq 1) { 'y' } else { 'ies' }))
        }
        if ($left.Count -gt 0) {
            Write-Say ("WARNING: {0} rollback cop{1} could not be removed:" -f $left.Count, $(if ($left.Count -eq 1) { 'y' } else { 'ies' }))
            foreach ($line in $left) { Write-Say ('  ' + $line) }
        }
    }

    if ($missing.Count -gt 0) {
        Write-Host ("Partial deploy: {0} of {1} binaries deployed." -f $deployable.Count, $plan.Count)
        exit 2
    }
    Write-Say ("Deployed {0} {1}." -f $deployable.Count, $(if ($deployable.Count -eq 1) { 'binary' } else { 'binaries' }))
    exit 0
}
catch {
    Write-Host ("FAIL: {0}" -f $_.Exception.Message)
    if ($plan | Where-Object { $_.Replaced }) {
        # Something did not come up: put the known-good binaries back.
        if ($needsService -and (Get-ServiceState) -eq 'Running') {
            try {
                Stop-Service -Name $ServiceName -Force -ErrorAction Stop
                $null = Wait-ServiceState 'Stopped' $StopTimeoutSeconds
                $null = Wait-ProcessExit ([System.IO.Path]::GetFileNameWithoutExtension($serviceExe)) $StopTimeoutSeconds
            } catch { }
        }
        Restore-Previous
    }
    if ((Get-ServiceState) -ne 'Running') {
        if (Start-Zanhole $StartTimeoutSeconds) {
            Write-Host 'Zan-hole is running again (the deploy did not take effect).'
            exit 2
        }
        Write-Host 'FAIL: Zan-hole could not be started - start the service by hand and check its log.'
        exit 3
    }
    Write-Host 'Zan-hole is still running (the deploy did not take effect).'
    exit 2
}
