# Disposable zanhole-FTL instance for manual checks.
# Copyright (C) 2026 Pi-hole, LLC
# Licensed under the EUPL 1.2 - see LICENSE
#
# Runs the FTL binary against a throw-away config in %TEMP% on free ports,
# prints the API URL for the browser, and removes both the process and the
# directory again on the way out. It needs no elevation, because it only runs
# the server: unlike the dashboard's Fix button it never touches this
# computer's DNS settings.
#
#   .\run_dev_instance.ps1                  run until Ctrl+C, then clean up
#   .\run_dev_instance.ps1 -Seconds 30      run for 30 seconds
#   .\run_dev_instance.ps1 -List            show instances that are still alive
#   .\run_dev_instance.ps1 -StopAll         stop them and delete their directories
#   .\run_dev_instance.ps1 -Keep            leave instance and directory in place
#
# A terminal that is killed outright cannot run its cleanup, so every instance
# writes its pid into its directory: -List finds such leftovers and -StopAll
# removes them. A normal exit, Ctrl+C and a failed start all clean up by
# themselves, which is what keeps manual cleanup out of the loop.

[CmdletBinding()]
param(
    [string]$FtlExe = '',
    [int]$DnsPort = 0,
    [int]$WebPort = 0,
    [string]$Upstream = '1.1.1.1',
    [int]$Seconds = 0,
    [switch]$Keep,
    [switch]$List,
    [switch]$StopAll
)

$ErrorActionPreference = 'Stop'

if (-not $FtlExe) {
    # $PSScriptRoot is empty when the script is launched through a wrapper.
    $scriptRoot = if ($PSScriptRoot) { $PSScriptRoot } else {
        Split-Path -Parent $MyInvocation.MyCommand.Path
    }
    $FtlExe = Join-Path $scriptRoot '..\build\zanhole-FTL.exe'
}
$FtlExe = [System.IO.Path]::GetFullPath($FtlExe)

function Write-Say([string]$message) { Write-Host $message }

function Get-FreeUdpPort {
    $probe = New-Object System.Net.Sockets.UdpClient(0)
    $port = $probe.Client.LocalEndPoint.Port
    $probe.Dispose()
    return $port
}

function Get-FreeTcpPort {
    $probe = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
    $probe.Start()
    $port = ([System.Net.IPEndPoint]$probe.LocalEndpoint).Port
    $probe.Stop()
    return $port
}

# FTL serves DNS over UDP and TCP on the same number, so the DNS port has to be
# free for both. A UDP-only probe can pick a number another program already
# holds for TCP.
function Test-TcpPortFree([int]$port) {
    # Probing by connect rather than by binding matters: Windows keeps a port a
    # just-closed listener held for a moment, and FTL's bind then fails with
    # "TCP DNS unavailable".
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $connect = $client.BeginConnect([System.Net.IPAddress]::Loopback, $port, $null, $null)
        if (-not $connect.AsyncWaitHandle.WaitOne(1000)) { return $false }
        $client.EndConnect($connect)
        return $false
    } catch {
        return $true
    } finally {
        $client.Close()
    }
}

function Get-FreeDnsPort {
    for ($attempt = 0; $attempt -lt 20; $attempt++) {
        $port = Get-FreeUdpPort
        if (Test-TcpPortFree $port) { return $port }
    }
    return Get-FreeUdpPort
}

# Every instance lives in <temp>\zanhole-ftl-dev-<id> with an instance.json
# beside it, so a leftover can be recognised after its terminal is gone.
function Get-Instances {
    $records = @()
    foreach ($dir in Get-ChildItem -Path $env:TEMP -Directory -Filter 'zanhole-ftl-dev-*' -ErrorAction SilentlyContinue) {
        $file = Join-Path $dir.FullName 'instance.json'
        if (-not (Test-Path -LiteralPath $file)) { continue }
        try { $record = Get-Content -LiteralPath $file -Raw | ConvertFrom-Json } catch { continue }
        # The directory is the ground truth, not whatever the file claims.
        $record | Add-Member -NotePropertyName root -NotePropertyValue $dir.FullName -Force
        $records += $record
    }
    return $records
}

function Test-OurProcess($record) {
    $process = Get-Process -Id ([int]$record.ftlPid) -ErrorAction SilentlyContinue
    if (-not $process) { return $false }
    try {
        $path = (Get-CimInstance Win32_Process -Filter "ProcessId=$([int]$record.ftlPid)").ExecutablePath
    } catch { $path = $null }
    # Never stop anything but the binary this tool started.
    if (-not $path) { return $false }
    return [System.IO.Path]::GetFullPath($path).Equals($FtlExe, [System.StringComparison]::OrdinalIgnoreCase)
}

function Stop-Instance($record) {
    $stopped = $false
    if (Test-OurProcess $record) {
        Stop-Process -Id ([int]$record.ftlPid) -Force -ErrorAction SilentlyContinue
        for ($i = 0; $i -lt 30 -and (Get-Process -Id ([int]$record.ftlPid) -ErrorAction SilentlyContinue); $i++) {
            Start-Sleep -Milliseconds 100
        }
        $stopped = $true
    }
    # FTL releases its log handles just after it exits, so the first attempt to
    # remove the directory can still fail.
    for ($i = 0; $i -lt 20; $i++) {
        try {
            if (Test-Path -LiteralPath $record.root) {
                Remove-Item -LiteralPath $record.root -Recurse -Force -ErrorAction Stop
            }
            return $stopped
        } catch {
            Start-Sleep -Milliseconds 150
        }
    }
    Write-Warning "could not remove $($record.root)"
    return $stopped
}

# @() keeps a single leftover from collapsing to a scalar, which would make
# $instances.Count empty in the summary line.
$instances = @(Get-Instances)

if ($List) {
    $live = @($instances | Where-Object { Test-OurProcess $_ })
    if ($live.Count -eq 0) {
        Write-Say 'No disposable instance is running.'
        exit 0
    }
    foreach ($record in $live) {
        Write-Say ('pid {0}  dns 127.0.0.1:{1}  api http://127.0.0.1:{2}/api/  {3}' -f
            $record.ftlPid, $record.dnsPort, $record.webPort, $record.root)
    }
    exit 0
}

if ($StopAll) {
    foreach ($record in $instances) {
        [void](Stop-Instance $record)
    }
    Write-Say ('Removed {0} disposable instance(s).' -f $instances.Count)
    exit 0
}

# A previous run whose terminal was closed leaves its directory behind; its
# process is either gone (nothing to stop) or still alive (stop it now).
foreach ($record in $instances) {
    if (-not (Test-OurProcess $record)) { [void](Stop-Instance $record) }
}

if (-not (Test-Path -LiteralPath $FtlExe)) {
    Write-Host "FAIL: FTL binary not found: $FtlExe"
    exit 1
}

$root = Join-Path $env:TEMP ('zanhole-ftl-dev-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
$etcDir = Join-Path $root 'etc'
$dataDir = Join-Path $root 'data'
$logDir = Join-Path $root 'logs'
$runDir = Join-Path $root 'run'
foreach ($dir in @($etcDir, $dataDir, $logDir, $runDir)) {
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
}

if ($DnsPort -le 0) { $DnsPort = Get-FreeDnsPort }
if ($WebPort -le 0) { $WebPort = Get-FreeTcpPort }

$toml = @"
[dns]
port = $DnsPort
upstreams = [ "$Upstream" ]
blocking = { active = true }

[webserver]
port = "$WebPort"
"@
Set-Content -LiteralPath (Join-Path $etcDir 'zanhole.toml') -Value $toml -Encoding ascii

# The child inherits these, so it keeps all of its state inside $root.
$env:ZANHOLE_CONFIG_DIR = $etcDir
$env:ZANHOLE_DATA_DIR = $dataDir
$env:ZANHOLE_LOG_DIR = $logDir
$env:ZANHOLE_RUN_DIR = $runDir

$outFile = Join-Path $root 'ftl.out'
$errFile = Join-Path $root 'ftl.err'
$process = Start-Process -FilePath $FtlExe -ArgumentList '-f' -WindowStyle Hidden -PassThru `
    -RedirectStandardOutput $outFile -RedirectStandardError $errFile
$record = [pscustomobject]@{
    root = $root
    ftlPid = $process.Id
    dnsPort = $DnsPort
    webPort = $WebPort
    started = (Get-Date).ToString('o')
}
Set-Content -LiteralPath (Join-Path $root 'instance.json') -Value ($record | ConvertTo-Json) -Encoding ascii

$apiUrl = "http://127.0.0.1:$WebPort/api/"
$ready = $false
for ($i = 0; $i -lt 60; $i++) {
    if ($process.HasExited) { break }
    try {
        $null = Invoke-RestMethod -Uri "${apiUrl}info/status" -TimeoutSec 2
        $ready = $true
        break
    } catch {
        Start-Sleep -Milliseconds 250
    }
}

if (-not $ready) {
    Write-Host 'FAIL: the instance did not answer on its API port.'
    if (Test-Path -LiteralPath $errFile) {
        Get-Content -LiteralPath $errFile -Tail 10 | ForEach-Object { Write-Host "  $_" }
    }
    if (Test-Path -LiteralPath $outFile) {
        Get-Content -LiteralPath $outFile -Tail 10 | ForEach-Object { Write-Host "  $_" }
    }
    [void](Stop-Instance $record)
    exit 1
}

Write-Say ('Instance running: pid {0}, DNS 127.0.0.1:{1}, API {2}' -f $process.Id, $DnsPort, $apiUrl)
Write-Say ('Directory: {0}' -f $root)

try {
    if ($Seconds -gt 0) {
        Start-Sleep -Seconds $Seconds
    } else {
        Write-Say 'Press Ctrl+C to stop it and remove its directory.'
        while (-not $process.HasExited) { Start-Sleep -Milliseconds 250 }
        Write-Say ('The instance exited on its own (code {0}).' -f $process.ExitCode)
    }
} finally {
    if ($Keep) {
        Write-Say ('Left running: pid {0}, {1} (-Keep)' -f $record.ftlPid, $root)
    } else {
        [void](Stop-Instance $record)
        Write-Say 'Instance stopped and its directory removed.'
    }
}

exit 0
