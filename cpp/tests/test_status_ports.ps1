# End-to-end test for the port verdicts of `zanhole status`.
# Copyright (C) 2026 Pi-hole, LLC
# Licensed under the EUPL 1.2 - see LICENSE
#
# Runs a disposable FTL instance (tests/run_dev_instance.ps1) on free ports and
# asks the real CLI what serves its DNS port. The expected UDP answer is taken
# from the instance itself: a query for a name FTL answers locally is sent to
# it before the CLI runs, and the status has to agree for IPv4 and IPv6 and to
# name the instance's port.
#
# The TCP verdict is only checked for being printed, not for its value: Windows
# leaves a listening TCP socket out of `netstat -ano` until it has accepted a
# connection, so a port nobody has touched yet is invisible to the CLI even
# while it serves TCP. Deriving the expected value from this instance would
# therefore test netstat's caching, not the CLI.
#
#   .\test_status_ports.ps1
#   .\test_status_ports.ps1 -CliExe ..\build\zanhole.exe -FtlExe ..\build\zanhole-FTL.exe
#
# Exits 77 (CTest SKIP_RETURN_CODE) when the CLI has not been built.

[CmdletBinding()]
param(
    [string]$CliExe = '',
    [string]$FtlExe = '',
    [string]$InstanceScript = ''
)

$ErrorActionPreference = 'Stop'

$scriptRoot = if ($PSScriptRoot) { $PSScriptRoot } else {
    Split-Path -Parent $MyInvocation.MyCommand.Path
}
if (-not $CliExe) { $CliExe = Join-Path $scriptRoot '..\build\zanhole.exe' }
if (-not $FtlExe) { $FtlExe = Join-Path $scriptRoot '..\build\zanhole-FTL.exe' }
if (-not $InstanceScript) { $InstanceScript = Join-Path $scriptRoot 'run_dev_instance.ps1' }
$CliExe = [System.IO.Path]::GetFullPath($CliExe)
$FtlExe = [System.IO.Path]::GetFullPath($FtlExe)
$InstanceScript = [System.IO.Path]::GetFullPath($InstanceScript)

$failures = 0
function Write-Ok([string]$message) { Write-Host "[ok] $message" }
function Write-Fail([string]$message) { Write-Host "[fail] $message"; $script:failures++ }
function Check([bool]$condition, [string]$message) {
    if ($condition) { Write-Ok $message } else { Write-Fail $message }
}

$helperDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
. (Join-Path $helperDir 'installer_test_helpers.ps1')

if (-not (Test-Path -LiteralPath $CliExe)) {
    Write-Host "SKIP: CLI binary not built: $CliExe"
    exit 77
}
foreach ($needed in @($FtlExe, $InstanceScript)) {
    if (-not (Test-Path -LiteralPath $needed)) {
        Write-Host "FAIL: missing $needed"
        exit 1
    }
}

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

$dnsPort = Get-FreeUdpPort
$webPort = Get-FreeTcpPort
$root = ''

function New-DnsQuery([string]$name) {
    $bytes = New-Object System.Collections.Generic.List[byte]
    $bytes.AddRange([byte[]](0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00))
    foreach ($label in $name.Split('.')) {
        $bytes.Add([byte]$label.Length)
        $bytes.AddRange([System.Text.Encoding]::ASCII.GetBytes($label))
    }
    $bytes.Add(0)
    $bytes.AddRange([byte[]](0x00, 0x01, 0x00, 0x01))
    return $bytes.ToArray()
}

# A bound UDP socket only shows itself by answering, so ask for a name FTL
# resolves locally instead of one that needs the upstream.
function Test-UdpAnswer([System.Net.IPAddress]$address) {
    $client = New-Object System.Net.Sockets.UdpClient((New-Object System.Net.IPEndPoint($address, 0)))
    try {
        $client.Client.ReceiveTimeout = 3000
        $query = New-DnsQuery 'localhost'
        $null = $client.Send($query, $query.Length, (New-Object System.Net.IPEndPoint($address, $dnsPort)))
        $remote = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
        $reply = $client.Receive([ref]$remote)
        return ($reply.Length -ge 12 -and $reply[0] -eq 0x12 -and $reply[1] -eq 0x34)
    } catch {
        return $false
    } finally {
        $client.Dispose()
    }
}

$logDir = Join-Path $env:TEMP ('zanhole-status-it-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$outLog = Join-Path $logDir 'instance.out'
$errLog = Join-Path $logDir 'instance.err'

# The instance cleans itself up after a minute unless the test gets to it
# first, so a crash cannot leave FTL running here.
Write-Stage 'starting the disposable FTL instance'
$runner = Start-Process -FilePath 'powershell.exe' -PassThru -WindowStyle Hidden `
    -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $InstanceScript,
        '-FtlExe', $FtlExe, '-DnsPort', $dnsPort, '-WebPort', $webPort, '-Seconds', '60') `
    -RedirectStandardOutput $outLog -RedirectStandardError $errLog

try {
    # The runner prints the instance directory once FTL answers on its API port.
    for ($i = 0; $i -lt 120; $i++) {
        if (Test-Path -LiteralPath $outLog) {
            $text = Get-Content -LiteralPath $outLog -Raw
            if ($text -match 'Directory:\s+(.+)') {
                $root = $Matches[1].Trim()
                break
            }
        }
        if ($runner.HasExited) { break }
        Start-Sleep -Milliseconds 250
    }
    Check ($root -ne '' -and (Test-Path -LiteralPath $root)) 'the disposable instance starts'

    if ($root -ne '') {
        $env:ZANHOLE_CONFIG_DIR = Join-Path $root 'etc'
        $env:ZANHOLE_DATA_DIR = Join-Path $root 'data'
        $env:ZANHOLE_LOG_DIR = Join-Path $root 'logs'
        $env:ZANHOLE_RUN_DIR = Join-Path $root 'run'
    }

    Check (Test-Path -LiteralPath (Join-Path $env:ZANHOLE_RUN_DIR 'zanhole-FTL.pid')) `
        'the instance writes the pid file the CLI finds FTL through'

    # Ask the instance whether it answers UDP before the CLI does.
    $udpServing = @{}
    foreach ($probe in @(
        @{ Family = 'IPv4'; Address = [System.Net.IPAddress]::Loopback },
        @{ Family = 'IPv6'; Address = [System.Net.IPAddress]::IPv6Loopback })) {
        $udpServing[$probe.Family] = Test-UdpAnswer $probe.Address
    }
    Check ($udpServing['IPv4']) 'the instance answers DNS over UDP on IPv4'

    # The verdicts are glyphs; decode native output as UTF-8 so the comparison
    # sees them instead of the console code page's replacement characters.
    $previousEncoding = [Console]::OutputEncoding
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
    Write-Stage 'asking the CLI for its port verdicts'
    try {
        $statusRun = Invoke-Streamed -Exe $CliExe -Arguments @('status')
        $output = $statusRun.Text
    } finally {
        [Console]::OutputEncoding = $previousEncoding
    }

    $tick = [string][char]0x2713
    $cross = [string][char]0x2717

    Check ($output -match ('FTL is listening on port ' + $dnsPort)) `
        "the status names the instance's DNS port $dnsPort"
    Check ($output -match 'Zan-hole blocking is enabled') `
        'the status reads the instance configuration'

    foreach ($family in @('IPv4', 'IPv6')) {
        $served = $udpServing[$family]
        $expected = if ($served) { $tick } else { $cross }
        $wanted = if ($served) { 'listening' } else { 'not listening' }
        $line = $output -split "`n" |
            Where-Object { $_ -match "\[.\]\s+udp\s+\($family\)" } | Select-Object -First 1
        Check ($null -ne $line) "the status reports udp ($family)"
        if ($null -ne $line) {
            Check ($line.Contains("[$expected]")) "the status reports udp ($family) as $wanted"
        }
    }
    foreach ($family in @('IPv4', 'IPv6')) {
        Check ($output -match "\[.\]\s+tcp\s+\($family\)") "the status reports tcp ($family)"
    }

    # A port other than the instance's must not be claimed, which is what the
    # exact-port match guarantees.
    $elsewhere = Get-FreeUdpPort
    Check ($elsewhere -ne $dnsPort) 'test setup: a second free port differs from the DNS port'
    Check ($output -notmatch ('listening on port ' + $elsewhere)) `
        'the status does not report another port'
} finally {
    if ($root -ne '' -and (Test-Path -LiteralPath $root)) {
        $recordFile = Join-Path $root 'instance.json'
        if (Test-Path -LiteralPath $recordFile) {
            try { $record = Get-Content -LiteralPath $recordFile -Raw | ConvertFrom-Json } catch { $record = $null }
            if ($record) {
                Stop-Process -Id ([int]$record.ftlPid) -Force -ErrorAction SilentlyContinue
                for ($i = 0; $i -lt 30 -and (Get-Process -Id ([int]$record.ftlPid) -ErrorAction SilentlyContinue); $i++) {
                    Start-Sleep -Milliseconds 100
                }
            }
        }
        # FTL releases its log handles just after it exits, so the first attempt
        # to remove the directory can still fail.
        for ($i = 0; $i -lt 20; $i++) {
            try {
                if (Test-Path -LiteralPath $root) {
                    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction Stop
                }
                break
            } catch {
                Start-Sleep -Milliseconds 150
            }
        }
    }
    if (-not $runner.HasExited) {
        Stop-Process -Id $runner.Id -Force -ErrorAction SilentlyContinue
        for ($i = 0; $i -lt 30 -and -not $runner.HasExited; $i++) {
            Start-Sleep -Milliseconds 100
        }
    }
    # The runner holds the redirected log files open until it is gone, so the
    # removal is retried instead of leaving the directory behind.
    for ($i = 0; $i -lt 20; $i++) {
        try {
            if (Test-Path -LiteralPath $logDir) {
                Remove-Item -LiteralPath $logDir -Recurse -Force -ErrorAction Stop
            }
            break
        } catch {
            Start-Sleep -Milliseconds 150
        }
    }
}

if ($failures -gt 0) {
    Write-Host "$failures check(s) failed"
    exit 1
}
Write-Host 'All port verdict checks passed'
exit 0
