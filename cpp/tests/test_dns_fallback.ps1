# DNS fallback after a repair: an adapter that points at Zan-hole alone must
# still resolve through the backup resolver when the service is stopped.
# Copyright (C) 2026 Pi-hole, LLC
# Licensed under the EUPL 1.2 - see LICENSE
#
# The test changes the real installation and the real adapter of this computer,
# so it runs only when an installation is already present and otherwise exits 77
# (CTest SKIP_RETURN_CODE). Sequence:
#   1. strip the default-route adapter to 127.0.0.1 / ::1, assert it really
#      carries no public server any more, and confirm the check reports that as
#      a repair case;
#   2. run the real `install --repair` and assert its fallback step put 1.1.1.1
#      and 2606:4700:4700::1111 back behind Zan-hole;
#   3. stop zanhole-FTL, flush the resolver cache, and resolve a name that was
#      never asked for before, so only the backup resolver can answer it;
#   4. always restore the adapter settings and start the service again.
# Run it from an elevated shell.

[CmdletBinding()]
param(
    [string]$CliExe = ''
)

$ErrorActionPreference = 'Stop'

# $PSScriptRoot can be empty when the script is launched with -File through a
# wrapper, so fall back to the invocation path for the default binary.
if (-not $CliExe) {
    $scriptRoot = if ($PSScriptRoot) { $PSScriptRoot } else {
        Split-Path -Parent $MyInvocation.MyCommand.Path
    }
    $CliExe = Join-Path $scriptRoot '..\build\zanhole.exe'
}

$failures = 0
function Write-Ok([string]$message) { Write-Host "[ok] $message" }
function Write-Fail([string]$message) { Write-Host "[fail] $message"; $script:failures++ }
. (Join-Path $PSScriptRoot 'installer_test_helpers.ps1')

function Check([bool]$condition, [string]$message) {
    if ($condition) { Write-Ok $message } else { Write-Fail $message }
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'SKIP: requires an elevated shell (run ctest from an Administrator prompt)'
    exit 77
}
if (-not (Test-Path -LiteralPath $CliExe)) {
    Write-Host "FAIL: CLI binary not found: $CliExe"
    exit 1
}

$serviceName = if ($env:ZANHOLE_SERVICE_NAME) { $env:ZANHOLE_SERVICE_NAME } else { 'zanhole-FTL' }
$service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if (-not $service) {
    Write-Host "SKIP: no $serviceName service on this machine; a repair would install one"
    exit 77
}

# The adapter that carries the default route is the one a lookup uses.
$route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
    Sort-Object -Property @{ Expression = { $_.RouteMetric + $_.ifMetric } } |
    Select-Object -First 1
if (-not $route) {
    Write-Host 'SKIP: no default route to exercise'
    exit 77
}
$alias = $route.InterfaceAlias

$savedV4 = @((Get-DnsClientServerAddress -InterfaceAlias $alias -AddressFamily IPv4).ServerAddresses)
$savedV6 = @((Get-DnsClientServerAddress -InterfaceAlias $alias -AddressFamily IPv6).ServerAddresses)
# nip.io answers any name that encodes an address, so this one resolves to
# 1.1.1.1 and can never be in the cache before the test asks for it.
$probe = 'zanhole-' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.1.1.1.1.nip.io'

function Restore-Family([string]$family, [string[]]$saved) {
    if (@($saved).Count -eq 0) {
        # The adapter had no servers of that family (DHCP); hand it back.
        & netsh.exe interface $family.ToLower() set dnsservers name="$alias" source=dhcp | Out-Null
    } else {
        # The family follows the addresses given, so only that list changes.
        Set-DnsClientServerAddress -InterfaceAlias $alias -ServerAddresses @($saved) | Out-Null
    }
}

try {
    # 1. The state a machine is in when the fallback step is missing.
    Set-DnsClientServerAddress -InterfaceAlias $alias -ServerAddresses '127.0.0.1' | Out-Null
    try {
        Set-DnsClientServerAddress -InterfaceAlias $alias -ServerAddresses '::1' | Out-Null
    } catch {
        # An adapter without IPv6 is still "Zan-hole alone" through its IPv4 list.
    }
    Clear-DnsClientCache

    # The repair can only be shown to work if the adapter really lost its public
    # server, so read the adapter itself instead of trusting the strip call.
    $strippedV4 = @((Get-DnsClientServerAddress -InterfaceAlias $alias -AddressFamily IPv4).ServerAddresses)
    Check (($strippedV4 -contains '127.0.0.1') -and ($strippedV4 -notcontains '1.1.1.1')) `
        "$alias now uses Zan-hole alone ($($strippedV4 -join ', '))"

    Write-Stage 'install --check before the repair'
    $beforeRun = Invoke-Streamed -Exe $CliExe -Arguments @('install', '--check')
    $before = $beforeRun.Text
    $beforeCode = $beforeRun.Code
    Check ($beforeCode -eq 2 -and $before -match [regex]::Escape("${alias}: Zan-hole is the only resolver")) `
        "install --check reports the missing fallback as a repair case (exit $beforeCode)"

    # 2. The repair must add the backup resolver again.
    Write-Stage 'install --repair (the gravity update takes minutes)'
    $repairRun = Invoke-Streamed -Exe $CliExe -Arguments @('install', '--repair')
    $repair = $repairRun.Text
    $repairCode = $repairRun.Code
    Check ($repairCode -eq 0) "install --repair finished (exit $repairCode)"
    if ($repairCode -ne 0) { Write-Host ($repair -split "`n" | Select-Object -Last 15) }

    $afterV4 = @((Get-DnsClientServerAddress -InterfaceAlias $alias -AddressFamily IPv4).ServerAddresses)
    $afterV6 = @((Get-DnsClientServerAddress -InterfaceAlias $alias -AddressFamily IPv6).ServerAddresses)
    Check ($afterV4 -contains '1.1.1.1') "the repair kept 1.1.1.1 behind Zan-hole on $alias"
    Check ($afterV6 -contains '2606:4700:4700::1111') `
        "the repair kept 2606:4700:4700::1111 behind Zan-hole on $alias"

    Check ($repair -match 'Zan-hole answers on 127\.0\.0\.1') `
        'the repair reports a service that answers on 127.0.0.1'
    $checkedRun = Invoke-Streamed -Exe $CliExe -Arguments @('install', '--check')
    $checked = $checkedRun.Text
    Check (-not ($checked -match 'Zan-hole does not answer on 127\.0\.0\.1')) `
        'install --check finds the repaired service answering'

    # 3. With the service stopped, the first server is dead and only the backup
    #    can answer.
    try {
        $svc = Get-Service -Name $serviceName
        $svc.Stop()
        $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(60))
    } catch {
    }
    Check ((Get-Service -Name $serviceName).Status -eq 'Stopped') "$serviceName is stopped"

    Clear-DnsClientCache
    $listeners = @(Get-NetUDPEndpoint -LocalPort 53 -ErrorAction SilentlyContinue)
    Check ($listeners.Count -eq 0) 'nothing listens on the Zan-hole DNS port any more'

    # The answer comes from the public resolver over the internet, so a slow or
    # dropped reply is retried before it fails the check. The name is unique to
    # this run, so every attempt is a query the cache cannot answer.
    $attempts = 3
    $resolved = $false
    $usedAttempts = 0
    for ($attempt = 1; $attempt -le $attempts -and -not $resolved; $attempt++) {
        $usedAttempts = $attempt
        Clear-DnsClientCache
        try {
            $answers = @(Resolve-DnsName -Name $probe -Type A -ErrorAction Stop)
            $resolved = @($answers | Where-Object { $_.IPAddress -eq '1.1.1.1' }).Count -gt 0
        } catch {
        }
        if (-not $resolved -and $attempt -lt $attempts) {
            Write-Host "    attempt $attempt of $attempts did not answer; retrying in 2 s"
            Start-Sleep -Seconds 2
        }
    }
    Check $resolved "a fresh lookup still resolves through the backup resolver ($probe, attempt $usedAttempts of $attempts)"
}
finally {
    # Put the machine back even when an assertion above failed: the service runs
    # again and the adapter carries the servers it had before the test.
    try {
        $svc = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -ne 'Running') {
            Start-Service -Name $serviceName
            (Get-Service -Name $serviceName).WaitForStatus('Running', [TimeSpan]::FromSeconds(60))
        }
    } catch {
        Write-Host "WARNING: could not start $serviceName again: $_"
    }
    try {
        Restore-Family 'IPv4' $savedV4
        Restore-Family 'IPv6' $savedV6
    } catch {
        Write-Host "WARNING: could not restore the DNS servers of ${alias}: $_"
    }
    Clear-DnsClientCache
}

if ($failures -gt 0) {
    Write-Host "FAIL: $failures DNS fallback check(s) failed"
    exit 1
}
Write-Host 'PASS: a repaired adapter keeps resolving through the backup resolver with the service stopped'
exit 0
