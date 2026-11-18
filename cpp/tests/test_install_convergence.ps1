# `install --check` -> `install --repair` -> `install --check` convergence.
# Copyright (C) 2026 Pi-hole, LLC
# Licensed under the EUPL 1.2 - see LICENSE
#
# A check that reports a problem the repair cannot fix is worse than no check:
# the user is told to run a repair that will never reach a healthy machine. This
# test seeds one fault at a time on the real installation, requires the check to
# report it (exit 2), runs the real repair, and requires the next check to exit
# 0 before moving to the next fault.
#
# Faults: a missing scheduled task, a stopped service, a missing Windows
# Firewall rule, and an adapter that uses Zan-hole as its only resolver. The
# scheduled tasks carry a private suffix (ZANHOLE_TASK_SUFFIX), so the real
# tasks are not touched; the service and the firewall rule are repaired in the
# same step that breaks them, and the adapter settings are restored in `finally`.
# Needs an elevated shell, a logged-on user and an existing healthy installation;
# exits 77 otherwise. It runs four repairs, so give it time.

[CmdletBinding()]
param(
    [string]$CliExe = ''
)

$ErrorActionPreference = 'Stop'

if (-not $CliExe) {
    $scriptRoot = if ($PSScriptRoot) { $PSScriptRoot } else {
        Split-Path -Parent $MyInvocation.MyCommand.Path
    }
    $CliExe = Join-Path $scriptRoot '..\build\zanhole.exe'
}
if (-not (Test-Path -LiteralPath $CliExe)) {
    Write-Host "FAIL: CLI binary not found: $CliExe"
    exit 1
}

$failures = 0
function Write-Ok([string]$message) { Write-Host "[ok] $message" }
function Write-Fail([string]$message) { Write-Host "[fail] $message"; $script:failures++ }
function Check([bool]$condition, [string]$message) {
    if ($condition) { Write-Ok $message } else { Write-Fail $message }
}
function Show-Output([string]$text, [string]$label) {
    Write-Host "  --- $label ---"
    foreach ($line in ($text -split "`r?`n")) {
        if ($line.Trim()) { Write-Host "  $line" }
    }
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'SKIP: requires an elevated shell (run ctest from an Administrator prompt)'
    exit 77
}

$serviceName = if ($env:ZANHOLE_SERVICE_NAME) { $env:ZANHOLE_SERVICE_NAME } else { 'zanhole-FTL' }
if (-not (Get-Service -Name $serviceName -ErrorAction SilentlyContinue)) {
    Write-Host "SKIP: no $serviceName service on this machine; a repair would install one"
    exit 77
}

$route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
    Sort-Object -Property @{ Expression = { $_.RouteMetric + $_.ifMetric } } |
    Select-Object -First 1
if (-not $route) {
    Write-Host 'SKIP: no default route, so there is no adapter to strip'
    exit 77
}
$alias = $route.InterfaceAlias
$savedV4 = @((Get-DnsClientServerAddress -InterfaceAlias $alias -AddressFamily IPv4).ServerAddresses)
$savedV6 = @((Get-DnsClientServerAddress -InterfaceAlias $alias -AddressFamily IPv6).ServerAddresses)

$suffix = '-convergetest'
$savedSuffix = $env:ZANHOLE_TASK_SUFFIX
$env:ZANHOLE_TASK_SUFFIX = $suffix
$taskBases = 'Zan-hole Gravity', 'Zan-hole Update', 'Zan-hole Flush', 'Zan-hole Boot Check'
$firewallRule = 'Zan-hole DNS (TCP)'

function Remove-SuffixTasks {
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'SilentlyContinue'
    foreach ($base in $taskBases) {
        & schtasks.exe /Delete /TN ($base + $suffix) /F 2>$null | Out-Null
    }
    $ErrorActionPreference = $previous
}

function Restore-FirewallRule {
    # A repair that failed after the rule was deleted would leave this machine
    # without it, so put it back the way the installer creates it. The UDP rule
    # carries the same configured DNS port and was not touched.
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Stop'
    try {
        if (Get-NetFirewallRule -DisplayName $firewallRule -ErrorAction SilentlyContinue) {
            return
        }
        $port = 53
        $udp = Get-NetFirewallRule -DisplayName 'Zan-hole DNS (UDP)' -ErrorAction SilentlyContinue
        if ($udp) {
            $filter = $udp | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue
            if ($filter -and @($filter.LocalPort).Count -gt 0 -and @($filter.LocalPort)[0]) {
                $port = @($filter.LocalPort)[0]
            }
        }
        & netsh.exe advfirewall firewall add rule name="$firewallRule" dir=in action=allow `
            protocol=TCP localport=$port remoteip=localsubnet profile=any enable=yes | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "netsh exited $LASTEXITCODE" }
        Write-Ok "put the $firewallRule firewall rule back (port $port)"
    } catch {
        Write-Host "WARNING: could not put the $firewallRule firewall rule back: $_"
    } finally {
        $ErrorActionPreference = $previous
    }
}

function Restore-Family([string]$family, [string[]]$saved) {
    if (@($saved).Count -eq 0) {
        & netsh.exe interface $family.ToLower() set dnsservers name="$alias" source=dhcp | Out-Null
    } else {
        Set-DnsClientServerAddress -InterfaceAlias $alias -ServerAddresses @($saved) | Out-Null
    }
}

. (Join-Path $PSScriptRoot 'installer_test_helpers.ps1')

function Invoke-Check {
    Write-Stage 'install --check'
    $run = Invoke-Streamed -Exe $CliExe -Arguments @('install', '--check')
    return [pscustomobject]@{ Code = $run.Code; Text = $run.Text }
}

# One fault at a time: the check must report it, the repair must fix it, and the
# next check must be clean before the following fault is seeded.
function Invoke-Scenario([string]$name, [scriptblock]$seed, [string]$pattern) {
    Write-Host "`n=== $name ==="
    & $seed

    $before = Invoke-Check
    Check ($before.Code -eq 2 -and $before.Text -match $pattern) `
        "${name}: the check reports it (exit $($before.Code))"
    if (-not ($before.Code -eq 2 -and $before.Text -match $pattern)) {
        Show-Output $before.Text 'first check'
    }

    Write-Stage "${name}: install --repair (the gravity update takes minutes)"
    $repairRun = Invoke-Streamed -Exe $CliExe -Arguments @('install', '--repair')
    $repair = $repairRun.Text
    $repairCode = $repairRun.Code
    Check ($repairCode -eq 0) "${name}: the repair exits 0 (got $repairCode)"
    if ($repairCode -ne 0) { Show-Output $repair 'repair' }

    $after = Invoke-Check
    Check ($after.Code -eq 0) "${name}: the second check exits 0 (got $($after.Code))"
    if ($after.Code -ne 0) { Show-Output $after.Text 'second check' }
}

try {
    # The scheduled tasks are the one fault that cannot be repaired in place
    # before the test starts without running a repair, so seed the full set the
    # installer would register and let the baseline check prove it is clean.
    foreach ($base in $taskBases) {
        & schtasks.exe /Create /TN ($base + $suffix) /TR 'cmd /c exit 0' /SC ONCE /ST 23:59 `
            /RU SYSTEM /RL HIGHEST /F 2>&1 | Out-Null
    }
    $baseline = Invoke-Check
    if ($baseline.Code -ne 0) {
        Write-Host 'SKIP: the installation is not healthy before the test; run install --repair first'
        Show-Output $baseline.Text 'baseline check'
        exit 77
    }
    Write-Ok 'the installation is healthy before the test'

    Invoke-Scenario 'missing scheduled task' {
        & schtasks.exe /Delete /TN ('Zan-hole Flush' + $suffix) /F 2>$null | Out-Null
    } ([regex]::Escape('missing scheduled task Zan-hole Flush' + $suffix))

    Invoke-Scenario 'stopped service' {
        Stop-Service -Name $serviceName -Force
        (Get-Service -Name $serviceName).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(60))
    } ([regex]::Escape("Windows service $serviceName is not running"))

    Invoke-Scenario 'missing firewall rule' {
        # The scenario only means anything when the rule is really gone. netsh
        # reports some failures on stdout, so keep its output and prove the
        # deletion: a seed that did nothing used to look like a blind check.
        $delete = & netsh.exe advfirewall firewall delete rule name="$firewallRule" 2>&1 | Out-String
        $deleteCode = $LASTEXITCODE
        $left = @(Get-NetFirewallRule -DisplayName $firewallRule -ErrorAction SilentlyContinue)
        # netsh exits 1 when no rule matches, so the end state is what has to
        # prove the fault: the rule is gone, or the scenario is meaningless.
        Check ($left.Count -eq 0) `
            "missing firewall rule: the seed leaves no $firewallRule rule (netsh exit $deleteCode, $($left.Count) left)"
        if ($left.Count -ne 0) {
            Show-Output $delete 'netsh delete'
        }
    } ([regex]::Escape("missing Windows Firewall rule $firewallRule"))

    Invoke-Scenario 'adapter with no fallback' {
        Set-DnsClientServerAddress -InterfaceAlias $alias -ServerAddresses '127.0.0.1' | Out-Null
        try {
            Set-DnsClientServerAddress -InterfaceAlias $alias -ServerAddresses '::1' | Out-Null
        } catch {
        }
        Clear-DnsClientCache
    } ([regex]::Escape("${alias}: Zan-hole is the only resolver"))
}
finally {
    Remove-SuffixTasks
    Restore-FirewallRule
    try {
        $svc = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -ne 'Running') {
            Start-Service -Name $serviceName
            (Get-Service -Name $serviceName).WaitForStatus('Running', [TimeSpan]::FromSeconds(60))
        }
    } catch {
        Write-Host "WARNING: could not start ${serviceName}: $_"
    }
    try {
        Restore-Family 'IPv4' $savedV4
        Restore-Family 'IPv6' $savedV6
        Clear-DnsClientCache
    } catch {
        Write-Host "WARNING: could not restore the DNS servers of ${alias}: $_"
    }
    $env:ZANHOLE_TASK_SUFFIX = $savedSuffix

    # Say so if the machine was left unhealthy instead of only failing quietly.
    $final = & $CliExe install --check 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) {
        Write-Host 'WARNING: the installation is not healthy after the test; run install --repair'
        Show-Output $final 'final check'
    }
}

if ($failures -gt 0) {
    Write-Host "FAIL: $failures convergence check(s) failed"
    exit 1
}
Write-Host 'PASS: every seeded fault is reported, repaired, and gone from the next check'
exit 0
