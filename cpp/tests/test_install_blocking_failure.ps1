# A repair must fail when the blocklist it built is not blocking anything.
# Copyright (C) 2026 Pi-hole, LLC
# Licensed under the EUPL 1.2 - see LICENSE
#
# A gravity database can be complete, readable and still block nothing: the
# service may have blocking switched off, or answer from a list it never
# loaded. The repair used to call that complete. This seeds a private
# installation whose database lists one domain while blocking is switched off,
# repairs it, and requires a failing exit code and the "not blocked" message
# instead of "Update complete!".
#
# The installation is given a DNS port of its own, so the probe asks the
# private service and never the resolver this computer is using.
#
# Needs an elevated shell (the repair works on a Windows service) and a private
# service name, so a real installation is never touched; exits 77 otherwise.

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

$failures = 0
function Write-Ok([string]$message) { Write-Host "[ok] $message" }
function Write-Fail([string]$message) { Write-Host "[fail] $message"; $script:failures++ }
function Check([bool]$condition, [string]$message) {
    if ($condition) { Write-Ok $message } else { Write-Fail $message }
}

$helperDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
. (Join-Path $helperDir 'installer_test_helpers.ps1')

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'SKIP: requires an elevated shell (run ctest from an Administrator prompt)'
    exit 77
}

$suffix = '-blockingtest'
$serviceName = "zanhole-FTL$suffix"
$root = Join-Path $env:TEMP ('zan-hole-blocking-' + [guid]::NewGuid().ToString('N'))
$binDir = Join-Path $root 'bin'
$etcDir = Join-Path $root 'etc'
$runDir = Join-Path $root 'run'
$logDir = Join-Path $root 'logs'
$wwwDir = Join-Path $root 'www'
$installDir = Join-Path $root 'opt'
$repoDir = Join-Path $root 'repo'

$envNames = @(
    'ZANHOLE_ROOT', 'ZANHOLE_DATA_DIR', 'ZANHOLE_CONFIG_DIR', 'ZANHOLE_BIN_DIR',
    'ZANHOLE_LOG_DIR', 'ZANHOLE_RUN_DIR', 'ZANHOLE_WEB_ROOT', 'ZANHOLE_INSTALL_DIR',
    'ZANHOLE_REPO_DIR', 'ZANHOLE_SERVICE_NAME', 'ZANHOLE_LEGACY_SERVICE_NAME',
    'ZANHOLE_TASK_SUFFIX', 'ZANHOLE_TEMPLATES_DIR'
)
$savedEnv = @{}
foreach ($name in $envNames) { $savedEnv[$name] = [Environment]::GetEnvironmentVariable($name) }

try {
    foreach ($dir in @($root, $binDir, $etcDir, $runDir, $logDir, $wwwDir, $installDir, $repoDir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    Copy-Item -LiteralPath $CliExe -Destination (Join-Path $binDir 'zanhole.exe')
    Copy-Item -LiteralPath $FtlExe -Destination (Join-Path $binDir 'zanhole-FTL.exe')

    # A port of this installation's own: the probe has to reach the private
    # service, and a shared port 53 would ask whatever serves this computer.
    $probe = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
    $probe.Start()
    $port = $probe.LocalEndpoint.Port
    $probe.Stop()
    Check ($port -gt 1024) "picked DNS port $port for the private installation"

    # Blocking switched off is the state the repair must not call complete: the
    # service answers, but not with a blocking answer.
    Set-Content -LiteralPath (Join-Path $etcDir 'zanhole.toml') -Value @(
        '[dns]',
        "port = $port",
        'upstreams = ["1.1.1.1"]',
        '',
        '[dns.blocking]',
        'active = false'
    ) -Encoding ASCII

    $templates = (Resolve-Path -LiteralPath (Join-Path $helperDir '..\templates')).Path
    $env:ZANHOLE_TEMPLATES_DIR = $templates
    $env:ZANHOLE_ROOT = $root
    $env:ZANHOLE_DATA_DIR = $root
    $env:ZANHOLE_CONFIG_DIR = $etcDir
    $env:ZANHOLE_BIN_DIR = $binDir
    $env:ZANHOLE_LOG_DIR = $logDir
    $env:ZANHOLE_RUN_DIR = $runDir
    $env:ZANHOLE_WEB_ROOT = $wwwDir
    $env:ZANHOLE_INSTALL_DIR = $installDir
    $env:ZANHOLE_REPO_DIR = $repoDir
    $env:ZANHOLE_SERVICE_NAME = $serviceName
    $env:ZANHOLE_LEGACY_SERVICE_NAME = "pihole$suffix"
    $env:ZANHOLE_TASK_SUFFIX = $suffix

    Write-Stage 'seeding a gravity database that lists a domain'
    $database = Join-Path $etcDir 'gravity.db'
    $schema = (Join-Path $templates 'gravity.db.sql').Replace('\', '/')
    # sqlite reports problems on stderr, which would end the test under
    # ErrorActionPreference Stop; the seeded rows are checked below instead.
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $FtlExe sqlite3 -batch $database ".read '$schema'" 2>&1 | Out-Null
    } finally {
        $ErrorActionPreference = $previous
    }

    # One enabled list, served from a file so nothing is downloaded, holding a
    # domain that really resolves: the failure then shows the address the
    # service answered instead of an empty answer. The default subscriptions are
    # recorded as disabled so the repair does not add a second, remote list.
    $listFile = Join-Path $root 'blocklist.txt'
    Set-Content -LiteralPath $listFile -Value @('example.com') -Encoding ASCII
    $listUrl = 'file:///' + $listFile.Replace('\', '/')
    $defaultList = 'https://raw.githubusercontent.com/r0xd4n3t/pihole-adblock-lists/' +
        'refs/heads/main/pihole_adlists.txt'
    $mobileAdsList = 'https://raw.githubusercontent.com/x-o-r-r-o/Pi-Hole-Block-Lists/' +
        'refs/heads/master/mobile-ads.txt'
    $seedSql = "INSERT INTO adlist (address, enabled, comment, type) VALUES ('$listUrl', 1, " +
        "'local probe list', 0); INSERT INTO adlist (address, enabled, comment, type) VALUES " +
        "('$defaultList', 0, 'default list, disabled by the test', 0); " +
        "INSERT INTO adlist (address, enabled, comment, type) VALUES " +
        "('$mobileAdsList', 0, 'default list, disabled by the test', 0); " +
        'INSERT INTO adlist_by_group (adlist_id, group_id) SELECT id, 0 FROM adlist;'
    $ErrorActionPreference = 'Continue'
    try {
        & $FtlExe sqlite3 -batch $database $seedSql 2>&1 | Out-Null
        $lists = & $FtlExe sqlite3 -batch $database 'SELECT COUNT(*) FROM adlist;' 2>&1 | Out-String
        $domains = & $FtlExe sqlite3 -batch $database "SELECT value FROM info WHERE property='version';" 2>&1 |
            Out-String
    } finally {
        $ErrorActionPreference = $previous
    }
    Check ($lists.Trim() -eq '3') "seeded the local list and the disabled defaults (rows: $($lists.Trim()))"
    Check ($domains.Trim() -eq '24') "seeded the shipped schema (version: $($domains.Trim()))"

    # The installer only registers the Windows service on the FTL step, which it
    # skips when the installed binary is already identical; seed the service the
    # way the installer would, so the repair has one to work with.
    Write-Stage 'installing the private DNS service'
    $serviceImage = Join-Path $binDir 'zanhole-FTL.exe'
    $null = New-Service -Name $serviceName `
        -BinaryPathName "`"$serviceImage`" --service-name $serviceName" `
        -DisplayName 'Zan-hole FTL blocking test' -StartupType Manual
    $envKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$serviceName"
    New-ItemProperty -Path $envKey -Name Environment -PropertyType MultiString -Force `
        -Value @(
            "ZANHOLE_ROOT=$root",
            "ZANHOLE_DATA_DIR=$root",
            "ZANHOLE_CONFIG_DIR=$etcDir",
            "ZANHOLE_BIN_DIR=$binDir",
            "ZANHOLE_LOG_DIR=$logDir",
            "ZANHOLE_RUN_DIR=$runDir",
            "ZANHOLE_WEB_ROOT=$wwwDir",
            "ZANHOLE_INSTALL_DIR=$installDir",
            "ZANHOLE_REPO_DIR=$repoDir"
        ) | Out-Null
    Start-Service -Name $serviceName
    for ($i = 0; $i -lt 30 -and (Get-Service -Name $serviceName).Status -ne 'Running'; $i++) {
        Start-Sleep -Seconds 1
    }
    Check ((Get-Service -Name $serviceName).Status -eq 'Running') `
        "the private DNS service runs on port $port"

    Write-Stage 'install --repair over a database that lists an unblocked domain'
    $repairLog = Join-Path $root 'repair.out'
    $repairErr = Join-Path $root 'repair.err'
    $startInfo = New-Object System.Diagnostics.ProcessStartInfo
    $startInfo.FileName = 'cmd.exe'
    $startInfo.Arguments = '/c ""' + $CliExe + '" install --repair > "' + $repairLog +
        '" 2> "' + $repairErr + '""'
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $startInfo
    $null = $process.Start()
    $process.WaitForExit()
    $repairExit = $process.ExitCode
    $repairText = if (Test-Path -LiteralPath $repairLog) {
        Get-Content -LiteralPath $repairLog -Raw
    } else { '' }

    Check ($repairExit -ne 0) "the repair fails when its database blocks nothing (exit $repairExit)"
    Check (-not ($repairText -match 'Update complete!')) 'the repair does not claim success'
    Check (-not ($repairText -match 'Updating gravity failed')) `
        'the gravity run itself succeeds, so the failure comes from the blocking check'
    Check ($repairText -match 'the gravity database lists example\.com but it is not blocked') `
        'the repair names the domain it could not block'
    Check ($repairText -match 'blocking is switched off \(dns\.blocking\.active\)') `
        'the repair names the setting that is off'
    Check ($repairText -match 'Blocking is switched off; turn it on') `
        'the next step is to switch blocking on, not to rebuild the list'
    Check ($repairText -match 'answered \d') 'the repair reports the address the service answered'
    if (-not ($repairText -match 'but it is not blocked')) {
        Show-Output $repairText 'repair'
    }

    $service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    Check ($null -ne $service -and $service.Status -eq 'Running') `
        "the DNS service runs after the failed repair (state $(if ($service) { $service.Status } else { 'missing' }))"
}
finally {
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'SilentlyContinue'
    foreach ($base in 'Zan-hole Gravity', 'Zan-hole Update', 'Zan-hole Flush',
                   'Zan-hole Boot Check') {
        & schtasks.exe /Delete /TN ($base + $suffix) /F 2>$null | Out-Null
    }
    if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) {
        Stop-Service -Name $serviceName -Force -ErrorAction SilentlyContinue
        & sc.exe delete $serviceName 2>$null | Out-Null
    }
    $ErrorActionPreference = $previous
    foreach ($name in $envNames) {
        [Environment]::SetEnvironmentVariable($name, $savedEnv[$name])
    }
    if (Test-Path -LiteralPath $root) {
        for ($i = 0; $i -lt 20 -and (Test-Path -LiteralPath $root); $i++) {
            Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
            if (Test-Path -LiteralPath $root) { Start-Sleep -Milliseconds 250 }
        }
    }
    Check (-not (Test-Path -LiteralPath $root)) 'the temporary root is gone'
}

if ($failures -gt 0) {
    Write-Host "FAIL: $failures blocking failure check(s) failed"
    exit 1
}
Write-Host 'PASS: a repair over a database that blocks nothing fails and names the domain'
exit 0
