# A repair over an unusable gravity database must fail, not report success.
# Copyright (C) 2026 Pi-hole, LLC
# Licensed under the EUPL 1.2 - see LICENSE
#
# `zanhole -g` refuses this database at its first step and never touches the
# service, so nothing would stop FTL on its own, and the repair used to print
# "Update complete!" and exit 0 over a database that blocks nothing. This seeds
# a private root whose gravity.db is a valid database without the Zan-hole
# tables, keeps the service down through the gravity run by pointing its
# registered image at a file that does not exist, and requires a failing exit
# code, a named gravity failure, no success message, a reported service restart,
# and a DNS service that is running again.
#
# Needs an elevated shell (the repair installs a Windows service) and a private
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

$suffix = '-gravitytest'
$serviceName = "zanhole-FTL$suffix"
$root = Join-Path $env:TEMP ('zan-hole-gravity-' + [guid]::NewGuid().ToString('N'))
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
    'ZANHOLE_TASK_SUFFIX'
)
$savedEnv = @{}
foreach ($name in $envNames) { $savedEnv[$name] = [Environment]::GetEnvironmentVariable($name) }

try {
    foreach ($dir in @($root, $binDir, $etcDir, $runDir, $logDir, $wwwDir, $installDir, $repoDir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    Copy-Item -LiteralPath $CliExe -Destination (Join-Path $binDir 'zanhole.exe')
    Copy-Item -LiteralPath $FtlExe -Destination (Join-Path $binDir 'zanhole-FTL.exe')
    Set-Content -LiteralPath (Join-Path $etcDir 'zanhole.toml') -Value @(
        '[dns]',
        'upstreams = ["1.1.1.1"]'
    ) -Encoding ASCII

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

    # A database sqlite accepts but Zan-hole cannot read: FTL starts with it (no
    # blocking) while gravity refuses it, which is the state a repair must not
    # describe as complete.
    Write-Stage 'seeding a gravity database without the Zan-hole tables'
    $database = Join-Path $etcDir 'gravity.db'
    # The bundled sqlite3 lives in FTL, and it is what created the real database
    # the repair will refuse.
    & $FtlExe sqlite3 $database 'CREATE TABLE unrelated(x)' 2>&1 | Out-Null
    $tables = & $FtlExe sqlite3 $database "SELECT name FROM sqlite_master WHERE name='unrelated'" 2>&1 |
        Out-String
    Check ($tables -match 'unrelated') 'seeded a gravity database that gravity cannot use'

    # The installer only registers the Windows service on the FTL step, which it
    # skips when the installed binary is already identical; seed the service the
    # way the installer would, so the repair has one to stop and start.
    Write-Stage 'installing the private DNS service'
    $serviceImage = Join-Path $binDir 'zanhole-FTL.exe'
    $null = New-Service -Name $serviceName `
        -BinaryPathName "`"$serviceImage`" --service-name $serviceName" `
        -DisplayName 'Zan-hole FTL gravity test' -StartupType Manual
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
        'the seeded DNS service runs with the unusable database'

    # The gravity run refuses this database at its first step, before it touches
    # the service, so nothing stops FTL on its own and the restart branch would
    # never be reached. Point the service at a missing image instead: the repair's
    # restart before gravity then cannot start it, and the real path is put back
    # as soon as the repair reaches its gravity step, so the restart after the
    # failed gravity can succeed.
    Write-Stage 'install --repair with the service unable to start'
    $repairLog = Join-Path $root 'repair.out'
    $repairErr = Join-Path $root 'repair.err'
    $serviceImage = Join-Path $binDir 'zanhole-FTL.exe'
    & sc.exe config $serviceName binPath= '"C:\zanhole-missing\zanhole-FTL.exe"' 2>&1 | Out-Null
    $repairExit = -1
    $repairText = ''
    $process = $null
    try {
        # cmd does the redirection because Start-Process -PassThru leaves
        # ExitCode empty when it redirects output; this process object keeps it.
        $startInfo = New-Object System.Diagnostics.ProcessStartInfo
        $startInfo.FileName = 'cmd.exe'
        $startInfo.Arguments = '/c ""' + $CliExe + '" install --repair > "' + $repairLog +
            '" 2> "' + $repairErr + '""'
        $startInfo.UseShellExecute = $false
        $startInfo.CreateNoWindow = $true
        $process = New-Object System.Diagnostics.Process
        $process.StartInfo = $startInfo
        $null = $process.Start()
        $deadline = (Get-Date).AddSeconds(300)
        $atGravity = $false
        while (-not $process.HasExited -and (Get-Date) -lt $deadline) {
            if (Test-Path -LiteralPath $repairLog) {
                $partial = Get-Content -LiteralPath $repairLog -Raw -ErrorAction SilentlyContinue
                if ($partial -match 'Updating gravity') { $atGravity = $true; break }
            }
            Start-Sleep -Milliseconds 200
        }
        Check $atGravity 'the repair reached its gravity step with the service unable to start'
        & sc.exe config $serviceName binPath= "`"$serviceImage`" --service-name $serviceName" 2>&1 | Out-Null
        $process.WaitForExit()
        $repairExit = $process.ExitCode
        $repairText = if (Test-Path -LiteralPath $repairLog) {
            Get-Content -LiteralPath $repairLog -Raw
        } else { '' }
    } finally {
        # Whatever happened, leave the service pointing at a binary that exists.
        & sc.exe config $serviceName binPath= "`"$serviceImage`" --service-name $serviceName" 2>&1 | Out-Null
        if ($process -and -not $process.HasExited) {
            Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
        }
    }

    Check ($repairExit -ne 0) "the repair fails when gravity cannot build the database (exit $repairExit)"
    Check ($repairText -match 'Updating gravity failed \(exit \d+\)') `
        'the repair names the failed gravity run'
    Check (-not ($repairText -match 'Update complete!')) `
        'the repair does not claim success'
    Check ($repairText -match 'The DNS service is not running after the update; restarting it') `
        'the repair reports that it restarts the stopped DNS service'
    if (-not ($repairText -match 'The DNS service is not running after the update; restarting it')) {
        Show-Output $repairText 'repair'
    }

    $service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    Check ($null -ne $service -and $service.Status -eq 'Running') `
        "the DNS service runs after the failed update (state $(if ($service) { $service.Status } else { 'missing' }))"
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
    Write-Host "FAIL: $failures gravity failure check(s) failed"
    exit 1
}
Write-Host 'PASS: a repair over an unusable gravity database fails and leaves the service running'
exit 0
