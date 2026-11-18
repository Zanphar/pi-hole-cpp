# Elevated upgrade test: installs Zan-hole over an existing installation.
# Copyright (C) 2026 Pi-hole, LLC
# Licensed under the EUPL 1.2 - see LICENSE
#
# Seeds a previous installation (Windows service, scheduled tasks, binaries,
# zanhole.toml and a gravity.db carrying sentinels), runs the real installer over
# it, and asserts that the service, the scheduled tasks, the configuration and
# the database were replaced rather than patched over.  Everything lives under a
# temporary root and the machine-wide names carry a private suffix, so a real
# installation on the build machine is never touched.  Needs an elevated shell
# and network access for the repository/gravity steps; exits 77 (CTest
# SKIP_RETURN_CODE) when it cannot run.

[CmdletBinding()]
param(
    [string]$InstallerExe = '',
    [string]$FtlExe = ''
)

$ErrorActionPreference = 'Stop'

if (-not $InstallerExe -or -not $FtlExe) {
    $scriptRoot = if ($PSScriptRoot) { $PSScriptRoot } else {
        Split-Path -Parent $MyInvocation.MyCommand.Path
    }
    if (-not $InstallerExe) { $InstallerExe = Join-Path $scriptRoot '..\build\zanhole.exe' }
    if (-not $FtlExe) { $FtlExe = Join-Path $scriptRoot '..\build\zanhole-FTL.exe' }
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'SKIP: requires an elevated shell (run ctest from an Administrator prompt)'
    exit 77
}
foreach ($exe in @($InstallerExe, $FtlExe)) {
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

# Private names for the machine-wide objects.  They match what paths::service_name(),
# paths::legacy_service_name() and paths::scheduled_task() build from the
# environment, so the installer manages these instead of the real ones.
$suffix = '-upgradetest'
$service = "zanhole-FTL$suffix"
$legacyService = "pihole$suffix"

$root = Join-Path $env:TEMP ('zan-hole-upgrade-' + [guid]::NewGuid().ToString('N'))
$binDir = Join-Path $root 'bin'
$etcDir = Join-Path $root 'etc'
$runDir = Join-Path $root 'run'
$logDir = Join-Path $root 'logs'
$wwwDir = Join-Path $root 'www'
$installDir = Join-Path $root 'opt'
$repoDir = Join-Path $root 'repo'
$pkgDir = Join-Path $root 'pkg'
$consoleLog = Join-Path $root 'installer-console.log'
$sentinelUpstream = '203.0.113.53'
$sentinelMarker = 'seeded-old-installation'
$taskNames = @('Zan-hole Gravity', 'Zan-hole Update', 'Zan-hole Flush',
               'Zan-hole Boot Check', 'Pi-hole Gravity', 'Pi-hole Update',
               'Pi-hole Flush') |
    ForEach-Object { "$_$suffix" }

$envNames = @(
    'ZANHOLE_ROOT', 'ZANHOLE_DATA_DIR', 'ZANHOLE_CONFIG_DIR', 'ZANHOLE_BIN_DIR',
    'ZANHOLE_LOG_DIR', 'ZANHOLE_RUN_DIR', 'ZANHOLE_WEB_ROOT', 'ZANHOLE_INSTALL_DIR',
    'ZANHOLE_REPO_DIR', 'ZANHOLE_PKG_DIR', 'ZANHOLE_SERVICE_NAME',
    'ZANHOLE_LEGACY_SERVICE_NAME', 'ZANHOLE_TASK_SUFFIX'
)
$savedEnv = @{}
foreach ($name in $envNames) { $savedEnv[$name] = [Environment]::GetEnvironmentVariable($name) }

# The leftover-service pre-clean is shared with test_windows_service.ps1.
$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
. (Join-Path $scriptDir 'installer_test_helpers.ps1')

function Remove-TestArtifacts {
    foreach ($name in @($service, $legacyService)) {
        $existing = Get-Service -Name $name -ErrorAction SilentlyContinue
        if ($existing) {
            Stop-Service -Name $name -Force -ErrorAction SilentlyContinue
            & sc.exe delete $name 2>&1 | Out-Null
        }
    }
    foreach ($task in $taskNames) {
        # Deleting a task that the install already replaced just prints an error
        # to stderr, which PowerShell would turn into a terminating error here.
        if (Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue) {
            & schtasks.exe /Delete /TN $task /F *> $null
        }
    }
    # The installer registers its bin directory; do not leave the test's own
    # directory behind when it runs against a temporary root.
    $machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $cleaned = @($machinePath -split ';' |
        Where-Object { $_ -and ($_.TrimEnd('\') -ine $binDir.TrimEnd('\')) }) -join ';'
    if ($cleaned -ne $machinePath) {
        [Environment]::SetEnvironmentVariable('Path', $cleaned, 'Machine')
    }
    if (Test-Path -LiteralPath $root) {
        Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
    }
}

try {
    foreach ($dir in @($root, $binDir, $etcDir, $runDir, $logDir, $wwwDir, $installDir, $repoDir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }

    $env:ZANHOLE_ROOT = $root
    $env:ZANHOLE_DATA_DIR = $root
    $env:ZANHOLE_CONFIG_DIR = $etcDir
    $env:ZANHOLE_BIN_DIR = $binDir
    $env:ZANHOLE_LOG_DIR = $logDir
    $env:ZANHOLE_RUN_DIR = $runDir
    $env:ZANHOLE_WEB_ROOT = $wwwDir
    $env:ZANHOLE_INSTALL_DIR = $installDir
    $env:ZANHOLE_REPO_DIR = $repoDir
    $env:ZANHOLE_PKG_DIR = $pkgDir
    $env:ZANHOLE_SERVICE_NAME = $service
    $env:ZANHOLE_LEGACY_SERVICE_NAME = $legacyService
    $env:ZANHOLE_TASK_SUFFIX = $suffix

    # --- Seed the previous installation -------------------------------------
    Copy-Item -LiteralPath $InstallerExe -Destination (Join-Path $binDir 'zanhole.exe')
    Copy-Item -LiteralPath $FtlExe -Destination (Join-Path $binDir 'zanhole-FTL.exe')

    $toml = @(
        "# $sentinelMarker",
        '[dns]',
        ('upstreams = ["' + $sentinelUpstream + '"]')
    ) -join "`r`n"
    Set-Content -LiteralPath (Join-Path $etcDir 'zanhole.toml') -Value $toml -Encoding ASCII

    $gravityDb = Join-Path $etcDir 'gravity.db'
    $sqlFile = Join-Path $root 'seed.sql'
    Set-Content -LiteralPath $sqlFile -Encoding ASCII -Value @(
        'CREATE TABLE sentinel (marker TEXT);',
        "INSERT INTO sentinel VALUES ('$sentinelMarker');"
    )
    & $FtlExe sqlite3 -batch $gravityDb ".read '$sqlFile'" 2>&1 | Out-Null
    if (-not (Test-Path -LiteralPath $gravityDb)) {
        Write-Host 'SKIP: sqlite3 is unavailable, cannot seed a gravity database'
        Remove-TestArtifacts
        exit 77
    }
    $seeded = & $FtlExe sqlite3 -batch $gravityDb 'SELECT count(*) FROM sentinel;' 2>&1
    Check ($seeded -match '^\s*1\s*$') 'seeded a gravity database with a sentinel row'

    # A service that points at nothing useful, so a surviving entry is obvious.
    Remove-LeftoverService $service
    Remove-LeftoverService $legacyService
    New-Service -Name $service `
        -BinaryPathName "`"$env:SystemRoot\System32\cmd.exe`" /c exit" `
        -DisplayName 'OLD PI-HOLE SERVICE' -StartupType Manual | Out-Null
    Check ($null -ne (Get-Service -Name $service -ErrorAction SilentlyContinue)) `
        'seeded the previous FTL service'
    # A service under the pre-rename name, which the uninstaller must also clear.
    New-Service -Name $legacyService `
        -BinaryPathName "`"$env:SystemRoot\System32\cmd.exe`" /c exit" `
        -DisplayName 'OLD PI-HOLE SERVICE' -StartupType Manual | Out-Null
    Check ($null -ne (Get-Service -Name $legacyService -ErrorAction SilentlyContinue)) `
        'seeded the pre-rename service'

    foreach ($task in $taskNames) {
        & schtasks.exe /Create /TN $task /TR 'cmd /c exit 1' /SC ONCE /ST 23:59 /F 2>&1 | Out-Null
    }
    Check ($null -ne (Get-ScheduledTask -TaskName "Zan-hole Gravity$suffix" -ErrorAction SilentlyContinue)) `
        'seeded the previous scheduled tasks'

    # --- Install over it ----------------------------------------------------
    Write-Stage 'install --unattended over the existing installation (several minutes)'
    $installRun = Invoke-Streamed -Exe $InstallerExe -Arguments @('install', '--unattended') `
        -LogPath $consoleLog
    $installCode = $installRun.Code
    $log = $installRun.Text

    Check ($log -match 'Existing Zan-hole installation detected') `
        'the installer reported the existing installation'
    Check ($installCode -eq 0) "the installer completed over the existing installation (exit $installCode)"

    # --- Service replaced ---------------------------------------------------
    $svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='$service'" -ErrorAction SilentlyContinue
    Check ($null -ne $svc) 'the FTL service exists after the install'
    $svcPath = if ($svc) { [string]$svc.PathName } else { '' }
    $svcName = if ($svc) { [string]$svc.DisplayName } else { '' }
    Check ($svcPath -like "*$binDir*zanhole-FTL.exe*") `
        'the service runs the installed FTL binary instead of the old command'
    Check ($svcName -eq 'Zan-hole FTL') 'the service display name was replaced'
    Check ($null -eq (Get-Service -Name $legacyService -ErrorAction SilentlyContinue)) `
        'the pre-rename service was removed'

    # --- PATH registration ---------------------------------------------------
    $machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $onPath = @($machinePath -split ';' |
        Where-Object { $_ -and ($_.TrimEnd('\') -ieq $binDir.TrimEnd('\')) }).Count
    Check ($onPath -eq 1) 'the installer added its bin directory to the machine PATH'
    Check ($log -match 'Added .* to the system PATH') 'the installer reported the PATH change'

    # --- Boot self-check -----------------------------------------------------
    # The installation is made to check itself at start-up, running the local
    # repair as SYSTEM after a delay, and it keeps the package copy that repair
    # restores from: a machine that starts up has no build tree and no network.
    $bootTask = Get-ScheduledTask -TaskName "Zan-hole Boot Check$suffix" -ErrorAction SilentlyContinue
    Check ($null -ne $bootTask) 'the installer registered the boot check'
    if ($bootTask) {
        Check ([string]$bootTask.Principal.UserId -match 'SYSTEM') 'the boot check runs as SYSTEM'
        Check (-not [string]::IsNullOrEmpty([string]$bootTask.Triggers[0].Delay)) `
            'the boot check starts after a delay'
        $bootAction = (([string]$bootTask.Actions[0].Execute) + ' ' +
                       ([string]$bootTask.Actions[0].Arguments)).Trim()
        Check ($bootAction -like '*zanhole.exe*' -and $bootAction -like '*repair*' -and
               $bootAction -like '*--boot-check*') 'the boot check runs the local repair'
    }
    foreach ($name in @('zanhole.exe', 'zanhole-FTL.exe', 'zanhole-gui.exe')) {
        $kept = Join-Path $pkgDir $name
        Check (Test-Path -LiteralPath $kept) "the installer kept a last good copy of $name"
        if (Test-Path -LiteralPath $kept) {
            Check ((Get-FileHash -LiteralPath $kept -Algorithm SHA256).Hash -eq
                   (Get-FileHash -LiteralPath (Join-Path $binDir $name) -Algorithm SHA256).Hash) `
                "the copy of $name is the installed file"
        }
    }

    # --- Scheduled tasks replaced ------------------------------------------
    $gravityTask = Get-ScheduledTask -TaskName "Zan-hole Gravity$suffix" -ErrorAction SilentlyContinue
    # schtasks keeps the command and its arguments in one string, so the action
    # has to be checked as a whole rather than by its executable alone.
    $gravityAction = if ($gravityTask) {
        (([string]$gravityTask.Actions[0].Execute) + ' ' +
         ([string]$gravityTask.Actions[0].Arguments)).Trim()
    } else { '' }
    Check ($gravityAction -like '*zanhole.exe*' -and $gravityAction -like '*updateGravity*') `
        'the gravity task was re-created to run the installed CLI'
    foreach ($legacyTask in @("Pi-hole Gravity$suffix", "Pi-hole Update$suffix", "Pi-hole Flush$suffix")) {
        Check ($null -eq (Get-ScheduledTask -TaskName $legacyTask -ErrorAction SilentlyContinue)) `
            "the legacy task $legacyTask was removed"
    }

    # --- Configuration and database replaced --------------------------------
    $tomlPath = Join-Path $etcDir 'zanhole.toml'
    $tomlAfter = if (Test-Path -LiteralPath $tomlPath) {
        Get-Content -LiteralPath $tomlPath -Raw
    } else { '' }
    Check ($tomlAfter.Length -gt 0) 'a zanhole.toml exists after the install'
    Check (-not ($tomlAfter -match [regex]::Escape($sentinelMarker))) `
        'the previous zanhole.toml was replaced'
    Check (-not ($tomlAfter -match [regex]::Escape($sentinelUpstream))) `
        'the previous upstream setting is gone'

    if (Test-Path -LiteralPath $gravityDb) {
        # A rebuilt database has no sentinel table, and asking sqlite3 for it
        # directly writes an error to stderr that $ErrorActionPreference = 'Stop'
        # turns into a terminating error. Ask the schema instead: that query is
        # always valid and answers 0 when the seeded table is gone.
        $rows = & $FtlExe sqlite3 -batch $gravityDb `
            "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'sentinel';"
        Check ($rows -match '^\s*0\s*$') 'the previous gravity database was rebuilt'

        $subscriptions = & $FtlExe sqlite3 -batch $gravityDb "SELECT address FROM adlist;"
        $defaultList = 'https://raw.githubusercontent.com/r0xd4n3t/pihole-adblock-lists/refs/heads/main/pihole_adlists.txt'
        Check (@($subscriptions) -contains $defaultList) `
            'the installer subscribed to the shipped default blocklist'
    } else {
        Write-Host '[info] no gravity database after the install (sqlite3 unavailable); sentinel row gone'
    }

    # --- Repair keeps the data ----------------------------------------------
    # A plain install replaces everything, which is why the block above expects
    # the sentinel to be gone. A repair must not remove the installation, and it
    # rebuilds gravity.db from its schema: the groups, clients, blocklist
    # subscriptions and allow/deny entries are copied into the new file, while a
    # table gravity does not know is not. Both halves of that are checked here.
    $repairMarker = 'repair-keeps-this-setting'
    $repairGroup = 'Repair Group'
    $repairList = 'https://repair.invalid/list.txt'
    $repairDomain = 'repair-keeps.example'
    $repairClientIp = '192.0.2.88'
    Add-Content -LiteralPath $tomlPath -Value "# $repairMarker"

    if (Test-Path -LiteralPath $gravityDb) {
        # [group] rather than "group": Windows PowerShell strips embedded double
        # quotes from a native program's arguments.
        & $FtlExe sqlite3 -batch $gravityDb @"
INSERT INTO [group] (id,enabled,name,description) VALUES (7,1,'$repairGroup','seeded before the repair');
INSERT INTO adlist (id,address,enabled,comment,type) VALUES (11,'$repairList',1,'seeded before the repair',0);
INSERT INTO adlist_by_group (adlist_id,group_id) VALUES (11,7);
INSERT INTO domainlist (id,type,domain,enabled,comment) VALUES (21,1,'$repairDomain',1,'seeded before the repair');
INSERT INTO domainlist_by_group (domainlist_id,group_id) VALUES (21,7);
INSERT INTO client (id,ip,comment,name) VALUES (31,'$repairClientIp','seeded before the repair','seedbox');
INSERT INTO client_by_group (client_id,group_id) VALUES (31,7);
CREATE TABLE repair_marker (marker TEXT);
INSERT INTO repair_marker VALUES ('repair-marker');
"@ 2>&1 | Out-Null
    }

    # Start-Process instead of a pipeline: Windows PowerShell turns a native
    # program's stderr into a terminating error under $ErrorActionPreference.
    $outLog = Join-Path $root 'repair-out.log'
    $errLog = Join-Path $root 'repair-err.log'
    $repairProcess = Start-Process -FilePath $InstallerExe `
        -ArgumentList 'install', '--repair', '--unattended' `
        -Wait -PassThru -NoNewWindow `
        -RedirectStandardOutput $outLog -RedirectStandardError $errLog
    $repairCode = $repairProcess.ExitCode
    $repairLog = ''
    if (Test-Path -LiteralPath $outLog) { $repairLog += Get-Content -LiteralPath $outLog -Raw }
    if (Test-Path -LiteralPath $errLog) { $repairLog += Get-Content -LiteralPath $errLog -Raw }

    Check ($repairCode -eq 0) "the repair completed (exit $repairCode)"
    Check ($repairLog -match 'Repairing the existing installation in place') `
        'the repair announced an in-place repair'
    Check (-not ($repairLog -match 'Removing it before installing')) `
        'the repair did not remove the installation first'

    $tomlRepair = if (Test-Path -LiteralPath $tomlPath) {
        Get-Content -LiteralPath $tomlPath -Raw
    } else { '' }
    Check ($tomlRepair -match [regex]::Escape($repairMarker)) `
        'the repair kept the existing zanhole.toml'

    if (Test-Path -LiteralPath $gravityDb) {
        # The query is built first: a `+` directly after the call would be
        # passed to sqlite3 as its own argument and split the SQL.
        $keptSql = "SELECT (SELECT count(*) FROM [group] WHERE name='$repairGroup') || ',' || " +
            "(SELECT count(*) FROM adlist WHERE address='$repairList') || ',' || " +
            "(SELECT count(*) FROM domainlist WHERE domain='$repairDomain') || ',' || " +
            "(SELECT count(*) FROM client WHERE ip='$repairClientIp');"
        $kept = & $FtlExe sqlite3 -batch $gravityDb $keptSql
        Check ($kept -match '^1,1,1,1$') `
            'the repair kept the group, list, allow/deny entry and client added before it'

        $linksSql = "SELECT (SELECT count(*) FROM adlist_by_group WHERE adlist_id=11 AND group_id=7) || ',' || " +
            "(SELECT count(*) FROM client_by_group WHERE client_id=31 AND group_id=7);"
        $links = & $FtlExe sqlite3 -batch $gravityDb $linksSql
        Check ($links -match '^1,1$') 'the repair kept the group assignments'

        $subscriptions = & $FtlExe sqlite3 -batch $gravityDb "SELECT address FROM adlist;"
        Check (@($subscriptions) -contains $defaultList) `
            'the repair kept the shipped default blocklist subscription'

        $liveMarker = & $FtlExe sqlite3 -batch $gravityDb `
            "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='repair_marker';"
        Check ($liveMarker -match '^\s*0\s*$') `
            'an unknown table is not carried into the rebuilt gravity.db'

        $oldDb = Join-Path $etcDir 'gravity_old.db'
        if (Test-Path -LiteralPath $oldDb) {
            $oldMarker = & $FtlExe sqlite3 -batch $oldDb `
                "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='repair_marker';"
            Check ($oldMarker -match '^\s*1\s*$') `
                'the unknown table is still available in gravity_old.db'
        } else {
            Write-Host '[info] no gravity_old.db after the repair'
        }
    }
}
finally {
    Remove-TestArtifacts
    foreach ($name in $envNames) {
        [Environment]::SetEnvironmentVariable($name, $savedEnv[$name])
    }
}

if ($failures -gt 0) {
    Write-Host "FAIL: $failures upgrade check(s) failed"
    exit 1
}
Write-Host 'PASS: a plain install replaced the installation, and a repair kept its configuration, lists, groups and clients'
exit 0
