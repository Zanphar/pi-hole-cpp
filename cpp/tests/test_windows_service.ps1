# Windows service integration test for the C++ FTL.
# Copyright (C) 2026 Pi-hole, LLC
# Licensed under the EUPL 1.2 - see LICENSE
#
# Installs an isolated zanhole-FTL service under a temporary root (via the
# ZANHOLE_*_DIR environment variables), starts it, answers a blocked query and
# an allowed query forwarded to the configured upstream, then repeats both
# after a stop/start cycle. Needs an elevated shell;
# exits 77 (CTest SKIP_RETURN_CODE) when run as a normal user.

[CmdletBinding()]
param(
    [string]$FtlExe = ''
)

$ErrorActionPreference = 'Stop'

# $PSScriptRoot can be empty when the script is launched with -File through a
# wrapper, so fall back to the invocation path for the default binary.
if (-not $FtlExe) {
    $scriptRoot = if ($PSScriptRoot) { $PSScriptRoot } else {
        Split-Path -Parent $MyInvocation.MyCommand.Path
    }
    $FtlExe = Join-Path $scriptRoot '..\build\zanhole-FTL.exe'
}
$serviceName = 'zanhole-FTL-integration-test'
$blocked = 'ads.integration.test'
$allowed = 'example.com'
$localHost = 'local.integration.test'
$localAddress = '192.0.2.10'
$localAlias = 'alias.integration.test'
$failures = 0

function Write-Ok([string]$message) { Write-Host "[ok] $message" }
function Write-Fail([string]$message) { Write-Host "[fail] $message"; $script:failures++ }
function Check([bool]$condition, [string]$message) {
    if ($condition) { Write-Ok $message } else { Write-Fail $message }
}

# The leftover-service pre-clean is shared with test_windows_upgrade.ps1.
$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
. (Join-Path $scriptDir 'installer_test_helpers.ps1')

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'SKIP: requires an elevated shell (run ctest from an Administrator prompt)'
    exit 77
}
if (-not (Test-Path -LiteralPath $FtlExe)) {
    Write-Host "FAIL: FTL binary not found: $FtlExe"
    exit 1
}

$root = Join-Path $env:TEMP ('zanhole-win-it-' + [guid]::NewGuid().ToString('N'))
$binDir = Join-Path $root 'bin'
$etcDir = Join-Path $root 'etc'
$runDir = Join-Path $root 'run'
$logDir = Join-Path $root 'logs'
$wwwDir = Join-Path $root 'www'

function Wait-State([string]$want, [int]$seconds) {
    for ($i = 0; $i -lt $seconds; $i++) {
        $s = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
        if ($s -and [string]$s.Status -eq $want) { return $true }
        Start-Sleep -Seconds 1
    }
    return $false
}

# Windows nslookup ignores -port and would query the resolver on 53, so send
# the DNS query directly to the test instance's port.
function Send-DnsQuery([int]$udpPort, [string]$name) {
    $udp = New-Object System.Net.Sockets.UdpClient
    $udp.Client.ReceiveTimeout = 2000
    $udp.Connect('127.0.0.1', $udpPort)
    $query = New-Object System.Collections.Generic.List[byte]
    $query.AddRange([byte[]](0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00))
    foreach ($label in $name.Split('.')) {
        $query.Add([byte]$label.Length)
        $query.AddRange([System.Text.Encoding]::ASCII.GetBytes($label))
    }
    $query.Add(0)
    $query.AddRange([byte[]](0x00, 0x01, 0x00, 0x01))
    $null = $udp.Send($query.ToArray(), $query.Count)
    $remote = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
    try { $reply = $udp.Receive([ref]$remote) } catch { $udp.Dispose(); return $null }
    $udp.Dispose()
    $rcode = $reply[3] -band 0x0F
    $answers = ($reply[6] -shl 8) -bor $reply[7]
    $address = ''
    # Walk past the question, then parse the answer records. Upstream replies
    # carry an EDNS OPT record whose trailing bytes are not an IPv4 address, so
    # the A record must be located by type and RDLENGTH.
    $offset = 12
    while ($offset -lt $reply.Length -and $reply[$offset] -ne 0) {
        $offset += $reply[$offset] + 1
    }
    $offset += 5
    for ($i = 0; $i -lt $answers -and $offset + 10 -le $reply.Length; $i++) {
        if (($reply[$offset] -band 0xC0) -eq 0xC0) {
            $offset += 2
        } else {
            while ($offset -lt $reply.Length -and $reply[$offset] -ne 0) {
                $offset += $reply[$offset] + 1
            }
            $offset += 1
        }
        if ($offset + 10 -gt $reply.Length) { break }
        $type = ($reply[$offset] -shl 8) -bor $reply[$offset + 1]
        $length = ($reply[$offset + 8] -shl 8) -bor $reply[$offset + 9]
        $data = $offset + 10
        if ($type -eq 1 -and $length -eq 4 -and $data + 4 -le $reply.Length) {
            $address = ($reply[$data..($data + 3)] -join '.')
            break
        }
        $offset = $data + $length
    }
    return [pscustomobject]@{
        Rcode = $rcode
        Answers = $answers
        Address = $address
    }
}

# Reads a raw socket until the received text matches $Pattern or the timeout
# expires. Used for the server-sent status stream, which never completes.
function Read-SocketText($Stream, [string]$Pattern, [int]$TimeoutMs = 6000) {
    $buffer = New-Object byte[] 4096
    $builder = [System.Text.StringBuilder]::new()
    $deadline = (Get-Date).AddMilliseconds($TimeoutMs)
    while ((Get-Date) -lt $deadline) {
        try {
            $count = $Stream.Read($buffer, 0, $buffer.Length)
        } catch { break }
        if ($count -le 0) { break }
        [void]$builder.Append([System.Text.Encoding]::ASCII.GetString($buffer, 0, $count))
        if ($builder.ToString() -match $Pattern) { break }
    }
    return $builder.ToString()
}

function Query-Blocked {
    $deadline = (Get-Date).AddSeconds(30)
    $result = $null
    do {
        $result = Send-DnsQuery $port $blocked
        if ($result -and $result.Rcode -eq 0 -and $result.Address -eq '0.0.0.0') { return $result }
        Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $deadline)
    return $result
}

function Query-Allowed {
    $deadline = (Get-Date).AddSeconds(30)
    $result = $null
    do {
        $result = Send-DnsQuery $port $allowed
        if ($result -and $result.Rcode -eq 0 -and $result.Answers -ge 1 -and
            $result.Address -and $result.Address -ne '0.0.0.0') { return $result }
        Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $deadline)
    return $result
}

try {
    New-Item -ItemType Directory -Path $binDir, $etcDir, $runDir, $logDir, $wwwDir -Force |
        Out-Null
    $exe = Join-Path $binDir 'zanhole-FTL.exe'
    Copy-Item -LiteralPath $FtlExe -Destination $exe -Force

    # Pick a free, unprivileged port so the test never collides with a real
    # Zan-hole instance on port 53.
    $probe = New-Object System.Net.Sockets.UdpClient(0)
    $port = $probe.Client.LocalEndPoint.Port
    $probe.Dispose()

    # Keep the test API on its own port so it cannot collide with the live
    # service while the integration test is running.
    $apiProbe = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
    $apiProbe.Start()
    $apiPort = ([System.Net.IPEndPoint]$apiProbe.LocalEndpoint).Port
    $apiProbe.Stop()

    $toml = @"
[dns]
port = $port
upstreams = [ "1.1.1.1" ]
hosts = [ "$localAddress $localHost" ]
cnameRecords = [ "$localAlias,$localHost,60" ]

[webserver]
port = "$apiPort"

[files]
gravity = "$($root.Replace('\', '\\'))\\etc/gravity.db"
"@
    Set-Content -LiteralPath (Join-Path $etcDir 'zanhole.toml') -Value $toml -Encoding ascii
    Set-Content -LiteralPath (Join-Path $etcDir 'blocklist.txt') -Value $blocked -Encoding ascii

    # Seed a real gravity.db from the shipped schema so the group/client/list
    # API tests exercise the same tables the web interface uses.
    $gravitySchema = Join-Path $PSScriptRoot '..\templates\gravity.db.sql'
    $gravityDb = Join-Path $etcDir 'gravity.db'
    if (Test-Path -LiteralPath $gravitySchema) {
        $schemaPath = (Resolve-Path -LiteralPath $gravitySchema).Path.Replace('\', '/')
        & $exe sqlite3 -batch $gravityDb ".read '$schemaPath'" 2>&1 | Out-Null
        Check (Test-Path -LiteralPath $gravityDb) 'gravity database seeded from template'
    } else {
        Write-Host "SKIP: gravity schema not found: $gravitySchema"
    }

    Remove-LeftoverService $serviceName
    $null = New-Service -Name $serviceName `
        -BinaryPathName "`"$exe`" --service-name $serviceName" `
        -DisplayName 'Zan-hole FTL integration test' -StartupType Manual
    $envKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$serviceName"
    $environment = @(
        "ZANHOLE_DATA_DIR=$root",
        "ZANHOLE_CONFIG_DIR=$etcDir",
        "ZANHOLE_BIN_DIR=$binDir",
        "ZANHOLE_LOG_DIR=$logDir",
        "ZANHOLE_RUN_DIR=$runDir",
        "ZANHOLE_WEB_ROOT=$wwwDir",
        "ZANHOLE_INSTALL_DIR=$(Join-Path $root 'opt')",
        "ZANHOLE_REPO_DIR=$(Join-Path $root 'repo')"
    )
    # zanhole-FTL forwards `sqlite3` to a real sqlite3 shell; point the service
    # at the system binary when one is available.
    $sqliteExe = (Get-Command sqlite3.exe -ErrorAction SilentlyContinue).Source
    if ($sqliteExe) { $environment += "ZANHOLE_SQLITE=$sqliteExe" }
    New-ItemProperty -Path $envKey -Name Environment -PropertyType MultiString `
        -Value $environment -Force | Out-Null

    # Apply the registration the product installs, so what a real machine gets is
    # what the assertions below read. Without the failure-actions flag the SCM
    # never retries a start that reported an error, and the service stays stopped
    # after a reboot -- takedown of DNS and the web interface at once.
    & $exe __service-register $serviceName 2>&1 | Out-Null
    Check ($LASTEXITCODE -eq 0) 'service registration applied'

    $registered = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
    Check ($registered -and $registered.StartMode -eq 'Auto') `
        "service starts with the system (StartMode=$($registered.StartMode))"

    # The failure-actions flag is a separate service setting, not part of the
    # recovery actions: it is what makes them run for a stop that reported an
    # error instead of only for a process that died without reporting one.
    $nonCrash = (Get-ItemProperty -LiteralPath $envKey -Name FailureActionsOnNonCrashFailures `
        -ErrorAction SilentlyContinue).FailureActionsOnNonCrashFailures
    Check ($nonCrash -eq 1) 'recovery actions also run when a stop reports an error'

    $recovery = (& sc.exe qfailure $serviceName | Out-String)
    Check ($recovery -match '\b86400\b') `
        'the failure counter resets after one day'
    Check ((@([regex]::Matches($recovery, '\b5000\b')).Count -eq 1) -and
           (@([regex]::Matches($recovery, '\b15000\b')).Count -eq 1) -and
           (@([regex]::Matches($recovery, '\b60000\b')).Count -eq 1)) `
        'recovery restarts the service after 5 s, 15 s and 60 s'

    $depend = @((Get-ItemProperty -LiteralPath $envKey -Name DependOnService `
        -ErrorAction SilentlyContinue).DependOnService)
    Check ($depend -contains 'Tcpip' -and $depend -contains 'Afd') `
        "service waits for the network stack (dependencies: $($depend -join ', '))"

    Check $true 'service installed'

    Start-Service -Name $serviceName
    $running = Wait-State 'Running' 30
    Check $running 'service started'

    $answer = Query-Blocked
    Check ($running -and $answer -and $answer.Address -eq '0.0.0.0') `
        "blocked DNS answer for $blocked (rcode=$($answer.Rcode), address=$($answer.Address))"

    # The SCM discards a service's stdout, so the daemon keeps its own record.
    # Without FTL.log a start that fails at boot leaves only a bare "the service
    # failed to start" event and no reason anywhere on the machine.
    $ftlLog = Join-Path $logDir 'FTL.log'
    Check (Test-Path -LiteralPath $ftlLog) 'the service writes its own log'
    if (Test-Path -LiteralPath $ftlLog) {
        $ftlText = Get-Content -LiteralPath $ftlLog -Raw
        Check ($ftlText -match 'zanhole-FTL .* starting') 'FTL.log records the start'
        Check ($ftlText -match 'DNS server listening on port') 'FTL.log records the DNS listener'
    }

    $allowedAnswer = Query-Allowed

    # The day and lifetime counters are kept in a sidecar next to the query
    # history so they survive restarts that the capped history cannot cover.
    $counterFile = Join-Path $root 'zanhole-FTL-counters.json'
    Check (Test-Path -LiteralPath $counterFile) 'day and lifetime counters are persisted'
    Check ($allowedAnswer -and $allowedAnswer.Rcode -eq 0 -and
        $allowedAnswer.Answers -ge 1 -and $allowedAnswer.Address -ne '0.0.0.0') `
        "allowed DNS answer for $allowed via upstream (rcode=$($allowedAnswer.Rcode), address=$($allowedAnswer.Address))"

    $localAnswer = Send-DnsQuery $port $localHost
    Check ($localAnswer -and $localAnswer.Rcode -eq 0 -and
        $localAnswer.Address -eq $localAddress) `
        "local DNS record for $localHost (address=$($localAnswer.Address))"

    $aliasAnswer = Send-DnsQuery $port $localAlias
    Check ($aliasAnswer -and $aliasAnswer.Rcode -eq 0 -and $aliasAnswer.Answers -ge 1) `
        "local CNAME record for $localAlias (answers=$($aliasAnswer.Answers))"

    $apiBase = "http://127.0.0.1:$apiPort"
    $addedRecord = "192.0.2.11 api.integration.test"
    Invoke-RestMethod -Uri "$apiBase/api/config/dns/hosts/$([uri]::EscapeDataString($addedRecord))" `
        -Method Put -TimeoutSec 5 | Out-Null
    $hostRecords = Invoke-RestMethod -Uri "$apiBase/api/config/dns/hosts" -TimeoutSec 5
    Check ($hostRecords.config.dns.hosts -contains $addedRecord) `
        'local DNS record added through the API'
    $detailed = Invoke-RestMethod -Uri "$apiBase/api/config/dns/hosts?detailed=true" -TimeoutSec 5
    Check ($detailed.config.dns.hosts.flags.env_var -eq $false -and
        $detailed.config.dns.hosts.value -contains $addedRecord) `
        'local DNS detail includes the API-added record'
    Invoke-RestMethod -Uri "$apiBase/api/config/dns/hosts/$([uri]::EscapeDataString($addedRecord))" `
        -Method Delete -TimeoutSec 5 | Out-Null
    $hostRecords = Invoke-RestMethod -Uri "$apiBase/api/config/dns/hosts" -TimeoutSec 5
    Check (-not ($hostRecords.config.dns.hosts -contains $addedRecord)) `
        'local DNS record deleted through the API'

    # Blocking a site also blocks its subdomains, so `zanhole query` (and the web
    # search page, which reads the same endpoint) must report the denylisted
    # parent for a subdomain when only the parent itself was added.
    $deniedParent = 'denied.integration.test'
    # The query check below is the assertion for this entry: it only reports an
    # "exact deny" match when the API add reached the blocking engine.
    Invoke-RestMethod -Uri "$apiBase/api/domains/deny/exact" -Method Post `
        -Body (@{ domain = $deniedParent } | ConvertTo-Json) `
        -ContentType 'application/json' -TimeoutSec 5 | Out-Null

    $zanholeExe = Join-Path (Split-Path -Parent $FtlExe) 'zanhole.exe'
    if (Test-Path -LiteralPath $zanholeExe) {
        $queryEnv = @{
            ZANHOLE_DATA_DIR = $root; ZANHOLE_CONFIG_DIR = $etcDir
            ZANHOLE_BIN_DIR = $binDir; ZANHOLE_LOG_DIR = $logDir
            ZANHOLE_RUN_DIR = $runDir; ZANHOLE_WEB_ROOT = $wwwDir
            ZANHOLE_INSTALL_DIR = (Join-Path $root 'opt')
            ZANHOLE_REPO_DIR = (Join-Path $root 'repo')
        }
        $savedQueryEnv = @{}
        foreach ($name in $queryEnv.Keys) {
            $savedQueryEnv[$name] = [Environment]::GetEnvironmentVariable($name)
            [Environment]::SetEnvironmentVariable($name, $queryEnv[$name])
        }
        try {
            $queryOutput = & $zanholeExe -q "www.$deniedParent" 2>&1 | Out-String
        } finally {
            foreach ($name in $savedQueryEnv.Keys) {
                [Environment]::SetEnvironmentVariable($name, $savedQueryEnv[$name])
            }
        }
        Check ($queryOutput -match [regex]::Escape($deniedParent) -and
            $queryOutput -match 'exact deny') `
            "zanhole query reports the denylisted domain for www.$deniedParent"
    } else {
        Write-Host "SKIP: zanhole.exe not found next to $FtlExe"
    }
    Invoke-RestMethod -Uri "$apiBase/api/domains/deny/exact/$deniedParent" -Method Delete `
        -TimeoutSec 5 | Out-Null

    # Restarting the DNS server from the web interface reloads the running
    # resolver instead of taking DNS down.
    $restart = Invoke-WebRequest -Uri "$apiBase/api/action/restartdns" -Method Post `
        -UseBasicParsing -TimeoutSec 5
    Check ($restart.StatusCode -eq 200) 'DNS server restart endpoint answers'
    Start-Sleep -Seconds 2
    $afterRestart = Send-DnsQuery $port $blocked
    Check ($afterRestart -and $afterRestart.Address -eq '0.0.0.0') `
        "blocked DNS answer after an API restart (address=$($afterRestart.Address))"

    # The dashboard's Windows service card reads and controls the service this
    # page is served from. Only start is exercised: a stop or restart takes the
    # test instance down while the rest of the suite needs it.
    $serviceInfo = Invoke-RestMethod -Uri "$apiBase/api/service" -TimeoutSec 5
    Check ($serviceInfo.supported -eq $true -and $serviceInfo.installed -eq $true -and
        $serviceInfo.running -eq $true -and $serviceInfo.is_service_process -eq $true) `
        "service status reports the running test service (state='$($serviceInfo.state)', name='$($serviceInfo.name)')"
    $serviceStart = Invoke-RestMethod -Uri "$apiBase/api/action/service/start" -Method Post `
        -ContentType 'application/json' -Body '{}' -TimeoutSec 5
    Check ($serviceStart.action -eq 'start' -and $serviceStart.accepted -eq $true -and
        $serviceStart.running -eq $true) 'start is accepted for the running service'

    # Dashboard/sidebar status reporting.
    $blockingState = Invoke-RestMethod -Uri "$apiBase/api/dns/blocking" -TimeoutSec 5
    Check ($blockingState.blocking -eq 'enabled') `
        "blocking status reports enabled (got '$($blockingState.blocking)')"
    $ftlInfo = Invoke-RestMethod -Uri "$apiBase/api/info/ftl" -TimeoutSec 5
    Check ($ftlInfo.ftl.pid -gt 0 -and $ftlInfo.ftl.database.groups -ge 1) `
        'FTL info reports a live PID and database counts'
    $dbDomains = $ftlInfo.ftl.database.domains
    $dbRegex = $ftlInfo.ftl.database.regex
    Check ($null -ne $dbDomains.allowed.enabled -and $null -ne $dbDomains.allowed.total -and
        $null -ne $dbDomains.denied.enabled -and $null -ne $dbDomains.denied.total -and
        $null -ne $dbRegex.allowed.enabled -and $null -ne $dbRegex.allowed.total -and
        $null -ne $dbRegex.denied.enabled -and $null -ne $dbRegex.denied.total) `
        'FTL info reports domain and regex counts with total and enabled values'
    # The interface overview page reads /api/network/gateway and calls
    # toUpperCase() on every interface's state, so a missing state leaves the
    # page on its spinner with nothing rendered.
    $network = Invoke-RestMethod -Uri "$apiBase/api/network/gateway?detailed=true" -TimeoutSec 5
    Check (@($network.interfaces).Count -ge 1) `
        "interface overview reports at least one interface (got $(@($network.interfaces).Count))"
    $missingState = @($network.interfaces | Where-Object { [string]::IsNullOrEmpty($_.state) })
    Check ($missingState.Count -eq 0) 'every interface reports a state for the overview page'
    $missingStats = @($network.interfaces | Where-Object {
        $null -eq $_.stats.rx_bytes.value -or $null -eq $_.stats.tx_bytes.value -or
        $null -eq $_.stats.rx_packets -or $null -eq $_.stats.tx_packets -or
        $null -eq $_.stats.rx_errors -or $null -eq $_.stats.tx_errors
    })
    Check ($missingStats.Count -eq 0) `
        'every interface reports RX/TX counters and error counts for the statistics section'
    $missingRates = @($network.interfaces | Where-Object {
        $null -eq $_.stats.rx_rate.value -or $null -eq $_.stats.tx_rate.value -or
        [string]::IsNullOrEmpty($_.stats.rx_rate.unit) -or [string]::IsNullOrEmpty($_.stats.tx_rate.unit)
    })
    Check ($missingRates.Count -eq 0) 'every interface reports live RX/TX throughput rates'

    $systemInfo = Invoke-RestMethod -Uri "$apiBase/api/info/system" -TimeoutSec 5
    Check ($systemInfo.system.memory.ram.total -gt 0 -and
        $systemInfo.system.cpu.nprocs -ge 1) `
        'system info reports memory and CPU count'
    # The sidebar sysinfo block calls toFixed() on these; missing values threw
    # and aborted the rest of the update.
    Check ($null -ne $systemInfo.system.cpu.'%cpu' -and
        $null -ne $systemInfo.system.ftl.'%cpu' -and
        $null -ne $systemInfo.system.ftl.'%mem' -and
        $systemInfo.system.cpu.'%cpu' -ge 0 -and
        $systemInfo.system.ftl.'%cpu' -ge 0 -and
        $systemInfo.system.ftl.'%mem' -ge 0) `
        "system info reports CPU and FTL usage (cpu=$([math]::Round($systemInfo.system.cpu.'%cpu', 1))%, ftl=$([math]::Round($systemInfo.system.ftl.'%cpu', 1))%/$([math]::Round($systemInfo.system.ftl.'%mem', 2))%)"
    $statusInfo = Invoke-RestMethod -Uri "$apiBase/api/info/status" -TimeoutSec 5
    Check ($statusInfo.blocking -eq 'enabled' -and $statusInfo.queries.frequency -ge 0 -and
        $statusInfo.system.memory.ram.total -gt 0 -and
        $statusInfo.system.cpu.nprocs -ge 1) `
        'status snapshot reports blocking, query frequency, memory and CPU'
    $timedDisable = Invoke-RestMethod -Uri "$apiBase/api/dns/blocking" -Method Post `
        -Body '{"blocking":false,"timer":120}' -ContentType 'application/json' -TimeoutSec 5
    Check ($timedDisable.blocking -eq 'disabled' -and $timedDisable.timer -gt 110) `
        "timed disable reports the remaining timer (got $($timedDisable.timer))"
    $statusInfo = Invoke-RestMethod -Uri "$apiBase/api/info/status" -TimeoutSec 5
    Check ($statusInfo.blocking -eq 'disabled' -and $statusInfo.timer -gt 100) `
        "status snapshot reports the blocking countdown (got $($statusInfo.timer))"
    Invoke-RestMethod -Uri "$apiBase/api/dns/blocking" -Method Post `
        -Body '{"blocking":true,"timer":null}' -ContentType 'application/json' -TimeoutSec 5 | Out-Null
    $statusInfo = Invoke-RestMethod -Uri "$apiBase/api/info/status" -TimeoutSec 5
    Check ($statusInfo.blocking -eq 'enabled' -and $null -eq $statusInfo.timer) `
        'status snapshot clears the timer when blocking is re-enabled'

    # The sidebar status is pushed over server-sent events: the stream stays
    # open while other requests are answered, and a blocking change arrives on
    # its own instead of waiting for a poll.
    $streamClient = [System.Net.Sockets.TcpClient]::new()
    $streamClient.NoDelay = $true
    $streamClient.ReceiveTimeout = 5000
    $streamClient.Connect('127.0.0.1', $apiPort)
    $stream = $streamClient.GetStream()
    $streamRequest = "GET /api/dns/blocking/stream HTTP/1.1`r`nHost: 127.0.0.1`r`nAccept: text/event-stream`r`n`r`n"
    $streamBytes = [System.Text.Encoding]::ASCII.GetBytes($streamRequest)
    $stream.Write($streamBytes, 0, $streamBytes.Length)
    $streamText = Read-SocketText $stream '"blocking":"enabled"'
    Check ($streamText -match 'HTTP/1.1 200' -and $streamText -match 'text/event-stream' -and
        $streamText -match '"blocking":"enabled"') `
        'status stream opens with the current blocking state'
    $concurrentStart = Get-Date
    $concurrentStatus = Invoke-RestMethod -Uri "$apiBase/api/info/status" -TimeoutSec 5
    $concurrentSeconds = ((Get-Date) - $concurrentStart).TotalSeconds
    Check ($concurrentStatus.blocking -eq 'enabled' -and $concurrentSeconds -lt 3) `
        "other requests are served while the status stream is open ($([math]::Round($concurrentSeconds, 2)) s)"
    Invoke-RestMethod -Uri "$apiBase/api/dns/blocking" -Method Post `
        -Body '{"blocking":false,"timer":null}' -ContentType 'application/json' -TimeoutSec 5 | Out-Null
    $streamText = Read-SocketText $stream '"blocking":"disabled"'
    Check ($streamText -match '"blocking":"disabled"') `
        'status stream pushes a blocking change without polling'
    Invoke-RestMethod -Uri "$apiBase/api/dns/blocking" -Method Post `
        -Body '{"blocking":true,"timer":null}' -ContentType 'application/json' -TimeoutSec 5 | Out-Null
    $streamText = Read-SocketText $stream '"blocking":"enabled"'
    Check ($streamText -match '"blocking":"enabled"') `
        'status stream pushes the re-enabled state'
    # Shut the stream down instead of only dropping the object: the server keeps
    # the handler and the connection alive for a client it has not seen leave,
    # and that handler then competes with the next connections and the stop.
    try { $stream.Dispose() } catch { }
    try { $streamClient.Client.Shutdown([System.Net.Sockets.SocketShutdown]::Both) } catch { }
    $streamClient.Close()
    # Browsers abort connections routinely (a tab closed mid-request, a stream
    # dropped); those must not leave the accept loop waiting on a client that is
    # already gone.
    for ($i = 0; $i -lt 25; $i++) {
        $aborted = [System.Net.Sockets.TcpClient]::new()
        try {
            $aborted.Connect('127.0.0.1', $apiPort)
            $abortedStream = $aborted.GetStream()
            $partial = [System.Text.Encoding]::ASCII.GetBytes("GET /admin/login HTTP/1.1`r`nHost: 127.0.0.1`r`n")
            $abortedStream.Write($partial, 0, $partial.Length)
            $aborted.Client.LingerState = [System.Net.Sockets.LingerOption]::new($true, 0)
        } catch { }
        $aborted.Close()
    }
    $afterAborts = Invoke-WebRequest -Uri "$apiBase/admin/login" -UseBasicParsing -TimeoutSec 5
    Check ($afterAborts.StatusCode -eq 200) `
        'web server keeps accepting after aborted connections'
    $metrics = Invoke-RestMethod -Uri "$apiBase/api/info/metrics" -TimeoutSec 5
    Check ($metrics.metrics.dns.cache.size -gt 0) `
        'DNS cache metrics report the cache size'
    Check ($metrics.metrics.dns.cache.content -is [System.Array]) `
        'DNS cache content is an array'
    $replies = $metrics.metrics.dns.replies
    $replyTotal = $replies.local + $replies.forwarded + $replies.optimized +
        $replies.unanswered + $replies.auth
    Check ($replies.sum -eq $replyTotal -and $replyTotal -gt 0) `
        "DNS reply metrics sum the reply counters (got $replyTotal)"

    # System settings: the idle logout timer is offered with all four choices.
    $systemPage = Invoke-WebRequest -Uri "$apiBase/admin/settings/system" `
        -UseBasicParsing -TimeoutSec 5
    Check ($systemPage.Content -match 'idleLogoutSelect' -and
        $systemPage.Content -match 'Never log out' -and
        $systemPage.Content -match 'value="2"' -and $systemPage.Content -match 'value="5"' -and
        $systemPage.Content -match 'value="10"') `
        'system settings offer the idle logout timer'
    $utilsScript = Invoke-WebRequest -Uri "$apiBase/admin/scripts/js/utils.js" `
        -UseBasicParsing -TimeoutSec 5
    Check ($utilsScript.Content -match 'idle_logout_minutes') `
        'web interface ships the idle logout timer'

    # Help page: reachable directly and linked from the sidebar on every page.
    $helpPage = Invoke-WebRequest -Uri "$apiBase/admin/help" -UseBasicParsing -TimeoutSec 5
    Check ($helpPage.StatusCode -eq 200 -and
        $helpPage.Content -match '<h1>Help</h1>' -and
        $helpPage.Content -match 'Why a blocked domain still opens') `
        'help page explains why blocked domains can still open'
    $helpScript = Invoke-WebRequest -Uri "$apiBase/admin/scripts/js/footer.js" `
        -UseBasicParsing -TimeoutSec 5
    Check ($helpScript.Content -match '/admin/help') `
        'sidebar links to the help page'
    $dnsSettingsPage = Invoke-WebRequest -Uri "$apiBase/admin/settings/dns" `
        -UseBasicParsing -TimeoutSec 5
    Check ($dnsSettingsPage.Content -match 'dns\.monitor\.enabled' -and
        $dnsSettingsPage.Content -match 'dns\.monitor\.adapters') `
        'DNS settings offer adapter DNS monitoring'
    Check ($utilsScript.Content -match 'idleKeepAliveTimer') `
        'web interface keeps the session alive when logout is disabled'

    # Local DNS settings: the DNS server can be restarted from this page.
    $dnsRecordsPage = Invoke-WebRequest -Uri "$apiBase/admin/settings/dnsrecords" `
        -UseBasicParsing -TimeoutSec 5
    Check ($dnsRecordsPage.Content -match 'id="restartdns"' -and
        $dnsRecordsPage.Content -match 'Restart DNS Server') `
        'local DNS settings offer restarting the DNS server'
    $dnsRecordsScript = Invoke-WebRequest `
        -Uri "$apiBase/admin/scripts/js/settings-dns-records.js" -UseBasicParsing -TimeoutSec 5
    Check ($dnsRecordsScript.Content -match '/action/restartdns') `
        'local DNS settings script calls the restart endpoint'
    Check ($dnsRecordsScript.Content -match 'function editHosts' -and
        $dnsRecordsScript.Content -match 'edithosts') `
        'local DNS settings allow editing existing records in place'

    # Update Gravity: the page must expose the alert and output elements the
    # upstream script toggles, and the action endpoint must answer with the
    # update log as text so the page has something to display.
    $gravityPage = Invoke-WebRequest -Uri "$apiBase/admin/gravity" -UseBasicParsing -TimeoutSec 5
    Check ($gravityPage.Content -match 'id="alertInfo"' -and
        $gravityPage.Content -match 'id="alertSuccess"' -and
        $gravityPage.Content -match '<pre id="output" class="d-none"') `
        'gravity page exposes the update status elements'
    $gravityScript = Invoke-WebRequest -Uri "$apiBase/admin/scripts/js/gravity.js" `
        -UseBasicParsing -TimeoutSec 5
    Check ($gravityScript.Content -match '#alertInfo' -and
        $gravityScript.Content -match '#alertSuccess' -and
        $gravityScript.Content -match 'classList.remove\("d-none"\)') `
        'gravity script toggles the same status elements'
    $gravityRun = Invoke-WebRequest -Uri "$apiBase/api/action/gravity" -Method Post `
        -UseBasicParsing -TimeoutSec 90
    Check ($gravityRun.StatusCode -eq 200 -and $gravityRun.Headers['Content-Type'] -match 'text/plain' -and
        $gravityRun.Content.Length -gt 0 -and $gravityRun.Content -notmatch "`r`n") `
        'gravity update reports its status as text'
    # The log is streamed with chunked encoding so the page can render each line
    # while gravity is still running.
    $gravityClient = [System.Net.Sockets.TcpClient]::new()
    $gravityClient.NoDelay = $true
    $gravityClient.ReceiveTimeout = 120000
    $gravityClient.Connect('127.0.0.1', $apiPort)
    $gravityStream = $gravityClient.GetStream()
    $gravityRequest = "POST /api/action/gravity HTTP/1.1`r`nHost: 127.0.0.1`r`nContent-Length: 0`r`nConnection: close`r`n`r`n"
    $gravityBytes = [System.Text.Encoding]::ASCII.GetBytes($gravityRequest)
    $gravityStream.Write($gravityBytes, 0, $gravityBytes.Length)
    $gravityWire = Read-SocketText $gravityStream '0\r\n\r\n' 120000
    $gravityClient.Close()
    Check ($gravityWire -match 'HTTP/1.1 200' -and $gravityWire -match 'Transfer-Encoding: chunked') `
        'gravity output is streamed while the update runs'

    # Login page: footer.js must not clear the marker login.js sets, otherwise
    # the page polls the API while signed out, gets 401s and reloads in a loop.
    $loginPage = Invoke-WebRequest -Uri "$apiBase/admin/login" -UseBasicParsing -TimeoutSec 5
    Check ($loginPage.Content -match 'data-apiurl="/api"') `
        'login page carries the API base for its requests'
    Check ($loginPage.Content -match 'C\+\+ port of the Zan-hole software') `
        'login page identifies this build as the C++ port'
    Check ($loginPage.Content -match 'Zan-hole\. Version \d+\.\d+\.\d+') `
        'login page names the Zan-hole build version'
    Check ($loginPage.Content -match 'scripts/js/login\.js') 'login page ships the login script'
    # Cache busting: every local script and stylesheet URL carries the build
    # stamp as a query string so an open tab cannot keep running stale code.
    Check ($loginPage.Content -match 'href="/admin/style/zan-hole\.css\?v=\d+"') `
        'stylesheets carry a build stamp'
    Check ($loginPage.Content -match 'src="/admin/scripts/js/utils\.js\?v=\d+"') `
        'scripts carry a build stamp'
    Check ($loginPage.Content -notmatch '(?:href|src)="/admin/[^"]+\.(?:css|js)"') `
        'no local asset is referenced without a build stamp'
    $assetStamp = [regex]::Match($loginPage.Content, 'zan-hole\.css\?v=(\d+)').Groups[1].Value
    $stampedCss = Invoke-WebRequest -Uri "$apiBase/admin/style/zan-hole.css?v=$assetStamp" `
        -UseBasicParsing -TimeoutSec 5
    Check ($assetStamp -ne '' -and $stampedCss.StatusCode -eq 200 -and
        $stampedCss.Content -match 'restart-dns-selector') `
        'stylesheets are still served with a build stamp'
    $autoTheme = Invoke-WebRequest -Uri "$apiBase/admin/style/themes/default-auto.css?v=$assetStamp" `
        -UseBasicParsing -TimeoutSec 5
    Check ($autoTheme.Content -match 'default-light\.css\?v=\d+' -and
        $autoTheme.Content -match 'default-dark\.css\?v=\d+') `
        'stylesheet imports carry the build stamp'
    # The modern skin is appended to every page for the default themes and is
    # served like any other stylesheet.
    Check ($loginPage.Content -match 'style/modern\.css\?v=\d+') `
        'pages load the modern skin'
    $modernCss = Invoke-WebRequest -Uri "$apiBase/admin/style/modern.css?v=$assetStamp" `
        -UseBasicParsing -TimeoutSec 5
    Check ($modernCss.StatusCode -eq 200 -and $modernCss.Headers['Content-Type'] -match 'text/css' -and
        $modernCss.Content -match '--ph-surface') `
        'modern skin is served'
    $footerScript = Invoke-WebRequest -Uri "$apiBase/admin/scripts/js/footer.js" `
        -UseBasicParsing -TimeoutSec 5
    Check ($footerScript.Content -match '_isLoginPage \?\?=' -and
        $footerScript.Content -notmatch '_isLoginPage = false') `
        'footer script preserves the login-page marker set by login.js'
    Check ($footerScript.Content -match 'new EventSource' -and
        $footerScript.Content -match '/dns/blocking/stream') `
        'sidebar status subscribes to pushed blocking updates'
    Check ($footerScript.Content -match 'BroadcastChannel' -and
        $footerScript.Content -match 'zanhole-blocking') `
        'footer script shares the blocking state between open tabs'
    Check ($footerScript.Content -match 'renderSidebarSystem\(data\.system\)' -and
        $footerScript.Content -match 'data\.queries\.frequency') `
        'sidebar status updates from every streamed snapshot'
    # Light/dark toggle: applied in <head> before the first paint, remembered
    # per browser, and limited to the default themes which have two variants.
    Check ($loginPage.Content -match '<script src="/admin/scripts/js/theme\.js\?v=\d+"></script>') `
        'pages apply the remembered light/dark preference before painting'
    $themeScript = Invoke-WebRequest -Uri "$apiBase/admin/scripts/js/theme.js" `
        -UseBasicParsing -TimeoutSec 5
    Check ($themeScript.StatusCode -eq 200 -and $themeScript.Content -match 'zanhole-theme' -and
        $themeScript.Content -match 'localStorage' -and
        $themeScript.Content -match '/admin/style/themes/') `
        'theme script swaps the default theme stylesheet'
    Check ($themeScript.Content -match 'STATES = \["light", "dark", "auto"\]' -and
        $themeScript.Content -match 'prefers-color-scheme') `
        'theme script cycles light, dark and the system preference'
    Check ($themeScript.Content -match 'addEventListener\("change"' -and
        $themeScript.Content -match 'zanhole:appearance') `
        'auto appearance follows system changes live'
    Check ($themeScript.Content -match 'addEventListener\("load"') `
        'theme colours are refreshed after the stylesheet applied'
    Check ($footerScript.Content -match 'circle-half-stroke' -and
        $footerScript.Content -match 'ZANHOLE_THEME\.nextState') `
        'footer toggle offers the system appearance'
    Check ($modernCss.Content -match 'html\[data-theme="dark"\] body' -and
        $modernCss.Content -match 'html:not\(\[data-theme="light"\]\) body\.default-auto') `
        'modern skin follows the stored light/dark preference'
    Check ($footerScript.Content -match 'addThemeToggle' -and
        $footerScript.Content -match 'ZANHOLE_THEME\.toggle') `
        'footer script adds the light/dark toggle'
    # An expired session must not reload the page: the dashboard keeps its
    # counters live from the public status feed instead.
    $indexScript = Invoke-WebRequest -Uri "$apiBase/admin/scripts/js/index.js" `
        -UseBasicParsing -TimeoutSec 5
    Check ($footerScript.Content -notmatch 'location\.reload\(\)' -and
        $footerScript.Content -match 'session-expired-notice' -and
        $footerScript.Content -match 'session-expired-signin') `
        'an expired session no longer reloads the page'
    Check ($indexScript.Content -match 'updatePublicCounters' -and
        $indexScript.Content -match '/stats/today') `
        'dashboard counters fall back to the public stats feed'
    Check ($indexScript.Content -match 'applyChartTheme' -and
        $indexScript.Content -match 'zanhole:appearance') `
        'dashboard charts repaint when the appearance changes'
    # Web root: the C++ port keeps a status landing page listing the engine
    # state, the API path and the original plus port copyrights.
    $rootPage = Invoke-WebRequest -Uri "$apiBase/" -UseBasicParsing -TimeoutSec 5
    Check ($rootPage.StatusCode -eq 200 -and $rootPage.Content -match 'Zan-hole FTL' -and
        $rootPage.Content -match 'DNS filtering engine is running' -and
        $rootPage.Content -match 'REST API is available under') `
        'web root serves the FTL status page'
    Check ($rootPage.Content -match 'Copyright \(C\) 2017 Pi-hole, LLC' -and
        $rootPage.Content -match 'Copyright \(c\) 2026-2027 Charles McDonald') `
        'status page carries the original and port copyrights'
    $rootVersion = [regex]::Match($rootPage.Content, 'id="ftl-version">([^<]+)<')
    $rootBuildDate = [regex]::Match($rootPage.Content, 'id="build-date">([A-Z][a-z]{2}\s+\d{1,2} \d{4})<')
    Check ($rootVersion.Success -and $rootVersion.Groups[1].Value -eq $ftlInfo.ftl.version -and
        $rootBuildDate.Success) `
        "status page shows the FTL version and build date ($($rootVersion.Groups[1].Value), $($rootBuildDate.Groups[1].Value))"
    $todayQueries = [regex]::Match($rootPage.Content, 'id="queries-today">([\d,]+)<')
    $todayBlocked = [regex]::Match($rootPage.Content, 'id="blocked-today">([\d,]+)<')
    Check ($todayQueries.Success -and $todayBlocked.Success -and
        [int]($todayQueries.Groups[1].Value -replace ',', '') -ge 1 -and
        [int]($todayBlocked.Groups[1].Value -replace ',', '') -ge 1) `
        "status page reports today's queries and blocks (queries=$($todayQueries.Groups[1].Value), blocked=$($todayBlocked.Groups[1].Value))"
    Check ($rootPage.Content -notmatch 'http-equiv="refresh"') `
        'status page does not reload itself'
    Check ($rootPage.Content -match 'api/stats/today') `
        'status page updates its counters in place'
    $todayApi = Invoke-RestMethod -Uri "$apiBase/api/stats/today" -TimeoutSec 5
    Check ($todayApi.queries -ge 1 -and $todayApi.blocked -ge 1) `
        "today counters are served without a session (queries=$($todayApi.queries), blocked=$($todayApi.blocked))"
    $loginInfo = Invoke-RestMethod -Uri "$apiBase/api/info/login" -TimeoutSec 5
    Check ($loginInfo.https_port -eq 0) `
        'login page can read the login info without a session'
    $queriesPage = Invoke-WebRequest -Uri "$apiBase/admin/queries" -UseBasicParsing -TimeoutSec 5
    Check ($queriesPage.Content -match 'id="clear-queries"') `
        'query log offers clearing the recent queries'
    $dashboard = Invoke-WebRequest -Uri "$apiBase/admin/" -UseBasicParsing -TimeoutSec 5
    $dashboardScript = Invoke-WebRequest -Uri "$apiBase/admin/scripts/js/index.js" `
        -UseBasicParsing -TimeoutSec 5
    Check ($dashboard.Content -match 'id="clear-queries"' -and
        $dashboardScript.Content -match '#clear-queries' -and
        $dashboardScript.Content -match 'method: "DELETE"') `
        'dashboard offers clearing the recent queries'
    Check ($dashboard.Content -match 'id="clear-queries-result"' -and
        $dashboard.Content -match 'id="clear-queries-count"' -and
        $dashboardScript.Content -match '#clear-queries-count"\)\.text\(' -and
        $dashboardScript.Content -match '#clear-queries-result"\)\.removeClass\("hidden"\)') `
        'dashboard keeps the number of removed queries visible'
    Check ($dashboard.Content -match 'id="service-control"' -and
        $dashboard.Content -match 'id="service-start"' -and
        $dashboard.Content -match 'id="service-stop"' -and
        $dashboard.Content -match 'id="service-restart"' -and
        $dashboardScript.Content -match '/action/service/') `
        'dashboard carries the Windows service card with Start, Stop and Restart'

    # Theme settings: the selector must be populated and the chosen theme
    # substituted into the served pages.
    $themeConfig = Invoke-RestMethod -Uri "$apiBase/api/config/webserver?detailed=true" -TimeoutSec 5
    $theme = $themeConfig.config.webserver.interface.theme
    Check ($theme.type -eq 'enum (string)' -and @($theme.allowed).Count -ge 5 -and
        $theme.value) "theme setting is an enum with allowed values (got '$($theme.value)')"
    $themeBody = @{ config = @{ webserver = @{ interface = @{ theme = 'default-dark' } } } } |
        ConvertTo-Json -Compress -Depth 6
    Invoke-RestMethod -Uri "$apiBase/api/config" -Method Patch -Body $themeBody `
        -ContentType 'application/json' -TimeoutSec 5 | Out-Null
    $page = Invoke-WebRequest -Uri "$apiBase/admin/settings-api.html" -UseBasicParsing -TimeoutSec 5
    Check ($page.Content -match 'themes/default-dark\.css') `
        'selected theme is served to the web interface'
    $themeBody = @{ config = @{ webserver = @{ interface = @{ theme = 'default-auto' } } } } |
        ConvertTo-Json -Compress -Depth 6
    Invoke-RestMethod -Uri "$apiBase/api/config" -Method Patch -Body $themeBody `
        -ContentType 'application/json' -TimeoutSec 5 | Out-Null

    # Group, client and subscribed-list management through gravity.db.
    $groupName = 'integration-group'
    $groupBody = @{ name = @($groupName); comment = 'integration test'; enabled = $true } |
        ConvertTo-Json -Compress
    $groupResult = Invoke-RestMethod -Uri "$apiBase/api/groups" -Method Post -Body $groupBody `
        -ContentType 'application/json' -TimeoutSec 5
    Check (@($groupResult.processed.success | ForEach-Object { $_.item }) -contains $groupName) `
        'group created through the API'

    $groups = Invoke-RestMethod -Uri "$apiBase/api/groups" -TimeoutSec 5
    $newGroup = @($groups.groups | Where-Object { $_.name -eq $groupName })
    Check ($newGroup.Count -eq 1) 'group listed through the API'
    $newGroupId = if ($newGroup.Count -eq 1) { $newGroup[0].id } else { 1 }

    $clientIp = '192.0.2.77'
    $clientBody = @{ client = @($clientIp); comment = 'integration client'; groups = @($newGroupId) } |
        ConvertTo-Json -Compress
    $clientResult = Invoke-RestMethod -Uri "$apiBase/api/clients" -Method Post -Body $clientBody `
        -ContentType 'application/json' -TimeoutSec 5
    Check (@($clientResult.processed.success | ForEach-Object { $_.item }) -contains $clientIp) `
        'client created through the API'

    $clients = Invoke-RestMethod -Uri "$apiBase/api/clients" -TimeoutSec 5
    $newClient = @($clients.clients | Where-Object { $_.client -eq $clientIp })
    Check ($newClient.Count -eq 1 -and ($newClient[0].groups -contains $newGroupId)) `
        'client group assignment stored through the API'

    $listAddress = 'https://example.com/integration-blocklist.txt'
    $listBody = @{
        address = @($listAddress); comment = 'integration list'; type = 'block'
        groups = @($newGroupId)
    } | ConvertTo-Json -Compress
    $listResult = Invoke-RestMethod -Uri "$apiBase/api/lists" -Method Post -Body $listBody `
        -ContentType 'application/json' -TimeoutSec 5
    Check (@($listResult.processed.success | ForEach-Object { $_.item }) -contains $listAddress) `
        'list created through the API'

    $lists = Invoke-RestMethod -Uri "$apiBase/api/lists" -TimeoutSec 5
    $newList = @($lists.lists | Where-Object { $_.address -eq $listAddress })
    Check ($newList.Count -eq 1 -and $newList[0].type -eq 'block' -and
        ($newList[0].groups -contains $newGroupId)) 'list stored through the API'

    Invoke-RestMethod -Uri "$apiBase/api/lists/$([uri]::EscapeDataString($listAddress))?type=block" `
        -Method Delete -TimeoutSec 5 | Out-Null
    Invoke-RestMethod -Uri "$apiBase/api/clients:batchDelete" -Method Post `
        -Body "[{`"item`":`"$clientIp`"}]" -ContentType 'application/json' -TimeoutSec 5 | Out-Null
    Invoke-RestMethod -Uri "$apiBase/api/groups/$([uri]::EscapeDataString($groupName))" `
        -Method Delete -TimeoutSec 5 | Out-Null
    $groupsAfter = Invoke-RestMethod -Uri "$apiBase/api/groups" -TimeoutSec 5
    Check (@($groupsAfter.groups | Where-Object { $_.name -eq $groupName }).Count -eq 0) `
        'group, client and list deleted through the API'

    # Reset restores the blocklist subscriptions the installer ships.
    $resetResult = Invoke-RestMethod -Uri "$apiBase/api/lists:reset" -Method Post -TimeoutSec 5
    $listsAfterReset = Invoke-RestMethod -Uri "$apiBase/api/lists" -TimeoutSec 5
    $resetLists = @($listsAfterReset.lists)
    $resetAddresses = @($resetLists | ForEach-Object { $_.address })
    Check ($resetResult.reset -eq $true -and $resetLists.Count -eq 2 -and
        @($resetLists | Where-Object { $_.type -eq 'block' }).Count -eq 2 -and
        ($resetAddresses -contains 'https://raw.githubusercontent.com/r0xd4n3t/pihole-adblock-lists/refs/heads/main/pihole_adlists.txt') -and
        ($resetAddresses -contains 'https://raw.githubusercontent.com/x-o-r-r-o/Pi-Hole-Block-Lists/refs/heads/master/mobile-ads.txt')) `
        "subscribed lists reset to the default blocklists (removed $($resetResult.removed))"
    $listsPage = Invoke-WebRequest -Uri "$apiBase/admin/groups/lists" -UseBasicParsing -TimeoutSec 5
    Check ($listsPage.Content -match 'id="resetLists"') `
        'subscribed lists page offers resetting to default'
    Check ($listsPage.Content -match '<th>Domains</th>') `
        'subscribed lists page shows a domains column'
    $listsScript = Invoke-WebRequest -Uri "$apiBase/admin/scripts/js/groups-lists.js" `
        -UseBasicParsing -TimeoutSec 5
    Check ($listsScript.Content -match 'formatDomainCount' -and
        $listsScript.Content -match 'blocked</span>' -and
        $listsScript.Content -match 'allowed</span>') `
        'subscribed lists page renders blocked and allowed domain counts'

    $network = $null
    $deadline = (Get-Date).AddSeconds(10)
    do {
        try {
            $network = Invoke-RestMethod -Uri "http://127.0.0.1:$apiPort/api/network/devices" `
                -TimeoutSec 2
            break
        } catch {
            Start-Sleep -Milliseconds 500
        }
    } while ((Get-Date) -lt $deadline)
    $networkIps = @($network.devices | ForEach-Object { $_.ips } | ForEach-Object { $_.ip })
    Check ($networkIps -contains '127.0.0.1') `
        'network devices include the DNS client (127.0.0.1)'

    # Clearing the recent queries empties the log and the counters derived
    # from it, and reports how many records were dropped.
    $recentBefore = Invoke-RestMethod -Uri "$apiBase/api/queries?length=5" -TimeoutSec 5
    $summaryBefore = Invoke-RestMethod -Uri "$apiBase/api/stats/summary" -TimeoutSec 5
    $clearResult = Invoke-RestMethod -Uri "$apiBase/api/queries" -Method Delete -TimeoutSec 5
    Check ($recentBefore.recordsTotal -ge 1 -and $clearResult.cleared -ge 1) `
        "query log reports the number of cleared queries (got $($clearResult.cleared))"
    $recentAfter = Invoke-RestMethod -Uri "$apiBase/api/queries?length=5" -TimeoutSec 5
    Check ($recentAfter.recordsTotal -eq 0) 'query log is empty after clearing'
    # Clearing the log must not reset the dashboard counters: they come from the
    # separate lifetime totals, not from the history that was just dropped.
    $summaryAfter = Invoke-RestMethod -Uri "$apiBase/api/stats/summary" -TimeoutSec 5
    Check ($summaryBefore.queries.total -ge 1 -and
        $summaryAfter.queries.total -ge $summaryBefore.queries.total -and
        $summaryAfter.queries.blocked -ge $summaryBefore.queries.blocked) `
        "dashboard counters survive clearing the query log (total $($summaryBefore.queries.total) -> $($summaryAfter.queries.total))"
    # The root page tiles are counted per query instead of scanning the history
    # ring, so they keep their values after the log is cleared.
    $rootAfterClear = Invoke-WebRequest -Uri "$apiBase/" -UseBasicParsing -TimeoutSec 5
    $rootTodayQueries = [regex]::Match($rootAfterClear.Content, 'id="queries-today">([\d,]+)<')
    $rootTodayBlocked = [regex]::Match($rootAfterClear.Content, 'id="blocked-today">([\d,]+)<')
    Check ($rootTodayQueries.Success -and $rootTodayBlocked.Success -and
        [int]($rootTodayQueries.Groups[1].Value -replace ',', '') -ge 1 -and
        [int]($rootTodayBlocked.Groups[1].Value -replace ',', '') -ge 1) `
        "root page today counters survive clearing the log (queries=$($rootTodayQueries.Groups[1].Value), blocked=$($rootTodayBlocked.Groups[1].Value))"
    # The same day counters are available through the API so pages other than
    # the root status page can show them; they survive clearing the log too.
    $todaySummary = Invoke-RestMethod -Uri "$apiBase/api/stats/summary" -TimeoutSec 5
    Check ($null -ne $todaySummary.today -and $todaySummary.today.queries -ge 1 -and
        $todaySummary.today.blocked -ge 1 -and $todaySummary.today.start -gt 0 -and
        $todaySummary.today.queries -eq [int]($rootTodayQueries.Groups[1].Value -replace ',', '')) `
        "summary exposes today's counters (queries=$($todaySummary.today.queries), blocked=$($todaySummary.today.blocked))"

    # The dashboard's Stop button queues the stop in a helper process, because a
    # stop ends the process that would have to answer the request. The helper
    # then has to wait for FTL to close its sockets, which took longer than 30 s
    # on a loaded machine, so the budget is 90 s.
    Invoke-RestMethod -Uri "$apiBase/api/action/service/stop" -Method Post `
        -ContentType 'application/json' -Body '{}' -TimeoutSec 5 | Out-Null
    Check (Wait-State 'Stopped' 90) 'service stopped by the dashboard API'
    Start-Service -Name $serviceName
    Check (Wait-State 'Running' 60) 'service started again after the API stop'

    # A running service can restart itself: the helper waits for the stop and
    # starts it again, so the process id changes.
    $pidBefore = (Get-CimInstance Win32_Service -Filter "Name='$serviceName'").ProcessId
    Invoke-RestMethod -Uri "$apiBase/api/action/service/restart" -Method Post `
        -ContentType 'application/json' -Body '{}' -TimeoutSec 5 | Out-Null
    $restarted = $false
    for ($i = 0; $i -lt 30; $i++) {
        $serviceNow = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
        if ($serviceNow.State -eq 'Running' -and $serviceNow.ProcessId -gt 0 -and
            $serviceNow.ProcessId -ne $pidBefore) {
            $restarted = $true
            break
        }
        Start-Sleep -Seconds 1
    }
    Check $restarted `
        "service restarted by the dashboard API (pid $pidBefore -> $((Get-CimInstance Win32_Service -Filter "Name='$serviceName'").ProcessId))"
    $answer2 = Query-Blocked
    Check ($answer2 -and $answer2.Address -eq '0.0.0.0') `
        "blocked DNS answer after restart (rcode=$($answer2.Rcode), address=$($answer2.Address))"

    $allowedAnswer2 = Query-Allowed
    Check ($allowedAnswer2 -and $allowedAnswer2.Rcode -eq 0 -and
        $allowedAnswer2.Answers -ge 1 -and $allowedAnswer2.Address -ne '0.0.0.0') `
        "allowed DNS answer after restart (rcode=$($allowedAnswer2.Rcode), address=$($allowedAnswer2.Address))"

    # Sessions slide forward on activity: with "Never log out" selected the web
    # interface must not end at a fixed deadline while its pages keep polling.
    # A short lifetime makes that observable without waiting half an hour.
    $sessionRoot = Join-Path $root 'session-test'
    $sessionEtc = Join-Path $sessionRoot 'etc'
    New-Item -ItemType Directory -Force -Path @(
        $sessionEtc, (Join-Path $sessionRoot 'bin'),
        (Join-Path $sessionRoot 'run'), (Join-Path $sessionRoot 'log')) | Out-Null
    $sessionDnsProbe = New-Object System.Net.Sockets.UdpClient(0)
    $sessionDnsPort = $sessionDnsProbe.Client.LocalEndPoint.Port
    $sessionDnsProbe.Dispose()
    $sessionApiProbe = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
    $sessionApiProbe.Start()
    $sessionApiPort = ([System.Net.IPEndPoint]$sessionApiProbe.LocalEndpoint).Port
    $sessionApiProbe.Stop()
    $sessionToml = @"
[dns]
port = $sessionDnsPort
upstreams = [ "1.1.1.1" ]

[webserver]
port = "$sessionApiPort"

[webserver.api]
password = "session-test"

[webserver.session]
timeout = 4

[files]
gravity = "$($sessionEtc.Replace('\', '\\'))\gravity.db"
"@
    Set-Content -LiteralPath (Join-Path $sessionEtc 'zanhole.toml') -Value $sessionToml `
        -Encoding ascii

    $sessionEnv = @{
        ZANHOLE_DATA_DIR = $sessionRoot; ZANHOLE_CONFIG_DIR = $sessionEtc
        ZANHOLE_BIN_DIR = (Join-Path $sessionRoot 'bin')
        ZANHOLE_LOG_DIR = (Join-Path $sessionRoot 'log')
        ZANHOLE_RUN_DIR = (Join-Path $sessionRoot 'run')
        ZANHOLE_WEB_ROOT = $wwwDir; ZANHOLE_INSTALL_DIR = (Join-Path $root 'opt')
        ZANHOLE_REPO_DIR = (Join-Path $root 'repo')
    }
    $savedEnv = @{}
    foreach ($name in $sessionEnv.Keys) {
        $savedEnv[$name] = [Environment]::GetEnvironmentVariable($name)
        [Environment]::SetEnvironmentVariable($name, $sessionEnv[$name])
    }
    $sessionProcess = $null
    try {
        $sessionProcess = Start-Process -FilePath $exe -ArgumentList '-f' -PassThru `
            -WindowStyle Hidden `
            -RedirectStandardOutput (Join-Path $sessionRoot 'log\session.out') `
            -RedirectStandardError (Join-Path $sessionRoot 'log\session.err')
        $sessionBase = "http://127.0.0.1:$sessionApiPort"
        $deadline = (Get-Date).AddSeconds(30)
        $ready = $false
        do {
            try {
                Invoke-WebRequest -Uri "$sessionBase/api/auth" -UseBasicParsing -TimeoutSec 2 |
                    Out-Null
                $ready = $true
            } catch {
                if ($_.Exception.Response -and [int]$_.Exception.Response.StatusCode -eq 401) {
                    $ready = $true
                } else {
                    Start-Sleep -Milliseconds 300
                }
            }
        } while (-not $ready -and (Get-Date) -lt $deadline)
        Check $ready 'password-protected session test instance started'

        $login = Invoke-WebRequest -Uri "$sessionBase/api/auth" -Method Post `
            -Body '{"password":"session-test"}' -ContentType 'application/json' `
            -UseBasicParsing -TimeoutSec 5
        $sessionId = ($login.Content | ConvertFrom-Json).session.sid
        Check ($login.StatusCode -eq 200 -and $sessionId) 'password login returns a session id'
        Check ($login.Headers['Set-Cookie'] -match 'Max-Age=4') `
            'login cookie carries the configured session lifetime'

        Start-Sleep -Milliseconds 2400
        $touch = Invoke-WebRequest -Uri "$sessionBase/api/auth" -Headers @{ sid = $sessionId } `
            -UseBasicParsing -TimeoutSec 5
        Check ($touch.Headers['Set-Cookie'] -match 'Max-Age=4') `
            'session cookie is refreshed while the session is active'
        Start-Sleep -Milliseconds 2400
        $later = Invoke-WebRequest -Uri "$sessionBase/api/auth" -Headers @{ sid = $sessionId } `
            -UseBasicParsing -TimeoutSec 5
        Check (($later.Content | ConvertFrom-Json).session.valid) `
            'session survives past its original deadline while active'

        Start-Sleep -Milliseconds 5500
        $expired = $false
        try {
            Invoke-WebRequest -Uri "$sessionBase/api/auth" -Headers @{ sid = $sessionId } `
                -UseBasicParsing -TimeoutSec 5 | Out-Null
        } catch {
            if ($_.Exception.Response -and [int]$_.Exception.Response.StatusCode -eq 401) {
                $expired = $true
            }
        }
        Check $expired 'session expires after the configured inactivity period'
    } finally {
        if ($sessionProcess -and -not $sessionProcess.HasExited) {
            Stop-Process -Id $sessionProcess.Id -Force -ErrorAction SilentlyContinue
            $sessionProcess.WaitForExit(5000) | Out-Null
        }
        foreach ($name in $savedEnv.Keys) {
            [Environment]::SetEnvironmentVariable($name, $savedEnv[$name])
        }
    }
}
catch {
    Write-Fail "unexpected error: $($_.Exception.Message)"
}
finally {
    try { Stop-Service -Name $serviceName -Force -ErrorAction SilentlyContinue } catch { }
    # sc delete fails while a service is still stopping, so wait for it to be
    # gone instead of trusting a fixed delay.
    [void](Wait-State 'Stopped' 90)
    & sc.exe delete $serviceName 2>&1 | Out-Null
    if (Test-Path -LiteralPath $root) {
        for ($i = 0; $i -lt 5; $i++) {
            try {
                Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction Stop
                break
            } catch {
                Start-Sleep -Seconds 1
            }
        }
    }
}

if ($failures -gt 0) {
    Write-Host "FAIL: $failures check(s) failed"
    exit 1
}
Write-Host 'PASS: service install, start, blocked/allowed DNS, and stop/start restart'
exit 0
