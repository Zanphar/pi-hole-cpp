// The hotspot engine: applies settings through the Windows mobile hotspot API
// and reports what Windows is actually broadcasting.
//
// The Windows Runtime projection of NetworkOperatorTetheringManager is not
// reachable from a plain C++ build without the SDK's generated headers, and its
// properties live in different interfaces depending on the Windows version
// (Band arrived with 2004, AuthenticationKind later still, and the per-session
// configuration with 24H2).  Rather than pin hand-written vtable layouts to one
// build, the calls are made from Windows PowerShell, which ships with every
// Windows 10 and 11 installation and projects the same API by name.  The script
// is plain text next to the configuration and can be read and audited.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

// WinSock has to come before the IP helper API, which needs its address family
// and address type definitions.
#include <winsock2.h>

#include "zanhole/hotspot/engine.hpp"

#include "zanhole/hotspot/config.hpp"
#include "zanhole/folder_security.hpp"

#include <iphlpapi.h>

#include <cstdlib>
#include <string>
#include <vector>

namespace hotspot {
namespace engine {
namespace {

constexpr wchar_t kEngineScript[] = LR"PS(param(
    [ValidateSet('apply', 'stop', 'status', 'caps', 'sources', 'adapters')][string]$Action = 'status',
    [string]$ConfigPath = ''
)

$ErrorActionPreference = 'Stop'

try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false) } catch { }

function Emit([string]$Key, $Value) {
    [Console]::Out.WriteLine(('{0}={1}' -f $Key, $Value))
}

function Read-HotspotConfig([string]$Path) {
    $map = @{}
    if ([string]::IsNullOrWhiteSpace($Path)) { return $map }
    if (-not (Test-Path -LiteralPath $Path)) { return $map }
    foreach ($line in Get-Content -LiteralPath $Path) {
        $text = $line.Trim()
        if ($text.Length -eq 0) { continue }
        if ($text.StartsWith('[') -or $text.StartsWith(';') -or $text.StartsWith('#')) { continue }
        $split = $text.IndexOf('=')
        if ($split -le 0) { continue }
        $map[$text.Substring(0, $split).Trim().ToLowerInvariant()] = $text.Substring($split + 1).Trim()
    }
    return $map
}

# The values travel as one line each; a name must not be able to add a field.
function Clean-Name([string]$Text) {
    if ($null -eq $Text) { return '' }
    return (($Text -replace '[|\r\n]', ' ').Trim())
}

function Get-CurrentProfile {
    try { return [Windows.Networking.Connectivity.NetworkInformation]::GetInternetConnectionProfile() }
    catch { return $null }
}

# The share source is the adapter, not the Wi-Fi profile: Windows can have
# several profiles on one adapter, and the connection that can be shared is the
# one with internet access.
function Get-SourceProfile([hashtable]$Settings, [switch]$AllowFallback) {
    $wanted = ([string]$Settings['source']).Trim().ToLowerInvariant()
    if ($wanted.Length -eq 0) { return Get-CurrentProfile }
    $fallback = $null
    try {
        foreach ($candidate in [Windows.Networking.Connectivity.NetworkInformation]::GetConnectionProfiles()) {
            $adapter = $candidate.NetworkAdapter
            if ($null -eq $adapter) { continue }
            if (([string]$adapter.NetworkAdapterId).ToLowerInvariant() -ne $wanted) { continue }
            if ($candidate.GetNetworkConnectivityLevel() -eq [Windows.Networking.Connectivity.NetworkConnectivityLevel]::InternetAccess) {
                return $candidate
            }
            if ($null -eq $fallback) { $fallback = $candidate }
        }
    } catch { }
    if ($AllowFallback) {
        if ($null -ne $fallback) { return $fallback }
        return Get-CurrentProfile
    }
    return $null
}

function Find-NetworkAdapter([string]$Id) {
    $wanted = $Id.Trim().ToLowerInvariant()
    if ($wanted.Length -eq 0) { return $null }
    try {
        foreach ($candidate in [Windows.Networking.Connectivity.NetworkInformation]::GetConnectionProfiles()) {
            $adapter = $candidate.NetworkAdapter
            if ($null -ne $adapter -and ([string]$adapter.NetworkAdapterId).ToLowerInvariant() -eq $wanted) {
                return $adapter
            }
        }
    } catch { }
    return $null
}

# CreateFromConnectionProfile(profile, adapter) is the overload that chooses the
# private Wi-Fi adapter.  Without a saved choice Windows picks the adapter.
function Get-Manager([hashtable]$Settings, [switch]$AllowFallback) {
    $profile = Get-SourceProfile $Settings -AllowFallback:$AllowFallback
    if ($null -eq $profile) { return $null }
    $wantedAdapter = ([string]$Settings['adapter']).Trim()
    if ($wantedAdapter.Length -gt 0) {
        $adapter = Find-NetworkAdapter $wantedAdapter
        if ($null -eq $adapter) {
            if ($AllowFallback) {
                return [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]::CreateFromConnectionProfile($profile)
            }
            throw 'The selected Wi-Fi adapter is not available.'
        }
        try {
            return [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]::CreateFromConnectionProfile($profile, $adapter)
        } catch {
            if ($AllowFallback) {
                return [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]::CreateFromConnectionProfile($profile)
            }
            throw ('Windows refused the selected Wi-Fi adapter: ' + (($_.Exception.Message -replace "`r", ' ') -replace "`n", ' '))
        }
    }
    return [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]::CreateFromConnectionProfile($profile)
}

# These two lists are what Windows Settings offers as "Share my internet
# connection from" and as the adapter that broadcasts.  They are emitted with
# an index so several entries survive the key=value transport.
function Write-Sources([int]$StartIndex) {
    $index = $StartIndex
    $seen = @{}
    $defaultProfile = Get-CurrentProfile
    $defaultId = ''
    if ($null -ne $defaultProfile -and $null -ne $defaultProfile.NetworkAdapter) {
        $defaultId = ([string]$defaultProfile.NetworkAdapter.NetworkAdapterId).ToLowerInvariant()
    }
    try {
        foreach ($candidate in [Windows.Networking.Connectivity.NetworkInformation]::GetConnectionProfiles()) {
            $adapter = $candidate.NetworkAdapter
            if ($null -eq $adapter) { continue }
            if ($candidate.GetNetworkConnectivityLevel() -ne [Windows.Networking.Connectivity.NetworkConnectivityLevel]::InternetAccess) { continue }
            $id = ([string]$adapter.NetworkAdapterId).ToLowerInvariant()
            if ($seen.ContainsKey($id)) { continue }
            $seen[$id] = $true
            $kind = 'ethernet'
            if ($candidate.IsWlanConnectionProfile) { $kind = 'wifi' }
            elseif ($candidate.IsWwanConnectionProfile) { $kind = 'mobile' }
            $current = 0
            if ($id -eq $defaultId) { $current = 1 }
            Emit ('source' + $index) ($id + '|' + $kind + '|' + $current + '|' + (Clean-Name $candidate.ProfileName))
            $index++
        }
    } catch { }
    return $index
}

function Write-Adapters([int]$StartIndex) {
    $index = $StartIndex
    $seen = @{}
    $names = @{}
    try {
        foreach ($nic in Get-NetAdapter -Physical -ErrorAction Stop) {
            if ($nic.InterfaceGuid) {
                $guid = ([string]$nic.InterfaceGuid).Trim('{', '}').ToLowerInvariant()
                $names[$guid] = $nic
            }
        }
    } catch { }
    try {
        foreach ($candidate in [Windows.Networking.Connectivity.NetworkInformation]::GetConnectionProfiles()) {
            $adapter = $candidate.NetworkAdapter
            if ($null -eq $adapter) { continue }
            if ([int]$adapter.IanaInterfaceType -ne 71) { continue }
            $id = ([string]$adapter.NetworkAdapterId).ToLowerInvariant()
            if ($seen.ContainsKey($id)) { continue }
            $seen[$id] = $true
            $name = ''
            if ($names.ContainsKey($id)) {
                $name = [string]$names[$id].InterfaceDescription
                if ($name.Length -eq 0) { $name = [string]$names[$id].Name }
            }
            if ($name.Length -eq 0) { $name = [string]$candidate.ProfileName }
            Emit ('adapter' + $index) ($id + '|' + (Clean-Name $name))
            $index++
        }
    } catch { }
    return $index
}

# The async operation's status is not reported reliably from Windows
# PowerShell (it can stay "started" although the hotspot is up), so success is
# read from the state the hotspot actually reaches.
function Wait-TetheringStarted([object]$Manager, [object]$Operation, [int]$Seconds) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $deadline) {
        try {
            if ([int]$Manager.TetheringOperationalState -eq 1) { return }
        } catch { }
        if ($null -ne $Operation -and [int]$Operation.Status -gt 1) {
            throw ('Windows refused the request (0x{0:X8}).' -f $Operation.ErrorCode)
        }
        Start-Sleep -Milliseconds 250
    }
    throw 'Windows did not finish starting the hotspot in time.'
}

function Set-AccessPoint([object]$Target, [string]$Ssid, [string]$Passphrase, [string]$Band, [string]$Security) {
    $Target.Ssid = $Ssid
    $Target.Passphrase = $Passphrase

    $bandName = @{ '2.4' = 'TwoPointFourGigahertz'; '5' = 'FiveGigahertz'; '6' = 'SixGigahertz' }[$Band]
    if ($bandName) {
        try { $bandValue = [System.Enum]::Parse([Windows.Networking.NetworkOperators.TetheringWiFiBand], $bandName) }
        catch { throw 'This version of Windows cannot choose the hotspot band.' }
        $supported = $true
        try { $supported = [bool]$Target.IsBandSupported($bandValue) } catch { $supported = $true }
        if (-not $supported) { throw ('This Wi-Fi adapter cannot broadcast on the ' + $Band + ' GHz band.') }
        try { $Target.Band = $bandValue }
        catch { throw 'This version of Windows cannot choose the hotspot band.' }
    }

    $authName = @{ 'wpa3' = 'Wpa3'; 'wpa3transition' = 'Wpa3TransitionMode' }[$Security]
    if ($authName) {
        try { $authValue = [System.Enum]::Parse([Windows.Networking.NetworkOperators.TetheringWiFiAuthenticationKind], $authName) }
        catch { throw 'This version of Windows cannot choose the hotspot security type.' }
        $supported = $true
        try { $supported = [bool]$Target.IsAuthenticationKindSupported($authValue) } catch { $supported = $true }
        if (-not $supported) { throw 'This Wi-Fi adapter does not support the selected security type.' }
        try { $Target.AuthenticationKind = $authValue }
        catch { throw 'This version of Windows cannot choose the hotspot security type.' }
    }
}

# The two configuration objects take the same fields; only their type name and
# the StartTetheringAsync overload differ.
function New-AccessPoint([string]$Ssid, [string]$Passphrase, [string]$Band, [string]$Security, [switch]$Session) {
    $type = 'Windows.Networking.NetworkOperators.NetworkOperatorTethering'
    if ($Session) { $type += 'Session' }
    $target = New-Object ($type + 'AccessPointConfiguration')
    Set-AccessPoint -Target $target -Ssid $Ssid -Passphrase $Passphrase -Band $Band -Security $Security
    return $target
}

# Windows 11 24H2 and later take the same fields for this run only.  Stopping
# first is not attempted: on some builds StopTetheringAsync never completes,
# while this start still takes over.
function Start-Session([object]$Manager, [string]$Ssid, [string]$Passphrase, [string]$Band, [string]$Security, [string]$Performance) {
    $session = New-AccessPoint -Ssid $Ssid -Passphrase $Passphrase -Band $Band -Security $Security -Session
    if ($Performance -eq 'tethering') {
        try {
            $session.PerformancePriority = [Windows.Networking.NetworkOperators.TetheringWiFiPerformancePriority]::TetheringOverStation
        } catch {
            throw 'This version of Windows cannot prioritise tethering for this run.'
        }
    }
    $operation = $Manager.StartTetheringAsync($session)
    Wait-TetheringStarted $Manager $operation 20
}

function Get-ActiveSsid([object]$Manager) {
    try { return [string]$Manager.CurrentAccessPointConfiguration.Ssid } catch { return '' }
}

try {
    $null = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager, Windows.Networking.NetworkOperators, ContentType = WindowsRuntime]
    $null = [Windows.Networking.Connectivity.NetworkInformation, Windows.Networking.Connectivity, ContentType = WindowsRuntime]

    if ($Action -eq 'caps') {
        $probe = New-Object Windows.Networking.NetworkOperators.NetworkOperatorTetheringAccessPointConfiguration
        foreach ($entry in @(
            @('band_24', 'band', 'TwoPointFourGigahertz'),
            @('band_5', 'band', 'FiveGigahertz'),
            @('band_6', 'band', 'SixGigahertz'))) {
            $value = ''
            try {
                $enumValue = [System.Enum]::Parse([Windows.Networking.NetworkOperators.TetheringWiFiBand], $entry[2])
                $value = [bool]$probe.IsBandSupported($enumValue)
            } catch { $value = '' }
            Emit $entry[0] $value
        }
        foreach ($entry in @(
            @('auth_wpa2', 'auth', 'Wpa2'),
            @('auth_wpa3transition', 'auth', 'Wpa3TransitionMode'),
            @('auth_wpa3', 'auth', 'Wpa3'))) {
            $value = ''
            try {
                $enumValue = [System.Enum]::Parse([Windows.Networking.NetworkOperators.TetheringWiFiAuthenticationKind], $entry[2])
                $value = [bool]$probe.IsAuthenticationKindSupported($enumValue)
            } catch { $value = '' }
            Emit $entry[0] $value
        }
        exit 0
    }

    $settings = Read-HotspotConfig $ConfigPath

    if ($Action -eq 'sources') {
        $null = Write-Sources 0
        exit 0
    }
    if ($Action -eq 'adapters') {
        $null = Write-Adapters 0
        exit 0
    }

    # Status and stop use the default connection when a saved share source is
    # away.  Apply is strict below, so a saved choice is never silently swapped.
    $profile = Get-SourceProfile $settings -AllowFallback
    $manager = $null
    $managerError = ''
    if ($null -ne $profile) {
        # A profile Windows cannot tether (a tunnel or a virtual adapter, for
        # instance) is refused here rather than when tethering starts.
        try {
            $manager = Get-Manager $settings -AllowFallback
        } catch {
            $managerError = (($_.Exception.Message -replace "`r", ' ') -replace "`n", ' ')
        }
    }

    if ($Action -eq 'status') {
        if ($null -eq $manager) {
            Emit 'state' 3
            Emit 'no_network' 1
            if ($managerError.Length -gt 0) { Emit 'manager_error' $managerError }
            $null = Write-Sources 0
            $null = Write-Adapters 0
            try { Emit 'auto_off' ([bool][Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]::IsNoConnectionsTimeoutEnabled()) } catch { }
            exit 0
        }
        Emit 'state' ([int]$manager.TetheringOperationalState)
        Emit 'no_network' 0
        try { Emit 'clients' ([int]$manager.ClientCount) } catch { Emit 'clients' 0 }
        try { Emit 'maxclients' ([int]$manager.MaxClientCount) } catch { Emit 'maxclients' 0 }
        try {
            $current = $manager.GetCurrentAccessPointConfiguration()
            if ($null -ne $current) {
                Emit 'ssid' ([string]$current.Ssid)
                Emit 'live_ssid' ([string]$current.Ssid)
                $bandToken = @{ 'TwoPointFourGigahertz' = '2.4'; 'FiveGigahertz' = '5'; 'SixGigahertz' = '6' }[[string]$current.Band]
                if ($bandToken) { Emit 'live_band' $bandToken }
                $authToken = @{ 'Wpa2' = 'wpa2'; 'Wpa3' = 'wpa3'; 'Wpa3TransitionMode' = 'wpa3transition' }[[string]$current.AuthenticationKind]
                if ($authToken) { Emit 'live_auth' $authToken }
            }
        } catch { }
        $clientIndex = 0
        try {
            foreach ($client in $manager.GetTetheringClients()) {
                $hosts = ''
                try { $hosts = (@($client.HostNames) -join ';') } catch { }
                Emit ('client' + $clientIndex) (([string]$client.MacAddress) + '|' + (Clean-Name $hosts))
                $clientIndex++
            }
        } catch { }
        try { Emit 'auto_off' ([bool][Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]::IsNoConnectionsTimeoutEnabled()) } catch { }
        try { Emit 'capability' ([string][Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]::GetTetheringCapabilityFromConnectionProfile($profile)) } catch { }
        if ($null -ne $profile) {
            Emit 'source' ([string]$profile.NetworkAdapter.NetworkAdapterId)
            Emit 'source_name' (Clean-Name $profile.ProfileName)
        }
        $wantedAdapter = ([string]$settings['adapter']).Trim()
        if ($wantedAdapter.Length -gt 0) {
            Emit 'adapter' $wantedAdapter
            try {
                $nic = Get-NetAdapter -InterfaceGuid ('{' + $wantedAdapter + '}') -ErrorAction Stop
                Emit 'adapter_name' (Clean-Name ([string]$nic.InterfaceDescription))
            } catch { }
        }
        $null = Write-Sources 0
        $null = Write-Adapters 0
        exit 0
    }

    if ($Action -eq 'stop') {
        if ($null -eq $manager) {
            Emit 'state' 0
            exit 0
        }
        if ([int]$manager.TetheringOperationalState -ne 0) {
            try { $null = $manager.StopTetheringAsync() } catch { }
            $deadline = (Get-Date).AddSeconds(20)
            while ([int]$manager.TetheringOperationalState -ne 0 -and (Get-Date) -lt $deadline) {
                Start-Sleep -Milliseconds 250
            }
        }
        if ([int]$manager.TetheringOperationalState -ne 0) {
            Emit 'error' 'Windows did not stop the hotspot; it may now report Unknown. Start or the Windows Settings toggle recovers it.'
            exit 1
        }
        Emit 'state' 0
        exit 0
    }

    # The password arrives on standard input: never on a command line, never in
    # a file.  The caller writes UTF-8 and closes the pipe, so a read to the end
    # returns at once.
    if (-not [Console]::IsInputRedirected) {
        throw 'The password must be supplied on standard input.'
    }
    $reader = New-Object System.IO.StreamReader([Console]::OpenStandardInput(), [System.Text.Encoding]::UTF8)
    $passphrase = $reader.ReadToEnd()
    $reader.Dispose()
    $passphrase = $passphrase.TrimEnd("`r", "`n")

    # Settings are checked before Windows is asked anything, so a bad name or
    # password is reported as such even on a machine with no connection.
    $settings = Read-HotspotConfig $ConfigPath
    $ssid = [string]$settings['ssid']
    $security = ([string]$settings['security']).ToLowerInvariant()
    $band = ([string]$settings['band']).ToLowerInvariant()

    if ($ssid.Length -lt 1 -or $ssid.Length -gt 32) {
        throw 'The network name must be between 1 and 32 characters.'
    }
    if ($passphrase.Length -lt 8 -or $passphrase.Length -gt 63) {
        throw 'The password must be between 8 and 63 characters.'
    }

    # Apply honours the saved share source: if it is away, the user is told
    # instead of the hotspot silently sharing a different connection.
    $profile = Get-SourceProfile $settings
    if ($null -eq $profile) {
        if (([string]$settings['source']).Length -gt 0) {
            Emit 'error' 'The sharing connection selected in the settings is not connected.'
        } else {
            Emit 'error' 'This computer has no internet connection to share.'
        }
        exit 2
    }
    try {
        $manager = Get-Manager $settings
    } catch {
        Emit 'error' (($_.Exception.Message -replace "`r", ' ') -replace "`n", ' ')
        exit 2
    }
    if ($null -eq $manager) {
        Emit 'error' 'This computer has no internet connection to share.'
        exit 2
    }

    # The Windows Settings "automatically turn off" choice is a machine-wide
    # switch, not part of the access point configuration.
    $autoOff = ([string]$settings['auto_off']).ToLowerInvariant()
    if ($autoOff -eq 'on' -or $autoOff -eq 'off') {
        try {
            $wantedTimeout = ($autoOff -eq 'on')
            if ($wantedTimeout) {
                [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]::EnableNoConnectionsTimeout()
            } else {
                [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]::DisableNoConnectionsTimeout()
            }
            # The synchronous call returns before the machine-wide setting has
            # changed, so report success only once Windows agrees.
            $timeoutDeadline = (Get-Date).AddSeconds(4)
            do {
                Start-Sleep -Milliseconds 250
                $timeoutNow = [bool][Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]::IsNoConnectionsTimeoutEnabled()
            } while ($timeoutNow -ne $wantedTimeout -and (Get-Date) -lt $timeoutDeadline)
            if ($timeoutNow -ne $wantedTimeout) {
                throw 'Windows did not change the idle turn-off setting.'
            }
            Emit 'auto_off_set' 1
        } catch {
            Emit 'auto_off_error' (($_.Exception.Message -replace "`r", ' ') -replace "`n", ' ')
        }
    }
    $performance = ([string]$settings['performance']).ToLowerInvariant()
    $usePerformance = ($performance -eq 'tethering')

    $saveError = ''
    $startError = ''
    $lastError = ''
    $started = $false
    $saved = $false

    # Windows Settings shows the configuration Windows saved.  Store the values
    # before starting (re-applying briefly reconfigures a running hotspot, and
    # the start below brings it back) and then start from that configuration;
    # that is what makes Settings keep the name and password instead of calling
    # them a temporary configuration by an app.  The save is asynchronous and
    # its status is not reported by Windows PowerShell, so give it a moment.
    try {
        $accessPoint = New-AccessPoint -Ssid $ssid -Passphrase $passphrase -Band $band -Security $security
        $null = $manager.ConfigureAccessPointAsync($accessPoint)
        Start-Sleep -Seconds 2
        $saved = $true
        Emit 'saved' 1
    } catch {
        $saveError = $_.Exception.Message
        Emit 'save_error' (($_.Exception.Message -replace "`r", ' ') -replace "`n", ' ')
    }

    # Only start from the saved configuration when it was stored.  A refused
    # save goes straight to the per-run form, rather than starting the old
    # configuration and reconfiguring a hotspot that is already broadcasting.
    if ($saved -and -not $usePerformance) {
        try {
            $operation = $manager.StartTetheringAsync()
            Wait-TetheringStarted $manager $operation 20
            $started = $true
        } catch {
            $startError = $_.Exception.Message
        }
    }

    if (-not $started) {
        try {
            Start-Session -Manager $manager -Ssid $ssid -Passphrase $passphrase -Band $band -Security $security -Performance $performance
            $started = $true
            if ($usePerformance) { Emit 'performance' 1 }
        } catch {
            if ($startError.Length -gt 0) { $startError += ' ' + $_.Exception.Message }
            else { $startError = $_.Exception.Message }
        }
    }

    # The requested settings could not be saved and the per-run form was
    # refused.  Start whatever Windows has saved rather than failing, and let
    # the caller report that the requested settings were not used.
    $fallback = $false
    if (-not $started) {
        try {
            $operation = $manager.StartTetheringAsync()
            Wait-TetheringStarted $manager $operation 20
            $started = $true
            $fallback = -not $saved
        } catch {
            $lastError = $_.Exception.Message
        }
    }

    if (-not $started) {
        $details = @($saveError, $startError, $lastError) | Where-Object { $_.Length -gt 0 }
        if (@($details).Count -eq 0) { throw 'Windows did not start the hotspot.' }
        throw ($details -join ' ')
    }

    if ($fallback) { Emit 'fallback' 1 }

    $activeSsid = Get-ActiveSsid $manager
    Emit 'state' ([int]$manager.TetheringOperationalState)
    Emit 'ssid' $activeSsid
    # An unreadable name is not a mismatch: an adapter in access point mode does
    # not always report its own network.
    Emit 'ssid_match' ([bool]($activeSsid.Length -eq 0 -or $activeSsid -eq $ssid))
    try { Emit 'clients' ([int]$manager.ClientCount) } catch { Emit 'clients' 0 }
    try { Emit 'maxclients' ([int]$manager.MaxClientCount) } catch { Emit 'maxclients' 0 }
    exit 0
}
catch {
    Emit 'error' (($_.Exception.Message -replace "`r", ' ') -replace "`n", ' ')
    exit 1
}
)PS";

std::wstring powershell_path() {
    wchar_t directory[MAX_PATH]{};
    const UINT length = GetSystemDirectoryW(directory, MAX_PATH);
    std::wstring path;
    if (length > 0 && length < MAX_PATH) path.assign(directory, length);
    if (!path.empty()) {
        path += L"\\WindowsPowerShell\\v1.0\\powershell.exe";
        if (GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES) return path;
    }
    return L"powershell.exe";
}

std::map<std::string, std::string> parse_fields(const std::string& output) {
    std::map<std::string, std::string> fields;
    std::size_t position = 0;
    while (position <= output.size()) {
        std::size_t end = output.find('\n', position);
        std::string line = output.substr(position, end == std::string::npos ? std::string::npos
                                                                          : end - position);
        position = end == std::string::npos ? output.size() + 1 : end + 1;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) continue;
        if (line.compare(0, 3, "\xEF\xBB\xBF") == 0) line.erase(0, 3);
        const std::size_t equals = line.find('=');
        if (equals == std::string::npos || equals == 0) continue;
        std::string key = line.substr(0, equals);
        std::string value = line.substr(equals + 1);
        // Every key the script emits is a single word, so a banner or a warning
        // printed by PowerShell can never be mistaken for a result.
        if (key.find_first_of(" \t") != std::string::npos) continue;
        fields[key] = value;
    }
    return fields;
}

int field_int(const std::map<std::string, std::string>& fields, const char* key, int fallback) {
    const auto it = fields.find(key);
    if (it == fields.end()) return fallback;
    return std::atoi(it->second.c_str());
}

std::wstring field_text(const std::map<std::string, std::string>& fields, const char* key) {
    const auto it = fields.find(key);
    if (it == fields.end()) return {};
    return trim(widen(it->second));
}

bool field_bool(const std::map<std::string, std::string>& fields, const char* key, bool fallback) {
    const auto it = fields.find(key);
    if (it == fields.end() || it->second.empty()) return fallback;
    return it->second == "1" || it->second == "True" || it->second == "true";
}

bool field_present(const std::map<std::string, std::string>& fields, const char* key) {
    const auto it = fields.find(key);
    return it != fields.end() && !it->second.empty();
}

State state_from(int value) {
    if (value == 1) return State::On;
    if (value == 2) return State::Transitioning;
    if (value == 3) return State::Unknown;
    return State::Off;
}

Status status_from(const std::map<std::string, std::string>& fields) {
    Status status;
    status.state = state_from(field_int(fields, "state", 0));
    status.clients = field_int(fields, "clients", 0);
    status.max_clients = field_int(fields, "maxclients", 0);
    status.ssid = field_text(fields, "ssid");
    status.ssid_match = field_bool(fields, "ssid_match", true);
    status.no_network = field_int(fields, "no_network", 0) != 0;
    status.live_ssid = field_text(fields, "live_ssid");
    status.live_band = field_text(fields, "live_band");
    status.live_auth = field_text(fields, "live_auth");
    status.auto_off = field_bool(fields, "auto_off", false);
    status.capability = field_text(fields, "capability");
    status.source = field_text(fields, "source");
    status.source_name = field_text(fields, "source_name");
    status.adapter = field_text(fields, "adapter");
    status.adapter_name = field_text(fields, "adapter_name");

    for (int index = 0;; ++index) {
        const std::string key = "client" + std::to_string(index);
        if (!field_present(fields, key.c_str())) break;
        const std::string value = fields.at(key);
        const std::size_t bar = value.find('|');
        TetheringClient client;
        client.mac = trim(widen(bar == std::string::npos ? value : value.substr(0, bar)));
        const std::string hosts = bar == std::string::npos ? std::string() : value.substr(bar + 1);
        std::size_t start = 0;
        while (start <= hosts.size()) {
            const std::size_t end = hosts.find(';', start);
            const std::wstring host = trim(widen(hosts.substr(
                start, end == std::string::npos ? std::string::npos : end - start)));
            if (!host.empty()) client.hosts.push_back(host);
            if (end == std::string::npos) break;
            start = end + 1;
        }
        status.client_list.push_back(std::move(client));
    }
    return status;
}

bool ensure_script(std::wstring& error);

bool run_engine(const std::wstring& action, std::map<std::string, std::string>& fields,
                std::wstring& error, const std::string& input = {}) {
    // One engine action at a time, even when the watchdog and the window race.
    // The lock also covers sealing and writing the script, so another action
    // cannot execute a script that is being replaced.
    HANDLE guard = CreateMutexW(nullptr, FALSE, L"Global\\HotspotControlEngine");
    if (guard && WaitForSingleObject(guard, 90000) == WAIT_TIMEOUT) {
        CloseHandle(guard);
        error = L"Another hotspot change is still running. Try again in a moment.";
        return false;
    }
    if (!ensure_script(error)) {
        if (guard) {
            ReleaseMutex(guard);
            CloseHandle(guard);
        }
        return false;
    }

    std::wstring command = L"\"" + powershell_path() + L"\" -NoProfile -NonInteractive "
                           L"-ExecutionPolicy Bypass -File \"" +
                           script_path() + L"\" -Action " + action;
    // Status also needs the saved source and adapter so it can report which
    // connection and Wi-Fi adapter the settings select.
    if (action == L"apply" || action == L"status")
        command += L" -ConfigPath \"" + hotspot::config_path() + L"\"";

    const RunResult run = run_capture(command, action == L"apply" ? 75000 : 30000, input);
    if (guard) {
        ReleaseMutex(guard);
        CloseHandle(guard);
    }

    fields = parse_fields(run.output);

    if (run.launch_error != 0) {
        error = L"Could not start Windows PowerShell: " + error_text(run.launch_error);
        return false;
    }
    if (run.timed_out) {
        error = L"Windows did not answer in time.";
        return false;
    }
    const auto reported = fields.find("error");
    if (reported != fields.end()) {
        error = trim(widen(reported->second));
        if (error.empty()) error = L"Windows refused the request.";
        return false;
    }
    if (run.exit_code != 0) {
        error = L"Windows refused the request (exit code " + std::to_wstring(run.exit_code) + L").";
        return false;
    }
    return true;
}

std::wstring netsh_ssid() {
    const RunResult run = run_capture(L"netsh wlan show interfaces", 15000);
    if (run.exit_code != 0 || run.output.empty()) return {};
    const std::wstring text = widen_oem(run.output);
    std::size_t position = 0;
    while (position < text.size()) {
        std::size_t end = text.find(L'\n', position);
        std::wstring line = text.substr(position, end == std::wstring::npos ? std::wstring::npos
                                                                           : end - position);
        position = end == std::wstring::npos ? text.size() : end + 1;
        line = trim(line);
        if (starts_with(line, L"SSID") && !starts_with(line, L"BSSID")) {
            const std::size_t colon = line.find(L':');
            if (colon != std::wstring::npos) {
                const std::wstring value = trim(line.substr(colon + 1));
                if (!value.empty()) return value;
            }
        }
    }
    return {};
}

bool ensure_script(std::wstring& error) {
    if (!ensure_data_dir(error)) return false;

    const bool elevated = is_elevated();
    const std::wstring dir = data_dir();
    const std::wstring path = script_path();
    const DWORD attributes = GetFileAttributesW(path.c_str());

    // The script is code this program runs, so the folder and the file itself
    // are sealed before either is written or executed.  Sealing needs
    // WRITE_DAC, which a read-only command run by a normal user does not have;
    // it verifies the existing DACL instead and refuses a weak folder or file
    // rather than executing code another user could replace.
    if (elevated) {
        if (!zanhole::restrict_folder_to_administrators(dir, true)) {
            error = L"Could not restrict " + dir + L" to administrators";
            return false;
        }
    } else if (attributes == INVALID_FILE_ATTRIBUTES) {
        error = L"Administrator rights are required to create the hotspot engine script.";
        return false;
    }
    if (attributes != INVALID_FILE_ATTRIBUTES) {
        if ((attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            error = L"Could not replace " + path + L": it is a directory";
            return false;
        }
        if ((attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            // A link can point at a file another user controls, and sealing the
            // link does not seal its target.
            if (!elevated) {
                error = L"The hotspot engine script is not a regular file.";
                return false;
            }
            if (!DeleteFileW(path.c_str())) {
                error = L"Could not replace " + path + L": " + error_text(GetLastError());
                return false;
            }
        } else if (elevated) {
            if (!zanhole::restrict_file_to_administrators(path, true)) {
                error = L"Could not restrict " + path + L" to administrators";
                return false;
            }
        } else if (!zanhole::is_restricted_to_administrators(dir, true) ||
                   !zanhole::is_restricted_to_administrators(path, true)) {
            error = L"The hotspot engine script is not restricted to administrators. "
                    L"Open the Hotspot panel to repair it.";
            return false;
        }
    }

    const std::string contents = narrow(kEngineScript);

    const std::string existing = [] (const std::wstring& file) {
        std::string data;
        HANDLE handle = CreateFileW(file.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                    OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (handle == INVALID_HANDLE_VALUE) return data;
        char buffer[4096];
        DWORD read = 0;
        while (ReadFile(handle, buffer, sizeof(buffer), &read, nullptr) && read > 0) {
            data.append(buffer, read);
        }
        CloseHandle(handle);
        return data;
    }(path);

    if (existing == contents) return true;
    if (!elevated) {
        error = L"Administrator rights are required to update the hotspot engine script.";
        return false;
    }

    HANDLE handle = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                                FILE_ATTRIBUTE_NORMAL, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        error = L"Could not write " + path + L": " + error_text(GetLastError());
        return false;
    }
    DWORD written = 0;
    const bool ok = WriteFile(handle, contents.data(), static_cast<DWORD>(contents.size()),
                              &written, nullptr) != FALSE;
    CloseHandle(handle);
    if (!ok) {
        error = L"Could not write " + path + L".";
        return false;
    }
    return true;
}

}  // namespace

ApplyResult apply(const Config& config) {
    ApplyResult result;
    std::map<std::string, std::string> fields;
    std::wstring error;
    if (!run_engine(L"apply", fields, error, narrow(config.passphrase))) {
        result.error = error;
        return result;
    }
    result.ok = true;
    result.status = status_from(fields);
    if (field_present(fields, "saved")) {
        log_line(L"engine: saved the hotspot for Windows Settings");
    } else if (field_present(fields, "save_error")) {
        // The hotspot runs; only Windows' own copy of the settings is missing,
        // so this is a warning rather than a failed apply.
        const std::wstring note =
            L"Windows did not save the network name and password for its own Settings: " +
            field_text(fields, "save_error");
        if (!result.warning.empty()) result.warning += L"; ";
        result.warning += note;
        log_line(L"engine: " + note);
    }
    if (field_present(fields, "fallback")) {
        // Neither the saved nor the per-run configuration worked, so Windows was
        // asked to start whatever it still had; the hotspot is up, with the old
        // values rather than the ones just requested.
        const std::wstring note =
            L"Windows could not use the requested settings for this run, so the hotspot is "
            L"running with the configuration it had already saved";
        if (!result.warning.empty()) result.warning += L"; ";
        result.warning += note;
        log_line(L"engine: " + note);
    }
    if (field_present(fields, "auto_off_error")) {
        const std::wstring note =
            L"Windows could not change the idle turn-off setting: " +
            field_text(fields, "auto_off_error");
        if (!result.warning.empty()) result.warning += L"; ";
        result.warning += note;
        log_line(L"engine: " + note);
    }
    if (config.performance == L"tethering") {
        // PerformancePriority is a per-session field: it cannot be saved with
        // the access point, so it only exists while this start is in effect.
        const std::wstring note = field_present(fields, "performance")
            ? L"The tethering priority applies to this run only; Windows Settings may show "
              L"the hotspot as temporarily configured"
            : L"Windows did not apply the tethering priority; the hotspot is using its normal "
              L"priority";
        if (!result.warning.empty()) result.warning += L"; ";
        result.warning += note;
        log_line(L"engine: " + note);
    }
    log_line(L"engine: applied \"" + config.ssid + L"\" (" + security_label(config.security) + L", " +
             band_label(config.band) + L")");
    return result;
}

bool stop(std::wstring& error) {
    std::map<std::string, std::string> fields;
    if (!run_engine(L"stop", fields, error)) return false;
    log_line(L"engine: stopped");
    return true;
}

bool query(Status& status) {
    std::map<std::string, std::string> fields;
    std::wstring error;
    if (!run_engine(L"status", fields, error)) {
        status.error = error;
        return false;
    }
    status = status_from(fields);
    return true;
}

bool query_caps(Caps& caps) {
    std::map<std::string, std::string> fields;
    std::wstring error;
    if (!run_engine(L"caps", fields, error)) return false;

    caps.known = field_present(fields, "band_24") || field_present(fields, "band_5") ||
                 field_present(fields, "band_6") || field_present(fields, "auth_wpa3");
    caps.band_24 = field_bool(fields, "band_24", true);
    caps.band_5 = field_bool(fields, "band_5", true);
    caps.band_6 = field_bool(fields, "band_6", true);
    caps.auth_wpa2 = field_bool(fields, "auth_wpa2", true);
    caps.auth_wpa3transition = field_bool(fields, "auth_wpa3transition", true);
    caps.auth_wpa3 = field_bool(fields, "auth_wpa3", true);
    return true;
}

bool query_sources(std::vector<Source>& sources, std::wstring& error) {
    std::map<std::string, std::string> fields;
    if (!run_engine(L"sources", fields, error)) return false;
    sources.clear();
    for (int index = 0;; ++index) {
        const std::string key = "source" + std::to_string(index);
        if (!field_present(fields, key.c_str())) break;
        const std::string value = fields.at(key);
        std::size_t start = 0;
        std::vector<std::string> parts;
        while (start <= value.size()) {
            const std::size_t end = value.find('|', start);
            parts.push_back(value.substr(start, end == std::string::npos ? std::string::npos
                                                                        : end - start));
            if (end == std::string::npos) break;
            start = end + 1;
        }
        if (parts.size() < 4) continue;
        Source source;
        source.id = widen(parts[0]);
        source.kind = widen(parts[1]);
        source.current = parts[2] == "1";
        source.name = widen(parts[3]);
        sources.push_back(std::move(source));
    }
    return true;
}

bool query_adapters(std::vector<Adapter>& adapters, std::wstring& error) {
    std::map<std::string, std::string> fields;
    if (!run_engine(L"adapters", fields, error)) return false;
    adapters.clear();
    for (int index = 0;; ++index) {
        const std::string key = "adapter" + std::to_string(index);
        if (!field_present(fields, key.c_str())) break;
        const std::string value = fields.at(key);
        const std::size_t bar = value.find('|');
        Adapter adapter;
        adapter.id = widen(bar == std::string::npos ? value : value.substr(0, bar));
        adapter.name = widen(bar == std::string::npos ? std::string() : value.substr(bar + 1));
        adapters.push_back(std::move(adapter));
    }
    return true;
}

std::wstring upstream_name() {
    DWORD best = 0;
    const IPAddr destination = 0x01010101;  // 1.1.1.1
    if (GetBestInterface(destination, &best) != NO_ERROR) return L"Not connected";

    ULONG size = 16 * 1024;
    std::vector<unsigned char> buffer(size);
    auto* addresses = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data());
    const ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    ULONG status = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, addresses, &size);
    if (status == ERROR_BUFFER_OVERFLOW) {
        buffer.resize(size);
        addresses = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data());
        status = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, addresses, &size);
    }
    if (status != NO_ERROR) return L"Not connected";

    for (auto* adapter = addresses; adapter; adapter = adapter->Next) {
        if (adapter->IfIndex != best) continue;
        const std::wstring friendly = adapter->FriendlyName ? adapter->FriendlyName : L"";
        if (adapter->IfType == IF_TYPE_IEEE80211) {
            const std::wstring ssid = netsh_ssid();
            if (!ssid.empty()) return L"Wi-Fi \"" + ssid + L"\"";
            return friendly.empty() ? L"Wi-Fi" : L"Wi-Fi (" + friendly + L")";
        }
        if (adapter->IfType == IF_TYPE_ETHERNET_CSMACD) {
            return friendly.empty() ? L"Ethernet" : L"Ethernet (" + friendly + L")";
        }
        return friendly.empty() ? L"Network" : friendly;
    }
    return L"Not connected";
}

}  // namespace engine
}  // namespace hotspot
