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

#include <iphlpapi.h>

#include <cstdlib>
#include <string>
#include <vector>

namespace hotspot {
namespace engine {
namespace {

constexpr wchar_t kEngineScript[] = LR"PS(param(
    [ValidateSet('apply', 'stop', 'status', 'caps')][string]$Action = 'status',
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

function Wait-TetheringOperation($Operation, [int]$Seconds, [switch]$NoResult) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ([int]$Operation.Status -eq 0) {
        if ((Get-Date) -gt $deadline) { throw 'Windows did not finish the request in time.' }
        Start-Sleep -Milliseconds 150
    }
    if ([int]$Operation.Status -ne 1) {
        throw ('Windows refused the request (0x{0:X8}).' -f $Operation.ErrorCode)
    }
    if ($NoResult) { return $null }
    return $Operation.GetResults()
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

# What Windows saves for later; some builds refuse to apply it.
function Start-Persistent([object]$Manager, [string]$Ssid, [string]$Passphrase, [string]$Band, [string]$Security) {
    $accessPoint = New-AccessPoint -Ssid $Ssid -Passphrase $Passphrase -Band $Band -Security $Security
    $null = Wait-TetheringOperation ($Manager.ConfigureAccessPointAsync($accessPoint)) 30 -NoResult
    $null = Wait-TetheringOperation $Manager.StartTetheringAsync() 45 -NoResult
}

# Windows 11 24H2 and later take the same fields for this session only.  A
# refused or incomplete operation is thrown by Wait-TetheringOperation, so a
# caller only has to catch.
function Start-Session([object]$Manager, [string]$Ssid, [string]$Passphrase, [string]$Band, [string]$Security) {
    if ([int]$Manager.TetheringOperationalState -ne 0) {
        $null = Wait-TetheringOperation $Manager.StopTetheringAsync() 25 -NoResult
    }
    $session = New-AccessPoint -Ssid $Ssid -Passphrase $Passphrase -Band $Band -Security $Security -Session
    $null = Wait-TetheringOperation ($Manager.StartTetheringAsync($session)) 45 -NoResult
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

    $profile = [Windows.Networking.Connectivity.NetworkInformation]::GetInternetConnectionProfile()
    $manager = $null
    $managerError = ''
    if ($null -ne $profile) {
        # A profile Windows cannot tether (a tunnel or a virtual adapter, for
        # instance) is refused here rather than when tethering starts.
        try {
            $manager = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]::CreateFromConnectionProfile($profile)
        } catch {
            $managerError = ($_.Exception.Message -replace 'Exception calling .*?argument\(s\): ', '')
        }
    }

    if ($Action -eq 'status') {
        if ($null -eq $manager) {
            Emit 'state' 0
            Emit 'no_network' 1
            exit 0
        }
        Emit 'state' ([int]$manager.TetheringOperationalState)
        Emit 'no_network' 0
        try { Emit 'clients' ([int]$manager.ClientCount) } catch { Emit 'clients' 0 }
        try { Emit 'maxclients' ([int]$manager.MaxClientCount) } catch { Emit 'maxclients' 0 }
        try {
            $current = $manager.CurrentAccessPointConfiguration
            if ($null -ne $current) { Emit 'ssid' $current.Ssid }
        } catch { }
        exit 0
    }

    if ($Action -eq 'stop') {
        if ($null -ne $manager -and [int]$manager.TetheringOperationalState -ne 0) {
            $null = Wait-TetheringOperation $manager.StopTetheringAsync() 25 -NoResult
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

    if ($null -eq $manager) {
        if ($managerError.Length -gt 0) {
            Emit 'error' ('This computer has no connection Windows can share. ' + $managerError)
        } else {
            Emit 'error' 'This computer has no internet connection to share.'
        }
        exit 2
    }

    if ([int]$manager.TetheringOperationalState -ne 0) {
        $null = Wait-TetheringOperation $manager.StopTetheringAsync() 25 -NoResult
    }

    $failure = ''
    $started = $false

    try {
        Start-Persistent -Manager $manager -Ssid $ssid -Passphrase $passphrase -Band $band -Security $security
        $started = $true
    } catch {
        $failure = $_.Exception.Message
    }

    $activeSsid = Get-ActiveSsid $manager

    if (-not $started) {
        try {
            Start-Session -Manager $manager -Ssid $ssid -Passphrase $passphrase -Band $band -Security $security
            $activeSsid = Get-ActiveSsid $manager
        } catch {
            if ($failure.Length -gt 0) { throw ($failure + ' ' + $_.Exception.Message) }
            throw $_.Exception.Message
        }
    } elseif ($activeSsid.Length -gt 0 -and $activeSsid -ne $ssid) {
        # Windows started the hotspot but kept its own saved name.  Try the
        # per-session form, and put the running hotspot back if that is
        # refused; the mismatch is reported as ssid_match=false below.
        try {
            Start-Session -Manager $manager -Ssid $ssid -Passphrase $passphrase -Band $band -Security $security
            $activeSsid = Get-ActiveSsid $manager
        } catch {
            try {
                if ([int]$manager.TetheringOperationalState -eq 0) {
                    $null = Wait-TetheringOperation $manager.StartTetheringAsync() 45 -NoResult
                }
            } catch { }
            $activeSsid = Get-ActiveSsid $manager
        }
    }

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
    return it->second == "True" || it->second == "true";
}

bool field_present(const std::map<std::string, std::string>& fields, const char* key) {
    const auto it = fields.find(key);
    return it != fields.end() && !it->second.empty();
}

State state_from(int value) {
    if (value == 1) return State::On;
    if (value == 2) return State::Transitioning;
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
    return status;
}

bool ensure_script(std::wstring& error);

bool run_engine(const std::wstring& action, std::map<std::string, std::string>& fields,
                std::wstring& error, const std::string& input = {}) {
    if (!ensure_script(error)) return false;

    std::wstring command = L"\"" + powershell_path() + L"\" -NoProfile -NonInteractive "
                           L"-ExecutionPolicy Bypass -File \"" +
                           script_path() + L"\" -Action " + action;
    if (action == L"apply") command += L" -ConfigPath \"" + hotspot::config_path() + L"\"";

    // One apply at a time, even when the watchdog and the window race.
    HANDLE guard = CreateMutexW(nullptr, FALSE, L"Global\\HotspotControlEngine");
    if (guard) WaitForSingleObject(guard, 90000);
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
    const std::string contents = narrow(kEngineScript);
    const std::wstring path = script_path();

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
