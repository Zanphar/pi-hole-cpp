// Platform abstraction (Windows / POSIX paths, privileges, process checks).
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/platform.hpp"

#include "zanhole/core.hpp"
#include "zanhole/dns_config.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fstream>

#if defined(_WIN32)
// winsock2.h has to come before windows.h
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#else
#include <signal.h>
#include <sys/types.h>
#include <unistd.h>
#endif

namespace zanhole {
namespace platform {

bool is_windows() {
#if defined(_WIN32)
    return true;
#else
    return false;
#endif
}

bool is_admin() {
#if defined(_WIN32)
    BOOL admin = FALSE;
    PSID administrators = nullptr;
    SID_IDENTIFIER_AUTHORITY authority = SECURITY_NT_AUTHORITY;
    if (AllocateAndInitializeSid(&authority, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                 DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &administrators)) {
        CheckTokenMembership(nullptr, administrators, &admin);
        FreeSid(administrators);
    }
    return admin != FALSE;
#else
    return ::geteuid() == 0;
#endif
}

std::string self_exe() {
#if defined(_WIN32)
    std::vector<char> buffer(32768);
    DWORD length = GetModuleFileNameA(nullptr, buffer.data(),
                                      static_cast<DWORD>(buffer.size()));
    if (length > 0) return std::string(buffer.data(), length);
    return "zanhole.exe";
#else
    std::error_code ec;
    auto link = std::filesystem::read_symlink("/proc/self/exe", ec);
    if (!ec) return link.string();
    return "zanhole";
#endif
}

std::string program_data() {
#if defined(_WIN32)
    const char* value = std::getenv("ProgramData");
    if (value && *value) return value;
    const char* system_drive = std::getenv("SystemDrive");
    if (system_drive && *system_drive) return std::string(system_drive) + "\\ProgramData";
    return "C:\\ProgramData";
#else
    return "/etc";
#endif
}

std::string data_dir() {
#if defined(_WIN32)
    return program_data() + "\\Zan-hole";
#else
    return "/etc/zanhole";
#endif
}

std::string hostname() {
#if defined(_WIN32)
    char buffer[256] = {0};
    DWORD size = static_cast<DWORD>(sizeof(buffer));
    if (GetComputerNameA(buffer, &size)) return std::string(buffer, size);
    return "unknown";
#else
    char buffer[256] = {0};
    if (::gethostname(buffer, sizeof(buffer) - 1) == 0) return std::string(buffer);
    return "unknown";
#endif
}

std::string os_description() {
#if defined(_WIN32)
    // `cmd /c ver` is available on every supported Windows version and avoids
    // the deprecated GetVersionEx/RtlGetVersion APIs.
    Proc proc = run_merged({"cmd", "/c", "ver"});
    std::string text = trim(proc.out);
    if (!text.empty()) return text;
    return "Windows";
#else
    std::ifstream release("/etc/os-release");
    std::string line;
    std::string pretty;
    std::string id;
    while (std::getline(release, line)) {
        if (starts_with(line, "PRETTY_NAME=")) {
            pretty = line.substr(12);
            if (pretty.size() >= 2 && pretty.front() == '"' && pretty.back() == '"')
                pretty = pretty.substr(1, pretty.size() - 2);
        } else if (starts_with(line, "ID=")) {
            id = line.substr(3);
        }
    }
    if (!pretty.empty()) return pretty;
    if (!id.empty()) return id;
#if defined(__APPLE__)
    return "macOS";
#else
    return "Linux";
#endif
#endif
}

std::string hosts_file() {
#if defined(_WIN32)
    const char* root = std::getenv("SystemRoot");
    std::string base = (root && *root) ? root : "C:\\Windows";
    return base + "\\System32\\drivers\\etc\\hosts";
#else
    return "/etc/hosts";
#endif
}

long long uptime_seconds() {
#if defined(_WIN32)
    return static_cast<long long>(GetTickCount64() / 1000);
#else
    std::ifstream file("/proc/uptime");
    double seconds = 0;
    if (file >> seconds) return static_cast<long long>(seconds);
    return 0;
#endif
}

bool schedule_delete(const std::string& path) {
#if defined(_WIN32)
    return MoveFileExA(path.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT) != 0;
#else
    return fsx::remove_file(path);
#endif
}

bool process_alive(long long pid) {
    if (pid <= 0) return false;
#if defined(_WIN32)
    // PROCESS_QUERY_LIMITED_INFORMATION is all Windows needs to report the exit
    // code.  A process owned by another account may refuse every access right:
    // the installed service runs as LocalSystem and this shell could not open
    // it at all, which made `zanhole status` call a running FTL dead.  The mask
    // is still the smallest one that works, so it is kept for the callers that
    // are allowed to use it.
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE,
                                 static_cast<DWORD>(pid));
    if (!process) {
        // Windows answers ERROR_INVALID_PARAMETER for a PID that is not there;
        // any other error, access denied above all, means the process exists
        // but is not ours to open.
        return GetLastError() != ERROR_INVALID_PARAMETER;
    }
    DWORD code = 0;
    bool alive = GetExitCodeProcess(process, &code) && code == STILL_ACTIVE;
    CloseHandle(process);
    return alive;
#else
    // kill(pid, 0) probes without signalling.  EPERM means another user owns the
    // process, which is still a running process.
    if (::kill(static_cast<pid_t>(pid), 0) == 0) return true;
    return errno == EPERM;
#endif
}

std::string process_name(long long pid) {
    if (pid <= 0) return {};
#if defined(_WIN32)
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE,
                                 static_cast<DWORD>(pid));
    if (!process) return {};
    std::vector<char> path(32768);
    DWORD size = static_cast<DWORD>(path.size());
    std::string name;
    if (QueryFullProcessImageNameA(process, 0, path.data(), &size))
        name.assign(path.data(), size);
    CloseHandle(process);
    const auto slash = name.find_last_of("\\/");
    return slash == std::string::npos ? name : name.substr(slash + 1);
#elif defined(__linux__)
    auto comm = fsx::read_file("/proc/" + to_str(pid) + "/comm");
    return comm ? trim(*comm) : std::string();
#else
    return {};
#endif
}

#if defined(_WIN32)
namespace {

void add_unique(std::vector<std::string>& values, const std::string& value) {
    if (value.empty()) return;
    if (std::find(values.begin(), values.end(), value) == values.end())
        values.push_back(value);
}

std::string sockaddr_text(const sockaddr* address) {
    if (address == nullptr) return {};
    char buffer[INET6_ADDRSTRLEN] = {0};
    if (address->sa_family == AF_INET) {
        const auto* v4 = reinterpret_cast<const sockaddr_in*>(address);
        if (inet_ntop(AF_INET, &v4->sin_addr, buffer, sizeof(buffer))) return buffer;
    } else if (address->sa_family == AF_INET6) {
        const auto* v6 = reinterpret_cast<const sockaddr_in6*>(address);
        if (inet_ntop(AF_INET6, &v6->sin6_addr, buffer, sizeof(buffer))) return buffer;
    }
    return {};
}

// Addresses of the adapters that are currently up: their DNS servers when
// `dns` is set, otherwise their own unicast addresses.
std::vector<std::string> adapter_addresses(bool dns) {
    std::vector<std::string> values;
    ULONG size = 16 * 1024;
    std::vector<char> buffer(size);
    auto* adapters = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data());
    const ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
                        GAA_FLAG_SKIP_FRIENDLY_NAME;
    ULONG result = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, adapters, &size);
    if (result == ERROR_BUFFER_OVERFLOW) {
        buffer.resize(size);
        adapters = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data());
        result = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, adapters, &size);
    }
    if (result != NO_ERROR) return values;

    for (auto* adapter = adapters; adapter != nullptr; adapter = adapter->Next) {
        if (adapter->OperStatus != IfOperStatusUp) continue;
        if (dns) {
            for (auto* entry = adapter->FirstDnsServerAddress; entry != nullptr;
                 entry = entry->Next)
                add_unique(values, sockaddr_text(entry->Address.lpSockaddr));
        } else {
            for (auto* entry = adapter->FirstUnicastAddress; entry != nullptr;
                 entry = entry->Next)
                add_unique(values, sockaddr_text(entry->Address.lpSockaddr));
        }
    }
    // Windows' placeholder resolvers never answer a query, so they are not
    // part of a working DNS configuration.
    return dns ? dnsconf::without_placeholders(values) : values;
}

std::string wide_to_utf8(const wchar_t* text) {
    if (text == nullptr || *text == L'\0') return {};
    const int length = WideCharToMultiByte(CP_UTF8, 0, text, -1, nullptr, 0, nullptr, nullptr);
    if (length <= 1) return {};
    std::vector<char> buffer(static_cast<std::size_t>(length));
    WideCharToMultiByte(CP_UTF8, 0, text, -1, buffer.data(), length, nullptr, nullptr);
    return std::string(buffer.data());
}

std::vector<NetworkAdapter> windows_network_adapters() {
    std::vector<NetworkAdapter> values;
    ULONG size = 16 * 1024;
    std::vector<char> buffer(size);
    auto* adapters = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data());
    const ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    ULONG result = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, adapters, &size);
    if (result == ERROR_BUFFER_OVERFLOW) {
        buffer.resize(size);
        adapters = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data());
        result = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, adapters, &size);
    }
    if (result != NO_ERROR) return values;

    for (auto* entry = adapters; entry != nullptr; entry = entry->Next) {
        if (entry->OperStatus != IfOperStatusUp) continue;
        NetworkAdapter adapter;
        adapter.name = wide_to_utf8(entry->FriendlyName);
        if (adapter.name.empty() && entry->AdapterName != nullptr) adapter.name = entry->AdapterName;
        adapter.description = wide_to_utf8(entry->Description);
        if (adapter.name.empty()) continue;
        for (auto* dns = entry->FirstDnsServerAddress; dns != nullptr; dns = dns->Next)
            add_unique(adapter.dns_servers, sockaddr_text(dns->Address.lpSockaddr));
        adapter.dns_servers = dnsconf::without_placeholders(adapter.dns_servers);
        // The addresses Windows assigned to this adapter, used when the DNS
        // server is told to listen on this interface alone.
        for (auto* unicast = entry->FirstUnicastAddress; unicast != nullptr;
             unicast = unicast->Next)
            add_unique(adapter.addresses, sockaddr_text(unicast->Address.lpSockaddr));
        values.push_back(adapter);
    }
    return values;
}

// Adapters that are not up right now. Only the disconnected ones are taken from
// here: the same call also returns the filter pseudo adapters Windows layers on
// top of a NIC, and those report themselves as up, so they never appear here.
std::vector<NetworkAdapterStatus> windows_disconnected_adapters() {
    std::vector<NetworkAdapterStatus> values;
    ULONG size = 16 * 1024;
    std::vector<char> buffer(size);
    auto* adapters = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data());
    const ULONG flags =
        GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_INCLUDE_ALL_INTERFACES;
    ULONG result = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, adapters, &size);
    if (result == ERROR_BUFFER_OVERFLOW) {
        buffer.resize(size);
        adapters = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data());
        result = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, adapters, &size);
    }
    if (result != NO_ERROR) return values;

    for (auto* entry = adapters; entry != nullptr; entry = entry->Next) {
        if (entry->OperStatus == IfOperStatusUp) continue;
        NetworkAdapterStatus adapter;
        adapter.name = wide_to_utf8(entry->FriendlyName);
        if (adapter.name.empty()) continue;
        adapter.description = wide_to_utf8(entry->Description);
        adapter.connected = false;
        for (auto* dns = entry->FirstDnsServerAddress; dns != nullptr; dns = dns->Next)
            add_unique(adapter.dns_servers, sockaddr_text(dns->Address.lpSockaddr));
        adapter.dns_servers = dnsconf::without_placeholders(adapter.dns_servers);
        values.push_back(adapter);
    }
    return values;
}

}  // namespace
#else
namespace {

std::vector<std::string> read_resolv_conf() {
    std::vector<std::string> values;
    std::ifstream file("/etc/resolv.conf");
    std::string line;
    while (std::getline(file, line)) {
        line = trim(line);
        if (!starts_with(line, "nameserver")) continue;
        std::string value = trim(line.substr(std::strlen("nameserver")));
        // Drop an IPv6 scope id such as fe80::1%eth0
        const auto zone = value.find('%');
        if (zone != std::string::npos) value.resize(zone);
        if (!value.empty()) values.push_back(value);
    }
    return values;
}

}  // namespace
#endif

std::vector<NetworkAdapter> network_adapters() {
#if defined(_WIN32)
    return windows_network_adapters();
#else
    NetworkAdapter adapter;
    adapter.name = "resolv.conf";
    adapter.description = "System resolver";
    adapter.dns_servers = read_resolv_conf();
    return {adapter};
#endif
}

std::vector<NetworkAdapterStatus> network_adapter_statuses() {
    std::vector<NetworkAdapterStatus> values;
    for (const auto& adapter : network_adapters())
        values.push_back({adapter.name, adapter.description, true, adapter.dns_servers});
#if defined(_WIN32)
    for (auto& adapter : windows_disconnected_adapters()) {
        // A disconnected adapter without DNS servers is not interesting for the
        // monitoring list; the configured ones are what may come back.
        if (adapter.dns_servers.empty()) continue;
        const bool known = std::any_of(values.begin(), values.end(), [&](const auto& other) {
            return other.name == adapter.name;
        });
        if (!known) values.push_back(adapter);
    }
#endif
    return values;
}

std::vector<std::string> dns_servers() {
#if defined(_WIN32)
    std::vector<std::string> values;
    for (const auto& adapter : network_adapters())
        for (const auto& server : adapter.dns_servers) add_unique(values, server);
    return values;
#else
    return read_resolv_conf();
#endif
}

std::vector<std::string> local_addresses() {
    std::vector<std::string> values{"127.0.0.1", "::1"};
#if defined(_WIN32)
    for (const auto& value : adapter_addresses(false)) values.push_back(value);
#endif
    return values;
}

bool dns_points_to_local(const std::vector<std::string>& servers,
                         const std::vector<std::string>& local_addresses) {
    for (const auto& server : servers) {
        if (server == "127.0.0.1" || server == "::1") return true;
        if (std::find(local_addresses.begin(), local_addresses.end(), server) !=
            local_addresses.end())
            return true;
    }
    return false;
}

}  // namespace platform
}  // namespace zanhole
