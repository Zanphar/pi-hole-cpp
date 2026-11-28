// Platform abstraction (Windows / POSIX paths, privileges, process checks).
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#pragma once

#include <string>
#include <vector>

namespace zanhole {
namespace platform {

bool is_windows();

// True when the current process has administrator/root privileges.
bool is_admin();

// Full path of the running executable.
std::string self_exe();

// Base directory for mutable Zan-hole state.
//   Windows: %ProgramData%\Zan-hole
//   POSIX:   /etc/zanhole
std::string data_dir();

std::string program_data();
std::string hostname();
std::string os_description();
std::string hosts_file();

// Seconds since boot, or 0 when unknown.
long long uptime_seconds();

// Checks whether a process with this PID is still alive.
bool process_alive(long long pid);

// File name of the process with this PID, without its directory: the comm name
// on Linux ("zanhole-FTL"), the image name on Windows ("zanhole-FTL.exe").
// Empty when the name cannot be read, for example because the process belongs
// to another account.
std::string process_name(long long pid);

// Deletes a file, or schedules it for deletion at the next reboot when the
// file is locked (the running uninstaller on Windows).
bool schedule_delete(const std::string& path);

// One network adapter that is currently up, with the DNS servers configured
// for it. `name` is the friendly name shown by Windows (e.g. "Ethernet").
struct NetworkAdapter {
    std::string name;
    std::string description;
    std::vector<std::string> dns_servers;
    // Unicast addresses assigned to this adapter, so a server can listen on it
    // alone. Link-local IPv6 addresses carry no scope id here and cannot be
    // bound, so a caller that binds leaves them out.
    std::vector<std::string> addresses;
};

// Adapters that are currently up, with their configured DNS servers.
std::vector<NetworkAdapter> network_adapters();

// One adapter as the system reports it, whether it is connected or not. Only
// used where the adapter list itself is shown (the DNS monitoring picker); the
// DNS configuration helpers above keep looking at connected adapters alone.
struct NetworkAdapterStatus {
    std::string name;
    std::string description;
    bool connected = false;
    std::vector<std::string> dns_servers;
};

// Every adapter that is connected, and every disconnected adapter that still
// has DNS servers configured (other inactive adapters would only be noise).
std::vector<NetworkAdapterStatus> network_adapter_statuses();

// DNS servers configured for this computer, in the order they are used.
// Empty when the configuration cannot be read.
std::vector<std::string> dns_servers();

// Addresses assigned to this computer's interfaces, including loopback.
std::vector<std::string> local_addresses();

// True when one of the configured DNS servers points at this computer, i.e.
// at the Zan-hole running here. Blocklists can only take effect for clients
// that send their queries to Zan-hole.
bool dns_points_to_local(const std::vector<std::string>& servers,
                         const std::vector<std::string>& local_addresses);

}  // namespace platform
}  // namespace zanhole
