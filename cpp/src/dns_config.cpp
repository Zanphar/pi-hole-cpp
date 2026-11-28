// DNS configuration check and repair.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/dns_config.hpp"

#include "zanhole/core.hpp"
#include "zanhole/platform.hpp"

#include <algorithm>
#include <array>
#include <cstring>

#if defined(_WIN32)
// winsock2.h has to come before windows.h
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#else
#include <arpa/inet.h>
#endif

namespace zanhole {
namespace dnsconf {

namespace {

void push_unique(std::vector<std::string>& values, const std::string& value) {
    if (value.empty()) return;
    if (std::find(values.begin(), values.end(), value) == values.end())
        values.push_back(value);
}

bool resolves_to_zanhole(const std::string& server,
                        const std::vector<std::string>& local_addresses) {
    return platform::dns_points_to_local({server}, local_addresses);
}

// Where the queries of one address family go. Windows asks a family's resolvers
// in the order they are configured, so the first usable one decides; the servers
// behind it only answer when it does not, which is a fallback and not a bypass.
enum class FamilyUse {
    none,     // no usable resolver: nothing is configured for this family
    zanhole,  // the first resolver Windows asks is this Zan-hole
    other,    // the first resolver Windows asks is someone else
};

FamilyUse family_use(const std::vector<std::string>& servers,
                     const std::vector<std::string>& local_addresses) {
    for (const auto& server : without_placeholders(servers)) {
        return resolves_to_zanhole(server, local_addresses) ? FamilyUse::zanhole
                                                            : FamilyUse::other;
    }
    return FamilyUse::none;
}

}  // namespace

bool is_placeholder_server(const std::string& server) {
    std::string value = trim(server);
    // A scope index names the interface, not a different address.
    const auto zone = value.find('%');
    if (zone != std::string::npos) value.resize(zone);
    if (value.empty()) return false;

    in6_addr address{};
    if (inet_pton(AF_INET6, value.c_str(), &address) != 1) return false;

    // Parsing first means every spelling of an address is compared: the
    // canonical fec0:0:0:ffff::1 and the expanded form are the same 16 bytes.
    static const std::array<in6_addr, 3> placeholders = [] {
        std::array<in6_addr, 3> values{};
        inet_pton(AF_INET6, "fec0:0:0:ffff::1", &values[0]);
        inet_pton(AF_INET6, "fec0:0:0:ffff::2", &values[1]);
        inet_pton(AF_INET6, "fec0:0:0:ffff::3", &values[2]);
        return values;
    }();
    for (const auto& placeholder : placeholders) {
        if (std::memcmp(&address, &placeholder, sizeof(address)) == 0) return true;
    }
    return false;
}

std::vector<std::string> without_placeholders(const std::vector<std::string>& servers) {
    std::vector<std::string> values;
    for (const auto& server : servers) {
        if (is_placeholder_server(server)) continue;
        push_unique(values, trim(server));
    }
    return values;
}

std::string server_text(const Adapter& adapter) {
    const std::vector<std::string> servers = adapter.servers();
    if (!servers.empty()) return join(servers, ", ");
    // Printing "no DNS server" next to three addresses would be confusing, and
    // those addresses are the only thing Windows has to show for this state.
    if (adapter.configured_servers().empty()) return "no DNS server";
    return "no DNS server (Windows lists fec0:0:0:ffff::1-3)";
}

std::string issue_text(const Adapter& adapter, const Issue& issue) {
    std::string text = adapter.name + " (" + server_text(adapter) + ")";
    if (!issue.problem.empty()) text += ": " + issue.problem;
    return text;
}

std::vector<std::string> issue_lines(const std::vector<Adapter>& adapters,
                                     const std::vector<std::string>& local_addresses) {
    std::vector<std::string> lines;
    for (const auto& issue : scan(adapters, local_addresses)) {
        for (const auto& adapter : adapters) {
            if (adapter.name != issue.adapter) continue;
            lines.push_back(issue_text(adapter, issue));
            break;
        }
    }
    return lines;
}

std::vector<std::string> Adapter::configured_servers() const {
    std::vector<std::string> values;
    for (const auto& server : v4) push_unique(values, trim(server));
    for (const auto& server : v6) push_unique(values, trim(server));
    return values;
}

std::vector<std::string> Adapter::servers() const {
    return without_placeholders(configured_servers());
}

ResolverList default_resolvers() {
    // Cloudflare answers on both families, and Windows only asks the second
    // server when Zan-hole does not answer, so filtering is not bypassed while
    // the service runs.
    ResolverList list;
    list.backup_v4 = "1.1.1.1";
    list.backup_v6 = "2606:4700:4700::1111";
    return list;
}

const char* status_text(Status status) {
    switch (status) {
        case Status::ok:
            return "OK";
        case Status::no_fallback:
            return "NO FALLBACK";
        case Status::no_servers:
            return "NO DNS";
        case Status::foreign:
            return "BYPASS";
        case Status::mixed:
            return "MIXED";
    }
    return "UNKNOWN";
}

Status classify(const Adapter& adapter, const std::vector<std::string>& local_addresses) {
    const std::vector<std::string> configured = adapter.servers();
    if (configured.empty()) {
        // Windows lists its placeholder addresses on an interface that has no
        // IPv6 resolver of its own. They are not a setting: nothing is stored
        // for them, and neither netsh nor Set-DnsClientServerAddress resets
        // them. So this is the same as having nothing configured.
        return Status::no_servers;
    }

    // Each family is read in the order Windows uses it, so `zanhole dns --set`
    // with a backup resolver is an ordinary setup rather than a mixed one.
    const FamilyUse v4 = family_use(adapter.v4, local_addresses);
    const FamilyUse v6 = family_use(adapter.v6, local_addresses);
    const auto is_zanhole = [&](const std::string& server) {
        return resolves_to_zanhole(server, local_addresses);
    };
    if (v4 != FamilyUse::other && v6 != FamilyUse::other) {
        // Zan-hole answers first, but with nothing behind it a stopped or
        // disabled service leaves this computer without any resolver at all.
        const bool has_fallback =
            std::any_of(configured.begin(), configured.end(),
                        [&](const std::string& server) { return !is_zanhole(server); });
        return has_fallback ? Status::ok : Status::no_fallback;
    }

    // A family starts somewhere else. With no Zan-hole in the list nothing is
    // filtered at all; with Zan-hole later in it the queries can still reach
    // another resolver first, so it is worth a look.
    return std::any_of(configured.begin(), configured.end(), is_zanhole) ? Status::mixed
                                                                         : Status::foreign;
}

std::vector<Issue> scan(const std::vector<Adapter>& adapters,
                        const std::vector<std::string>& local_addresses) {
    std::vector<Issue> issues;
    for (const auto& adapter : adapters) {
        Issue issue;
        issue.adapter = adapter.name;
        issue.status = classify(adapter, local_addresses);
        issue.servers = adapter.configured_servers();
        switch (issue.status) {
            case Status::ok:
            case Status::no_servers:
                continue;
            case Status::no_fallback:
                // This adapter already sends its queries to Zan-hole, so adding
                // the fallback changes no filtering decision: every adapter in
                // this state is repaired, not only the current way out — a
                // laptop must not keep a Wi-Fi adapter that loses DNS the moment
                // it is used instead of Ethernet.
                issue.fix_v4 = family_use(adapter.v4, local_addresses) == FamilyUse::zanhole;
                issue.fix_v6 = family_use(adapter.v6, local_addresses) == FamilyUse::zanhole;
                issue.problem =
                    "Zan-hole is the only resolver, so a stopped service takes DNS down "
                    "with it";
                break;
            case Status::foreign:
                issue.fix_v4 =
                    adapter.default_route && !without_placeholders(adapter.v4).empty();
                issue.fix_v6 =
                    adapter.default_route && !without_placeholders(adapter.v6).empty();
                issue.problem = adapter.default_route
                                    ? "Queries from this computer bypass Zan-hole"
                                    : "Does not use Zan-hole, but this adapter has no default "
                                      "route, so it is left alone";
                break;
            case Status::mixed:
                // Only the family that starts at another resolver has to change:
                // a backup behind Zan-hole is what --set configured on purpose.
                issue.fix_v4 = family_use(adapter.v4, local_addresses) == FamilyUse::other;
                issue.fix_v6 = family_use(adapter.v6, local_addresses) == FamilyUse::other;
                issue.problem = "Zan-hole is configured, but another resolver is asked first";
                break;
        }
        issues.push_back(std::move(issue));
    }
    return issues;
}

std::string Command::text() const {
    std::string out;
    for (const auto& arg : argv) {
        if (!out.empty()) out += ' ';
        // The adapter name is one argument to netsh; quote it for the reader.
        if (arg.find(' ') != std::string::npos)
            out += '"' + arg + '"';
        else
            out += arg;
    }
    return out;
}

std::vector<std::string> ResolverList::servers() const {
    std::vector<std::string> values;
    for (const auto& server : {primary_v4, backup_v4, primary_v6, backup_v6})
        if (!server.empty()) values.push_back(server);
    return values;
}

std::string ResolverList::text() const {
    return join(servers(), ", ");
}

bool is_resolver_address(const std::string& value, bool ipv6) {
    const std::string text = trim(value);
    if (text.empty()) return false;
    // A scope index (fe80::1%12) names the interface, not a different server;
    // netsh would need it quoted differently on every adapter, so it is refused.
    if (ipv6 && text.find('%') != std::string::npos) return false;
    unsigned char address[16] = {0};
    return inet_pton(ipv6 ? AF_INET6 : AF_INET, text.c_str(), address) == 1;
}

std::vector<Command> set_commands(const std::string& adapter, const ResolverList& list) {
    std::vector<Command> commands;
    const auto add_family = [&](bool ipv6, const std::string& primary,
                                const std::string& backup) {
        if (primary.empty()) return;
        Command set;
        set.argv = {"netsh", "interface", ipv6 ? "ipv6" : "ipv4", "set", "dnsservers",
                    "name=" + adapter, "source=static", "address=" + primary,
                    "register=primary", "validate=no"};
        commands.push_back(std::move(set));
        if (backup.empty()) return;
        Command add;
        add.argv = {"netsh", "interface", ipv6 ? "ipv6" : "ipv4", "add", "dnsservers",
                    "name=" + adapter, "address=" + backup, "index=2", "validate=no"};
        commands.push_back(std::move(add));
    };
    add_family(false, list.primary_v4, list.backup_v4);
    add_family(true, list.primary_v6, list.backup_v6);
    return commands;
}

std::vector<Command> fix_commands(const Issue& issue, const ResolverList& resolvers) {
    std::vector<Command> commands;
    if (!issue.fixable()) return commands;

    // A family that starts somewhere else is set to Zan-hole first; a family
    // that already starts at Zan-hole only gains the fallback (`add` keeps it
    // first). An empty backup (`--backup none`) adds nothing, so an adapter
    // deliberately left with Zan-hole alone is not rewritten.
    const bool fallback_only = issue.status == Status::no_fallback;
    for (const bool ipv6 : {false, true}) {
        if (ipv6 ? !issue.fix_v6 : !issue.fix_v4) continue;
        const std::string& primary = ipv6 ? resolvers.primary_v6 : resolvers.primary_v4;
        const std::string& backup = ipv6 ? resolvers.backup_v6 : resolvers.backup_v4;
        if (!fallback_only) {
            Command set;
            set.argv = {"netsh", "interface", ipv6 ? "ipv6" : "ipv4", "set", "dnsservers",
                        "name=" + issue.adapter, "source=static", "address=" + primary,
                        "register=primary", "validate=no"};
            commands.push_back(std::move(set));
        }
        if (backup.empty()) continue;
        Command add;
        add.argv = {"netsh", "interface", ipv6 ? "ipv6" : "ipv4", "add", "dnsservers",
                    "name=" + issue.adapter, "address=" + backup, "index=2",
                    "validate=no"};
        commands.push_back(std::move(add));
    }
    return commands;
}

#if defined(_WIN32)
namespace {

std::string utf8(const wchar_t* text) {
    if (text == nullptr || *text == L'\0') return {};
    const int length = WideCharToMultiByte(CP_UTF8, 0, text, -1, nullptr, 0, nullptr, nullptr);
    if (length <= 1) return {};
    std::vector<char> buffer(static_cast<std::size_t>(length));
    WideCharToMultiByte(CP_UTF8, 0, text, -1, buffer.data(), length, nullptr, nullptr);
    return std::string(buffer.data());
}

std::string address_text(const sockaddr* address) {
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

std::vector<Adapter> windows_adapters() {
    std::vector<Adapter> values;
    ULONG size = 32 * 1024;
    std::vector<char> buffer(size);
    auto* entries = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data());
    // The gateway list tells whether an adapter is a real way out of this
    // computer. Without it a resolver on a VPN or virtual adapter would look
    // like something that has to be replaced with Zan-hole.
    const ULONG flags =
        GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_INCLUDE_GATEWAYS;
    ULONG result = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, entries, &size);
    if (result == ERROR_BUFFER_OVERFLOW) {
        buffer.resize(size);
        entries = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data());
        result = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, entries, &size);
    }
    if (result != NO_ERROR) return values;

    for (auto* entry = entries; entry != nullptr; entry = entry->Next) {
        // Teredo and other tunnels report addresses nobody configured.
        if (entry->IfType == IF_TYPE_TUNNEL) continue;
        Adapter adapter;
        adapter.name = utf8(entry->FriendlyName);
        if (adapter.name.empty()) continue;
        adapter.description = utf8(entry->Description);
        adapter.connected = entry->OperStatus == IfOperStatusUp;
        adapter.default_route = entry->FirstGatewayAddress != nullptr;
        adapter.loopback = entry->IfType == IF_TYPE_SOFTWARE_LOOPBACK;
        for (auto* dns = entry->FirstDnsServerAddress; dns != nullptr; dns = dns->Next) {
            const std::string text = address_text(dns->Address.lpSockaddr);
            if (text.empty()) continue;
            if (dns->Address.lpSockaddr->sa_family == AF_INET)
                push_unique(adapter.v4, text);
            else if (dns->Address.lpSockaddr->sa_family == AF_INET6)
                push_unique(adapter.v6, text);
        }
        values.push_back(std::move(adapter));
    }
    return values;
}

}  // namespace
#endif

std::vector<Adapter> adapters() {
#if defined(_WIN32)
    return windows_adapters();
#else
    return {};
#endif
}

bool flush_cache() {
#if defined(_WIN32)
    return run({"ipconfig", "/flushdns"}).ok();
#else
    return false;
#endif
}

// The web panel and the CLI quote this sentence, so the requirement reads the
// same whichever entry point refused.
const char* const fix_needs_elevation =
    "Changing an adapter's DNS servers needs an elevated Zan-hole";

std::string fix_refusal_text(bool dry_run, int fixable, bool admin, const std::string& rerun) {
    // A dry run changes nothing and a machine that is already right has nothing
    // to refuse, so only a real change without the rights stops here.
    if (dry_run || fixable <= 0 || admin) return std::string();
    return "  " + col::cross() + " " + fix_needs_elevation + "\n" + "      " + col::green() +
           "Run an Administrator Command Prompt or PowerShell, then: zanhole dns " + rerun +
           col::nc() + "\n";
}

}  // namespace dnsconf
}  // namespace zanhole
