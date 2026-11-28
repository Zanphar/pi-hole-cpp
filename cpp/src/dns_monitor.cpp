// Adapter DNS monitoring.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/dns_monitor.hpp"

#include <algorithm>
#include <chrono>
#include <iostream>
#include <map>
#include <mutex>
#include <set>

#include "zanhole/config.hpp"
#include "zanhole/core.hpp"
#include "zanhole/dns_config.hpp"
#include "zanhole/platform.hpp"

namespace zanhole {
namespace dnsmon {
namespace {

std::mutex& monitor_mutex() {
    static std::mutex instance;
    return instance;
}

// Lives in the data directory, next to the other runtime state. Not part of the
// configuration: it is a record of what the adapters looked like, not a setting.
std::string baseline_path() { return paths::data_dir() + "/dns-monitor.baseline"; }

std::vector<std::string> normalized(const std::vector<std::string>& servers) {
    std::vector<std::string> values;
    for (const auto& server : servers) {
        const std::string value = trim(server);
        // Windows' placeholder resolvers are not a DNS setting. Ignoring them
        // keeps an adapter that starts or stops advertising them from looking
        // like a change, exactly as they are no resolver for applications.
        if (value.empty() || dnsconf::is_placeholder_server(value)) continue;
        values.push_back(value);
    }
    std::sort(values.begin(), values.end());
    values.erase(std::unique(values.begin(), values.end()), values.end());
    return values;
}

// Accepts both a TOML array ("[ \"Ethernet\", \"Wi-Fi\" ]") and a plain
// comma-separated list. Quoted entries may contain commas.
std::vector<std::string> parse_list(const std::string& raw) {
    std::vector<std::string> values;
    const std::string text = trim(raw);
    if (text.empty() || text == "null") return values;

    bool quoted = false;
    char quote = 0;
    std::string current;
    for (char c : text) {
        if (quoted) {
            if (c == quote) {
                quoted = false;
            } else {
                current += c;
            }
            continue;
        }
        if (c == '"' || c == '\'') {
            quoted = true;
            quote = c;
            continue;
        }
        if (c == '[' || c == ']') continue;
        if (c == ',') {
            const std::string value = trim(current);
            if (!value.empty()) values.push_back(value);
            current.clear();
            continue;
        }
        current += c;
    }
    const std::string value = trim(current);
    if (!value.empty()) values.push_back(value);
    return values;
}

std::vector<AdapterSnapshot> load_baseline() {
    std::vector<AdapterSnapshot> adapters;
    const auto content = fsx::read_file(baseline_path());
    if (!content) return adapters;

    for (const auto& raw : split(*content, '\n')) {
        const std::string line = trim(raw);
        if (line.empty() || line[0] == '#') continue;
        const auto tab = line.find('\t');
        AdapterSnapshot adapter;
        adapter.name = trim(tab == std::string::npos ? line : line.substr(0, tab));
        if (adapter.name.empty()) continue;
        if (tab != std::string::npos) {
            for (const auto& server : split(line.substr(tab + 1), ',')) {
                const std::string value = trim(server);
                if (!value.empty()) adapter.servers.push_back(value);
            }
        }
        adapters.push_back(adapter);
    }
    return adapters;
}

void store_baseline(const std::vector<AdapterSnapshot>& adapters) {
    std::string content = "# Adapter DNS servers recorded by Zan-hole's DNS monitoring\n";
    for (const auto& adapter : adapters) {
        content += adapter.name;
        content += '\t';
        content += join(adapter.servers, ",");
        content += '\n';
    }
    fsx::write_file(baseline_path(), content);
}

}  // namespace

bool enabled() { return cfg::file_get("dns.monitor.enabled") == "true"; }

std::vector<std::string> watched_adapters() {
    return parse_list(cfg::file_get("dns.monitor.adapters"));
}

std::vector<AdapterSnapshot> select(const std::vector<AdapterSnapshot>& adapters,
                                    const std::vector<std::string>& filter) {
    if (filter.empty()) return adapters;
    std::vector<AdapterSnapshot> values;
    for (const auto& adapter : adapters) {
        const bool selected =
            std::any_of(filter.begin(), filter.end(), [&](const std::string& item) {
                return iequals(trim(item), adapter.name);
            });
        if (selected) values.push_back(adapter);
    }
    return values;
}

std::vector<Change> compare(const std::vector<AdapterSnapshot>& baseline,
                            const std::vector<AdapterSnapshot>& current) {
    // Two views of the recording: a sorted one to compare with (so reordering is
    // not a change) and the original one to report and restore from. The order
    // of the original is the order Windows asks the servers in, so it has to
    // survive: restoring a sorted list would put the backup resolver first.
    std::map<std::string, std::vector<std::string>> recorded;
    std::map<std::string, std::vector<std::string>> original;
    for (const auto& adapter : baseline) {
        recorded[adapter.name] = normalized(adapter.servers);
        std::vector<std::string> kept;
        for (const auto& server : adapter.servers) {
            const std::string value = trim(server);
            if (value.empty() || dnsconf::is_placeholder_server(value)) continue;
            kept.push_back(value);
        }
        original[adapter.name] = kept;
    }

    std::vector<Change> changes;
    std::set<std::string> present;
    for (const auto& adapter : current) {
        present.insert(adapter.name);
        const auto found = recorded.find(adapter.name);
        const std::vector<std::string> before =
            found == recorded.end() ? std::vector<std::string>() : found->second;
        if (found != recorded.end() && before == normalized(adapter.servers)) continue;
        changes.push_back(Change{adapter.name, original[adapter.name], adapter.servers, false});
    }
    // A watched adapter that is no longer enumerated cannot be checked for a
    // changed server, so report that it went away instead of dropping it.
    for (const auto& [name, before] : recorded) {
        if (present.count(name) != 0) continue;
        changes.push_back(Change{name, original[name], {}, true});
    }
    return changes;
}

std::vector<AdapterSnapshot> current() {
    std::vector<AdapterSnapshot> adapters;
    for (const auto& adapter : platform::network_adapters()) {
        AdapterSnapshot snapshot;
        snapshot.name = adapter.name;
        snapshot.servers = adapter.dns_servers;
        adapters.push_back(snapshot);
    }
    return select(adapters, watched_adapters());
}

std::vector<AdapterSnapshot> baseline() {
    std::lock_guard<std::mutex> lock(monitor_mutex());
    return load_baseline();
}

void capture() {
    std::lock_guard<std::mutex> lock(monitor_mutex());
    store_baseline(current());
}

Status status() {
    std::lock_guard<std::mutex> lock(monitor_mutex());
    Status result;
    result.enabled = enabled();
    result.adapters = current();
    if (!result.enabled) return result;

    if (!fsx::exists(baseline_path())) {
        // First use: accept the current setup instead of warning about it.
        store_baseline(result.adapters);
        return result;
    }
    result.changes = compare(load_baseline(), result.adapters);
    return result;
}

dnsconf::ResolverList resolvers_of(const std::vector<std::string>& servers) {
    // The struct starts out pointing at this computer's own resolvers, which is
    // the right default for `dns --set` and the wrong one for a recorded list.
    dnsconf::ResolverList list;
    list.primary_v4.clear();
    list.primary_v6.clear();

    for (const auto& server : dnsconf::without_placeholders(servers)) {
        const std::string value = trim(server);
        if (dnsconf::is_resolver_address(value, false)) {
            if (list.primary_v4.empty())
                list.primary_v4 = value;
            else if (list.backup_v4.empty())
                list.backup_v4 = value;
            continue;
        }
        if (dnsconf::is_resolver_address(value, true)) {
            if (list.primary_v6.empty())
                list.primary_v6 = value;
            else if (list.backup_v6.empty())
                list.backup_v6 = value;
        }
    }
    return list;
}

bool restore_enabled() { return cfg::file_get("dns.monitor.restore") != "false"; }

long long interval_seconds() {
    long long seconds = 60;
    const std::string raw = trim(cfg::file_get("dns.monitor.interval"));
    if (!raw.empty() && raw != "null") {
        try {
            seconds = std::stoll(raw);
        } catch (...) {
            seconds = 60;
        }
    }
    if (seconds < 10) seconds = 10;
    if (seconds > 86400) seconds = 86400;
    return seconds;
}

namespace {

// The real netsh, used whenever no runner was passed in.
const CommandRunner& netsh_runner(const CommandRunner& runner) {
    static const CommandRunner real = [](const std::vector<std::string>& argv) {
        return run(argv).ok();
    };
    return runner ? runner : real;
}

}  // namespace

std::vector<Restore> restore_changes(const std::vector<Change>& changes,
                                     const CommandRunner& runner) {
    const CommandRunner& exec = netsh_runner(runner);
    std::vector<Restore> restored;
    for (const auto& change : changes) {
        // An adapter that is gone cannot be configured; it comes back with its
        // own settings and is reported as a change instead.
        if (change.missing) continue;
        const dnsconf::ResolverList list = resolvers_of(change.before);
        if (list.servers().empty()) continue;

        bool applied = false;
        bool failed = false;
        for (const auto& command : dnsconf::set_commands(change.adapter, list)) {
            if (!exec(command.argv)) {
                failed = true;
                break;
            }
            applied = true;
        }
        if (!applied || failed) continue;
        restored.push_back(Restore{change.adapter, list.servers()});
    }
    return restored;
}

std::vector<Restore> restore(const CommandRunner& runner) {
    const Status watched = status();
    if (!watched.enabled || !restore_enabled()) return {};
    std::vector<Restore> restored = restore_changes(watched.changes, runner);
    // The cache still holds answers that came from the servers that were just
    // replaced, so every restored adapter needs it emptied.
    if (!restored.empty()) dnsconf::flush_cache();
    return restored;
}

void Guard::start() {
    if (running_.exchange(true)) return;
    worker_ = std::thread([this] { loop(); });
}

void Guard::stop() {
    if (!running_.exchange(false)) return;
    if (worker_.joinable()) worker_.join();
}

void Guard::loop() {
    // Waits in short steps instead of sleeping for a whole interval, so stop()
    // returns promptly and an edited interval takes effect on the next pass.
    long long elapsed_ms = 0;
    while (running_.load()) {
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
        if (!running_.load()) break;
        elapsed_ms += 500;
        if (elapsed_ms < interval_seconds() * 1000) continue;
        elapsed_ms = 0;
        for (const auto& entry : restore()) {
            std::cout << "zanhole-FTL: put the recorded DNS servers back on " << entry.adapter
                      << " (" << join(entry.servers, ", ") << ")\n";
        }
    }
}

}  // namespace dnsmon
}  // namespace zanhole
