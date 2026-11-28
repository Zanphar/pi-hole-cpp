// Parsing for the per-init service probes.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/service_state.hpp"

#include "zanhole/core.hpp"

#include <algorithm>

namespace zanhole {
namespace install {

namespace {

// /etc/rc2.d/S01zanhole-FTL starts the service: an S, the two-digit start
// order, then the name of the service. Links that stop it (K...) and links
// whose order is not numeric do not start anything.
bool sysv_link_starts(const std::string& entry, const std::string& service) {
    if (entry.size() < service.size() + 3 || entry.front() != 'S') return false;
    if (entry.compare(entry.size() - service.size(), service.size(), service) != 0) return false;
    const std::string order = entry.substr(1, entry.size() - service.size() - 1);
    return std::all_of(order.begin(), order.end(),
                       [](char c) { return c >= '0' && c <= '9'; });
}

}  // namespace

bool openrc_enabled_from_listing(const std::string& listing, const std::string& service) {
    // A service listed in a runlevel starts with the system; `rc-status default
    // boot` only says the runlevel itself was booted, which is why it cannot
    // answer this question.
    for (const std::string& raw : split(listing, '\n')) {
        const std::string line = trim(raw);
        const std::size_t bar = line.find('|');
        if (bar == std::string::npos) continue;
        if (trim(line.substr(0, bar)) == service) return true;
    }
    return false;
}

ServiceEnabled sysv_enabled_from_dirs(const std::vector<std::vector<std::string>>& dirs,
                                      const std::string& service) {
    if (dirs.empty()) return ServiceEnabled::unknown;
    for (const auto& entries : dirs)
        for (const auto& entry : entries)
            if (sysv_link_starts(entry, service)) return ServiceEnabled::yes;
    return ServiceEnabled::no;
}

}  // namespace install
}  // namespace zanhole
