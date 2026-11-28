// Adapter DNS monitoring: records the DNS servers configured on this computer
// and reports when one of them changes. Blocklists only apply while clients
// keep sending their queries to Zan-hole, so a silent change made by DHCP or
// another tool is worth surfacing.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#pragma once

#include <atomic>
#include <functional>
#include <string>
#include <thread>
#include <vector>

#include "zanhole/dns_config.hpp"

namespace zanhole {
namespace dnsmon {

struct AdapterSnapshot {
    std::string name;
    std::vector<std::string> servers;
};

struct Change {
    std::string adapter;
    std::vector<std::string> before;
    std::vector<std::string> after;
    bool missing = false;  // the adapter is no longer present at all
};

// True when dns.monitor.enabled is set.
bool enabled();

// Adapter names from dns.monitor.adapters. An empty list means every adapter.
std::vector<std::string> watched_adapters();

// Keeps only the adapters selected by the filter (an empty filter selects all).
// Names are compared case-insensitively.
std::vector<AdapterSnapshot> select(const std::vector<AdapterSnapshot>& adapters,
                                    const std::vector<std::string>& filter);

// Compares the recorded baseline with the current adapter DNS servers. Servers
// are compared as sets, so reordering them is not a change. An adapter that
// was not watched before is reported with an empty `before` list. A watched
// adapter that is no longer present at all is reported with `missing` set and
// an empty `after` list: its DNS servers cannot be checked, but it may have
// been removed or disabled, so it is worth a warning.
std::vector<Change> compare(const std::vector<AdapterSnapshot>& baseline,
                            const std::vector<AdapterSnapshot>& current);

// Current DNS servers of the watched adapters.
std::vector<AdapterSnapshot> current();

// The recorded baseline, empty when none has been captured yet.
std::vector<AdapterSnapshot> baseline();

// Records the current DNS servers as the expected baseline. Called when the
// monitoring settings are saved.
void capture();

struct Status {
    bool enabled = false;
    std::vector<AdapterSnapshot> adapters;  // current state of watched adapters
    std::vector<Change> changes;            // empty while nothing changed
};

// Reads the current state and compares it with the baseline, capturing one on
// first use so enabling the feature does not warn about the existing setup.
Status status();

// Runs one netsh command and reports whether it succeeded. Every function here
// takes one so a test can drive the restore without touching this computer.
typedef std::function<bool(const std::vector<std::string>& argv)> CommandRunner;

// The recorded servers of one adapter as the list `netsh` takes: the first IPv4
// address is the primary and the next one a backup, likewise for IPv6. The
// placeholders Windows invents are dropped, so an adapter whose recording holds
// nothing usable yields a list with no commands to run.
dnsconf::ResolverList resolvers_of(const std::vector<std::string>& servers);

struct Restore {
    std::string adapter;
    std::vector<std::string> servers;  // what was put back
};

// Puts the recorded servers back on the adapters that drifted away from the
// baseline and leaves every other adapter alone. A restore is only reported for
// an adapter whose commands all succeeded; an adapter that is no longer present
// is skipped, because there is nothing to configure.
std::vector<Restore> restore_changes(const std::vector<Change>& changes,
                                     const CommandRunner& runner = CommandRunner());

// True unless dns.monitor.restore is set to "false". Monitoring is opt-in, so
// once it is on the recorded settings are kept rather than only reported.
bool restore_enabled();

// Seconds between two monitoring passes (dns.monitor.interval, default 60).
// Clamped so a typo cannot turn the loop into a busy wheel.
long long interval_seconds();

// One pass: compares the adapters with the baseline and, when monitoring and
// restoring are on, puts the recorded servers back. Empty when nobody changed
// anything, which is the ordinary result.
std::vector<Restore> restore(const CommandRunner& runner = CommandRunner());

// Repeats restore() in the background for the service. Separate from it so a
// test can drive a single pass, and so a machine without administrator rights
// only ever reads.
class Guard {
   public:
    void start();
    void stop();

   private:
    void loop();

    std::atomic<bool> running_{false};
    std::thread worker_;
};

}  // namespace dnsmon
}  // namespace zanhole
