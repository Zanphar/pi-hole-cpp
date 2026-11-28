// Inbound Windows Firewall rules for the LAN services Zan-hole serves.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#pragma once

#include <functional>
#include <string>
#include <vector>

namespace zanhole {

// One inbound rule. `remote` is a netsh remoteip value: "localsubnet" for
// services that only talk to hosts that already have an address, "any" for
// DHCP, whose clients send from 0.0.0.0 before they are configured.
struct FirewallRule {
    std::string name;
    std::string protocol;
    int port = 0;
    std::string remote = "localsubnet";
};

// Runs one netsh command line, returning whether it succeeded and the output to
// parse. Tests pass their own runner so creation and removal can be checked
// without administrator rights or touching the host's firewall; the default
// runs netsh for real on Windows and is a no-op elsewhere.
using FirewallCommandRunner =
    std::function<bool(const std::vector<std::string>&, std::string& output)>;

// The netsh command line for the rule. Kept apart from running it so tests can
// check the rule without changing the machine's firewall.
std::vector<std::string> firewall_rule_arguments(const FirewallRule& rule);

// Creates the rule, replacing any rule with the same name. Best effort: returns
// false and fills error when netsh refuses, and the service keeps running.
bool ensure_firewall_rule(const FirewallRule& rule, std::string& error,
                          const FirewallCommandRunner& runner = FirewallCommandRunner());

// Removes the rule, so a service that has been turned off leaves no open port.
void remove_firewall_rule(const std::string& name,
                          const FirewallCommandRunner& runner = FirewallCommandRunner());

// The outcome of a prefix sweep: whether Windows answered the listing at all,
// how many deletes netsh accepted, and which matching rules it refused to
// delete (normally because the caller is not elevated).
struct FirewallRuleSweepResult {
    bool listed = false;
    int removed = 0;
    std::vector<std::string> failed;
};

// Deletes every rule whose name starts with prefix and reports the outcome. The
// daemon runs this at startup to clear rules a force-killed firewall test could
// not remove; only test rules carry that prefix, so the service's own rules are
// never touched.
FirewallRuleSweepResult sweep_firewall_rules_with_prefix(
    const std::string& prefix,
    const FirewallCommandRunner& runner = FirewallCommandRunner());

// The sweep's removed count, for callers that only need the number.
int remove_firewall_rules_with_prefix(
    const std::string& prefix,
    const FirewallCommandRunner& runner = FirewallCommandRunner());

// One rule Zan-hole is expected to own, as Windows currently has it. The fields
// are empty when the rule is not installed.
struct FirewallRuleReport {
    std::string name;
    bool installed = false;
    bool enabled = false;
    std::string protocol;
    std::string local_port;
    std::string remote_ip;
    std::string profiles;
};

// Reports the DNS, web, DHCP, DHCPv6 and NTP rules by querying Windows Firewall. On
// other systems every entry is simply not installed.
std::vector<FirewallRuleReport> zanhole_firewall_report(
    const FirewallCommandRunner& runner = FirewallCommandRunner());

}  // namespace zanhole
