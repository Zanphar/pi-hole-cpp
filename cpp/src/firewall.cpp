// Inbound Windows Firewall rules for the LAN services Zan-hole serves.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/firewall.hpp"

#include "zanhole/core.hpp"

#include <set>

namespace zanhole {
namespace {

// The default runner. netsh only exists on Windows, and there it is the only
// thing that changes the firewall, so every other platform is a no-op that
// reports success (as the helpers did before they were testable).
bool run_netsh(const std::vector<std::string>& argv, std::string& output) {
#if defined(_WIN32)
    Proc proc = run(argv, "", true);
    output = proc.out;
    return proc.ok();
#else
    (void)argv;
    output.clear();
    return true;
#endif
}

const FirewallCommandRunner& command_runner(const FirewallCommandRunner& runner) {
    static const FirewallCommandRunner netsh = run_netsh;
    return runner ? runner : netsh;
}

// netsh prints "Label:" and the value on the same line.
std::string shown_field(const std::string& text, const std::string& label) {
    std::size_t at = text.find(label + ":");
    if (at == std::string::npos) return std::string();
    at += label.size() + 1;
    const std::size_t end = text.find('\n', at);
    return trim(text.substr(at, end == std::string::npos ? std::string::npos : end - at));
}

}  // namespace

std::vector<std::string> firewall_rule_arguments(const FirewallRule& rule) {
    return {"netsh",         "advfirewall", "firewall",       "add",
            "rule",          "name=" + rule.name,
            "dir=in",        "action=allow", "protocol=" + rule.protocol,
            "localport=" + to_str(rule.port),
            "remoteip=" + rule.remote, "profile=any", "enable=yes"};
}

bool ensure_firewall_rule(const FirewallRule& rule, std::string& error,
                          const FirewallCommandRunner& runner) {
    error.clear();
    if (rule.name.empty() || rule.protocol.empty() || rule.port <= 0) return true;
    const FirewallCommandRunner& exec = command_runner(runner);
    // Replacing rather than appending keeps repeated starts from piling up
    // duplicate rules; deleting one that is not there is not an error.
    remove_firewall_rule(rule.name, exec);
    std::string output;
    if (exec(firewall_rule_arguments(rule), output)) return true;
    error = trim(output);
    if (error.empty()) error = "netsh refused the rule";
    return false;
}

void remove_firewall_rule(const std::string& name, const FirewallCommandRunner& runner) {
    if (name.empty()) return;
    std::string output;
    command_runner(runner)({"netsh", "advfirewall", "firewall", "delete", "rule",
                            "name=" + name},
                           output);
}

FirewallRuleSweepResult sweep_firewall_rules_with_prefix(
    const std::string& prefix, const FirewallCommandRunner& runner) {
    FirewallRuleSweepResult result;
    if (prefix.empty()) return result;
    const FirewallCommandRunner& exec = command_runner(runner);
    std::string listed;
    // netsh has no wildcard for rule names, so list everything and filter here.
    if (!exec({"netsh", "advfirewall", "firewall", "show", "rule", "name=all"}, listed))
        return result;
    result.listed = true;

    static const std::string label = "Rule Name:";
    std::set<std::string> names;
    std::size_t pos = 0;
    while (pos <= listed.size()) {
        const std::size_t end = listed.find('\n', pos);
        const std::string line =
            trim(listed.substr(pos, end == std::string::npos ? std::string::npos : end - pos));
        if (line.rfind(label, 0) == 0) {
            const std::string name = trim(line.substr(label.size()));
            if (name.rfind(prefix, 0) == 0) names.insert(name);
        }
        if (end == std::string::npos) break;
        pos = end + 1;
    }

    for (const std::string& name : names) {
        std::string ignored;
        if (exec({"netsh", "advfirewall", "firewall", "delete", "rule", "name=" + name},
                 ignored))
            ++result.removed;
        else
            result.failed.push_back(name);
    }
    return result;
}

int remove_firewall_rules_with_prefix(const std::string& prefix,
                                      const FirewallCommandRunner& runner) {
    return sweep_firewall_rules_with_prefix(prefix, runner).removed;
}

std::vector<FirewallRuleReport> zanhole_firewall_report(const FirewallCommandRunner& runner) {
    // The rules the installer and the daemon create. A report is built from
    // what Windows answers, so it also shows a rule somebody removed by hand.
    static const char* const names[] = {"Zan-hole DNS (UDP)", "Zan-hole DNS (TCP)",
                                        "Zan-hole Web Interface", "Zan-hole DHCP",
                                        "Zan-hole DHCPv6", "Zan-hole NTP"};
    const FirewallCommandRunner& exec = command_runner(runner);
    std::vector<FirewallRuleReport> report;
    for (const char* name : names) {
        FirewallRuleReport entry;
        entry.name = name;
        std::string output;
        if (exec({"netsh", "advfirewall", "firewall", "show", "rule",
                  std::string("name=") + name},
                 output) &&
            output.find("Rule Name") != std::string::npos) {
            entry.installed = true;
            entry.enabled = iequals(shown_field(output, "Enabled"), "Yes");
            entry.protocol = shown_field(output, "Protocol");
            entry.local_port = shown_field(output, "LocalPort");
            entry.remote_ip = shown_field(output, "RemoteIP");
            entry.profiles = shown_field(output, "Profiles");
        }
        report.push_back(std::move(entry));
    }
    return report;
}

}  // namespace zanhole
