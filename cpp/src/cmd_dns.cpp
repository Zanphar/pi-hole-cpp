// DNS configuration check and repair: finds the adapters that do not send
// their queries to Zan-hole and corrects the ones Windows lets us change.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/commands.hpp"
#include "zanhole/core.hpp"
#include "zanhole/dns_config.hpp"
#include "zanhole/dns_monitor.hpp"
#include "zanhole/platform.hpp"

#include <algorithm>
#include <iostream>
#include <map>

namespace zanhole {

namespace {

void usage() {
    std::cout <<
        "Usage: zanhole dns [--fix | --set] [--backup <address>] [--adapter <name>]\n"
        "                   [--dry-run]\n"
        "Check the DNS settings of this computer's network adapters and report the ones\n"
        "that do not send their queries to Zan-hole.\n"
        "\n"
        "Modes:\n"
        "  --fix             Correct the settings that can be changed here and keep a\n"
        "                    backup resolver behind Zan-hole (requires administrator\n"
        "                    privileges)\n"
        "  --set             Point every adapter at this Zan-hole with the same backup\n"
        "                    resolver behind it (requires administrator privileges)\n"
        "\n"
        "Options:\n"
        "  --backup <address>\n"
        "                    Fallback kept behind Zan-hole by --set and --fix,\n"
        "                    replacing 1.1.1.1 and 2606:4700:4700::1111. Its family\n"
        "                    picks the slot, so pass it twice for both. 'none' keeps\n"
        "                    Zan-hole alone: --set installs no fallback, and --fix\n"
        "                    leaves adapters that use Zan-hole alone as they are.\n"
        "  --adapter <name>  Only report or change the adapter with this name\n"
        "  --dry-run         Print the commands a fix or --set would run, without\n"
        "                    running them\n";
}

// `zanhole dns --set`: points every adapter at this Zan-hole and keeps a backup
// resolver behind it, so a stopped or restarting service does not take name
// resolution with it. The settings are read back afterwards instead of trusting
// the commands.
int apply_resolvers(const std::vector<dnsconf::Adapter>& cards,
                    const dnsconf::ResolverList& resolvers, bool dry_run) {
    std::cout << "  " << col::info() << " Pointing every network adapter at Zan-hole ("
              << resolvers.text() << ")\n\n";

    // The list each address family has to end up with. A family without a
    // primary is left alone, so it is not compared either.
    const auto wanted = [](const std::string& primary, const std::string& backup) {
        std::vector<std::string> servers;
        if (!primary.empty()) servers.push_back(primary);
        if (!backup.empty()) servers.push_back(backup);
        return servers;
    };
    const std::vector<std::string> want_v4 = wanted(resolvers.primary_v4, resolvers.backup_v4);
    const std::vector<std::string> want_v6 = wanted(resolvers.primary_v6, resolvers.backup_v6);
    const auto same_servers = [](std::vector<std::string> left, std::vector<std::string> right) {
        if (left.size() != right.size()) return false;
        std::sort(left.begin(), left.end());
        std::sort(right.begin(), right.end());
        return left == right;
    };

    int applied = 0;
    int failures = 0;
    int skipped = 0;
    for (const auto& adapter : cards) {
        if (adapter.loopback) {
            std::cout << "  " << col::gray() << " Skipping " << adapter.name
                      << " (loopback pseudo adapter)" << col::nc() << "\n";
            continue;
        }
        // An adapter that already uses this list keeps its setting. Running
        // netsh anyway would rewrite every adapter on every call, which is both
        // slow and indistinguishable from a program rewriting DNS for its own
        // reasons, so the second run touches nothing.
        const bool v4_set = want_v4.empty() ||
                            same_servers(dnsconf::without_placeholders(adapter.v4), want_v4);
        const bool v6_set = want_v6.empty() ||
                            same_servers(dnsconf::without_placeholders(adapter.v6), want_v6);
        if (v4_set && v6_set) {
            ++skipped;
            std::cout << "  " << col::info() << " " << adapter.name << "\n"
                      << "      " << col::tick() << " Already set ("
                      << (adapter.servers().empty() ? "no DNS server"
                                                    : join(adapter.servers(), ", "))
                      << ")\n";
            continue;
        }
        std::cout << "  " << col::info() << " " << adapter.name << "\n";
        for (const auto& command : dnsconf::set_commands(adapter.name, resolvers)) {
            std::cout << "      " << col::gray() << command.text() << col::nc() << "\n";
            if (dry_run) continue;
            const Proc proc = run(command.argv);
            if (proc.ok()) {
                ++applied;
                std::cout << "      " << col::tick() << " Applied\n";
            } else {
                ++failures;
                std::cout << "      " << col::cross() << " Failed: " << trim(proc.combined())
                          << "\n";
            }
        }
    }
    if (dry_run) return 0;

    if (applied > 0 && dnsconf::flush_cache())
        std::cout << "\n  " << col::tick() << " Flushed the DNS resolver cache\n";

    // Read the settings back: this report says what the adapters use now, not
    // what they were told to use.
    std::map<std::string, dnsconf::Adapter> current;
    for (auto& adapter : dnsconf::adapters()) current[adapter.name] = adapter;

    const std::vector<std::string> expected = resolvers.servers();
    int wrong = 0;
    std::cout << "\n";
    for (const auto& card : cards) {
        if (card.loopback) continue;
        const auto found = current.find(card.name);
        if (found == current.end()) continue;
        const std::vector<std::string> configured = found->second.servers();
        bool complete = true;
        for (const auto& server : expected)
            if (std::find(configured.begin(), configured.end(), server) == configured.end())
                complete = false;
        const std::string shown =
            configured.empty() ? "no DNS server" : join(configured, ", ");
        if (complete) {
            std::cout << "  " << col::tick() << " " << card.name << " (" << shown << ")\n";
        } else {
            ++wrong;
            std::cout << "  " << col::cross() << " " << card.name << " uses (" << shown
                      << "), expected (" << resolvers.text() << ")\n";
        }
    }
    std::cout << "\n  " << (failures == 0 && wrong == 0 ? col::tick() : col::cross()) << " "
              << applied << " change(s) applied";
    if (skipped > 0) std::cout << ", " << skipped << " adapter(s) already set";
    if (failures > 0) std::cout << ", " << failures << " failed";
    if (wrong > 0) std::cout << ", " << wrong << " adapter(s) still do not match";
    std::cout << "\n";

    // What was just installed is what the monitoring has to keep. Without this,
    // an earlier reference would be restored over the new settings on the next
    // pass, undoing the change the user just asked for.
    if (failures == 0 && wrong == 0 && dnsmon::enabled()) dnsmon::capture();
    return failures > 0 || wrong > 0 ? 1 : 0;
}

}  // namespace

int cmd_dns(const std::vector<std::string>& args) {
    bool fix = false;
    bool set = false;
    bool dry_run = false;
    std::string only;
    std::vector<std::string> backups;
    for (std::size_t index = 0; index < args.size(); ++index) {
        const std::string& arg = args[index];
        if (arg == "-h" || arg == "--help") {
            usage();
            return 0;
        }
        if (arg == "--fix") {
            fix = true;
            continue;
        }
        if (arg == "--set") {
            set = true;
            continue;
        }
        if (arg == "--backup") {
            if (index + 1 >= args.size()) {
                std::cout << "  " << col::cross() << " --backup needs an address\n";
                return 1;
            }
            backups.push_back(args[++index]);
            continue;
        }
        if (arg == "--dry-run") {
            dry_run = true;
            continue;
        }
        if (arg == "--adapter") {
            if (index + 1 >= args.size()) {
                std::cout << "  " << col::cross() << " --adapter needs an adapter name\n";
                return 1;
            }
            only = args[++index];
            continue;
        }
        std::cout << "  " << col::cross() << " Unknown option: " << arg << "\n\n";
        usage();
        return 1;
    }

    if (fix && set) {
        std::cout << "  " << col::cross() << " Choose either --fix or --set\n";
        return 1;
    }
    if (!set && !fix && !backups.empty()) {
        std::cout << "  " << col::cross() << " --backup only applies to --set or --fix\n";
        return 1;
    }

    // Zan-hole answers first; the backup keeps name resolution working while
    // the service is stopped or restarting. The list comes from dnsconf, so the
    // fix path installs exactly the resolvers --set does, in both families.
    dnsconf::ResolverList resolvers = dnsconf::default_resolvers();
    for (const auto& value : backups) {
        if (iequals(trim(value), "none")) {
            resolvers.backup_v4.clear();
            resolvers.backup_v6.clear();
            continue;
        }
        if (dnsconf::is_resolver_address(value, false)) {
            resolvers.backup_v4 = trim(value);
        } else if (dnsconf::is_resolver_address(value, true)) {
            resolvers.backup_v6 = trim(value);
        } else {
            std::cout << "  " << col::cross() << " \"" << value
                      << "\" is not an IP address\n";
            return 1;
        }
    }

    if (!platform::is_windows()) {
        std::cout << "  " << col::info()
                  << " Checking the DNS settings of the network adapters is only implemented "
                     "on Windows\n";
        return 1;
    }

    std::vector<dnsconf::Adapter> cards = dnsconf::adapters();
    if (!only.empty()) {
        std::vector<dnsconf::Adapter> selected;
        for (auto& adapter : cards)
            if (iequals(adapter.name, only)) selected.push_back(adapter);
        cards = std::move(selected);
        if (cards.empty()) {
            std::cout << "  " << col::cross() << " No adapter named \"" << only
                      << "\" was found\n";
            return 1;
        }
    }
    if (cards.empty()) {
        std::cout << "  " << col::cross() << " No network adapter was found\n";
        return 1;
    }

    if (set) {
        // Changing a resolver needs administrator rights; the refusal is the
        // same sentence the web panel shows, with this command to re-run.
        const std::string refusal =
            dnsconf::fix_refusal_text(dry_run, static_cast<int>(cards.size()),
                                      platform::is_admin(), join(args, " "));
        if (!refusal.empty()) {
            std::cout << refusal;
            return 1;
        }
        return apply_resolvers(cards, resolvers, dry_run);
    }

    const std::vector<std::string> local = platform::local_addresses();
    const std::vector<dnsconf::Issue> issues = dnsconf::scan(cards, local);

    std::map<std::string, const dnsconf::Issue*> issue_of;
    for (const auto& issue : issues) issue_of[issue.adapter] = &issue;

    std::cout << "  " << col::info() << " Zan-hole DNS check\n\n";
    for (const auto& adapter : cards) {
        const auto found = issue_of.find(adapter.name);
        const bool problem = found != issue_of.end();
        const dnsconf::Status status =
            problem ? found->second->status : dnsconf::classify(adapter, local);
        const std::string mark =
            problem ? col::red() + col::cross()
                    : status == dnsconf::Status::no_servers ? col::yellow() + col::info()
                                                            : col::green() + col::tick();
        // Use the same line `zanhole status` prints, so an adapter is described
        // identically by both commands instead of in two shapes.
        const dnsconf::Issue described = problem ? *found->second : dnsconf::Issue{adapter.name};
        std::cout << "  " << mark << " " << dnsconf::issue_text(adapter, described) << "\n";
    }

    // The commands each adapter needs. An issue whose only fault is a missing
    // fallback has none when `--backup none` asked for Zan-hole alone, so it is
    // reported but left as it is.
    const int fixable = static_cast<int>(std::count_if(
        issues.begin(), issues.end(), [&](const dnsconf::Issue& issue) {
            return !dnsconf::fix_commands(issue, resolvers).empty();
        }));

    std::cout << "\n";
    if (issues.empty()) {
        // An adapter with no resolver at all is not an issue (DHCP, the router
        // or another adapter decides), so this cannot claim that every adapter
        // talks to Zan-hole.
        std::cout << "  " << col::tick() << " No adapter needs its DNS settings changed\n";
        return 0;
    }
    std::cout << "  " << issues.size() << " adapter(s) need attention";
    if (fixable > 0 && !fix && !dry_run)
        std::cout << ", " << fixable << " of them can be fixed here with 'zanhole dns --fix'";
    std::cout << "\n";
    // --dry-run on its own still shows what a fix would run.
    if (!fix && !dry_run) return 0;

    // The missing fallback is the only fault of a Zan-hole-only adapter, and
    // `--backup none` just declined one: say so instead of looking like the fix
    // silently skipped it.
    if (resolvers.backup_v4.empty() && resolvers.backup_v6.empty() &&
        std::any_of(issues.begin(), issues.end(), [](const dnsconf::Issue& issue) {
            return issue.status == dnsconf::Status::no_fallback;
        }))
        std::cout << "  " << col::info()
                  << " --backup none: adapters that use Zan-hole alone keep it as their only "
                     "resolver\n";

    // An --fix without administrator rights only fails when it would really
    // change something; on a machine that is already right it is just a check.
    // The refusal text lives in `dnsconf`, so the test and the web panel use the
    // same sentence. `args` starts after the subcommand, hence the added "dns".
    const std::string refusal =
        dnsconf::fix_refusal_text(dry_run, fixable, platform::is_admin(), join(args, " "));
    if (!refusal.empty()) {
        std::cout << refusal;
        return 1;
    }

    int applied = 0;
    int failures = 0;
    for (const auto& issue : issues) {
        const std::vector<dnsconf::Command> commands = dnsconf::fix_commands(issue, resolvers);
        if (commands.empty()) continue;
        std::cout << "\n  " << col::info() << " " << (dry_run ? "Would fix " : "Fixing ")
                  << issue.adapter << "\n";
        for (const auto& command : commands) {
            std::cout << "      " << col::gray() << command.text() << col::nc() << "\n";
            if (dry_run) continue;
            Proc proc = run(command.argv);
            if (proc.ok()) {
                ++applied;
                std::cout << "      " << col::tick() << " Applied\n";
            } else {
                ++failures;
                std::cout << "      " << col::cross() << " Failed: " << trim(proc.combined())
                          << "\n";
            }
        }
    }
    if (dry_run) return 0;

    if (applied > 0 && dnsconf::flush_cache())
        std::cout << "\n  " << col::tick() << " Flushed the DNS resolver cache\n";

    // The monitoring keeps what was just fixed. Restoring an earlier record
    // would put an adapter back to Zan-hole alone on its next pass, undoing the
    // backup this command exists to keep.
    if (applied > 0 && failures == 0 && dnsmon::enabled()) dnsmon::capture();

    // Read the settings back instead of trusting the commands to have worked.
    std::vector<dnsconf::Adapter> rechecked = dnsconf::adapters();
    if (!only.empty()) {
        std::vector<dnsconf::Adapter> selected;
        for (auto& adapter : rechecked)
            if (iequals(adapter.name, only)) selected.push_back(adapter);
        rechecked = std::move(selected);
    }
    const std::vector<std::string> remaining = dnsconf::issue_lines(rechecked, local);
    std::cout << "\n  " << (failures == 0 ? col::tick() : col::cross()) << " " << applied
              << " change(s) applied";
    if (failures > 0) std::cout << ", " << failures << " failed";
    std::cout << "\n";
    if (remaining.empty())
        std::cout << "  " << col::tick() << " No adapter needs its DNS settings changed\n";
    for (const auto& line : remaining) std::cout << "  " << col::info() << " " << line << "\n";
    return failures > 0 ? 1 : 0;
}

}  // namespace zanhole
