// Zan-hole command line entry point (replaces the zanhole bash controller).
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/commands.hpp"
#include "zanhole/core.hpp"
#include "zanhole/platform.hpp"

#include <iostream>

namespace {

bool matches(const std::string& value, std::initializer_list<const char*> names) {
    for (const char* name : names)
        if (value == name) return true;
    return false;
}

bool needs_root(const std::string& command) {
    return matches(command, {"-f", "flush", "-up", "updateZanhole", "-r", "repair", "-l",
                             "logging", "uninstall", "-d", "debug", "-g", "updateGravity",
                             "reloaddns", "reloadlists", "setpassword", "checkout",
                             "updatechecker", "networkflush", "-t", "tail"});
}

}  // namespace

int main(int argc, char** argv) {
    zanhole::col::init();

    std::vector<std::string> args(argv + 1, argv + argc);
    if (args.empty()) return zanhole::cmd_help();

    const std::string command = args[0];
    std::vector<std::string> rest(args.begin() + 1, args.end());

    // Commands that do not require root privileges.
    if (matches(command, {"-h", "help", "--help"})) return zanhole::cmd_help();
    if (matches(command, {"-v", "version"})) return zanhole::cmd_version();
    if (matches(command, {"-c", "chronometer"})) {
        std::cout << "Chronometer is gone, use PADD (https://www.chware.org/zhole/)\n";
        return 0;
    }
    if (matches(command, {"-q", "query"})) return zanhole::cmd_query(rest);
    if (command == "status") return zanhole::cmd_status(rest);
    if (command == "dns") return zanhole::cmd_dns(rest);
    if (command == "tricorder") return zanhole::cmd_tricorder();
    // Read-only: the report is useful to a user who cannot install anything.
    if (command == "doctor") return zanhole::cmd_doctor();
    if (matches(command, {"allow", "allowlist", "deny", "denylist", "--wild", "wildcard",
                          "--regex", "regex", "--allow-regex", "allow-regex", "--allow-wild",
                          "allow-wild"}))
        return zanhole::cmd_allowdeny(args);
    if (command == "enable") return zanhole::cmd_enable(true, rest);
    if (command == "disable") return zanhole::cmd_enable(false, rest);
    if (command == "api") return zanhole::cmd_api(rest);
    if (command == "install") return zanhole::installer_run(rest);
    if (command == "__truncate") {
        if (rest.empty()) return 1;
        return zanhole::cmd_truncate(rest[0]);
    }
    if (command == "__prestart") return zanhole::cmd_prestart();
    if (command == "__poststop") return zanhole::cmd_poststop();

    if (!needs_root(command)) return zanhole::cmd_help();

    if (!zanhole::is_root() && zanhole::current_user() != "zanhole") {
        std::cout << "  " << zanhole::col::cross()
                  << " This Zan-hole command requires elevated privileges, try:\n";
        if (zanhole::platform::is_windows())
            std::cout << "      " << zanhole::col::green()
                      << "Run an Administrator Command Prompt or PowerShell, then: zanhole "
                      << zanhole::join(args, " ") << zanhole::col::nc() << "\n";
        else
            std::cout << "      " << zanhole::col::green() << "sudo zanhole "
                      << zanhole::join(args, " ") << zanhole::col::nc() << "\n";
        return 1;
    }

    if (matches(command, {"-d", "debug"})) return zanhole::cmd_debug(rest);
    if (matches(command, {"-f", "flush"})) return zanhole::cmd_logflush(rest);
    if (matches(command, {"-up", "updateZanhole"})) return zanhole::cmd_update(rest);
    if (matches(command, {"-r", "repair"})) return zanhole::repair_run(rest);
    if (matches(command, {"-g", "updateGravity"})) return zanhole::cmd_gravity(rest);
    if (matches(command, {"-l", "logging"})) return zanhole::cmd_logging(rest);
    if (command == "uninstall") return zanhole::uninstall_run(rest);
    if (command == "reloaddns") return zanhole::cmd_reload(false);
    if (command == "reloadlists") return zanhole::cmd_reload(true);
    if (command == "setpassword") return zanhole::cmd_setpassword(rest);
    if (command == "checkout") return zanhole::cmd_checkout(rest);
    if (command == "updatechecker") return zanhole::cmd_updatecheck(rest);
    if (command == "networkflush") return zanhole::cmd_networkflush(rest);
    if (matches(command, {"-t", "tail"})) return zanhole::cmd_tail(rest);

    return zanhole::cmd_help();
}
