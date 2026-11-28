// System commands: status, enable/disable, logging, reload, setpassword.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/commands.hpp"

#include "zanhole/api.hpp"
#include "zanhole/config.hpp"
#include "zanhole/core.hpp"
#include "zanhole/dns_config.hpp"
#include "zanhole/json.hpp"
#include "zanhole/platform.hpp"

#include <csignal>
#include <iostream>

#if !defined(_WIN32)
#include <unistd.h>
#endif

namespace zanhole {

namespace {

void analyze_ports(int port) {
    if (platform::is_windows()) {
        Proc proc = run({"netstat", "-ano"});
        bool udp4 = false, tcp4 = false, udp6 = false, tcp6 = false;
        for (const auto& raw : split(proc.out, '\n')) {
            bool udp = false, v6 = false;
            // Only a local socket on exactly this port counts: matching the
            // digits anywhere in the line also matched ":5353" and outgoing
            // connections whose remote port happened to be the DNS port.
            if (!netstat_local_socket(raw, port, udp, v6)) continue;
            if (udp && v6) udp6 = true;
            if (!udp && v6) tcp6 = true;
            if (udp && !v6) udp4 = true;
            if (!udp && !v6) tcp4 = true;
        }
        auto report = [&](bool found, const char* protocol, const char* family) {
            std::cout << "     " << (found ? col::tick() : col::cross()) << " " << protocol
                      << " (" << family << ")\n";
        };
        report(udp4, "udp", "IPv4");
        report(tcp4, "tcp", "IPv4");
        report(udp6, "udp", "IPv6");
        report(tcp6, "tcp", "IPv6");
        std::cout << "\n";
        return;
    }

    auto check = [&](const std::string& family, const std::string& protocol) {
        Proc proc = run({"ss", family, "--listening", "--numeric", "--tcp", "--udp", "src",
                         ":" + to_str(port)});
        bool found = contains(proc.out, protocol + " ");
        std::cout << "     " << (found ? col::tick() : col::cross()) << " " << protocol
                  << " (" << (family == "--ipv4" ? "IPv4" : "IPv6") << ")\n";
    };
    check("--ipv4", "udp");
    check("--ipv4", "tcp");
    check("--ipv6", "udp");
    check("--ipv6", "tcp");
    std::cout << "\n";
}

std::string blocking_state(bool enabled) { return enabled ? "enabled" : "disabled"; }

}  // namespace

int cmd_status(const std::vector<std::string>& args) {
    const std::string mode = args.empty() ? "" : args[0];
    const bool web = mode == "web";

    long long pid = get_ftl_pid();
    if (pid == -1) {
        if (web) {
            std::cout << "-1\n";
        } else {
            std::cout << "  " << col::cross() << " DNS service is NOT running\n";
        }
        return 0;
    }

    int port = cfg::dns_port();
    if (port == 0) {
        if (web) {
            std::cout << "-1\n";
        } else {
            std::cout << "  " << col::cross() << " DNS service is NOT listening\n";
        }
        return 0;
    }

    if (!web) {
        std::cout << "  " << col::tick() << " FTL is listening on port " << port << "\n";
        analyze_ports(port);
    }

    bool blocking = cfg::get("dns.blocking.active") == "true";
    if (blocking) {
        if (web)
            std::cout << port << "\n";
        else
            std::cout << "  " << col::tick() << " Zan-hole blocking is enabled\n";
    } else {
        if (web)
            std::cout << "0\n";
        else
            std::cout << "  " << col::cross() << " Zan-hole blocking is disabled\n";
    }

    // The verdicts of `zanhole dns`, condensed: an adapter that asks another
    // resolver lets that traffic bypass the blocklists, which belongs in the
    // status line rather than only in a full debug collection. Only adapters
    // that need attention are named, so a healthy system stays quiet.
    if (!web) {
        const std::vector<std::string> lines =
            dnsconf::issue_lines(dnsconf::adapters(), platform::local_addresses());
        if (!lines.empty()) {
            std::cout << "\n";
            for (const auto& line : lines)
                std::cout << "  " << col::cross() << " " << line << "\n";
            std::cout << "  " << col::info() << " " << lines.size()
                      << " adapter(s) need attention, run 'zanhole dns' for details\n";
        }
    }
    return 0;
}

int cmd_enable(bool enable, const std::vector<std::string>& args) {
    if (!args.empty() && (args[0] == "-h" || args[0] == "--help")) {
        std::cout << "Usage: zanhole enable/disable [time]\n"
                     "Example: 'zanhole enable', or 'zanhole disable 5m'\n"
                     "En- or disable Zan-hole subsystems\n\n"
                     "Time:\n"
                     "  #s               En-/disable Zan-hole functionality for # second(s)\n"
                     "  #m               En-/disable Zan-hole functionality for # minute(s)\n";
        return 0;
    }

    bool timer_is_null = true;
    long long timer = 0;
    if (!args.empty()) {
        const std::string& spec = args[0];
        bool error = false;
        if (ends_with(spec, "s")) {
            if (!parse_ll(spec.substr(0, spec.size() - 1), timer)) error = true;
        } else if (ends_with(spec, "m")) {
            if (parse_ll(spec.substr(0, spec.size() - 1), timer))
                timer *= 60;
            else
                error = true;
        } else if (!spec.empty()) {
            error = true;
        }
        if (error) {
            std::cout << "  " << col::red() << "Unknown format for blocking timer!" << col::nc()
                      << "\n"
                      << "  Try 'zanhole disable --help' for more information.\n";
            return 1;
        }
        timer_is_null = false;
    }

    FtlApi api;
    if (!api.connect()) return 1;
    api.login(false);

    Json payload = Json::object();
    payload.set("blocking", enable);
    payload.set("timer", timer_is_null ? Json() : Json(timer));
    HttpResponse response = api.post("dns/blocking", payload.dump());

    std::string error;
    Json data = Json::parse(response.body, &error);
    std::string extra = " forever";
    const Json& timer_value = data["timer"];
    if (!timer_value.is_null()) extra = cat(" for ", timer_value.as_int(), "s");
    std::string state = data["blocking"].is_bool()
                            ? (data["blocking"].as_bool() ? "enabled" : "disabled")
                            : blocking_state(enable);

    api.logout(false);
    std::cout << col::over() << "  " << col::tick() << " Zan-hole " << state << extra << "\n";
    return 0;
}

int cmd_logging(const std::vector<std::string>& args) {
    if (!args.empty() && (args[0] == "-h" || args[0] == "--help")) {
        std::cout << "Usage: zanhole logging [options]\n"
                     "Example: 'zanhole logging on'\n"
                     "Specify whether the Zan-hole log should be used\n\n"
                     "Options:\n"
                     "  on                  Enable the Zan-hole log at /var/log/zanhole/zanhole.log\n"
                     "  off                 Disable and flush the Zan-hole log at /var/log/zanhole/zanhole.log\n"
                     "  off noflush         Disable the Zan-hole log at /var/log/zanhole/zanhole.log\n";
        return 0;
    }

    std::string str;
    if (!args.empty() && args[0] == "off") {
        cfg::set_or_exit("dns.queryLogging", "false");
        if (args.size() < 2 || args[1] != "noflush") {
            cmd_logflush({});
        }
        std::cout << "  " << col::info() << " Disabling logging...\n";
        str = "Logging has been disabled!";
    } else if (!args.empty() && args[0] == "on") {
        cfg::set_or_exit("dns.queryLogging", "true");
        std::cout << "  " << col::info() << " Enabling logging...\n";
        str = "Logging has been enabled!";
    } else {
        std::cout << "  " << col::red() << "Invalid option" << col::nc()
                  << "\n  Try 'zanhole logging --help' for more information.\n";
        return 1;
    }
    std::cout << col::over() << "  " << col::tick() << " " << str << "\n";
    return 0;
}

int cmd_reload(bool lists) {
    std::string str;
    std::string icon = col::info();
    long long pid = get_ftl_pid();

    if (pid == -1) {
        str = "FTL is not running";
    } else {
#if defined(_WIN32)
        std::cout << "  " << col::cross() << " Reloading is not supported on this platform\n";
        return 1;
#else
        if (lists) {
            std::string sigrtmin = get_ftl_sigrtmin();
            int signal_number = SIGRTMIN;
            long long parsed = 0;
            if (parse_ll(sigrtmin, parsed) && parsed > 0) signal_number = static_cast<int>(parsed);
            if (::kill(static_cast<pid_t>(pid), signal_number) != 0) {
                std::cout << "  " << col::cross() << " Unable to signal zanhole-FTL\n";
                return 1;
            }
            str = "Reloading DNS lists";
        } else {
            if (::kill(static_cast<pid_t>(pid), SIGHUP) != 0) {
                std::cout << "  " << col::cross() << " Unable to signal zanhole-FTL\n";
                return 1;
            }
            str = "Flushing DNS cache";
        }
        icon = col::tick();
#endif
    }

    if (stdout_is_tty()) std::cout << "  " << col::info() << " " << str << "...";
    std::cout << col::over() << "  " << icon << " " << str << "\n";
    return 0;
}

int cmd_setpassword(const std::vector<std::string>& args) {
    std::string password;
    std::string confirm;

    if (!args.empty()) {
        password = args[0];
        confirm = password;
    } else {
        password = read_password("Enter New Password (Blank for no password): ");
        if (password.empty()) {
            cfg::set_or_exit("webserver.api.password", "");
            std::cout << "  " << col::tick() << " Password Removed\n";
            return 0;
        }
        confirm = read_password("Confirm Password: ");
    }

    if (password == confirm) {
        cfg::set_or_exit("webserver.api.password", password);
        std::cout << "  " << col::tick() << " New password set\n";
        return 0;
    }

    std::cout << "  " << col::cross()
              << " Passwords don't match. Your password has not been changed\n";
    return 1;
}

}  // namespace zanhole
