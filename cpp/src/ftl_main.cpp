// C++ Zan-hole FTL substitute: entry point and Windows service wrapper.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/ftl.hpp"

#include "ftl_net.hpp"
#include "zanhole/config.hpp"
#include "zanhole/dhcp.hpp"
#include "zanhole/dhcpv6.hpp"
#include "zanhole/dns_monitor.hpp"
#include "zanhole/firewall.hpp"
#include "zanhole/ntp.hpp"
#include "zanhole/query_store.hpp"
#include "zanhole/core.hpp"
#include "zanhole/platform.hpp"
#include "zanhole/ftl_log.hpp"
#include "zanhole/windows_service.hpp"

#include <csignal>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <map>
#include <string>
#include <thread>
#include <vector>

#if defined(_WIN32)
#include <windows.h>
#endif

#ifndef ZANHOLE_FTL_VERSION
#define ZANHOLE_FTL_VERSION "v6.156.24-cpp"
#endif

namespace zanhole {
namespace {

FtlState* g_signal_state = nullptr;

void handle_signal(int) {
    if (g_signal_state) g_signal_state->running = false;
}

long long process_id() {
#if defined(_WIN32)
    return static_cast<long long>(GetCurrentProcessId());
#else
    return static_cast<long long>(getpid());
#endif
}

std::string path_join(const std::string& directory, const char* name) {
    return directory + (platform::is_windows() ? "\\" : "/") + name;
}

std::string config_lookup(const std::string& key) {
    std::string value = cfg::file_get(key);
    if (!value.empty() && value != "null") return value;
    static const std::map<std::string, std::string> defaults = {
        {"dns.port", "53"},
        {"dns.blocking.active", "true"},
        {"dns.blocking.mode", "NULL"},
        {"dns.blockTTL", "2"},
        {"dns.cache.optimizer", "3600"},
        {"dns.queryLogging", "true"},
        {"dns.domainNeeded", "false"},
        {"dns.bogusPriv", "true"},
        {"dns.dnssec", "false"},
        {"dns.expandHosts", "false"},
        {"dns.listeningMode", "LOCAL"},
        {"dns.rateLimit.count", "1000"},
        {"dns.rateLimit.interval", "60"},
        {"dns.revServers", "[]"},
        {"dns.upstreams", "[]"},
        // Monitoring is off until someone turns it on; once it is on, the
        // recorded adapter settings are put back rather than only reported.
        {"dns.monitor.enabled", "false"},
        {"dns.monitor.restore", "true"},
        {"dns.monitor.interval", "60"},
        {"dhcp.ignoreUnknownClients", "false"},
        {"database.DBimport", "true"},
        {"database.maxDBdays", "91"},
        {"database.maxHistory", "2000"},
        {"ntp.ipv4.active", "false"},
        {"ntp.port", "123"},
        {"dhcp.active", "false"},
        {"dhcp.port", "67"},
        {"database.network.expire", "91"},
        {"misc.privacylevel", "0"},
        {"webserver.api.prettyJSON", "false"},
        {"webserver.api.allow_destructive", "true"},
        {"webserver.api.excludeDomains", "[]"},
        {"webserver.api.excludeClients", "[]"},
        {"webserver.port", "80"},
        {"webserver.paths.webroot", paths::web_root()},
        {"webserver.paths.webhome", "/admin/"},
        {"webserver.api.password", ""},
        {"webserver.api.username", ""},
        {"webserver.tls.cert", ""},
        // Must not call cfg::gravity_db() here: it shells out to
        // `zanhole-FTL --config`, which re-enters this initializer and recurses.
        {"files.gravity", paths::config_dir() + "/gravity.db"},
        // These keys have no value in a fresh zanhole.toml. Without a default
        // `--config -q` answers "null", which the installer then wrote into the
        // configuration as the database and log paths.
        {"files.database", paths::config_dir() + "/zanhole-FTL.db"},
        {"files.log.dnsmasq", paths::log_dir() + "/zanhole.log"},
        {"files.log.ftl", paths::log_dir() + "/FTL.log"},
        {"files.log.webserver", paths::log_dir() + "/webserver.log"},
    };
    auto it = defaults.find(key);
    if (it != defaults.end()) return it->second;
    return {};
}

int run_config(const std::vector<std::string>& args) {
    bool quiet = false;
    std::vector<std::string> positional;
    for (std::size_t i = 1; i < args.size(); ++i) {
        if (args[i] == "-q" || args[i] == "--quiet")
            quiet = true;
        else
            positional.push_back(args[i]);
    }
    if (positional.empty()) {
        std::cerr << "Usage: zanhole-FTL --config [-q] <key> [value]\n";
        return 1;
    }

    const std::string& key = positional[0];
    if (positional.size() == 1) {
        const std::string value = config_lookup(key);
        if (value.empty()) {
            std::cout << "null\n";
            return 0;
        }
        std::cout << (quiet ? value : key + " = " + value) << "\n";
        return 0;
    }

    const std::string value =
        join(std::vector<std::string>(positional.begin() + 1, positional.end()), " ");
    if (cfg::file_set(key, value) != 0) {
        std::cerr << "zanhole-FTL: unable to set " << key << "\n";
        return 1;
    }
    return 0;
}

std::string find_sqlite3() {
    const std::string override = paths::env_or("ZANHOLE_SQLITE", "");
    if (!override.empty()) return override;

    if (auto found = fsx::which("sqlite3")) {
        if (!iequals(found->string(), platform::self_exe())) return found->string();
    }
    if (platform::is_windows()) {
        const std::vector<std::string> candidates = {
            path_join(paths::bin_dir(), "sqlite3.exe"),
            path_join(paths::data_dir(), "sqlite3.exe"),
            path_join(paths::install_dir(), "sqlite3.exe"),
        };
        for (const auto& candidate : candidates)
            if (fsx::is_file(candidate)) return candidate;
    }
    return {};
}

// The clone replaces the FTL binary, so `zanhole-FTL sqlite3` must hand the
// database work to the real sqlite3 shell instead of recursing into itself.
int run_sqlite3(const std::vector<std::string>& args) {
    const std::string binary = find_sqlite3();
    if (binary.empty()) {
        std::cerr << "zanhole-FTL: sqlite3 was not found on this system\n";
        return 1;
    }
    std::vector<std::string> argv{binary};
    argv.insert(argv.end(), args.begin() + 1, args.end());
    return run_inherit(argv);
}

int run_engine(FtlState& state, const std::function<void()>& ready = {}) {
    fsx::mkdir_p(paths::config_dir(), 0755);
    fsx::mkdir_p(paths::log_dir(), 0755);
    fsx::mkdir_p(paths::run_dir(), 0755);

    // The SCM discards the stdout of a service, so everything from here on is
    // also written to FTL.log: a start that fails at boot has to say why
    // somewhere, or the only record is a bare "failed to start" event.
    ftllog::attach(config_lookup("files.log.ftl"));
    std::cout << "zanhole-FTL " << ZANHOLE_FTL_VERSION << " starting (pid " << process_id()
              << ", " << paths::config_dir() << ")\n";

    // The Desktop and Start Menu shortcuts point into the bin directory. A
    // binary that went missing there is a blank icon the user sees and nothing
    // else reports, so say it once per start, in the log that outlives the
    // console.
    if (platform::is_windows()) {
        for (const char* binary : {"zanhole.exe", "zanhole-gui.exe"}) {
            const std::string path = paths::bin_dir() + "\\" + binary;
            if (!fsx::is_file(path))
                std::cerr << "zanhole-FTL: warning: " << path
                          << " is missing; the Zan-hole shortcuts point at nothing\n";
        }
    }

    FtlConfig config = load_ftl_config();
    fsx::mkdir_p(paths::data_dir(), 0755);
    if (cfg::file_get("dns.dnssec") == "true")
        std::cerr << "zanhole-FTL: DNSSEC validation is not implemented; dns.dnssec has no "
                     "effect and answers are never marked secure\n";

    // A firewall test that was force-killed cannot run its own cleanup, leaving
    // its temporary rule behind with the port still open. Only rules carrying
    // the test's prefix are removed; the servers below install their own.
    const int stale_test_rules = remove_firewall_rules_with_prefix("Zan-hole firewall test ");
    if (stale_test_rules > 0)
        std::cout << "zanhole-FTL: removed " << stale_test_rules
                  << " firewall rule(s) left by an interrupted test\n";

    set_history_limit(state, configured_history_limit());
    load_query_history(state);

    // Long-term query storage. Without SQLite the daemon keeps working with the
    // recent ring and the JSONL sidecar only.
    QueryStore query_store;
    if (query_store.open(cfg::ftl_db())) {
        long long days = 91;
        parse_ll(trim(cfg::file_get("database.maxDBdays")), days);
        if (days > 0 && days <= 3650) {
            const long long removed = query_store.prune(static_cast<int>(days));
            if (removed > 0)
                std::cout << "zanhole-FTL: removed " << removed
                          << " queries older than " << days << " days\n";
        }
        state.query_store = &query_store;
    } else {
        std::cerr << "zanhole-FTL: long-term query storage disabled (" << query_store.error()
                  << ")\n";
    }

    state.blocking = config.blocking;
    state.running = true;
    g_signal_state = &state;

    BlockingEngine engine;
    engine.load(config);

    fsx::write_file(paths::pid_file(), to_str(process_id()) + "\n", 0644);

    ApiServer api(config, engine, state);
    if (!api.start())
        std::cerr << "zanhole-FTL: continuing without the REST API\n";

    // Keeps the adapter DNS servers at the recorded settings, so a change made
    // by DHCP, another tool or an adapter reset does not silently take the
    // clients off Zan-hole.
    dnsmon::Guard dns_guard;
    dns_guard.start();

    // Always start it: a disabled server also clears the firewall rule an
    // earlier run may have left behind.
    NtpServer ntp(config, state);
    if (!ntp.start() && config.ntp_active)
        std::cerr << "zanhole-FTL: continuing without the NTP server\n";

    // Always start it: a disabled server also clears the firewall rule an
    // earlier run may have left behind.
    DhcpServer dhcp(config, state);
    if (!dhcp.start() && config.dhcp_active)
        std::cerr << "zanhole-FTL: continuing without the DHCP server\n";

    Dhcpv6Server dhcpv6(config, state);
    if (!dhcpv6.start() && config.dhcp_ipv6)
        std::cerr << "zanhole-FTL: continuing without the DHCPv6 server (" << dhcpv6.error()
                  << ")\n";

    const bool dns_served = run_dns(config, engine, state, ready);

    state.query_store = nullptr;
    query_store.close();
    dns_guard.stop();
    dhcpv6.stop();
    dhcp.stop();
    ntp.stop();
    api.stop();
    // Keep today's tiles and the dashboard totals across a restart even when
    // the newest history records alone would not account for them.
    save_query_counters(state);
    fsx::remove_file(paths::pid_file());
    g_signal_state = nullptr;
    std::cout << "zanhole-FTL " << ZANHOLE_FTL_VERSION
              << (dns_served ? " stopped" : " stopped without serving DNS") << " (exit "
              << (dns_served ? 0 : 1) << ")\n";
    return dns_served ? 0 : 1;
}

int run_test() {
    FtlConfig config = load_ftl_config();
    std::cout << "zanhole-FTL: DNS port " << config.dns_port << ", API port " << config.api_port
              << ", blocking " << (config.blocking ? "enabled" : "disabled") << " ("
              << config.blocking_mode << ")\n";
    BlockingEngine engine;
    engine.load(config);
    std::cout << "zanhole-FTL: loaded " << engine.block_count() << " blocking rules\n";
    return 0;
}

// The same sweep the daemon runs at startup, for checking a host without
// restarting the service.
int run_test_rule_sweep() {
    if (!platform::is_windows()) {
        std::cerr << "zanhole-FTL: the firewall test-rule sweep only applies to Windows\n";
        return 1;
    }
    const bool elevated = platform::is_admin();
    if (!elevated)
        std::cerr << "zanhole-FTL: not elevated; netsh may refuse to delete the rules\n";
    const FirewallRuleSweepResult sweep =
        sweep_firewall_rules_with_prefix("Zan-hole firewall test ");
    if (!sweep.listed) {
        std::cerr << "zanhole-FTL: could not list Windows Firewall rules\n";
        return 1;
    }
    std::cout << "zanhole-FTL: removed " << sweep.removed
              << " firewall rule(s) left by an interrupted test\n";
    if (!sweep.failed.empty()) {
        std::cerr << "zanhole-FTL: could not delete " << sweep.failed.size() << " rule(s)"
                  << (elevated ? ":\n" : " (run elevated):\n");
        for (const std::string& name : sweep.failed) std::cerr << "  " << name << "\n";
        return 1;
    }
    return 0;
}

void print_help() {
    std::cout << "Usage: zanhole-FTL [options]\n"
                 "  -f, --no-daemon          Run the DNS server in the foreground\n"
                 "  --config [-q] key [val]  Read or write a configuration value\n"
                 "  sqlite3 <args>           Run the real sqlite3 shell\n"
                 "  test                     Validate configuration and blocklists\n"
                 "  sweep-test-rules         Remove firewall rules an interrupted test left behind\n"
                 "  tag, version             Print the FTL version\n"
                 "  branch, --hash           Print the build branch and hash\n"
                 "  sigrtmin                 Print the signal number used for reloads\n"
                 "  -h, --help               Show this help\n";
#if defined(_WIN32)
    std::cout << "  --service-name NAME      Windows service name to register\n";
#endif
}

#if defined(_WIN32)
FtlState* g_service_state = nullptr;
SERVICE_STATUS_HANDLE g_service_status = nullptr;
SERVICE_STATUS g_service_status_data{};

// The wait hint covers a cold boot, where the blocklist has to be loaded before
// the sockets exist. It is not a promise that starting takes that long.
constexpr DWORD kServiceStartWaitHintMs = 300000;

void report_service_status(DWORD state, DWORD accepted, DWORD checkpoint, DWORD wait_hint) {
    g_service_status_data.dwCurrentState = state;
    g_service_status_data.dwControlsAccepted = accepted;
    g_service_status_data.dwCheckPoint = checkpoint;
    g_service_status_data.dwWaitHint = wait_hint;
    SetServiceStatus(g_service_status, &g_service_status_data);
}

void WINAPI service_control(DWORD control) {
    if (control != SERVICE_CONTROL_STOP && control != SERVICE_CONTROL_SHUTDOWN) return;
    if (g_service_state) g_service_state->running = false;
    report_service_status(SERVICE_STOP_PENDING, 0, 1, 15000);
}

std::wstring g_service_name = L"zanhole-FTL";

void WINAPI service_main(DWORD, LPWSTR*) {
    g_service_status = RegisterServiceCtrlHandlerW(g_service_name.c_str(), service_control);
    if (!g_service_status) return;

    std::memset(&g_service_status_data, 0, sizeof(g_service_status_data));
    g_service_status_data.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    // Nothing is bound yet: run_engine() still has to load the configuration,
    // the blocklist and the query store before the sockets exist. Reporting
    // SERVICE_RUNNING here would tell the SCM -- and the installer and the GUI,
    // which point the adapters at this server as soon as they see it -- that a
    // server that is not listening is ready.
    report_service_status(SERVICE_START_PENDING, 0, 1, kServiceStartWaitHintMs);

    FtlState state;
    g_service_state = &state;
    const int status = run_engine(state, [] {
        report_service_status(SERVICE_RUNNING, SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN, 0,
                              0);
    });
    g_service_state = nullptr;

    // Report a failure as one. A service that could not serve DNS must not look
    // like a clean stop, and winsvc::configure() sets the failure-actions flag
    // that makes the SCM act on this code instead of reading it as a stop.
    if (status != 0)
        std::cerr << "zanhole-FTL: could not serve; reporting failure " << status
                  << " to Windows so its recovery actions restart the service\n";
    g_service_status_data.dwWin32ExitCode =
        status == 0 ? NO_ERROR : ERROR_SERVICE_SPECIFIC_ERROR;
    g_service_status_data.dwServiceSpecificExitCode = static_cast<DWORD>(status);
    report_service_status(SERVICE_STOPPED, 0, 0, 0);
}

// Returns true when the process was started by the service control manager.
// The dispatcher name must match the service name the SCM started.
bool dispatch_service(const std::string& name) {
    g_service_name.assign(name.begin(), name.end());
    SERVICE_TABLE_ENTRYW table[] = {
        {const_cast<LPWSTR>(g_service_name.c_str()), service_main},
        {nullptr, nullptr},
    };
    return StartServiceCtrlDispatcherW(table) != 0;
}
#endif

}  // namespace
}  // namespace zanhole

int main(int argc, char** argv) {
    // Mark this process as zanhole-FTL: configuration lookups must never shell
    // out to another zanhole-FTL (that recursion once spawned thousands of
    // processes). See cfg::get() in config.cpp.
#if defined(_WIN32)
    _putenv_s("ZANHOLE_FTL_INTERNAL", "1");
#else
    setenv("ZANHOLE_FTL_INTERNAL", "1", 1);
#endif

    std::vector<std::string> args;
    for (int i = 1; i < argc; ++i) args.emplace_back(argv[i]);

    // The packaged service is called zanhole-FTL; an isolated instance (tests)
    // can register under another name and must tell the dispatcher which one
    // the service control manager started.
    std::string service_name = "zanhole-FTL";
    bool service_name_given = false;
    for (std::size_t i = 0; i + 1 < args.size();) {
        if (args[i] == "--service-name") {
            service_name = args[i + 1];
            service_name_given = true;
            args.erase(args.begin() + i, args.begin() + i + 2);
        } else {
            ++i;
        }
    }

    // The dashboard's service card controls the service this process runs in,
    // so an instance registered under another name must report that name.
    if (service_name_given) {
#if defined(_WIN32)
        _putenv_s("ZANHOLE_SERVICE_NAME", service_name.c_str());
#else
        setenv("ZANHOLE_SERVICE_NAME", service_name.c_str(), 1);
#endif
    }

    zanhole::ftlnet::ensure_sockets();

    if (!args.empty()) {
        const std::string& command = args[0];
        if (command == "sqlite3") return zanhole::run_sqlite3(args);
        if (command == "--config") return zanhole::run_config(args);
        if (command == "tag" || command == "version") {
            std::cout << ZANHOLE_FTL_VERSION << "\n";
            return 0;
        }
        if (command == "branch") {
            std::cout << "cpp\n";
            return 0;
        }
        if (command == "--hash" || command == "hash") {
            std::cout << "cpp\n";
            return 0;
        }
        if (command == "sigrtmin") {
            std::cout << "10\n";
            return 0;
        }
        if (command == "test") return zanhole::run_test();
        if (command == "sweep-test-rules") return zanhole::run_test_rule_sweep();
        if (command == "__service-control") {
            if (args.size() < 3) return 2;
            return zanhole::run_service_control_helper(args[1], args[2]);
        }
#if defined(_WIN32)
        // Hidden, like __service-control: re-applies the registration that has
        // to survive a reboot, so a repair or a test can check it without
        // reinstalling. See zanhole::winsvc::configure().
        if (command == "__service-register") {
            if (args.size() < 2) return 2;
            zanhole::winsvc::configure(args[1]);
            return 0;
        }
#endif
        if (command == "-h" || command == "--help") {
            zanhole::print_help();
            return 0;
        }
        if (command != "-f" && command != "--no-daemon" && command != "no-daemon") {
            std::cerr << "zanhole-FTL: unknown option '" << command << "'\n";
            return 1;
        }
    }

#if defined(_WIN32)
    if (args.empty() && zanhole::dispatch_service(service_name)) return 0;
#endif

    std::signal(SIGINT, zanhole::handle_signal);
    std::signal(SIGTERM, zanhole::handle_signal);
#if defined(_WIN32)
    std::signal(SIGBREAK, zanhole::handle_signal);
#endif

    zanhole::FtlState state;
    return zanhole::run_engine(state);
}
