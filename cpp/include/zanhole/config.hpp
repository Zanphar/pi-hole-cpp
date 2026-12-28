// Zan-hole paths, FTL configuration access, and the versions cache.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#pragma once

#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <string_view>

namespace zanhole {

namespace paths {
std::string env_or(std::string_view name, std::string_view fallback);
std::string data_dir();       // %ProgramData%\Zan-hole, or /etc/zanhole
std::string config_dir();     // %ProgramData%\Zan-hole\etc, or /etc/zanhole
std::string install_dir();    // %ProgramData%\Zan-hole\opt, or /opt/zanhole
std::string pkg_dir();        // %ProgramData%\Zan-hole\pkg, or /opt/zanhole/pkg
std::string bin_dir();        // %ProgramData%\Zan-hole\bin, or /usr/local/bin
std::string repo_dir();       // %ProgramData%\Zan-hole\.zanhole, or /etc/.zanhole
std::string log_dir();        // %ProgramData%\Zan-hole\logs, or /var/log/zanhole
std::string run_dir();        // %ProgramData%\Zan-hole\run, or /run
std::string web_root();       // %ProgramData%\Zan-hole\www, or /var/www/html
std::string templates_dir();  // schema, migrations, service and cron templates
std::string versions_file();  // <config_dir>/versions
std::string zanhole_binary();  // zanhole or zanhole.exe
std::string ftl_binary();     // zanhole-FTL
std::string pid_file();       // <run_dir>/zanhole-FTL.pid
// The active FTL configuration file: zanhole.toml on Windows and
// pihole.toml on POSIX (the name the published pihole-FTL binary uses).
// A legacy zanhole.toml is still accepted on POSIX when pihole.toml is absent.
std::string config_file();
std::string test_root();      // optional prefix used by tests

// Names of the machine-wide objects the installer manages.  The environment
// overrides exist so the elevated integration tests can install under names of
// their own on a machine that also runs a real installation.
std::string service_name();         // ZANHOLE_SERVICE_NAME, default zanhole-FTL
std::string legacy_service_name();  // ZANHOLE_LEGACY_SERVICE_NAME, default zanhole
std::string scheduled_task(std::string_view base);  // base + ZANHOLE_TASK_SUFFIX
}  // namespace paths

namespace cfg {
// Reads a value through `zanhole-FTL --config`, falling back to the TOML file.
std::string get(std::string_view key, std::string_view fallback = "");
// Returns FTL's exit code: 0 success, 5 set via environment, other failure.
int set(std::string_view key, std::string_view value);

// Direct TOML access, used by zanhole-FTL's --config mode so it never
// re-executes itself.
std::string file_get(std::string_view key);
int file_set(std::string_view key, std::string_view value);
// Drops the marker a running FTL checks to reload configuration, so a save
// takes effect even when the file timestamp does not change.
void request_reload();
// Exits with the same semantics as the shell helper on failure.
void set_or_exit(std::string_view key, std::string_view value);

std::string gravity_db();
std::string gravity_tmp_dir();
std::string ftl_db();
std::string dnsmasq_log();
std::string ftl_log();
std::string webserver_log();
int dns_port();
std::string webroot();
std::string webhome();
// Local browser URL for the embedded web interface. ports is webserver.port,
// whose comma-separated entries may carry Zan-hole's "s" (TLS) and "o"
// (optional) flags, and home is webserver.paths.webhome.
std::string web_local_url(std::string_view ports, std::string_view home);
std::string web_local_url();
bool query_logging();
}  // namespace cfg

struct Versions {
    std::map<std::string, std::string> values;

    std::string get(std::string_view key) const;
    void set(std::string_view key, std::string value);
};

// Loads only allow-listed keys with safe values, never executing file content.
Versions load_versions(const std::filesystem::path& file);
bool write_versions_atomic(const std::filesystem::path& file, const Versions& versions,
                           std::string* error = nullptr);
std::string normalize_version(std::string_view value);

// The pid of the running zanhole-FTL, or -1. The pid file is only trusted when
// the process it names is still alive and really is zanhole-FTL, so a recycled
// pid cannot pass for the daemon.
long long get_ftl_pid();
// True when an executable or comm name belongs to zanhole-FTL: "zanhole-FTL" or
// "zanhole-FTL.exe", with or without a directory and in any case.
bool is_ftl_process_name(std::string_view name);
std::string get_ftl_sigrtmin();

}  // namespace zanhole
