// Installer and update helpers (replaces automated install/basic-install.sh).
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#pragma once

#include "zanhole/service_state.hpp"

#include <string>
#include <vector>

namespace zanhole {
namespace install {

struct PackageManager {
    std::string name;
    std::string update;
    std::string install;
    std::string remove;
    std::string family;  // "apt", "rpm", "apk"
    bool apk = false;
};

extern PackageManager package_manager;

bool detect_package_manager();
bool build_dependency_package();
bool install_dependencies();

// Result of keeping a working sqlite3.exe copy beside the Windows binaries.
enum class SqliteShellResult {
    kept,                    // the existing copy runs and is kept
    installed,               // a tested copy from PATH was installed
    copy_failed,             // the file could not be copied or replaced
    copy_does_not_run,       // the copy from PATH failed after copying
    existing_does_not_run,   // no working copy exists, and the old copy fails
    not_found,               // no sqlite3.exe was found on PATH
};
// Finds sqlite3 on PATH and copies it beside the binaries. The copy is tested
// where it will run before it replaces a working copy.
SqliteShellResult install_windows_sqlite_shell();

bool is_repo(const std::string& directory);
bool make_repo(const std::string& directory, const std::string& url);
bool update_repo(const std::string& directory);
bool get_git_files(const std::string& directory, const std::string& url);
bool clone_or_reset_repos(bool repair);

std::string web_interface_dir();
std::string get_binary_name();
bool ftl_install(const std::string& binary);
int ftl_check_update(const std::string& binary);
bool ftl_detect(const std::string& binary, const std::string& preamble);

bool create_zanhole_user();
// Creates /etc/pihole, /var/log/pihole and /run/pihole links for the published
// pihole-FTL binary when those paths do not already exist (POSIX only).
bool ensure_ftl_compat_paths();

// Add or remove a directory in the machine-wide PATH (Windows only). Adding is
// idempotent, and removing also clears entries left by earlier installs. Returns
// false when the change could not be made, for example without administrator
// rights.
bool set_machine_path_entry(const std::string& dir, bool add);

void stop_service(const std::string& service);
void restart_service(const std::string& service);
void enable_service(const std::string& service, const std::string& runlevel = "default");
void disable_service(const std::string& service, const std::string& runlevel = "default");
// Whether a POSIX service starts with the system. The OpenRC and SysV parsers
// that answer this live in service_state.hpp so they can be tested without the
// init system they describe.
ServiceEnabled service_enabled(const std::string& service);

// Whether the service is running now: the service manager on Windows,
// `systemctl is-active` on systemd. Enabled and running are independent — a
// unit can be enabled but stopped, or started by hand without being enabled.
bool service_running(const std::string& service);
bool disable_resolved_stublistener();

// What the installer found on this machine. `zanhole install --check` reports
// this without changing anything, and the repair path uses the same verdict, so
// the two can never disagree.
struct InstallationState {
    bool installed = false;
    bool healthy = false;
    std::vector<std::string> evidence;  // what was found
    std::vector<std::string> problems;  // what is missing, not enabled or not running
};

// Probes the machine: binaries, configuration, the service, the scheduled tasks
// and the firewall rules.
InstallationState inspect_installation();

void print_installation_state(const InstallationState& state);

bool install_scripts();
// Copies the licence, the readme and the changelog into the install directory,
// so the machine running the product carries the terms and the release notes.
// A document this package does not carry is reported, not fatal: an older build
// tree has no changelog.
bool install_documents();
bool install_configs();
bool install_manpage();
bool install_cron();
bool install_logrotate();
bool configure_fresh_install(bool unattended);
// Records the shipped default blocklists, in the gravity database when it can
// take the rows and in adlists.list otherwise. It reports what happened and
// never fails the installation.
void install_default_blocklists();

std::string detected_distro();
bool is_fresh_install();
std::string self_executable();

}  // namespace install
}  // namespace zanhole
