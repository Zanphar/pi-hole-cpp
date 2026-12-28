// Installer (replaces automated install/basic-install.sh).
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/installer.hpp"

#include "zanhole/blocklist.hpp"
#include "zanhole/commands.hpp"
#include "zanhole/config.hpp"
#include "zanhole/core.hpp"
#include "zanhole/db.hpp"
#include "zanhole/dns.hpp"
#include "zanhole/dns_config.hpp"
#include "zanhole/dns_monitor.hpp"
#include "zanhole/gravity.hpp"
#include "zanhole/hash.hpp"
#include "zanhole/image_swap.hpp"
#include "zanhole/json.hpp"
#include "zanhole/net.hpp"
#include "zanhole/platform.hpp"
#include "zanhole/windows_service.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <random>
#include <regex>
#include <set>
#include <thread>

#if defined(_WIN32)
#include <windows.h>
// windows.h maps `interface` to `struct`, which clashes with our field names.
#undef interface
#endif

namespace zanhole {
namespace install {

PackageManager package_manager;

namespace {

constexpr const char* kZanholeGitUrl = "https://github.com/pi-hole/pi-hole.git";
constexpr const char* kWebGitUrl = "https://github.com/pi-hole/web.git";
constexpr const char* kMetaVersionApt = "0.7";
constexpr const char* kMetaVersionRpm = "0.5";
constexpr const char* kMetaVersionApk = "0.3";

const std::vector<std::string> kApkDependencies = {
    "bash",       "bash-completion", "bind-tools",  "binutils", "coreutils",
    "cronie",     "curl",            "dialog",      "gawk",     "git",
    "grep",       "iproute2-minimal", "iproute2-ss", "jq",       "libcap",
    "logrotate",  "lscpu",           "lshw",        "ncurses",  "procps-ng",
    "psmisc",     "shadow",          "sudo",        "tzdata",   "unzip"};

struct FreshConfig {
    std::string interface = "eth0";
    std::vector<std::string> upstreams = {"1.1.1.1", "1.0.0.1"};
    int privacy = 0;
    bool logging = true;
    std::string ipv4;
    std::string ipv6;
};

FreshConfig g_fresh;

std::string config_dir() { return paths::config_dir(); }
std::string install_dir() { return paths::install_dir(); }
std::string pi_hole_repo() { return paths::repo_dir(); }

void print_info(const std::string& text) {
    std::cout << "  " << col::info() << " " << text;
    std::cout.flush();
}
void print_done(const std::string& text) {
    std::cout << col::over() << "  " << col::tick() << " " << text << "\n";
    std::cout.flush();
}
void print_fail(const std::string& text) {
    std::cout << col::over() << "  " << col::cross() << " " << text << "\n";
    std::cout.flush();
}

struct BinaryReport {
    std::string name;
    bool updated;
    std::string reason;
};

std::vector<BinaryReport> g_binary_reports;

// Make it obvious whether an executable was actually written, so a skipped
// binary is never mistaken for a successful update.
void report_binary(const std::string& name, bool updated, const std::string& reason = {}) {
    const std::string detail =
        updated ? std::string() : (reason.empty() ? "already installed" : reason);
    g_binary_reports.push_back({name, updated, detail});
    if (updated) {
        print_done("Updated " + name);
        return;
    }
    print_info("Skipped " + name + " (" + detail + ")\n");
}

std::string core_version() {
    auto content = fsx::read_file(paths::config_dir() + "/versions");
    if (!content) return {};
    for (const auto& line : split(*content, '\n')) {
        if (!starts_with(line, "CORE_VERSION=")) continue;
        const std::string value = trim(line.substr(std::string("CORE_VERSION=").size()));
        if (!value.empty() && value != "null") return value;
    }
    return {};
}

std::string binary_version(const std::string& name) {
    if (name == "zanhole.exe" || name == "zanhole" || name == "zanhole-gui.exe")
        return core_version();
    if (name == "zanhole-FTL.exe" || name == "zanhole-FTL") {
        const std::string exe =
            platform::is_windows() ? paths::bin_dir() + "\\zanhole-FTL.exe"
                                   : std::string("/usr/bin/zanhole-FTL");
        Proc proc = run({exe, "version"});
        const std::string value = trim(proc.out);
        return proc.ok() && !value.empty() ? value : std::string();
    }
    if (name == "sqlite3.exe") {
        Proc proc = run({paths::bin_dir() + "\\sqlite3.exe", "--version"});
        const auto words = split_ws(proc.out);
        return proc.ok() && !words.empty() ? words.front() : std::string();
    }
    return {};
}

void print_binary_summary() {
    if (g_binary_reports.empty()) return;
    std::cout << "\n  " << col::info() << " Binary summary:\n";
    for (const auto& report : g_binary_reports) {
        std::cout << "    " << (report.updated ? col::tick() : col::info()) << " "
                  << (report.updated ? "updated" : "skipped") << "  " << report.name;
        const std::string version = binary_version(report.name);
        if (!version.empty()) std::cout << " " << version;
        if (!report.updated) std::cout << " (" << report.reason << ")";
        std::cout << "\n";
    }
}

#if defined(_WIN32)
// winget updates the machine PATH while the installer is already running, so
// the dependency step's git/sqlite3 would otherwise stay invisible until the
// next login.  Re-read the registry and publish the result to this process.
void refresh_process_path() {
    auto read_path = [](HKEY root, const char* subkey) -> std::string {
        char buffer[32768] = {0};
        DWORD size = sizeof(buffer);
        if (RegGetValueA(root, subkey, "Path", RRF_RT_REG_EXPAND_SZ | RRF_RT_REG_SZ,
                         nullptr, buffer, &size) != ERROR_SUCCESS)
            return {};
        return std::string(buffer);
    };

    std::string machine = read_path(
        HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment");
    std::string user = read_path(HKEY_CURRENT_USER, "Environment");
    std::string path = machine;
    if (!user.empty()) {
        if (!path.empty() && path.back() != ';') path += ';';
        path += user;
    }
    if (!path.empty()) _putenv_s("PATH", path.c_str());
}
#endif

#if defined(_WIN32)
constexpr wchar_t kMachineEnvironmentKey[] =
    L"SYSTEM\\\\CurrentControlSet\\\\Control\\\\Session Manager\\\\Environment";

// A normal installation keeps the machine PATH in a REG_EXPAND_SZ value, so it
// is read and written with whatever type it already has instead of being
// flattened to REG_SZ (which would expand %SystemRoot% for good).
std::string machine_path_value() {
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kMachineEnvironmentKey, 0, KEY_READ, &key) !=
        ERROR_SUCCESS)
        return {};
    std::string value;
    DWORD type = 0;
    DWORD size = 0;
    if (RegQueryValueExW(key, L"Path", nullptr, &type, nullptr, &size) == ERROR_SUCCESS &&
        size > 1) {
        std::vector<char> buffer(size);
        if (RegQueryValueExA(key, "Path", nullptr, &type,
                             reinterpret_cast<LPBYTE>(buffer.data()), &size) == ERROR_SUCCESS)
            value.assign(buffer.data(), size - 1);
    }
    RegCloseKey(key);
    return value;
}

bool store_machine_path_value(const std::string& value) {
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kMachineEnvironmentKey, 0, KEY_READ | KEY_WRITE,
                      &key) != ERROR_SUCCESS)
        return false;
    DWORD type = REG_EXPAND_SZ;
    DWORD size = 0;
    RegQueryValueExW(key, L"Path", nullptr, &type, nullptr, &size);
    const LONG status =
        RegSetValueExA(key, "Path", 0, type, reinterpret_cast<const BYTE*>(value.c_str()),
                       static_cast<DWORD>(value.size() + 1));
    RegCloseKey(key);
    if (status != ERROR_SUCCESS) return false;
    // Explorer and shells cache the environment; without this they keep the old
    // PATH until the next sign-in.
    DWORD_PTR ignored = 0;
    SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0,
                        reinterpret_cast<LPARAM>(L"Environment"), SMTO_ABORTIFHUNG, 5000,
                        &ignored);
    return true;
}
#endif

std::string read_ftl_branch() {
    auto content = fsx::read_file(config_dir() + "/ftlbranch");
    std::string branch = content ? trim(*content) : "";
    return branch.empty() ? "master" : branch;
}

bool copy_with_mode(const std::string& from, const std::string& to, unsigned mode) {
    if (!fsx::copy_file(from, to)) return false;
    return fsx::chmod_path(to, mode);
}

std::string strip_ansi(const std::string& text) {
    static const std::regex ansi(R"(\x1B\[[0-9;]*[A-Za-z])");
    return std::regex_replace(text, ansi, "");
}

std::string source_templates_dir() {
    std::string env = paths::env_or("ZANHOLE_TEMPLATES_DIR", "");
    if (!env.empty() && fsx::is_dir(env)) return env;
    const std::filesystem::path executable_dir =
        std::filesystem::path(self_executable()).parent_path();
    const std::filesystem::path sibling = executable_dir / "templates";
    if (fsx::is_dir(sibling)) return sibling.string();
    // The packaged layout keeps the executables in bin/ with templates/ next
    // to that directory.
    const std::filesystem::path packaged = executable_dir.parent_path() / "templates";
    if (fsx::is_dir(packaged)) return packaged.string();
    return paths::templates_dir();
}

bool write_root_file(const std::string& path, const std::string& data, unsigned mode) {
    if (!fsx::write_file(path, data, mode)) return false;
    if (has_command("chown")) run({"chown", "root:root", path});
    return true;
}

class TeeBuf : public std::streambuf {
  public:
    TeeBuf(std::streambuf* target, std::ostream& log) : target_(target), log_(log) {}

  protected:
    int overflow(int c) override {
        if (c == EOF) return traits_type::not_eof(c);
        target_->sputc(static_cast<char>(c));
        log_.put(static_cast<char>(c));
        return c;
    }
    std::streamsize xsputn(const char* s, std::streamsize n) override {
        target_->sputn(s, n);
        log_.write(s, n);
        return n;
    }
    int sync() override {
        target_->pubsync();
        log_.flush();
        return 0;
    }

  private:
    std::streambuf* target_;
    std::ostream& log_;
};

bool selinux_enforcing() {
    if (platform::is_windows()) return false;
    auto content = fsx::read_file("/etc/selinux/config");
    if (!content) return false;
    for (const auto& line : split(*content, '\n')) {
        std::string trimmed = trim(line);
        if (starts_with(trimmed, "SELINUX=") && contains(lower(trimmed), "enforcing"))
            return true;
    }
    return false;
}

void show_ascii_berry() {
    std::cout << "\n        " << col::green()
              << ".;;,.\n"
                 "        .ccccc:,.\n"
                 "         :cccclll:.      ..,,\n"
                 "          :ccccclll.   ;ooodc\n"
                 "           'ccll:;ll .oooodc\n"
                 "             .;cll.;;looo:.\n"
                 "                 "
              << col::red()
              << ".. ','.\n"
                 "                .',,,,,,'.\n"
                 "              .',,,,,,,,,,.\n"
                 "            .',,,,,,,,,,,,....\n"
                 "          ....''',,,,,,,'.......\n"
                 "        .........  ....  .........\n"
                 "        ..........      ..........\n"
                 "        ..........      ..........\n"
                 "        .........  ....  .........\n"
                 "          ........,,,,,,,'......\n"
                 "            ....',,,,,,,,,,,,.\n"
                 "               .',,,,,,,,,'.\n"
                 "                .',,,,,,'.\n"
                 "                  ..'''."
              << col::nc() << "\n\n";
}

std::vector<std::string> network_interfaces() {
    std::vector<std::string> interfaces;
    if (platform::is_windows()) {
        Proc proc = run({"powershell", "-NoProfile", "-Command",
                         "Get-NetIPConfiguration | ForEach-Object { $_.InterfaceAlias }"});
        for (const auto& line : split(proc.out, '\n')) {
            std::string name = trim(line);
            if (!name.empty() && !contains(lower(name), "loopback")) interfaces.push_back(name);
        }
        if (interfaces.empty()) interfaces.push_back("Ethernet");
        return interfaces;
    }

    Proc proc = run({"ip", "-o", "link", "show"});
    for (const auto& line : split(proc.out, '\n')) {
        auto colon = line.find(':');
        if (colon == std::string::npos) continue;
        auto next = line.find(':', colon + 1);
        std::string name = trim(line.substr(colon + 1, next == std::string::npos
                                                          ? std::string::npos
                                                          : next - colon - 1));
        if (!name.empty() && name != "lo") interfaces.push_back(name);
    }
    return interfaces;
}

std::string address_of(const std::string& interface, int family) {
    if (platform::is_windows()) {
        std::string quoted = replace_all(interface, "'", "''");
        std::string command = cat("Get-NetIPAddress -InterfaceAlias '", quoted,
                                  "' -AddressFamily ", family == 4 ? "IPv4" : "IPv6",
                                  " | Select-Object -ExpandProperty IPAddress");
        Proc proc = run({"powershell", "-NoProfile", "-Command", command});
        for (const auto& line : split(proc.out, '\n')) {
            std::string address = trim(line);
            if (!address.empty() && address.size() > 2) return address;
        }
        return "";
    }

    Proc proc = run({"ip", family == 4 ? "-4" : "-6", "addr", "show", "dev", interface});
    std::string prefix = family == 4 ? "inet " : "inet6 ";
    for (const auto& line : split(proc.out, '\n')) {
        std::string trimmed = trim(line);
        if (starts_with(trimmed, prefix)) {
            auto fields = split_ws(trimmed);
            if (fields.size() > 1) return fields[1];
        }
    }
    return "";
}

bool check_download_exists(const std::string& path) {
    HttpOptions options;
    options.insecure = false;
    options.connect_timeout = 5;
    HttpResponse response = http_request("https://ftl.pi-hole.net/" + path, options);
    if (!response.transport_ok()) return false;
    return response.status >= 200 && response.status < 300;
}

#if defined(_WIN32)
std::string narrow(const wchar_t* text) {
    if (text == nullptr || *text == L'\0') return {};
    const int length = WideCharToMultiByte(CP_UTF8, 0, text, -1, nullptr, 0, nullptr, nullptr);
    if (length <= 1) return {};
    std::vector<char> buffer(static_cast<std::size_t>(length));
    WideCharToMultiByte(CP_UTF8, 0, text, -1, buffer.data(), length, nullptr, nullptr);
    return std::string(buffer.data());
}

std::wstring widen(const std::string& text) {
    if (text.empty()) return {};
    const int length = MultiByteToWideChar(CP_UTF8, 0, text.data(),
                                           static_cast<int>(text.size()), nullptr, 0);
    std::wstring result(static_cast<std::size_t>(length), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()),
                        result.data(), length);
    return result;
}

// The service as Windows reports it. `sc query` output is localized, so the
// state and the start type are read through the service API instead.
struct WindowsServiceInfo {
    bool exists = false;
    bool running = false;
    bool auto_start = false;
    std::string binary_path;
};

WindowsServiceInfo windows_service_info(const std::string& name) {
    WindowsServiceInfo info;
    SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (manager == nullptr) return info;
    const std::wstring wide_name = widen(name);
    SC_HANDLE service = OpenServiceW(manager, wide_name.c_str(),
                                     SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG);
    if (service != nullptr) {
        info.exists = true;
        SERVICE_STATUS_PROCESS status{};
        DWORD needed = 0;
        if (QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO,
                                 reinterpret_cast<LPBYTE>(&status), sizeof(status), &needed))
            info.running = status.dwCurrentState == SERVICE_RUNNING ||
                           status.dwCurrentState == SERVICE_START_PENDING;

        DWORD bytes = 0;
        QueryServiceConfigW(service, nullptr, 0, &bytes);
        std::vector<char> buffer(bytes > 0 ? bytes : sizeof(QUERY_SERVICE_CONFIGW));
        auto* config = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(buffer.data());
        if (bytes > 0 && QueryServiceConfigW(service, config, bytes, &bytes)) {
            // A delayed automatic start is stored as SERVICE_AUTO_START; only
            // the delayed flag in the separate config differs.
            info.auto_start = config->dwStartType == SERVICE_AUTO_START;
            info.binary_path = narrow(config->lpBinaryPathName);
        }
        CloseServiceHandle(service);
    }
    CloseServiceHandle(manager);
    return info;
}

// The image a service starts, taken from its registered command line. The path
// is quoted when it contains spaces and may be followed by arguments.
std::string service_image_path(const std::string& binary_path) {
    const std::string text = trim(binary_path);
    if (text.empty()) return {};
    if (text.front() == '"') {
        const std::size_t end = text.find('"', 1);
        if (end == std::string::npos) return {};
        return text.substr(1, end - 1);
    }
    const std::size_t end = text.find_first_of(" \t");
    return end == std::string::npos ? text : text.substr(0, end);
}

// A rule that cannot be listed is not reported as missing: the check must not
// invent a fault on a machine where netsh is unavailable or restricted.
bool windows_firewall_rule_exists(const std::string& name) {
    if (!has_command("netsh")) return true;
    Proc proc = run({"netsh", "advfirewall", "firewall", "show", "rule", "name=" + name});
    return proc.ok() && contains(proc.out, "Rule Name");
}
#endif

// Evidence that this machine already carries a Zan-hole installation.  The port
// keeps the upstream service name, paths and configuration file, so an
// installation made by the shell installer, by upstream FTL, or by an earlier
// build of this port is found by the same probes.
// Adapters that resolve through this Zan-hole alone: they lose DNS the moment
// the service stops. A repair adds the backup resolver to each of them, so the
// check reports the same ones a repair would fix.
std::vector<dnsconf::Issue> adapters_without_fallback() {
    std::vector<dnsconf::Issue> found;
    const std::vector<dnsconf::Adapter> adapters = dnsconf::adapters();
    if (adapters.empty()) return found;
    for (const auto& issue : dnsconf::scan(adapters, platform::local_addresses()))
        if (issue.status == dnsconf::Status::no_fallback) found.push_back(issue);
    return found;
}

std::vector<std::string> previous_installation_evidence() {
    std::vector<std::string> evidence;

    if (fsx::is_dir(config_dir()) && !fsx::list_dir(config_dir()).empty())
        evidence.push_back("configuration directory " + config_dir());
    if (fsx::is_dir(install_dir()) && !fsx::list_dir(install_dir()).empty())
        evidence.push_back("installed files in " + install_dir());

    if (platform::is_windows()) {
        if (has_command("sc")) {
            for (const std::string& service :
                 {paths::service_name(), paths::legacy_service_name()}) {
                if (run({"sc", "query", service}).ok())
                    evidence.push_back("Windows service " + service);
            }
        }
        for (const char* binary :
             {"zanhole.exe", "zanhole-FTL.exe", "zanhole-gui.exe", "zanhole-hotspot.exe"}) {
            const std::string path = paths::bin_dir() + "\\" + binary;
            if (fsx::exists(path)) evidence.push_back("binary " + path);
        }
        if (has_command("schtasks")) {
            for (const std::string base : {"Zan-hole Gravity", "Zan-hole Update",
                                           "Zan-hole Flush", "Zan-hole Boot Check",
                                           "Pi-hole Gravity", "Pi-hole Update",
                                           "Pi-hole Flush"}) {
                const std::string task = paths::scheduled_task(base);
                if (run({"schtasks", "/Query", "/TN", task}).ok())
                    evidence.push_back("scheduled task " + task);
            }
        }
    } else {
        for (const char* path : {"/etc/zanhole", "/usr/local/bin/zanhole",
                                 "/etc/systemd/system/zanhole-FTL.service",
                                 "/etc/init.d/zanhole-FTL"}) {
            if (fsx::exists(path)) evidence.push_back(path);
        }
    }
    return evidence;
}

}  // namespace

std::string self_executable() { return platform::self_exe(); }

std::string detected_distro() { return platform::os_description(); }

bool is_fresh_install() {
    return !fsx::exists(config_dir() + "/pihole.toml") &&
           !fsx::exists(config_dir() + "/zanhole.toml") &&
           !fsx::exists(config_dir() + "/setupVars.conf");
}

namespace {

// Empty when Zan-hole answers on this machine's DNS port, otherwise the problem
// to report. A running service says nothing about whether it can answer:
// another resolver may still hold the port, or the service may be stuck
// retrying the bind. The install and `install --check` share this, so the
// address, the port and the wording are decided in one place.
std::string dns_answer_problem(int wait_ms) {
    const int port = cfg::dns_port();
    if (dns::responds("127.0.0.1", port, wait_ms)) return {};
    return "Zan-hole does not answer on 127.0.0.1:" + to_str(port) +
           " although the service is running";
}

// Empty when the gravity database can be blocked from, otherwise the problem to
// report. A file that exists but carries no Zan-hole schema, or a version this
// build cannot read, blocks nothing: the check used to call such an
// installation healthy while every query went through it unblocked.
std::string gravity_database_problem(const std::string& database) {
    if (!fsx::is_file(database)) return "missing gravity database " + database;
    Db db(database);
    const auto version = db.value("SELECT \"value\" FROM \"info\" WHERE \"property\" = 'version';");
    if (!version) return "the gravity database " + database + " has no Zan-hole schema";
    long long number = 0;
    if (!parse_ll(*version, number))
        return "the gravity database " + database + " has an invalid schema version " + *version;
    if (!db.table_exists("gravity"))
        return "the gravity database " + database + " has schema version " + *version +
               " but no domain table";
    if (number < kGravitySchemaVersion)
        return "the gravity database " + database + " is at schema version " + *version +
               ", which a repair upgrades to " + to_str(kGravitySchemaVersion);
    return {};
}

// Blocking switched off is a setting, not a stale list: no gravity run can make
// such an installation block. The engine treats an unset key as enabled, so the
// check reads it the same way.
bool blocking_enabled() { return cfg::file_get("dns.blocking.active") != "false"; }

// Empty when the installation blocks a domain its own gravity database lists,
// otherwise the problem to report. A gravity run that exits 0 only says the
// build finished: the database it left behind can still be missing, empty or
// unreadable, and a repair that promises blocking must not call that success.
std::string blocking_problem() {
    // A service that has just started still has the blocklist to load, so give
    // it the same patience the install gives before probing anything else.
    const std::string not_answering = dns_answer_problem(30000);
    if (!not_answering.empty()) return not_answering;

    const std::string database = cfg::gravity_db();
    Db db(database);
    if (!db.table_exists("gravity"))
        return "the gravity database " + database +
               " has no domain table, so nothing is blocked";
    const auto domain = db.value("SELECT domain FROM gravity LIMIT 1");
    if (!domain || domain->empty())
        return "the gravity database " + database +
               " holds no domains, so nothing is blocked";

    // FTL answers a blocked query with its configured blocking mode, so the
    // answer to expect is read from the same configuration FTL reads. NODATA and
    // NXDOMAIN answer without an A record at all; NULL and IP answer 0.0.0.0 or
    // the configured address (see block_reply() in ftl_dns.cpp).
    std::string mode = upper(trim(cfg::file_get("dns.blocking.mode")));
    std::string expected = "0.0.0.0";
    if (mode == "NODATA" || mode == "NXDOMAIN") {
        expected.clear();
    } else if (mode == "IP") {
        const std::string ipv4 = trim(cfg::file_get("dns.blocking.ipv4"));
        if (!ipv4.empty()) expected = ipv4;
    }

    const std::vector<std::string> answers = dns::a(*domain, "127.0.0.1", cfg::dns_port());
    const std::string answered = join(answers, ", ");
    const bool blocked = expected.empty() ? answers.empty()
                                          : std::find(answers.begin(), answers.end(), expected) !=
                                                answers.end();
    if (blocked) return {};

    std::string problem;
    if (blocking_enabled()) {
        problem = "the gravity database lists " + *domain + " but it is not blocked";
        if (!expected.empty()) problem += " (expected " + expected + ")";
    } else {
        // Naming the setting matters: rebuilding the list cannot fix this.
        problem = "blocking is switched off (dns.blocking.active), so the gravity database lists " +
                  *domain + " but it is not blocked";
    }
    problem += ", answered " + (answered.empty() ? "nothing" : answered);
    return problem;
}

// The last-known-good record of the bin directory: what the installer put there
// and how large and which bytes each file was when it did. A file at the right
// path is not a working file -- a copy cut short by a stopped install, a file
// emptied by a full disk, or a binary of another version placed over the
// installed one all sit where a good one used to be -- so the check compares
// size and content against this record instead of looking for the file alone.
constexpr const char* kBinRecordName = "bin.manifest";

std::string bin_record_path() {
    return install_dir() + (platform::is_windows() ? "\\" : "/") + kBinRecordName;
}

struct BinRecord {
    std::string name;
    unsigned long long size = 0;
    std::string sha256;
};

// A swap leaves the displaced image under a `.old` name and stages the new one
// as `.new`. Both belong to a change in flight rather than to the installation,
// and a record that listed one would name a fault as soon as that change ended.
bool is_swap_leftover(const std::string& name) {
    const std::string lowered = lower(name);
    if (ends_with(lowered, ".new")) return true;
    const std::size_t dot = lowered.rfind(".old");
    if (dot == std::string::npos) return false;
    const std::string suffix = lowered.substr(dot + 4);
    return suffix.empty() ||
           std::all_of(suffix.begin(), suffix.end(), [](char c) { return c >= '0' && c <= '9'; });
}

// `#` comments and blank lines are allowed; a record is `<size> <sha256>
// <name>`, the name last because only it may contain spaces.
std::optional<std::vector<BinRecord>> read_bin_record(std::string* error) {
    const std::string path = bin_record_path();
    const auto text = fsx::read_file(path);
    if (!text) {
        if (error) *error = "missing the last-known-good record of the installed files " + path;
        return std::nullopt;
    }
    std::vector<BinRecord> records;
    for (const std::string& raw : split(*text, '\n')) {
        const std::string line = trim(raw);
        if (line.empty() || line[0] == '#') continue;
        const std::size_t size_end = line.find(' ');
        const std::size_t digest_end =
            size_end == std::string::npos ? std::string::npos : line.find(' ', size_end + 1);
        unsigned long long size = 0;
        const std::string digest =
            digest_end == std::string::npos
                ? std::string()
                : line.substr(size_end + 1, digest_end - size_end - 1);
        const std::string name =
            digest_end == std::string::npos ? std::string() : trim(line.substr(digest_end + 1));
        const bool well_formed =
            digest_end != std::string::npos && !name.empty() &&
            name.find('\\') == std::string::npos && name.find('/') == std::string::npos &&
            digest.size() == 64 &&
            std::all_of(digest.begin(), digest.end(), [](char c) {
                return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
            }) &&
            parse_ull(size_end == std::string::npos ? "" : line.substr(0, size_end), size);
        if (!well_formed) {
            // A record that cannot be read is not a record: passing it over
            // would let a damaged manifest stand for a healthy bin directory.
            if (error)
                *error = "the last-known-good record of the installed files " + path +
                         " has a line it cannot read: " + line;
            return std::nullopt;
        }
        records.push_back({name, size, digest});
    }
    if (records.empty()) {
        if (error)
            *error = "the last-known-good record of the installed files " + path +
                     " names no file, so nothing in the bin directory can be verified";
        return std::nullopt;
    }
    return records;
}

// Empty when the file is the one the record describes -- or when nothing is
// recorded about it and it holds something -- otherwise the fault to report.
// The path is named in full so the message can be acted on.
std::string bin_file_problem(const std::string& path, const std::vector<BinRecord>& records) {
    if (!fsx::is_file(path)) return "missing " + path;
    const unsigned long long size = static_cast<unsigned long long>(fsx::file_size(path));
    // An empty file is a fault on its own: it is what an interrupted copy or a
    // disk that filled up leaves behind, and no record is needed to see it.
    if (size == 0) return path + " is empty";

    const std::string name = std::filesystem::path(path).filename().string();
    const BinRecord* record = nullptr;
    for (const BinRecord& candidate : records)
        if (iequals(candidate.name, name)) record = &candidate;
    if (record == nullptr) return {};

    if (size != record->size) {
        std::string problem = path + " is " + to_str(size) +
                              " bytes, but the installation recorded " + to_str(record->size) +
                              " bytes";
        problem += size < record->size ? " (truncated)" : " (larger than the installed copy)";
        return problem;
    }
    std::string error;
    const std::string digest = sha256_file_hex(path, &error);
    if (digest.empty()) return path + " cannot be read, so it cannot be verified";
    if (digest != record->sha256)
        return path + " no longer matches the installed copy (SHA-256 " + digest +
               ", expected " + record->sha256 + ")";
    return {};
}

// Every fault the record names, in the bin directory as it is now.
std::vector<std::string> bin_content_problems(const std::vector<BinRecord>& records) {
    std::vector<std::string> problems;
    for (const BinRecord& record : records) {
        const std::string problem = bin_file_problem(paths::bin_dir() + "\\" + record.name,
                                                    records);
        if (!problem.empty()) problems.push_back(problem);
    }
    return problems;
}

// Writes the record of what is in the bin directory now, which is what an
// install has just put there. A repair calls it only once nothing the previous
// record names is still wrong: hashing a file that could not be restored would
// declare the damaged copy good.
bool record_bin_files() {
    if (!platform::is_windows()) return false;
    std::vector<BinRecord> records;
    for (const auto& entry : fsx::list_dir(paths::bin_dir())) {
        const std::string name = entry.filename().string();
        if (!fsx::is_file(entry) || is_swap_leftover(name)) continue;
        std::string error;
        const std::string digest = sha256_file_hex(entry, &error);
        if (digest.empty()) return false;
        records.push_back(
            {name, static_cast<unsigned long long>(fsx::file_size(entry)), digest});
    }
    // An empty bin directory records nothing: the install reports the missing
    // binaries itself, and a record of no files would say every bin is good.
    if (records.empty()) return false;
    std::sort(records.begin(), records.end(),
              [](const BinRecord& a, const BinRecord& b) { return a.name < b.name; });

    std::string text = "# The files the installation put in " + paths::bin_dir() + "\n"
                       "# <size> <sha256> <name>\n";
    for (const BinRecord& record : records)
        text += to_str(record.size) + " " + record.sha256 + " " + record.name + "\n";
    if (!fsx::mkdir_p(install_dir(), 0755)) return false;
    return fsx::write_file_atomic(bin_record_path(), text, 0644);
}

// One line per boot, next to the other logs of the installation.
std::string boot_repair_log_path() { return paths::log_dir() + "\\boot-repair.log"; }

// The last good copy of the package, kept under the data directory rather than
// beside the executable: the boot task runs from the bin directory, where the
// image it wants to put back is the damaged one, and it starts with no build
// tree and no network to fetch another from. A copy that already holds the same
// bytes is left alone, so a boot with nothing to do writes nothing.
bool install_package_copy() {
    if (!platform::is_windows()) return true;  // POSIX restores from its package manager
    const std::string target_dir = paths::pkg_dir();
    if (!fsx::mkdir_p(target_dir, 0755)) return false;

    bool complete = true;
    for (const char* name : {"zanhole.exe", "zanhole-FTL.exe", "zanhole-gui.exe",
                            "zanhole-hotspot.exe", "sqlite3.exe"}) {
        const std::string source = paths::bin_dir() + "\\" + name;
        const std::string target = target_dir + "\\" + name;
        // sqlite3 arrives from winget rather than from the package, so a machine
        // without one simply has no copy to keep.
        if (!fsx::is_file(source)) continue;
        if (fsx::is_file(target) && fsx::file_size(target) == fsx::file_size(source)) {
            std::string error;
            const std::string kept = sha256_file_hex(target, &error);
            if (!kept.empty() && kept == sha256_file_hex(source, &error)) continue;
        }
        const image::SwapResult swap = image::replace_image(source, target);
        if (swap.installed) {
            std::cout << "  " << col::tick() << " Kept a copy of " << name << " in "
                      << target_dir << "\n";
        } else {
            std::cout << "  " << col::info() << " Could not keep a copy of " << name << ": "
                      << swap.error << "\n";
            complete = false;
        }
    }
    return complete;
}

}  // namespace

InstallationState inspect_installation() {
    InstallationState state;
    state.evidence = previous_installation_evidence();
    std::vector<std::string>& problems = state.problems;
    const bool windows = platform::is_windows();
    const std::string service = paths::service_name();
    bool service_up = false;

    // The files every installation carries. Their absence is what turns a
    // repair into more than an upgrade. On Windows these binaries are also the
    // targets of the Desktop and Start Menu shortcuts, so a missing one is a
    // blank icon in the user's face as well as a service that cannot start:
    // without the panel here, `install --check` reported a healthy installation
    // whose shortcut pointed at nothing.
    const std::string ftl = paths::ftl_binary();
    std::vector<std::string> required = {paths::zanhole_binary(), ftl};
    if (windows) required.push_back(paths::bin_dir() + "\\zanhole-gui.exe");
    for (const std::string& binary : required) {
        if (fsx::is_file(binary)) continue;
        // FTL may be installed system-wide on a directory already on PATH.
        if (binary == ftl && has_command(ftl)) continue;
        problems.push_back("missing " + binary);
    }

    // The terms, the readme and the changelog are as much part of an
    // installation as the binaries: one is what the product is licensed under
    // and the others are what a user reads before running it. A repair can put
    // them back from the package the executable came from, so their absence
    // belongs in the same verdict as a missing binary instead of surfacing the
    // next time someone looks for the licence.
    //
    // The licence is installed as LICENSE, the name the repository ships and the
    // one packaging and licence scanners look for; it is deliberately not
    // LICENSE.md, which would make the terms read as documentation. The lookup
    // still accepts LICENSE.md, because a tree that carries the terms under that
    // name is installed without renaming it, and the fault below names LICENSE.
    const std::string document_sep = windows ? "\\" : "/";
    const std::vector<std::pair<std::string, std::vector<std::string>>> documents = {
        {"LICENSE", {"LICENSE.md", "LICENSE"}},
        {"README.md", {"README.md"}},
        {"CHANGES.md", {"CHANGES.md"}},
    };
    for (const auto& document : documents) {
        bool present = false;
        for (const std::string& name : document.second)
            if (fsx::is_file(install_dir() + document_sep + name)) present = true;
        if (!present)
            problems.push_back("missing " + install_dir() + document_sep + document.first);
    }

    // A binary that is present is not a binary that works. The record of what
    // the installation put there is what separates a healthy file from one a
    // stopped copy truncated, a full disk emptied or another build replaced;
    // without it `--check` called every file at the right path healthy.
    if (windows) {
        std::string record_error;
        const auto records = read_bin_record(&record_error);
        if (!records) {
            problems.push_back(record_error);
        } else {
            for (const std::string& problem : bin_content_problems(*records))
                if (std::find(problems.begin(), problems.end(), problem) == problems.end())
                    problems.push_back(problem);
        }

        // The boot task restores from this copy, so it is only useful if it is
        // there before the boot that needs it. Keeping it is a repair this
        // machine can make while it is up, which is why it is reported here
        // rather than discovered when nothing can be restarted.
        for (const char* name : {"zanhole.exe", "zanhole-FTL.exe", "zanhole-gui.exe"}) {
            const std::string copy = paths::pkg_dir() + "\\" + name;
            if (!fsx::is_file(copy)) problems.push_back("missing the last good copy " + copy);
        }
    }

    const std::string toml = paths::config_file();
    if (!fsx::is_file(toml)) problems.push_back("missing configuration file " + toml);
    if (!windows && paths::test_root().empty()) {
        for (const char* link : {"/etc/pihole", "/var/log/pihole", "/run/pihole"}) {
            if (!fsx::exists(link) && !fsx::is_symlink(link))
                problems.push_back(std::string("missing FTL compatibility path ") + link);
        }
    }

    // Blocking lives in this one file, so an installation without a usable one
    // is a repair case even though FTL starts and answers without it.
    const std::string database_problem = gravity_database_problem(cfg::gravity_db());
    if (!database_problem.empty()) problems.push_back(database_problem);

    if (windows) {
        const WindowsServiceInfo info = windows_service_info(service);
        const std::string name = "Windows service " + service;
        if (!info.exists) {
            problems.push_back(name + " is not installed");
        } else {
            if (!info.auto_start) problems.push_back(name + " is not set to start automatically");
            if (!info.running) problems.push_back(name + " is not running");
            if (!contains(lower(info.binary_path), "zanhole-ftl"))
                problems.push_back(name + " does not run zanhole-FTL.exe");
            service_up = info.running;
        }

        // A task registered to run as SYSTEM cannot be queried without
        // administrator rights, and "Access is denied" says nothing about
        // whether it exists; `--check` is meant to run as a normal user, so it
        // stays quiet about them instead of inventing a fault.
        if (has_command("schtasks") && platform::is_admin()) {
            for (const char* base : {"Zan-hole Gravity", "Zan-hole Update", "Zan-hole Flush",
                                     "Zan-hole Boot Check"}) {
                const std::string task = paths::scheduled_task(base);
                if (!run({"schtasks", "/Query", "/TN", task}).ok())
                    problems.push_back("missing scheduled task " + task);
            }
        }
        for (const char* rule :
             {"Zan-hole DNS (UDP)", "Zan-hole DNS (TCP)", "Zan-hole Web Interface"}) {
            if (!windows_firewall_rule_exists(rule))
                problems.push_back("missing Windows Firewall rule " + std::string(rule));
        }
    } else {
        if (!fsx::is_file("/etc/systemd/system/" + service + ".service") &&
            !fsx::is_file("/etc/init.d/" + service))
            problems.push_back("missing the " + service + " service");
        // Starting with the system and running now are separate facts, and only
        // a definite "disabled" is reported: on an init system that cannot say,
        // the check stays quiet instead of inventing a fault.
        if (service_enabled(service) == ServiceEnabled::no)
            problems.push_back("the " + service + " service is not enabled");
        if (!service_running(service)) {
            problems.push_back("the " + service + " service is not running");
        } else {
            service_up = true;
        }
    }

    // Running is not serving. A test installation does not own the port of the
    // machine running it.
    if (service_up && paths::test_root().empty()) {
        const std::string problem = dns_answer_problem(10000);
        if (!problem.empty()) problems.push_back(problem);
    }

    // A repair adds the backup resolver to every adapter that uses this Zan-hole
    // alone, so one without it is a repair case: when the service stops, that
    // adapter has no resolver left and DNS goes with it. A test installation
    // does not own the adapters of the machine running it.
    if (paths::test_root().empty())
        for (const auto& issue : adapters_without_fallback())
            problems.push_back(issue.adapter + ": " + issue.problem);

    state.installed = !state.evidence.empty();
    state.healthy = state.installed && state.problems.empty();
    return state;
}

void print_installation_state(const InstallationState& state) {
    std::cout << "\n  ";
    if (!state.installed) {
        std::cout << col::info() << " Zan-hole is not installed on this computer\n";
    } else if (state.healthy) {
        std::cout << col::tick() << " Zan-hole is installed and healthy\n";
    } else {
        std::cout << col::cross() << " Zan-hole is installed, but it needs repair\n";
    }

    for (const auto& item : state.evidence) std::cout << "      " << item << "\n";

    if (!state.problems.empty()) {
        std::cout << "\n  " << col::red() << "Problems found:" << col::nc() << "\n";
        for (const auto& problem : state.problems)
            std::cout << "      " << col::cross() << " " << problem << "\n";
    }

    std::cout << "\n  " << col::info() << " Next step: ";
    if (!state.installed)
        std::cout << "install Zan-hole\n";
    else if (state.healthy)
        std::cout << "upgrade in place (the configuration and the lists, groups and clients are "
                     "kept)\n";
    else
        std::cout << "repair in place (the configuration and the lists, groups and clients are "
                     "kept)\n";
}

bool detect_package_manager() {
    if (platform::is_windows()) {
        if (has_command("winget")) {
            package_manager = {"winget", "winget source update", "winget install",
                               "winget uninstall", "winget", false};
        } else {
            package_manager = {"", "", "", "", "none", false};
            print_info("winget not found; dependency installation will be skipped\n");
        }
        return true;
    }

    if (has_command("apt-get")) {
        package_manager = {"apt-get", "apt-get update",
                           "apt-get -qq --no-install-recommends install",
                           "apt-get -y remove --purge", "apt", false};
        return true;
    }
    if (has_command("rpm")) {
        std::string manager = has_command("dnf") ? "dnf" : "yum";
        package_manager = {manager, manager + " makecache", manager + " install -y",
                           manager + " remove -y", "rpm", false};
        return true;
    }
    if (has_command("apk")) {
        package_manager = {"apk", "apk update", "apk add", "apk del", "apk", true};
        return true;
    }
    std::cout << "  " << col::cross() << " No supported package manager found\n";
    return false;
}

bool build_dependency_package() {
    if (platform::is_windows()) {
        print_info("Windows detected. No dependency meta package is required.\n");
        return true;
    }

    if (package_manager.apk) {
        print_info("APK based system detected. Dependencies will be installed using a virtual "
                   "package named zanhole-meta\n");
        return true;
    }

    fsx::remove_all("/tmp/zanhole-meta_build");
    std::string tempdir = "/tmp/zanhole-meta_build";
    fsx::mkdir_p(tempdir, 0755);

    if (package_manager.family == "apt") {
        fsx::remove_file("/tmp/zanhole-meta.deb");
        fsx::mkdir_p(tempdir + "/DEBIAN", 0755);
        std::string control =
            cat("Package: zanhole-meta\nVersion: ", kMetaVersionApt,
                "\nMaintainer: Zan-hole team <adblock@zan-hole.net>\nArchitecture: all\n"
                "Description: Zan-hole dependency meta package\n"
                "Depends: awk,bash-completion,binutils,ca-certificates,cron|cron-daemon,curl,"
                "dialog,bind9-dnsutils|dnsutils,dns-root-data,git,grep,iproute2,iputils-ping,jq,"
                "libcap2,libcap2-bin,logrotate,lshw,procps,psmisc,sudo,unzip\n"
                "Section: contrib/metapackages\nPriority: optional\n");
        fsx::write_file(tempdir + "/DEBIAN/control", control, 0644);

        print_info("Building dependency package zanhole-meta.deb...");
        Proc proc = run({"dpkg-deb", "--build", "--root-owner-group", tempdir,
                         "/tmp/zanhole-meta.deb"});
        if (!proc.ok()) {
            print_fail("Building dependency package zanhole-meta.deb");
            std::cout << col::red() << "  Error: Building zanhole-meta.deb failed." << col::nc()
                      << "\n";
            fsx::remove_all(tempdir);
            return false;
        }
        print_done("Building dependency package zanhole-meta.deb");
    } else if (package_manager.family == "rpm") {
        fsx::remove_file("/tmp/zanhole-meta.rpm");
        fsx::mkdir_p(tempdir + "/SPECS", 0755);
        std::string spec =
            cat("Name: zanhole-meta\nVersion: ", kMetaVersionRpm,
                "\nRelease: 1\nLicense: EUPL\nBuildArch: noarch\n"
                "Summary: Zan-hole dependency meta package\n"
                "Requires: bash-completion,bind-utils,binutils,ca-certificates,chkconfig,cronie,"
                "curl,dialog,diffutils,findutils,gawk,git,grep,iproute,jq,libcap,logrotate,lshw,"
                "procps-ng,psmisc,sudo,unzip\n"
                "%description\nZan-hole dependency meta package\n%prep\n%build\n%files\n%install\n"
                "%changelog\n* Sat Oct 17 2026 Zan-hole Team - 0.5\n- Add diffutils\n");
        fsx::write_file(tempdir + "/SPECS/zanhole-meta.spec", spec, 0644);
        if (!has_command("rpmbuild")) run({package_manager.name, "install", "-y", "rpm-build"});
        print_info("Building dependency package zanhole-meta.rpm...");
        Proc proc = run({"rpmbuild", "-bb", tempdir + "/SPECS/zanhole-meta.spec", "--define",
                         "_topdir " + tempdir});
        if (!proc.ok()) {
            print_fail("Building dependency package zanhole-meta.rpm");
            fsx::remove_all(tempdir);
            return false;
        }
        bool moved = false;
        for (const auto& entry : fsx::list_dir(tempdir + "/RPMS/noarch")) {
            if (ends_with(entry.filename().string(), ".rpm")) {
                moved = fsx::rename_path(entry, "/tmp/zanhole-meta.rpm");
                if (moved) break;
            }
        }
        if (!moved) {
            print_fail("Building dependency package zanhole-meta.rpm");
            fsx::remove_all(tempdir);
            return false;
        }
        print_done("Building dependency package zanhole-meta.rpm");
    } else {
        std::cout << "  " << col::cross() << " No supported package manager found\n";
        fsx::remove_all(tempdir);
        return false;
    }

    fsx::remove_all(tempdir);
    return true;
}

bool install_dependencies() {
    if (platform::is_windows()) {
        refresh_process_path();
        struct Dependency {
            const char* command;
            const char* id;
        };
        const Dependency dependencies[] = {
            {"git", "Git.Git"}, {"curl", "cURL.cURL"}, {"sqlite3", "SQLite.SQLite"}};
        for (const auto& dependency : dependencies) {
            if (has_command(dependency.command)) continue;
            if (!has_command("winget")) {
                std::cout << "  " << col::info() << " " << dependency.command
                          << " is not installed. From an elevated prompt run: "
                             "winget install --id "
                          << dependency.id << "\n";
                continue;
            }
            print_info(cat("Installing ", dependency.id, "..."));
            std::vector<std::string> argv{
                "winget", "install", "--id", dependency.id, "-e", "--source", "winget",
                "--silent", "--accept-package-agreements", "--accept-source-agreements"};
            if (run(argv).ok())
                print_done(cat("Installed ", dependency.id));
            else
                print_fail(cat("Installing ", dependency.id));
        }
        // The service runs as LocalSystem and cannot see the user's PATH, so
        // keep a copy of sqlite3 next to zanhole-FTL for gravity.db reads.
        // A shell that does not run is worse than none: the copy is what the
        // daemon and the gravity repair use, so it shadows every other shell.
        // A copy is therefore only taken from a shell that answers, and a
        // working copy is never replaced by a broken one from PATH.
        const std::string sqlite_target = paths::bin_dir() + "\\sqlite3.exe";
        auto shell_runs = [](const std::string& path) {
            if (!fsx::is_file(path)) return false;
            Proc probe = run({path, "--version"});
            return probe.ok() && !trim(probe.out).empty();
        };
        auto sqlite = fsx::which("sqlite3");
        const bool installed_runs = shell_runs(sqlite_target);
        const bool path_runs = sqlite && shell_runs(sqlite->string());
        if (installed_runs && (!path_runs || iequals(sqlite->string(), sqlite_target))) {
            report_binary("sqlite3.exe", false);
        } else if (path_runs && !iequals(sqlite->string(), sqlite_target)) {
            if (!fsx::mkdir_p(paths::bin_dir(), 0755) ||
                !fsx::copy_file(sqlite->string(), sqlite_target)) {
                report_binary("sqlite3.exe", false, "copy failed");
            } else {
                report_binary("sqlite3.exe", true);
            }
        } else if (fsx::is_file(sqlite_target)) {
            report_binary("sqlite3.exe", false, "the copy does not run");
        } else {
            report_binary("sqlite3.exe", false, "not found on PATH");
        }
        refresh_process_path();
        return true;
    }

    if (package_manager.apk) {
        std::vector<std::string> argv{"apk", "add", "--virtual", "zanhole-meta"};
        argv.insert(argv.end(), kApkDependencies.begin(), kApkDependencies.end());
        print_info("Installing Zan-hole dependencies...");
        if (run_inherit(argv) != 0) {
            print_fail("Installing Zan-hole dependencies");
            return false;
        }
        print_done("Installed Zan-hole dependencies");
        return true;
    }

    std::string package = package_manager.family == "apt" ? "/tmp/zanhole-meta.deb"
                                                          : "/tmp/zanhole-meta.rpm";
    print_info("Installing Zan-hole dependencies...");
    std::vector<std::string> argv;
    if (package_manager.family == "apt")
        argv = {"apt-get", "-qq", "--no-install-recommends", "install", package};
    else
        argv = {package_manager.name, "install", "-y", package};

    int status = run_inherit(argv);
    if (status != 0) {
        print_fail("Installing Zan-hole dependencies");
        return false;
    }
    print_done("Installed Zan-hole dependencies");
    return true;
}

bool is_repo(const std::string& directory) {
    if (!fsx::is_dir(directory)) return false;
    return run({"git", "-C", directory, "status", "--short"}).ok();
}

bool make_repo(const std::string& directory, const std::string& url) {
    print_info("Cloning " + url + "...");
    fsx::mkdir_p(std::filesystem::path(directory).parent_path(), 0755);
    Proc proc = run_merged({"git", "clone", "--quiet", url, directory});
    if (!proc.ok()) {
        print_fail("Cloning " + url);
        std::string message = trim(proc.out);
        if (!message.empty()) std::cout << "      " << message << "\n";
        return false;
    }
    print_done("Cloned " + url);
    return true;
}

bool update_repo(const std::string& directory) {
    print_info("Updating repository " + directory + "...");
    if (!run({"git", "-C", directory, "fetch", "--quiet", "--tags", "origin"}).ok()) {
        print_fail("Updating repository " + directory);
        return false;
    }
    std::string branch =
        trim(run({"git", "-C", directory, "rev-parse", "--abbrev-ref", "HEAD"}).out);
    if (!branch.empty() && branch != "HEAD")
        run({"git", "-C", directory, "reset", "--hard", "--quiet", "origin/" + branch});
    print_done("Updated repository " + directory);
    return true;
}

bool get_git_files(const std::string& directory, const std::string& url) {
    if (is_repo(directory)) return update_repo(directory);
    return make_repo(directory, url);
}

bool clone_or_reset_repos(bool repair) {
    struct Repo {
        std::string directory;
        std::string url;
        const char* name;
    };
    std::vector<Repo> repos = {
        {pi_hole_repo(), kZanholeGitUrl, "Zan-hole core"},
        {web_interface_dir(), kWebGitUrl, "Web interface"},
    };

    for (const auto& repo : repos) {
        if (repair && is_repo(repo.directory)) {
            print_info(cat("Resetting ", repo.name, " repository..."));
            run({"git", "-C", repo.directory, "stash"});
            run({"git", "-C", repo.directory, "fetch", "--quiet", "origin"});
            run({"git", "-C", repo.directory, "reset", "--hard", "--quiet", "FETCH_HEAD"});
            run({"git", "-C", repo.directory, "clean", "-dfq"});
            print_done(cat("Reset ", repo.name, " repository"));
        } else if (!get_git_files(repo.directory, repo.url)) {
            return false;
        }
    }
    return true;
}

std::string web_interface_dir() { return cfg::webroot() + cfg::webhome(); }

std::string get_binary_name() {
    if (platform::is_windows()) return "zanhole-FTL.exe";

    std::string machine = trim(run({"uname", "-m"}).out);
    print_info("Detecting processor...");

    std::string binary;
    if (machine == "aarch64") {
        print_done("Detected AArch64 (64 Bit ARM) architecture");
        binary = "pihole-FTL-arm64";
    } else if (starts_with(machine, "arm")) {
        std::string shell = fsx::which("sh").value_or("sh").string();
        Proc readelf = run({"readelf", "-A", shell});
        std::string cpu_arch;
        for (const auto& line : split(readelf.out, '\n')) {
            if (contains(line, "Tag_CPU_arch")) {
                auto fields = split_ws(line);
                if (!fields.empty()) cpu_arch = fields.back();
                break;
            }
        }
        long long revision = 0;
        std::string digits;
        for (char c : cpu_arch)
            if (std::isdigit(static_cast<unsigned char>(c))) digits += c;
        parse_ll(digits, revision);
        if (revision == 6) {
            print_done("Detected ARMv6 architecture");
            binary = "pihole-FTL-armv6";
        } else if (revision >= 7) {
            print_done("Detected ARMv7 (or newer) architecture (" + cpu_arch + ")");
            binary = "pihole-FTL-armv7";
        } else {
            print_fail("This processor architecture is not supported by Zan-hole (" + cpu_arch +
                       ")");
            return "";
        }
    } else if (machine == "x86_64") {
        Proc dpkg = run({"dpkg", "--print-architecture"});
        std::string arch = trim(dpkg.out);
        if (arch == "i386") {
            print_done("Detected 32bit (i686) architecture");
            binary = "pihole-FTL-386";
        } else {
            print_done("Detected x86_64 architecture");
            binary = "pihole-FTL-amd64";
        }
    } else if (machine == "riscv64") {
        print_done("Detected riscv64 architecture");
        binary = "pihole-FTL-riscv64";
    } else {
        if (machine != "i686") {
            print_fail("Not able to detect architecture (unknown: " + machine +
                       "), trying x86 (32bit) executable");
        } else {
            print_done("Detected 32bit (i686) architecture");
        }
        binary = "pihole-FTL-386";
    }
    return binary;
}

bool ftl_install(const std::string& binary) {
    if (platform::is_windows()) {
        const std::string str = "Installing zanhole-FTL (C++ port)";
        print_info(str + "...");

        const std::string target = paths::bin_dir() + "\\zanhole-FTL.exe";
        const std::filesystem::path self = platform::self_exe();
        const std::vector<std::string> candidates = {
            (self.parent_path() / "zanhole-FTL.exe").string(),
            paths::install_dir() + "\\zanhole-FTL.exe",
            target,
        };
        std::string source;
        for (const auto& candidate : candidates) {
            if (fsx::is_file(candidate)) {
                source = candidate;
                break;
            }
        }
        if (source.empty()) {
            print_fail(str);
            std::cout << "  " << col::red() << "Error: zanhole-FTL.exe was not found next to "
                      << "zanhole.exe" << col::nc() << "\n";
            return false;
        }
        if (!fsx::mkdir_p(paths::bin_dir(), 0755)) {
            print_fail(str);
            return false;
        }

        // The service keeps running while the new binary is installed: Windows
        // will not let us overwrite a running image, but it does let us rename
        // it, after which the new file takes its place while the old process
        // continues to answer DNS from the renamed image. The service is
        // restarted once the rest of the install is done, so the resolver and
        // the network the installer itself needs stay available throughout.
        const std::string service = paths::service_name();
        const bool had_service = run({"sc", "query", service}).ok();
        if (had_service) {
            // Clear a disabled start type left behind by an interrupted
            // install without stopping the service.
            run({"sc", "config", service, "start=", "auto"});
        }

        // The swap stages the new image beside the served path, verifies it byte
        // for byte, and only then moves it into place. An install that claims to
        // have put a new image there has to leave one the service can start: a
        // path without an image is a service that fails at the next boot with
        // "the system cannot find the file specified", taking DNS and the admin
        // panel down with it.
        const image::SwapResult swap = image::replace_image(source, target);
        if (!swap.installed) {
            print_fail(str);
            std::cout << "  " << col::red() << "Error: " << swap.error << col::nc() << "\n";
            if (!swap.leftover.empty())
                std::cout << "  " << col::info() << " The previous image is kept at "
                          << swap.leftover << "; copy it to " << target
                          << " if the service cannot start\n";
            return false;
        }
        if (!swap.leftover.empty()) {
            // The previous image stays locked until the service restarts, so
            // ask Windows to remove it at the next boot. This is reached only
            // with a verified image in place: scheduling it before that is how
            // a reboot once deleted the only copy this installation had.
            platform::schedule_delete(swap.leftover);
        }

        fsx::remove_file(paths::pid_file());
        const std::string quoted = "\"" + target + "\"";
        if (had_service) {
            run({"sc", "config", service, "binPath=", quoted, "start=", "auto",
                 "DisplayName=", "Zan-hole FTL"});
        } else {
            run({"sc", "create", service, "binPath=", quoted, "start=", "auto",
                 "DisplayName=", "Zan-hole FTL"});
        }
        run({"sc", "description", service, "Zan-hole DNS filtering engine (C++ port)"});

        // Read back what the service will actually start instead of trusting the
        // command above: a registered path that does not resolve is a service
        // that dies at the next boot, and nothing says so until then.
        const WindowsServiceInfo registered = windows_service_info(service);
        const std::string registered_image = service_image_path(registered.binary_path);
        if (!fsx::is_file(target) || !fsx::has_content(target)) {
            print_fail(str);
            std::cout << "  " << col::red() << "Error: " << target
                      << " is not a startable image; the service would fail at the next boot"
                      << col::nc() << "\n";
            return false;
        }
        if (!registered.exists || !iequals(registered_image, target)) {
            print_fail(str);
            std::cout << "  " << col::red() << "Error: " << service
                      << " is registered to start '"
                      << (registered_image.empty() ? std::string("nothing") : registered_image)
                      << "', not " << target << col::nc() << "\n";
            return false;
        }
        print_done(str);
        return true;
    }

    std::string str = "Downloading and Installing FTL";
    print_info(str + "...");

    std::string tempdir = fsx::temp_file("zanhole-ftl-", ".dir");
    fsx::remove_file(tempdir);
    fsx::mkdir_p(tempdir, 0755);

    std::string branch = read_ftl_branch();
    std::string base = branch == "master"
                           ? "https://github.com/pi-hole/ftl/releases/latest/download"
                           : "https://ftl.pi-hole.net/" + branch;

    HttpOptions options;
    options.insecure = false;
    options.connect_timeout = 10;
    options.follow = true;
    HttpResponse binary_response = http_request(base + "/" + binary, options);
    if (!binary_response.transport_ok() || binary_response.status != 200 ||
        binary_response.body.empty()) {
        print_fail(str);
        std::cout << "  " << col::red() << "Error: URL " << base << "/" << binary
                  << " not found" << col::nc() << "\n";
        fsx::remove_all(tempdir);
        return false;
    }

    HttpResponse sha_response = http_request(base + "/" + binary + ".sha1", options);
    std::string expected;
    if (sha_response.transport_ok() && sha_response.status == 200) {
        auto fields = split_ws(sha_response.body);
        if (!fields.empty()) expected = lower(fields[0]);
    }

    std::string actual = Sha1::hex(binary_response.body);
    if (expected.empty() || expected != actual) {
        print_fail(str);
        std::cout << "  " << col::red() << "Error: Download of " << base << "/" << binary
                  << " failed (checksum error)" << col::nc() << "\n";
        fsx::remove_all(tempdir);
        return false;
    }

    // Best-effort: fetch the MAC vendor database (failure is not fatal).
    HttpResponse macvendor =
        http_request("https://ftl.pi-hole.net/macvendor.db", options);
    if (macvendor.transport_ok() && macvendor.status == 200 && !macvendor.body.empty())
        fsx::write_file(config_dir() + "/macvendor.db", macvendor.body, 0644);

    if (fsx::exists("/usr/bin/zanhole-FTL")) stop_service("zanhole-FTL");
    if (!fsx::write_file("/usr/bin/zanhole-FTL", binary_response.body, 0755)) {
        print_fail(str);
        fsx::remove_all(tempdir);
        return false;
    }
    fsx::remove_all(tempdir);
    print_done(str);
    return true;
}

int ftl_check_update(const std::string& binary) {
    if (platform::is_windows()) {
        // The clone ships with the C++ build: reinstall when it is missing or
        // when the copy beside zanhole.exe is newer/different.
        const std::string target = paths::bin_dir() + "\\zanhole-FTL.exe";
        if (!fsx::is_file(target)) return 0;
        const std::string source =
            (std::filesystem::path(platform::self_exe()).parent_path() / "zanhole-FTL.exe")
                .string();
        if (fsx::is_file(source)) {
            // A rebuild can produce a binary of exactly the same size as the
            // installed one, so compare the contents instead of the size.
            const auto installed = fsx::read_file(target);
            const auto shipped = fsx::read_file(source);
            if (!installed || !shipped || Sha1::hex(*installed) != Sha1::hex(*shipped)) return 0;
        }
        return 1;
    }

    auto ftl_location = fsx::which("zanhole-FTL");
    std::string branch = read_ftl_branch();
    std::string checksum_url;

    if (branch != "master") {
        if (!check_download_exists(branch + "/" + binary)) {
            std::cout << "  " << col::info() << " Branch \"" << branch
                      << "\" is not available.\n";
            std::cout << "  " << col::info() << " Use " << col::green()
                      << "zanhole checkout ftl [branchname]" << col::nc()
                      << " to switch to a valid branch.\n";
            return 2;
        }
        if (!ftl_location) return 0;
        std::cout << "  " << col::info()
                  << " FTL binary already installed, verifying integrity...\n";
        checksum_url = "https://ftl.pi-hole.net/" + branch + "/" + binary + ".sha1";
    } else {
        if (!ftl_location) return 0;
        std::string version =
            trim(run({"/usr/bin/zanhole-FTL", "tag"}).out);
        HttpOptions options;
        options.headers.emplace_back("User-Agent", "Zan-hole installer");
        options.connect_timeout = 5;
        HttpResponse response =
            http_request("https://api.github.com/repos/pi-hole/FTL/releases/latest", options);
        std::string error;
        Json data = Json::parse(response.body, &error);
        std::string latest = data["tag_name"].as_string();
        if (latest.empty()) {
            std::cout << "  " << col::cross() << " Failed to retrieve latest FTL release metadata\n";
            return 3;
        }
        if (version != latest) return 0;
        std::cout << "  " << col::info() << " Latest FTL binary already installed (" << latest
                  << "), verifying integrity...\n";
        checksum_url = "https://github.com/pi-hole/FTL/releases/download/" + version + "/" +
                       binary + ".sha1";
    }

    HttpOptions options;
    options.insecure = false;
    options.connect_timeout = 5;
    HttpResponse response = http_request(checksum_url, options);
    std::string remote;
    if (response.transport_ok() && response.status == 200) {
        auto fields = split_ws(response.body);
        if (!fields.empty()) remote = lower(fields[0]);
    }
    static const std::regex sha_regex(R"(^[a-f0-9]{40}$)");
    if (!std::regex_match(remote, sha_regex)) {
        std::cout << "  " << col::cross()
                  << " Remote checksum not available, trying to redownload...\n";
        return 0;
    }

    auto local_content = fsx::read_file(*ftl_location);
    std::string local = local_content ? Sha1::hex(*local_content) : "";
    if (remote != local) {
        std::cout << "  " << col::cross() << " Remote binary is different, downloading...\n";
        return 0;
    }
    std::cout << "  " << col::info() << " Local binary up-to-date. No need to download!\n";
    return 1;
}

bool ftl_detect(const std::string& binary, const std::string& preamble) {
    std::cout << "\n  " << col::info() << " FTL Checks...\n\n  " << col::info() << preamble;
    const std::string label = platform::is_windows() ? "zanhole-FTL.exe" : "zanhole-FTL";
    int status = ftl_check_update(binary);
    if (status == 0) {
        if (!ftl_install(binary)) return false;
        report_binary(label, true);
        return true;
    }
    if (status == 1) {
        report_binary(label, false,
                      platform::is_windows() ? "identical to the installed copy" : "");
        return true;
    }
    return false;
}

bool ensure_ftl_compat_paths() {
    if (platform::is_windows()) return true;
    const std::string run_zanhole = paths::run_dir() + "/zanhole";
    if (!fsx::mkdir_p(config_dir(), 0755) || !fsx::mkdir_p(paths::log_dir(), 0755) ||
        !fsx::mkdir_p(run_zanhole, 0755))
        return false;
    if (has_command("chown")) run({"chown", "zanhole:zanhole", run_zanhole});
    const std::pair<std::string, std::string> links[] = {
        {"/etc/pihole", config_dir()},
        {"/var/log/pihole", paths::log_dir()},
        {"/run/pihole", run_zanhole},
    };
    for (const auto& link : links) {
        if (fsx::exists(link.first) || fsx::is_symlink(link.first)) continue;
        if (!fsx::create_symlink(link.second, link.first)) return false;
    }
    return true;
}

bool create_zanhole_user() {
    if (platform::is_windows()) {
        print_info("Skipping user creation (not required on Windows)\n");
        return true;
    }

    std::string str = "Checking for user 'zanhole'";
    print_info(str + "...");
    bool have_user = run({"id", "-u", "zanhole"}).ok();
    bool have_group = run({"getent", "group", "zanhole"}).ok();

    if (have_user && have_group) {
        print_done(str);
        if (!ensure_ftl_compat_paths()) {
            print_fail("Preparing FTL compatibility paths");
            return false;
        }
        return true;
    }
    if (!have_group) {
        print_info("Creating group 'zanhole'...");
        if (!run({"groupadd", "zanhole"}).ok()) {
            print_fail("Creating group 'zanhole'");
            return false;
        }
        print_done("Creating group 'zanhole'");
        have_group = true;
    }
    if (!have_user) {
        print_info("Creating user 'zanhole'...");
        std::string nologin = fsx::which("nologin").value_or("/usr/sbin/nologin").string();
        if (!run({"useradd", "-r", "--no-user-group", "-g", "zanhole", "-s", nologin, "zanhole"})
                 .ok()) {
            print_fail("Creating user 'zanhole'");
            return false;
        }
        print_done("Creating user 'zanhole'");
    } else {
        run({"usermod", "-g", "zanhole", "zanhole"});
    }
    if (!ensure_ftl_compat_paths()) {
        print_fail("Preparing FTL compatibility paths");
        return false;
    }
    return true;
}

namespace {

bool windows_service_exists(const std::string& service) {
    return has_command("sc") && run({"sc", "query", service}).ok();
}

}  // namespace

void stop_service(const std::string& service) {
    std::string str = "Stopping " + service + " service";
    print_info(str + "...");
    if (platform::is_windows()) {
        if (windows_service_exists(service)) run({"sc", "stop", service});
    } else if (has_command("systemctl")) {
        run({"systemctl", "-q", "stop", service});
    } else {
        run({"service", service, "stop"});
    }
    print_done(str);
}

void restart_service(const std::string& service) {
    std::string str = "Restarting " + service + " service";
    print_info(str + "...");
    if (platform::is_windows()) {
        if (windows_service_exists(service)) {
            run({"sc", "stop", service});
            // sc output is localized, so retry the start instead of parsing
            // the state string. 1056 (already running) simply retries.
            for (int i = 0; i < 40; ++i) {
                if (run({"sc", "start", service}).ok()) break;
                std::this_thread::sleep_for(std::chrono::milliseconds(500));
            }
        } else {
            std::cout << col::over() << "  " << col::info() << " No Windows service named "
                      << service << " is installed\n";
        }
    } else if (has_command("systemctl")) {
        run({"systemctl", "-q", "restart", service});
    } else {
        run({"service", service, "restart"});
    }
    print_done(str);
}

void enable_service(const std::string& service, const std::string& runlevel) {
    std::string str = "Enabling " + service + " service to start on reboot";
    print_info(str + "...");
    if (platform::is_windows()) {
        if (windows_service_exists(service))
            run({"sc", "config", service, "start=", "auto"});
    } else if (has_command("systemctl")) {
        run({"systemctl", "-q", "enable", service});
    } else if (has_command("openrc")) {
        run({"rc-update", "add", service, runlevel});
    } else {
        run({"update-rc.d", service, "defaults"});
    }
    print_done(str);
}

void disable_service(const std::string& service, const std::string& runlevel) {
    std::string str = "Disabling " + service + " service";
    print_info(str + "...");
    if (platform::is_windows()) {
        if (windows_service_exists(service)) {
            run({"sc", "stop", service});
            run({"sc", "config", service, "start=", "disabled"});
        }
    } else if (has_command("systemctl")) {
        run({"systemctl", "-q", "disable", "--now", service});
    } else if (has_command("openrc")) {
        run({"rc-update", "del", service, runlevel});
    } else {
        run({"update-rc.d", service, "disable"});
    }
    print_done(str);
}

namespace {

// The probe around the pure parser in service_state.cpp: collect the start
// links each runlevel directory holds and let the parser decide.
ServiceEnabled sysv_enabled(const std::string& service) {
    std::vector<std::vector<std::string>> runlevels;
    for (const char* runlevel : {"0", "1", "2", "3", "4", "5", "6", "S"}) {
        const std::string dir = std::string("/etc/rc") + runlevel + ".d";
        if (!fsx::is_dir(dir)) continue;
        std::vector<std::string> entries;
        for (const auto& item : fsx::list_dir(dir)) entries.push_back(item.filename().string());
        runlevels.push_back(entries);
    }
    return sysv_enabled_from_dirs(runlevels, service);
}

}  // namespace

ServiceEnabled service_enabled(const std::string& service) {
    if (platform::is_windows()) {
        // A Windows service's start type is read through the service manager by
        // inspect_installation; there is no start-up link to look for here.
        return ServiceEnabled::unknown;
    }
    if (has_command("systemctl")) {
        return run({"systemctl", "-q", "is-enabled", service}).ok() ? ServiceEnabled::yes
                                                                    : ServiceEnabled::no;
    }
    if (has_command("openrc")) {
        const Proc proc = run({"rc-update", "show"});
        if (!proc.ok()) return ServiceEnabled::unknown;
        return openrc_enabled_from_listing(proc.out, service) ? ServiceEnabled::yes
                                                             : ServiceEnabled::no;
    }
    return sysv_enabled(service);
}

bool service_running(const std::string& service) {
#if defined(_WIN32)
    // The same source inspect_installation uses, so the check and the repair
    // cannot disagree about what Windows says.
    return windows_service_info(service).running;
#else
    if (has_command("systemctl")) return run({"systemctl", "-q", "is-active", service}).ok();
    if (has_command("openrc")) return run({"rc-service", service, "status"}).ok();
    return run({"service", service, "status"}).ok();
#endif
}

bool disable_resolved_stublistener() {
    if (platform::is_windows()) return true;
    print_info("Testing if systemd-resolved is enabled\n");
    if (service_enabled("systemd-resolved") != ServiceEnabled::yes) {
        std::cout << col::over() << "  " << col::info()
                  << " Systemd-resolved is not enabled\n";
        return true;
    }
    std::cout << col::over() << "  " << col::tick()
              << " Disabling systemd-resolved DNSStubListener\n";
    fsx::mkdir_p("/etc/systemd/resolved.conf.d", 0755);
    fsx::write_file("/etc/systemd/resolved.conf.d/90-zan-hole-disable-stub-listener.conf",
                    "[Resolve]\nDNSStubListener=no\n", 0644);
    run({"systemctl", "reload-or-restart", "systemd-resolved"});
    return true;
}

namespace {

bool paths_equivalent(const std::string& a, const std::string& b) {
    std::error_code ec_a;
    std::error_code ec_b;
    auto canonical_a = std::filesystem::weakly_canonical(a, ec_a);
    auto canonical_b = std::filesystem::weakly_canonical(b, ec_b);
    if (ec_a || ec_b) return a == b;
#if defined(_WIN32)
    return iequals(canonical_a.string(), canonical_b.string());
#else
    return canonical_a == canonical_b;
#endif
}

#if defined(_WIN32)
std::string start_menu_shortcut_path() {
    return platform::program_data() +
           "\\Microsoft\\Windows\\Start Menu\\Programs\\Zan-hole Control Panel.lnk";
}

bool create_start_menu_shortcut() {
    const std::string target = paths::bin_dir() + "\\zanhole-gui.exe";
    if (!fsx::is_file(target)) return false;

    auto quote = [](const std::string& value) {
        std::string out;
        for (char c : value) {
            if (c == '\'') out += "''";
            else out += c;
        }
        return out;
    };
    const std::string script =
        "$ErrorActionPreference = 'Stop'; try { "
        "$shell = New-Object -ComObject WScript.Shell; "
        "$shortcut = $shell.CreateShortcut('" +
        quote(start_menu_shortcut_path()) +
        "'); "
        "$shortcut.TargetPath = '" +
        quote(target) +
        "'; "
        "$shortcut.WorkingDirectory = '" +
        quote(paths::bin_dir()) +
        "'; "
        "$shortcut.IconLocation = '" +
        quote(target) +
        ",0'; "
        "$shortcut.Description = 'Zan-hole DNS filtering control panel'; "
        "$shortcut.Save() } catch { exit 1 }";
    return run({"powershell", "-NoProfile", "-NonInteractive", "-Command", script}).ok();
}

bool create_desktop_shortcuts() {
    const std::string gui = paths::bin_dir() + "\\zanhole-gui.exe";
    const std::string cli = paths::bin_dir() + "\\zanhole.exe";
    if (!fsx::is_file(gui) || !fsx::is_file(cli)) return false;

    const std::string admin_url = cfg::web_local_url();

    auto quote = [](const std::string& value) {
        std::string out;
        for (char c : value) {
            if (c == '\'') out += "''";
            else out += c;
        }
        return out;
    };
    const std::string script =
        "$ErrorActionPreference = 'Stop'; try { "
        "$desktop = [Environment]::GetFolderPath('CommonDesktopDirectory'); "
        "$shell = New-Object -ComObject WScript.Shell; "
        "$bin = '" +
        quote(paths::bin_dir()) +
        "'; "
        "$panel = $shell.CreateShortcut((Join-Path $desktop 'Zan-hole Control Panel.lnk')); "
        "$panel.TargetPath = '" +
        quote(gui) +
        "'; "
        "$panel.WorkingDirectory = $bin; "
        "$panel.IconLocation = '" +
        quote(gui) +
        ",0'; "
        "$panel.Description = 'Zan-hole DNS filtering control panel'; "
        "$panel.Save(); "
        "$cmd = $shell.CreateShortcut((Join-Path $desktop 'Zan-hole Command Prompt.lnk')); "
        "$cmd.TargetPath = $env:ComSpec; "
        "$cmd.Arguments = '/k cd /d \"' + $bin + '\"'; "
        "$cmd.WorkingDirectory = $bin; "
        "$cmd.IconLocation = '" +
        quote(cli) +
        ",0'; "
        "$cmd.Description = 'Zan-hole command prompt'; "
        "$cmd.Save(); "
        // The prompt exists to run zanhole commands that need administrator
        // rights, so flag the shortcut to always start elevated: RunAsUser is
        // bit 0x2000 of the shell link header's LinkFlags at offset 0x14.
        "$link = (Join-Path $desktop 'Zan-hole Command Prompt.lnk'); "
        "$bytes = [System.IO.File]::ReadAllBytes($link); "
        "if ($bytes.Length -lt 24) { exit 1 }; "
        "$flags = [BitConverter]::ToUInt32($bytes, 0x14) -bor 0x2000; "
        "[Array]::Copy([BitConverter]::GetBytes([uint32]$flags), 0, $bytes, 0x14, 4); "
        "[System.IO.File]::WriteAllBytes($link, $bytes); "
        "$web = $shell.CreateShortcut((Join-Path $desktop 'Zan-hole Admin Console.url')); "
        "$web.TargetPath = '" +
        quote(admin_url) +
        "'; "
        "$web.Save() } catch { exit 1 }";
    return run({"powershell", "-NoProfile", "-NonInteractive", "-Command", script}).ok();
}
#endif

}  // namespace

bool set_machine_path_entry(const std::string& dir, bool add) {
#if defined(_WIN32)
    const std::string current = machine_path_value();
    const std::string updated = add ? path_entry_add(current, dir) : path_entry_remove(current, dir);
    if (updated == current)
        return add ? path_entry_contains(current, dir) : !path_entry_contains(current, dir);
    return store_machine_path_value(updated);
#else
    (void)dir;
    (void)add;
    return false;
#endif
}

bool install_scripts() {
    std::string str = "Installing scripts";
    print_info(str + "...");
    fsx::mkdir_p(install_dir(), 0755);

    fsx::mkdir_p(paths::bin_dir(), 0755);
    std::string self = self_executable();
    std::string target = paths::zanhole_binary();
    const std::string zanhole_label = platform::is_windows() ? "zanhole.exe" : "zanhole";
    // Never copy the running executable onto itself (a repair install does).
    if (paths_equivalent(self, target)) {
        report_binary(zanhole_label, false);
    } else if (!copy_with_mode(self, target, 0755)) {
        print_fail(str);
        return false;
    } else {
        report_binary(zanhole_label, true);
    }

#if defined(_WIN32)
    // Ship the control panel and the hotspot panel beside the CLI.  Build trees
    // from before a component existed do not fail the install; they simply skip
    // the copy and say why.
    for (const char* component : {"zanhole-gui.exe", "zanhole-hotspot.exe"}) {
        const std::string target = paths::bin_dir() + "\\" + component;
        const std::vector<std::string> candidates = {
            (std::filesystem::path(self).parent_path() / component).string(),
            paths::install_dir() + "\\" + component,
            target,
        };
        std::string source;
        for (const auto& candidate : candidates) {
            if (fsx::is_file(candidate)) {
                source = candidate;
                break;
            }
        }
        if (source.empty()) {
            report_binary(component, false, "not included in this build");
        } else if (paths_equivalent(source, target)) {
            report_binary(component, false);
        } else if (!copy_with_mode(source, target, 0755)) {
            std::cout << "  " << col::info() << " Could not install " << component << "\n";
        } else {
            report_binary(component, true);
        }
    }
#endif

    std::string source_templates = source_templates_dir();
    std::string target_templates = install_dir() + "/templates";
    std::error_code ec;
    fsx::mkdir_p(target_templates, 0755);
    if (fsx::is_dir(source_templates) && !paths_equivalent(source_templates, target_templates))
        std::filesystem::copy(source_templates, target_templates,
                              std::filesystem::copy_options::recursive |
                                  std::filesystem::copy_options::overwrite_existing,
                              ec);

    if (!platform::is_windows()) {
        std::string completions = "/etc/bash_completion.d";
        fsx::mkdir_p(completions, 0755);
        copy_with_mode(target_templates + "/zanhole.bash", completions + "/zanhole", 0644);
        copy_with_mode(target_templates + "/zanhole-ftl.bash", completions + "/zanhole-FTL", 0644);
    }

    print_done(str);
    return true;
}

namespace {

std::string toml_quote_path(const std::string& path) {
    std::string out;
    for (char c : path) {
        if (c == '\\' || c == '"') out += '\\';
        out += c;
    }
    return out;
}

std::string default_zanhole_toml() {
    return cat("[dns]\n"
               "upstreams = [ \"1.1.1.1\", \"1.0.0.1\" ]\n"
               "queryLogging = true\n"
               "port = 53\n\n"
               "[webserver]\n"
               "port = \"80\"\n\n"
               "[webserver.api]\n"
               "password = \"\"\n\n"
               "[webserver.paths]\n"
               "webroot = \"",
               toml_quote_path(paths::web_root()),
               "\"\n"
               "webhome = \"/admin/\"\n\n"
               "[files]\n"
               "gravity = \"",
               toml_quote_path(cfg::gravity_db()),
               "\"\n"
               "database = \"",
               toml_quote_path(cfg::ftl_db()),
               "\"\n"
               "macvendor = \"",
               toml_quote_path(config_dir() + "/macvendor.db"),
               "\"\n\n"
               "[files.log]\n"
               "dnsmasq = \"",
               toml_quote_path(cfg::dnsmasq_log()),
               "\"\n"
               "ftl = \"",
               toml_quote_path(cfg::ftl_log()),
               "\"\n"
               "webserver = \"",
               toml_quote_path(cfg::webserver_log()),
               "\"\n\n"
               "[misc]\n"
               "privacylevel = 0\n");
}

}  // namespace

namespace {

// Where a documentation file can come from: the tree this executable was built
// in or unpacked from (a build tree and a package both keep the executable one
// or two levels below the documents), then the installed checkout.
//
// A checkout only counts when it carries cpp/, the tree this product is built
// from: the older bash-era checkout installed on existing machines has a
// README of its own and no changelog, and copying that over the current one
// would put stale terms in the install directory.
std::vector<std::string> document_source_dirs() {
    const std::string sep = platform::is_windows() ? "\\" : "/";
    const std::filesystem::path executable_dir =
        std::filesystem::path(self_executable()).parent_path();
    std::vector<std::string> dirs = {
        executable_dir.string(),
        (executable_dir / "..").lexically_normal().string(),
        (executable_dir / ".." / "..").lexically_normal().string(),
    };
    if (fsx::is_dir(paths::repo_dir() + sep + "cpp")) {
        dirs.push_back(paths::repo_dir());
        dirs.push_back(paths::repo_dir() + sep + "cpp");
    }
    // The copy the installation keeps beside its package images, so a repair has
    // something to restore the documents from once the build tree is gone. Last,
    // so a fresher package beside the executable wins.
    if (platform::is_windows() && fsx::is_dir(paths::pkg_dir()))
        dirs.push_back(paths::pkg_dir());
    return dirs;
}

}  // namespace

bool install_documents() {
    std::string str = "Copying the documentation";
    print_info(str + "...");
    if (!fsx::mkdir_p(install_dir(), 0755)) {
        print_fail(str);
        return false;
    }

    const std::string sep = platform::is_windows() ? "\\" : "/";
    // The terms and the release notes have to be readable on the machine that
    // runs the product, not only in the checkout it was built from. Each file is
    // installed under the name it has at its source, and the repository ships the
    // licence as LICENSE -- no extension: the terms are a licence, not
    // documentation, and packaging and licence scanners look for LICENSE. A tree
    // that carries LICENSE.md is installed as LICENSE.md rather than renamed,
    // which is why the check accepts either name.
    const std::vector<std::pair<std::string, std::vector<std::string>>> documents = {
        {"LICENSE", {"LICENSE.md", "LICENSE"}},
        {"README", {"README.md"}},
        {"CHANGES", {"CHANGES.md"}},
    };
    const std::vector<std::string> dirs = document_source_dirs();

    bool complete = true;
    for (const auto& document : documents) {
        std::string source;
        for (const std::string& name : document.second) {
            for (const std::string& dir : dirs) {
                const std::string candidate = dir + sep + name;
                if (fsx::is_file(candidate)) {
                    source = candidate;
                    break;
                }
            }
            if (!source.empty()) break;
        }
        if (source.empty()) {
            // No source to copy from is not the same as absent: a machine
            // installed from a package keeps the copy it already has, and the
            // next install refreshes it.
            std::string installed;
            for (const std::string& name : document.second) {
                if (fsx::is_file(install_dir() + sep + name)) {
                    installed = name;
                    break;
                }
            }
            if (!installed.empty())
                std::cout << "  " << col::tick() << " " << installed
                          << " is already installed\n";
            else {
                std::cout << "  " << col::info() << " " << document.first
                          << " is not part of this package\n";
                complete = false;
            }
            continue;
        }
        const std::string name = std::filesystem::path(source).filename().string();
        const std::string target = install_dir() + sep + name;
        if (paths_equivalent(source, target) || copy_with_mode(source, target, 0644)) {
            std::cout << "  " << col::tick() << " " << name << "\n";
            // Keep the installation's own copy beside the package images. A
            // repair on a machine whose build tree is long gone has nothing else
            // to restore a document from, and `install --check` reports one that
            // is missing, so the fault has to be one a repair can clear.
            if (platform::is_windows()) {
                const std::string kept = paths::pkg_dir() + sep + name;
                if (!fsx::mkdir_p(paths::pkg_dir(), 0755) ||
                    !(paths_equivalent(target, kept) || copy_with_mode(target, kept, 0644))) {
                    std::cout << "  " << col::info() << " Could not keep a copy of " << name
                              << " in " << paths::pkg_dir() << "\n";
                    complete = false;
                }
            }
        } else {
            std::cout << "  " << col::cross() << " Could not copy " << name << "\n";
            complete = false;
        }
    }

    if (complete)
        print_done(str);
    else
        print_fail(str);
    return complete;
}

bool install_configs() {
    std::cout << "\n  " << col::info() << " Installing configs...\n";

    if (platform::is_windows()) {
        fsx::mkdir_p(config_dir(), 0755);
        fsx::mkdir_p(paths::log_dir(), 0755);
        fsx::mkdir_p(paths::run_dir(), 0755);
        fsx::mkdir_p(paths::web_root(), 0755);

        std::string toml = config_dir() + "/zanhole.toml";
        if (!fsx::exists(toml)) fsx::write_file(toml, default_zanhole_toml(), 0644);

        std::string hosts_dir = config_dir() + "/hosts";
        fsx::mkdir_p(hosts_dir, 0755);
        std::string custom_list = hosts_dir + "/custom.list";
        if (!fsx::is_readable(custom_list)) fsx::write_file(custom_list, "", 0660);
        return true;
    }

    if (!ensure_ftl_compat_paths()) {
        print_fail("Preparing FTL compatibility paths");
        return false;
    }

    // The published pihole-FTL binary reads /etc/pihole/pihole.toml, which
    // is /etc/zanhole/pihole.toml through the compatibility link. Keep a
    // legacy zanhole.toml by moving it to the name FTL uses; FTL creates the
    // default pihole.toml itself when the service starts, as the shell
    // installer relies on.
    const std::string pihole_toml = config_dir() + "/pihole.toml";
    const std::string legacy_toml = config_dir() + "/zanhole.toml";
    if (!fsx::exists(pihole_toml) && fsx::exists(legacy_toml)) {
        if (!fsx::rename_path(legacy_toml, pihole_toml))
            fsx::copy_file(legacy_toml, pihole_toml);
    }

    std::string hosts_dir = config_dir() + "/hosts";
    fsx::mkdir_p(hosts_dir, 0755);
    std::string custom_list = hosts_dir + "/custom.list";
    if (!fsx::is_readable(custom_list)) fsx::write_file(custom_list, "", 0660);
    run({"chown", "-R", "zanhole:zanhole", config_dir()});
    if (fsx::exists(custom_list)) run({"chown", "zanhole:zanhole", custom_list});

    std::string templates = source_templates_dir();
    Proc init = run({"ps", "-p", "1", "-o", "comm="});
    bool systemd = contains(init.out, "systemd");

    if (systemd) {
        if (!copy_with_mode(templates + "/zanhole-FTL.systemd",
                            "/etc/systemd/system/zanhole-FTL.service", 0644)) {
            print_fail("Installing zanhole-FTL.service");
            return false;
        }
        if (fsx::exists("/etc/init.d/zanhole-FTL")) {
            fsx::remove_file("/etc/init.d/zanhole-FTL");
            run({"update-rc.d", "zanhole-FTL", "remove"});
        }
        run({"systemctl", "daemon-reload"});
    } else {
        std::string init_file = has_command("openrc") ? "zanhole-FTL.openrc" : "zanhole-FTL.service";
        if (!copy_with_mode(templates + "/" + init_file, "/etc/init.d/zanhole-FTL", 0755)) {
            print_fail("Installing zanhole-FTL init script");
            return false;
        }
    }

    return true;
}

bool install_manpage() {
    if (platform::is_windows()) {
        print_info("man pages are not installed on Windows\n");
        return true;
    }
    print_info("Testing man page installation");
    if (!has_command("mandb") || !fsx::is_dir("/usr/local/share/man")) {
        std::cout << col::over() << "  " << col::info() << " man pages not installed\n";
        return true;
    }
    fsx::mkdir_p("/usr/local/share/man/man8", 0755);
    std::string page = source_templates_dir() + "/zanhole.8";
    if (!copy_with_mode(page, "/usr/local/share/man/man8/zanhole.8", 0644)) {
        print_fail("man pages not installed");
        return false;
    }
    fsx::remove_file("/usr/local/share/man/man5/zanhole-FTL.conf.5");
    fsx::remove_file("/usr/local/share/man/man8/zanhole-FTL.8");
    if (run({"mandb", "-q"}).ok()) {
        print_done("man pages installed and database updated");
        return true;
    }
    fsx::remove_file("/usr/local/share/man/man8/zanhole.8");
    print_fail("man page db not updated, man pages not installed");
    return true;
}

bool install_windows_tasks();

bool install_cron() {
    if (platform::is_windows()) return install_windows_tasks();

    std::string str = "Installing latest Cron script";
    std::cout << "\n  " << col::info() << " " << str << "...";
    std::string content;
    if (auto data = fsx::read_file(source_templates_dir() + "/zanhole.cron"))
        content = *data;
    else {
        print_fail(str);
        return false;
    }

    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<int> minute(1, 58);
    std::uniform_int_distribution<int> gravity_hour(3, 4);
    std::uniform_int_distribution<int> update_hour(12, 19);
    content = replace_all(content, "59 1    * * 7",
                          cat(minute(gen), " ", gravity_hour(gen), "    * * 7"));
    content = replace_all(content, "59 17  * * *",
                          cat(minute(gen), " ", update_hour(gen), "  * * *"));

    if (!write_root_file("/etc/cron.d/zanhole", content, 0644)) {
        print_fail(str);
        return false;
    }
    print_done(str);

    if (has_command("openrc")) {
        print_info("Switching from busybox crond to cronie...\n");
        stop_service("crond");
        disable_service("crond");
        enable_service("cronie");
        restart_service("cronie");
    }
    return true;
}

bool install_logrotate() {
    if (platform::is_windows()) {
        print_info("Using 'zanhole flush once' for log rotation on Windows\n");
        return true;
    }

    std::string str = "Installing latest logrotate script";
    print_info(str + "...");
    std::string content;
    if (auto data = fsx::read_file(source_templates_dir() + "/logrotate")) content = *data;
    content = replace_all(content, "# su #", "su zanhole zanhole");
    if (!write_root_file("/etc/logrotate.d/zanhole", content, 0644)) {
        print_fail(str);
        return false;
    }
    fsx::remove_file("/etc/zanhole/logrotate");
    fsx::remove_file("/var/lib/logrotate/zanhole");
    print_done(str);
    return true;
}

bool install_windows_tasks() {
    std::cout << "\n  " << col::info() << " Installing scheduled tasks...\n";
    const std::string self = paths::zanhole_binary();
    if (!fsx::exists(self)) {
        print_fail("Installing scheduled tasks (zanhole.exe not found)");
        return false;
    }

    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<int> minute(1, 58);
    std::uniform_int_distribution<int> gravity_hour(3, 4);
    std::uniform_int_distribution<int> update_hour(12, 19);
    // schtasks rejects "3:17"; the start time must be zero-padded ("03:17").
    auto clock = [&](int hour, int mins) {
        return cat(hour < 10 ? "0" : "", hour, ":", mins < 10 ? "0" : "", mins);
    };

    struct Task {
        std::string name;
        std::string command;
        std::vector<std::string> schedule;
    };
    std::vector<Task> tasks = {
        {paths::scheduled_task("Zan-hole Gravity"), cat("\"", self, "\" updateGravity"),
         {"/SC", "WEEKLY", "/D", "SUN", "/ST", clock(gravity_hour(gen), minute(gen))}},
        {paths::scheduled_task("Zan-hole Update"), cat("\"", self, "\" updatechecker"),
         {"/SC", "DAILY", "/ST", clock(update_hour(gen), minute(gen))}},
        {paths::scheduled_task("Zan-hole Flush"), cat("\"", self, "\" flush once quiet"),
         {"/SC", "DAILY", "/ST", "00:00"}},
        // The installation checks itself as the machine starts, one step after
        // the service has had a chance to come up: a binary that a scanner, an
        // update or a failed copy removed is put back before anyone notices,
        // and the repair runs from the copy under pkg, so it needs no network
        // and no build tree.
        {paths::scheduled_task("Zan-hole Boot Check"),
         cat("\"", self, "\" repair --boot-check"),
         {"/SC", "ONSTART", "/DELAY", "0002:00"}},
    };

    bool okay = true;
    for (const auto& task : tasks) {
        std::vector<std::string> argv{"schtasks", "/Create", "/TN", task.name, "/TR",
                                      task.command};
        argv.insert(argv.end(), task.schedule.begin(), task.schedule.end());
        argv.push_back("/RU");
        argv.push_back("SYSTEM");
        argv.push_back("/RL");
        argv.push_back("HIGHEST");
        argv.push_back("/F");
        Proc created = run(argv, "", true);
        if (!created.ok()) {
            print_fail(cat("Installing scheduled task ", task.name));
            std::string detail = trim(created.out);
            if (!detail.empty()) std::cout << "    " << detail << "\n";
            okay = false;
        }
    }
    if (okay) print_done("Installed scheduled tasks");
    return okay;
}

#if defined(_WIN32)
namespace {

// Windows Firewall lets no inbound traffic through by default, so without these
// rules the DNS server and the web interface only answer on this machine. Each
// rule is limited to the local subnet and to the port actually configured, so
// the server is not opened up on networks the machine happens to join.
bool add_firewall_rule(const std::string& name, const std::string& protocol,
                       const std::string& port) {
    // Replacing rather than appending keeps repeated installs from piling up
    // duplicate rules; deleting one that is not there is not an error.
    run({"netsh", "advfirewall", "firewall", "delete", "rule", "name=" + name}, "", true);
    Proc added = run({"netsh", "advfirewall", "firewall", "add", "rule", "name=" + name,
                      "dir=in", "action=allow", "protocol=" + protocol,
                      "localport=" + port, "remoteip=localsubnet", "profile=any",
                      "enable=yes"},
                     "", true);
    if (!added.ok()) {
        std::string detail = trim(added.out);
        if (!detail.empty()) std::cout << "    " << detail << "\n";
    }
    return added.ok();
}

// webserver.port may name several listeners ("80o,443os"), each with an
// optional listen address and the s/o/r flags; only the port numbers are
// needed here, as one comma-separated list for a single firewall rule.
std::string web_listen_ports() {
    std::string list;
    for (const auto& raw : split(cfg::file_get("webserver.port"), ',')) {
        std::string entry = trim(raw);
        while (!entry.empty() && !std::isdigit(static_cast<unsigned char>(entry.back())))
            entry.pop_back();
        std::size_t digits = entry.size();
        while (digits > 0 && std::isdigit(static_cast<unsigned char>(entry[digits - 1]))) --digits;
        long long number = 0;
        if (digits == entry.size() || !parse_ll(entry.substr(digits), number) || number < 1 ||
            number > 65535)
            continue;
        if (!list.empty()) list += ",";
        list += to_str(number);
    }
    return list.empty() ? std::string("80") : list;
}

}  // namespace

bool install_firewall_rules() {
    // The rules carry fixed names, so an installation under a temporary root
    // (a test or a side-by-side copy) would replace the rules of the real
    // installation on this machine. Leave the machine-wide firewall alone.
    if (!paths::test_root().empty()) {
        std::cout << "\n  " << col::info()
                  << " Skipping Windows Firewall rules for a test installation\n";
        return true;
    }
    std::cout << "\n  " << col::info() << " Opening the firewall for other devices...\n";
    const std::string dns_port = to_str(cfg::dns_port());
    const std::string web_ports = web_listen_ports();
    bool okay = add_firewall_rule("Zan-hole DNS (UDP)", "UDP", dns_port);
    okay = add_firewall_rule("Zan-hole DNS (TCP)", "TCP", dns_port) && okay;
    okay = add_firewall_rule("Zan-hole Web Interface", "TCP", web_ports) && okay;
    if (okay) print_done("Opened firewall ports for the local network");
    return okay;
}

namespace {

// An adapter that resolves through this Zan-hole alone loses DNS when the
// service stops or is disabled. Repair keeps the same backup resolver
// `zanhole dns --set` installs, without touching adapters that do not use
// Zan-hole at all.
void ensure_dns_fallback() {
    int applied = 0;
    int failed = 0;
    for (const auto& issue : adapters_without_fallback()) {
        if (!issue.fixable()) continue;
        std::cout << "  " << col::info() << " Adding a backup resolver behind Zan-hole on "
                  << issue.adapter << "\n";
        for (const auto& command : dnsconf::fix_commands(issue)) {
            Proc proc = run(command.argv);
            if (proc.ok()) {
                ++applied;
            } else {
                ++failed;
                std::cout << "      " << col::cross() << " " << command.text() << ": "
                          << trim(proc.combined()) << "\n";
            }
        }
    }
    if (applied > 0) {
        dnsconf::flush_cache();
        // The monitoring has to keep the repaired settings, or its next pass
        // would restore an earlier record that has no fallback in it.
        if (failed == 0 && dnsmon::enabled()) dnsmon::capture();
        print_done("Kept a backup resolver behind Zan-hole");
    }
    if (failed > 0)
        std::cout << "  " << col::info()
                  << " Some adapters still use Zan-hole as their only resolver; 'zanhole dns' "
                     "shows them\n";
}

}  // namespace
#endif

// A fresh installation starts with the blocklists the distribution ships in the
// default group. Each subscription is recorded in gravity.db when the database
// can take it, and in adlists.list otherwise, which the gravity run migrates
// into the database. Both steps are idempotent, so a repair does not add a
// second copy.
//
// None of this may fail the installation. A database without the adlist table
// (an interrupted gravity run leaves one) or one another process holds is a
// reason to record the subscription in the file, not to end a repair that
// already replaced the binaries, the service and the tasks with an error.
void install_default_blocklists() {
    const std::string list_file = config_dir() + "/adlists.list";
    const std::string database = cfg::gravity_db();
    for (const char* address : kDefaultBlocklistAddresses) {
        switch (record_default_blocklist(list_file, database, address)) {
            case DefaultBlocklist::recorded_in_database:
                std::cout << "  " << col::tick() << " Added the default blocklist " << address
                          << "\n";
                break;
            case DefaultBlocklist::recorded_in_list_file:
                std::cout << "  " << col::info()
                          << " The blocklist database cannot take the default subscriptions yet\n"
                          << "      Recorded it in " << list_file
                          << "; the gravity run migrates the file\n";
                break;
            case DefaultBlocklist::already_present:
                break;
            case DefaultBlocklist::could_not_record:
                std::cout << "  " << col::cross() << " Could not record the default blocklist "
                          << address << "\n"
                          << "      The rest of the installation is unaffected; add it in "
                             "Settings > Lists\n";
                break;
        }
    }
}

bool configure_fresh_install(bool unattended) {
    auto interfaces = network_interfaces();
    if (interfaces.empty()) interfaces.push_back("eth0");

    if (!unattended) {
        std::cout << "\n  " << col::info() << " Available interfaces:\n";
        for (std::size_t i = 0; i < interfaces.size(); ++i)
            std::cout << "      " << i + 1 << ". " << interfaces[i] << "\n";
        std::cout << "  " << col::qst() << " Select interface [1-" << interfaces.size()
                  << "] (default 1): ";
        std::string answer;
        std::getline(std::cin, answer);
        long long choice = 0;
        if (parse_ll(trim(answer), choice) && choice >= 1 &&
            choice <= static_cast<long long>(interfaces.size()))
            g_fresh.interface = interfaces[choice - 1];
        else
            g_fresh.interface = interfaces.front();
    } else {
        g_fresh.interface = interfaces.front();
    }

    g_fresh.ipv4 = address_of(g_fresh.interface, 4);
    g_fresh.ipv6 = address_of(g_fresh.interface, 6);

    struct DnsChoice {
        const char* name;
        std::vector<std::string> servers;
    };
    static const std::vector<DnsChoice> choices = {
        {"Google (ECS, DNSSEC)", {"8.8.8.8", "8.8.4.4"}},
        {"OpenDNS (ECS, DNSSEC)", {"208.67.222.222", "208.67.220.220"}},
        {"Level3", {"4.2.2.1", "4.2.2.2"}},
        {"Comodo", {"8.26.56.26", "8.20.247.20"}},
        {"Quad9 (filtered, DNSSEC)", {"9.9.9.9", "149.112.112.112"}},
        {"Quad9 (unfiltered, no DNSSEC)", {"9.9.9.10", "149.112.112.10"}},
        {"Quad9 (filtered, ECS, DNSSEC)", {"9.9.9.11", "149.112.112.11"}},
        {"Cloudflare (DNSSEC)", {"1.1.1.1", "1.0.0.1"}},
    };

    if (!unattended) {
        std::cout << "\n  " << col::info() << " Select upstream DNS provider:\n";
        for (std::size_t i = 0; i < choices.size(); ++i)
            std::cout << "      " << i + 1 << ". " << choices[i].name << "\n";
        std::cout << "  " << col::qst() << " Selection [1-8] (default 8): ";
        std::string answer;
        std::getline(std::cin, answer);
        long long choice = 8;
        parse_ll(trim(answer), choice);
        if (choice < 1 || choice > static_cast<long long>(choices.size())) choice = 8;
        g_fresh.upstreams = choices[choice - 1].servers;

        std::cout << "  " << col::qst() << " Enable query logging? [Y/n]: ";
        std::getline(std::cin, answer);
        g_fresh.logging = !(answer.size() == 1 && (answer[0] == 'n' || answer[0] == 'N'));

        std::cout << "  " << col::qst()
                  << " Privacy level (0-3, default 0): ";
        std::getline(std::cin, answer);
        long long privacy = 0;
        if (parse_ll(trim(answer), privacy) && privacy >= 0 && privacy <= 3)
            g_fresh.privacy = static_cast<int>(privacy);
    }
    return true;
}

bool apply_fresh_config() {
    std::string upstreams;
    for (const auto& server : g_fresh.upstreams) {
        if (!upstreams.empty()) upstreams += ", ";
        upstreams += "\"" + server + "\"";
    }
    if (!upstreams.empty()) {
        if (cfg::set("dns.upstreams", "[ " + upstreams + " ]") != 0)
            std::cout << "  " << col::cross() << " Failed to set dns.upstreams\n";
    }
    cfg::set("dns.queryLogging", g_fresh.logging ? "true" : "false");
    cfg::set("misc.privacylevel", to_str(g_fresh.privacy));
    if (!g_fresh.interface.empty()) cfg::set("dns.interface", g_fresh.interface);
    return true;
}

}  // namespace install

using namespace install;

int installer_run(const std::vector<std::string>& args) {
    bool repair = false;
    bool upgrade = false;
    bool unattended = false;
    bool check = false;
    for (const auto& arg : args) {
        if (arg == "--repair") repair = true;
        if (arg == "--upgrade") upgrade = true;
        if (arg == "--unattended") unattended = true;
        if (arg == "--check") check = true;
        if (arg == "--uninstall") return uninstall_run({});
        if (arg == "-h" || arg == "--help") {
            std::cout << "Usage: zanhole install [--check | --repair | --upgrade] [--unattended]\n"
                         "Installs Zan-hole. When an existing installation is found, an\n"
                         "interactive run asks whether to repair it in place, remove it\n"
                         "and install from scratch, or quit; repair is the default.\n"
                         "--unattended removes it first, so the result is always fresh.\n"
                         "\n"
                         "  --check      Report whether Zan-hole is installed and what\n"
                                                  "               is missing or damaged; nothing is changed. Exits 0\n"
                         "               when the installation is complete, 1 when Zan-hole is\n"
                         "               not installed, and 2 when it needs a repair.\n"
                         "  --upgrade    Replace the binaries and templates in place. The\n"
                         "               configuration, the query history and the lists,\n"
                         "               groups and clients in gravity.db are kept; the\n"
                         "               database itself is rebuilt from them.\n"
                         "  --repair     Repair an existing installation in place: the same\n"
                         "               in-place install as --upgrade, with the problems that\n"                         "               were found reported first.\n";
            return 0;
        }
    }

    // The check changes nothing, so it does not need administrator rights: a
    // user who cannot install can still see what is missing.
    if (check) {
        const InstallationState state = inspect_installation();
        print_installation_state(state);
        if (!state.installed) return 1;
        return state.healthy ? 0 : 2;
    }

    if (!is_root()) {
        if (!platform::is_windows() && has_command("sudo")) {
            std::vector<std::string> argv{"sudo", self_executable(), "install"};
            argv.insert(argv.end(), args.begin(), args.end());
            return exec_replace(argv);
        }
        std::cout << "  " << col::info() << " Root user check\n";
        std::cout << "  " << col::info() << " " << col::red()
                  << "Script called without administrator privileges" << col::nc() << "\n";
        if (platform::is_windows())
            std::cout << "      Re-run this installer from an elevated (Administrator) "
                         "Command Prompt or PowerShell\n";
        else
            std::cout << "      The Zan-hole requires elevated privileges to install and run\n"
                         "      Please re-run this installer as root\n";
        return 1;
    }

    std::cout << "\n  " << col::tick() << " Root user check\n";
    show_ascii_berry();

    // Every run produces a complete, fresh installation: a Zan-hole that is
    // already on this machine is uninstalled first, before the configuration
    // directory is touched again. An upgrade is the exception: it keeps the
    // configuration, the query history and the gravity tables listed below,
    // and replaces only what the package ships.
    // A repair is an upgrade that also names the faults it found; neither one
    // removes the installation first, because the configuration, the query
    // history and the lists, groups and clients in gravity.db are the user's
    // data. gravity.db itself is rebuilt by gravity, which copies those tables.
    const std::vector<std::string> previous = previous_installation_evidence();
    bool showed_previous = false;
    // A plain interactive install over an existing installation must not decide
    // for the user: removing it throws away the configuration and the lists,
    // while a repair keeps them. Both are offered next to quitting.
    if (!previous.empty() && !upgrade && !repair && !unattended) {
        std::cout << "\n  " << col::info() << " Existing Zan-hole installation detected\n";
        for (const auto& item : previous) std::cout << "      " << item << "\n";
        showed_previous = true;
        std::cout << "\n  " << col::info() << " What do you want to do?\n";
        std::cout << "      1. Repair it in place (the configuration and the lists are kept)\n";
        std::cout << "      2. Yes, remove it and install Zan-hole from scratch\n";
        std::cout << "      3. No, quit without changing anything\n";
        std::cout << "  " << col::qst() << " Choice [1-3] (default 1): ";
        std::string answer;
        std::getline(std::cin, answer);
        const std::string choice = lower(trim(answer));
        if (choice == "3" || choice == "n" || choice == "no") {
            std::cout << "  " << col::info() << " Nothing was changed\n";
            return 0;
        }
        // "2"/yes falls through to the removal below, the way a plain install
        // always behaved; anything else, including an empty answer, repairs.
        if (choice != "2" && choice != "y" && choice != "yes") repair = true;
    }

    if (!previous.empty() && (upgrade || repair)) {
        std::cout << "\n  " << col::info()
                  << (repair ? " Repairing the existing installation in place\n"
                             : " Upgrading the existing installation in place\n");
        std::cout << "  " << col::tick()
                  << " The configuration and the entries in gravity.db are kept\n";
        const std::vector<std::string> problems = inspect_installation().problems;
        for (const auto& problem : problems)
            std::cout << "      " << col::cross() << " " << problem << "\n";
    } else if (!previous.empty()) {
        if (!showed_previous) {
            std::cout << "\n  " << col::info() << " Existing Zan-hole installation detected\n";
            for (const auto& item : previous) std::cout << "      " << item << "\n";
        }
        std::cout << "  " << col::info() << " Removing it before installing Zan-hole\n";
        if (const int status = uninstall_remove(false, false); status != 0) {
            std::cout << "  " << col::cross()
                      << " Could not remove the previous installation\n";
            return 1;
        }
        std::cout << "  " << col::tick() << " Removed the previous installation\n";
    }

    // Tee the install transcript to /etc/zanhole/install.log
    fsx::mkdir_p(config_dir(), 0755);
    std::string log_path = config_dir() + "/install.log";
    std::ofstream log_file(log_path, std::ios::trunc);
    std::streambuf* original_cout = std::cout.rdbuf();
    TeeBuf tee(original_cout, log_file);
    std::cout.rdbuf(&tee);
    // Early returns must restore std::cout before log_file is destroyed,
    // otherwise the final static flush writes through a dangling TeeBuf.
    struct RestoreCout {
        std::streambuf* original;
        ~RestoreCout() { std::cout.rdbuf(original); }
    } restore_cout{original_cout};

    if (selinux_enforcing()) {
        std::cout << "  " << col::cross() << " SELinux is enforcing. Zan-hole does not support "
                                                "SELinux.\n";
        std::cout << "      Please disable SELinux or set it to permissive mode.\n";
        std::cout.flush();
        std::cout.rdbuf(original_cout);
        return 1;
    }

    if (!has_command("service") && !has_command("systemctl") && !has_command("sc")) {
        std::cout << "  " << col::cross()
                  << " Neither the service, systemctl nor sc commands are available\n"
                     "      on this machine. This Zan-hole installer cannot continue.\n";
        return 1;
    }

    const bool fresh = is_fresh_install();
    std::cout << "  " << col::info() << " Detected " << detected_distro() << "\n";

    if (!detect_package_manager()) return 1;

    if (package_manager.family == "apt") {
        print_info("Update local cache of available packages...");
        if (!run({package_manager.name, "update"}).ok()) {
            print_fail("Update local cache of available packages");
            return 1;
        }
        print_done("Update local cache of available packages");
    }

    if (!build_dependency_package()) return 1;
    if (!install_dependencies()) return 1;

    std::string binary = get_binary_name();
    if (binary.empty() && !platform::is_windows()) {
        std::cout << "  " << col::cross() << " Upgrade/install aborted\n";
        return 1;
    }

    if (fresh) configure_fresh_install(unattended);

    if (!clone_or_reset_repos(repair)) {
        std::cout << "  " << col::cross() << " Unable to clone/update Zan-hole repositories\n";
        return 1;
    }

    if (!create_zanhole_user()) return 1;
    if (!ftl_detect(binary, "Downloading and Installing FTL\n")) {
        std::cout << "  " << col::cross() << " FTL Engine not installed\n";
        return 1;
    }

    if (!install_scripts()) return 1;
    // The terms, the readme and the release notes belong on the machine, not
    // only in the tree the installer was built in.
    install_documents();
#if defined(_WIN32)
    if (paths::test_root().empty()) {
        if (create_start_menu_shortcut())
            std::cout << "  " << col::tick() << " Added Zan-hole Control Panel to the Start Menu\n";
        else
            std::cout << "  " << col::info() << " Could not create the Start Menu shortcut\n";
        if (create_desktop_shortcuts())
            std::cout << "  " << col::tick() << " Added Zan-hole shortcuts to the Desktop\n";
        else
            std::cout << "  " << col::info() << " Could not create the Desktop shortcuts\n";
    }
#endif
#if defined(_WIN32)
    // Register the installed binaries so `zanhole` works from any shell, and
    // from the service account, without the user editing PATH by hand.
    if (set_machine_path_entry(paths::bin_dir(), true)) {
        std::cout << "  " << col::tick() << " Added " << paths::bin_dir()
                  << " to the system PATH\n";
        refresh_process_path();
    } else {
        std::cout << "  " << col::info() << " Could not add " << paths::bin_dir()
                  << " to the system PATH; add it by hand to run 'zanhole' from any shell\n";
    }
    // Record what was just installed, while the run still knows the files in the
    // bin directory are the package's: `install --check` and `repair` compare
    // against this from here on.
    if (record_bin_files())
        std::cout << "  " << col::tick() << " Recorded the installed files in "
                  << bin_record_path() << "\n";
    else
        std::cout << "  " << col::info() << " Could not record the installed files in "
                  << bin_record_path() << "\n";
    // And the copy the boot task restores from: it starts with no build tree and
    // no network, so the package has to be here before the boot that needs it.
    if (!install_package_copy())
        std::cout << "  " << col::info() << " Could not keep a last good copy of the package in "
                  << paths::pkg_dir() << "\n";
#endif
    // Steps whose failure leaves part of the installation missing report here
    // instead of being forgotten: the run continues, because the rest is still
    // worth installing, but it must not claim success and exit 0.
    bool complete = true;
    if (!install_configs()) return 1;
#if defined(_WIN32)
    if (!install_firewall_rules()) {
        complete = false;
        std::cout << "  " << col::info()
                  << " Could not open the firewall ports; other devices may not be able to "
                     "reach Zan-hole\n";
    }
#endif
    install_manpage();
    if (!install_cron()) complete = false;
    install_logrotate();

    std::cout << "  " << col::info() << " Restarting services...\n";
    enable_service(paths::service_name());
#if defined(_WIN32)
    // A service that failed to start must come back by itself: the adapters of
    // this computer may send every query to it, so a stopped daemon means no
    // internet. The registration is shared with `zanhole-FTL
    // __service-register` so a machine can be checked without a reinstall.
    winsvc::configure(paths::service_name());
#endif
    restart_service(paths::service_name());
#if defined(_WIN32)
    // A test installation (temporary root) must not touch the real adapters of
    // this computer.
    if (paths::test_root().empty()) ensure_dns_fallback();
#endif

    // Restarting proves the service starts, not that it can serve: another
    // program may hold the DNS port, and the install would otherwise claim
    // success while every device pointed here is without DNS. A test
    // installation does not own the port of this machine.
    if (paths::test_root().empty()) {
        // FTL loads the blocklist database before it binds, which takes a few
        // seconds, and it retries a busy port for up to 30: the install waits
        // for that instead of calling a starting service broken.
        const std::string not_answering = dns_answer_problem(35000);
        if (not_answering.empty()) {
            print_done("Zan-hole answers on 127.0.0.1:" + to_str(cfg::dns_port()));
        } else {
            complete = false;
            std::cout << "  " << col::cross() << " " << not_answering << "\n";
            std::cout << "      Another program may be using that port; stop it and run "
                      << "'zanhole install --repair' to retry\n";
        }
    }

    if (platform::is_windows()) {
        // The image replaced during the update is only locked while the old
        // process is still running. The service now runs the new binary, so
        // remove the aside copies instead of leaving one per update behind.
        const std::string image = paths::bin_dir() + "\\zanhole-FTL.exe";
        for (int suffix = 1; suffix <= 9; ++suffix) {
            fsx::remove_file(image + (suffix == 1 ? ".old" : ".old" + to_str(suffix)));
        }
    }

    if (fresh) apply_fresh_config();

    install_default_blocklists();

    std::cout << "\n  " << col::info() << " Updating gravity...\n";
    if (Db::sqlite_available()) {
        const int gravity_code = run_inherit({self_executable(), "-g", "--force"});
        if (gravity_code != 0) {
            complete = false;
            std::cout << "  " << col::cross() << " Updating gravity failed (exit "
                      << gravity_code << "); the blocklist was not rebuilt\n";
        }
    } else {
        std::cout << "  " << col::info()
                  << " sqlite3 was not found; skipping the initial gravity run.\n"
                     "      Install sqlite3 and run 'zanhole -g' to build the database.\n";
    }

    // A gravity run stops the service while it swaps the database and starts it
    // again when it succeeds; after a failure it stays stopped, and every device
    // that sends its queries here is left without DNS. Restart it before judging
    // the result, and then check that the result actually blocks.
    bool restarted = false;
    if (!service_running(paths::service_name())) {
        std::cout << "  " << col::info()
                  << " The DNS service is not running after the update; restarting it\n";
        restart_service(paths::service_name());
        restarted = true;
    }

    // Running is not blocking. A test installation that shares the machine's DNS
    // port cannot make this claim about the host, but one that was given a port
    // of its own is the only listener there, so its answers are its own.
    const bool owns_dns_port = paths::test_root().empty() || cfg::dns_port() != 53;
    if (owns_dns_port) {
        std::string not_blocking = blocking_problem();
        if (!not_blocking.empty() && !restarted) {
            // A stop that was still in flight when the service was checked leaves
            // it down a moment later; a restart fixes that without another
            // gravity run, so try once before calling the installation broken.
            std::cout << "  " << col::info()
                      << " Zan-hole does not block after the update; restarting the service\n";
            restart_service(paths::service_name());
            not_blocking = blocking_problem();
        }
        if (!not_blocking.empty()) {
            complete = false;
            std::cout << "  " << col::cross() << " " << not_blocking << "\n";
            if (blocking_enabled()) {
                std::cout << "      Run 'zanhole -g' to rebuild the blocklist, then "
                             "'zanhole install --repair' to check it again\n";
            } else {
                std::cout << "      Blocking is switched off; turn it on in Settings > DNS, "
                             "then run 'zanhole install --repair' to check again\n";
            }
        }
    }

    // Best effort, and bounded: a check that hangs must not keep this image
    // open while the install replaces it, and the version cache can wait.
    run({self_executable(), "updatechecker"}, "", false, 120);

    if (fresh) {
        std::string password = fsx::random_token(8);
        cmd_setpassword({password});
        std::cout << "\n  " << col::info()
                  << " You may now configure your devices to use the Zan-hole as their DNS "
                     "server\n";
        if (!g_fresh.ipv4.empty())
            std::cout << "  " << col::info() << " Zan-hole DNS (IPv4): " << g_fresh.ipv4 << "\n";
        if (!g_fresh.ipv6.empty())
            std::cout << "  " << col::info() << " Zan-hole DNS (IPv6): " << g_fresh.ipv6 << "\n";
        std::cout << "  " << col::info()
                  << " If you have not done so already, the above IP should be set to static.\n";
        std::cout << "  " << col::info() << " Web Interface password: " << col::green()
                  << password << col::nc() << "\n";
        std::cout << "  " << col::info()
                  << " This can be changed using 'zanhole setpassword'\n\n";
    }

    print_binary_summary();

    std::cout << "\n  " << col::info() << " The install log is located at: " << log_path << "\n";
    if (complete) {
        std::cout << "  " << col::tick() << " " << col::green()
                  << (fresh ? "Installation" : "Update") << " complete!" << col::nc() << "\n";
    } else {
        std::cout << "  " << col::cross() << " " << col::red()
                  << (fresh ? "Installation" : "Update") << " finished, but some steps failed"
                  << col::nc() << "; run 'zanhole install --repair' to retry them\n";
    }

    std::cout.flush();
    std::cout.rdbuf(original_cout);
    log_file.flush();

    // Publish a colour-free install log owned by the zanhole user.
    if (auto data = fsx::read_file(log_path)) {
        fsx::write_file(log_path, strip_ansi(*data), 0644);
        if (!platform::is_windows()) run({"chown", "zanhole:zanhole", log_path});
    }
    return complete ? 0 : 1;
}

int repair_run(const std::vector<std::string>& args) {
#if !defined(_WIN32)
    (void)args;
    // The POSIX binaries come from the package manager and there are no
    // shortcuts, so the full in-place repair is still what a repair means.
    return installer_run({"--repair"});
#else
    bool boot = false;
    for (const std::string& arg : args)
        if (arg == "--boot-check" || arg == "--quiet") boot = true;

    // The boot task keeps one line per boot. The steps below print a screenful,
    // and a log that grows by a screenful at every start hides the one line that
    // says whether the machine was healthy.
    std::ostringstream hidden;
    std::streambuf* console = std::cout.rdbuf();
    if (boot) std::cout.rdbuf(hidden.rdbuf());
    struct RestoreConsole {
        std::streambuf* buffer;
        ~RestoreConsole() { std::cout.rdbuf(buffer); }
    } restore_console{console};

    // Every exit goes through here, so a boot that found nothing to do is in the
    // log as well: a log that only grows when something breaks cannot tell
    // "nothing was wrong" from "the check never ran".
    const auto finish = [&](int status, const std::string& outcome) {
        if (!boot) return status;
        std::cout.rdbuf(console);
        const std::string line =
            fsx::format_now("%Y-%m-%d %H:%M:%S") + "  " + outcome + " (exit " + to_str(status) +
            ")\n";
        if (!fsx::mkdir_p(paths::log_dir(), 0755) ||
            !fsx::append_file(boot_repair_log_path(), line)) {
            std::cout << "  " << col::cross() << " Could not write the boot log "
                      << boot_repair_log_path() << "\n";
            return status;
        }
        std::cout << line;
        return status;
    };

    const InstallationState before = inspect_installation();
    if (!before.installed) {
        std::cout << "\n  " << col::info() << " Zan-hole is not installed on this computer; run "
                  << "'zanhole install' instead\n";
        return finish(1, "Zan-hole is not installed");
    }

    bool complete = true;
    bool restored = false;
    // The binaries this run put back from a source it trusts. They are recorded
    // even when they disagree with an older record: the record is then simply
    // out of date with the package the installation carries.
    std::set<std::string> restored_names;
    const std::string package = std::filesystem::path(self_executable()).parent_path().string();

    std::cout << "\n  Restoring the installed binaries\n";
    // The record of what the install put here, so a binary that is present but
    // truncated, emptied or of another version is a fault like a missing one.
    std::string record_error;
    const auto recorded = read_bin_record(&record_error);
    const std::vector<BinRecord> known = recorded ? *recorded : std::vector<BinRecord>{};

    for (const char* name : {"zanhole.exe", "zanhole-FTL.exe", "zanhole-gui.exe"}) {
        const std::string target = paths::bin_dir() + "\\" + name;
        const std::string fault = bin_file_problem(target, known);
        if (fault.empty()) {
            std::cout << "  " << col::tick() << " " << name << " is in place\n";
            continue;
        }
        // The binary is restored from the package this executable was started
        // from, then from the copy kept under pkg, never downloaded: the repair
        // has to work on the machine that has no DNS, and the boot task runs
        // from the bin directory, where the copy that is wrong is the one it
        // wants to put back.
        std::string source;
        for (const std::string& candidate : {package + "\\" + name,
                                            paths::pkg_dir() + "\\" + name,
                                            paths::install_dir() + "\\" + name}) {
            if (fsx::is_file(candidate) && !paths_equivalent(candidate, target)) {
                source = candidate;
                break;
            }
        }
        if (source.empty()) {
            std::cout << "  " << col::cross() << " " << fault << ", and no copy of " << name
                      << " is beside " << self_executable() << " or in " << paths::pkg_dir()
                      << "\n";
            complete = false;
            continue;
        }
        std::cout << "  " << col::info() << " " << fault << "\n";
        const image::SwapResult swap = image::replace_image(source, target);
        if (swap.installed) {
            std::cout << "  " << col::tick() << " Restored " << name << " from " << source << "\n";
            restored = true;
            restored_names.insert(lower(name));
        } else {
            std::cout << "  " << col::cross() << " Could not restore " << name << ": "
                      << swap.error << "\n";
            complete = false;
        }
    }

    // The shortcuts are drawn from those binaries, so they are rewritten after
    // them and only against a file that is there.
    if (paths::test_root().empty()) {
        std::cout << "\n  Rewriting the shortcuts\n";
        if (create_start_menu_shortcut())
            std::cout << "  " << col::tick() << " Start Menu: Zan-hole Control Panel\n";
        else {
            std::cout << "  " << col::cross() << " Could not write the Start Menu shortcut\n";
            complete = false;
        }
        if (create_desktop_shortcuts())
            std::cout << "  " << col::tick()
                      << " Desktop: Control Panel, Command Prompt, Admin Console\n";
        else {
            std::cout << "  " << col::cross() << " Could not write the Desktop shortcuts\n";
            complete = false;
        }
    }

    // The documentation is part of the installation too, so a repair puts it
    // back beside the binaries.
    install_documents();

    // The record is written last, from the files now in place, and only when it
    // does not still name a fault this repair could not put right: hashing a
    // damaged copy would declare it good. A file restored from a source this run
    // trusts is not such a fault -- the record is out of date, not the file, and
    // a boot that finds every file as the record describes it writes nothing.
    bool still_unverified = false;
    for (const BinRecord& entry : known) {
        if (restored_names.count(lower(entry.name)) != 0) continue;
        if (!bin_file_problem(paths::bin_dir() + "\\" + entry.name, known).empty())
            still_unverified = true;
    }
    if (still_unverified) {
        std::cout << "  " << col::info()
                  << " The record of the installed files is left unchanged: it still names a "
                     "fault this repair could not put right\n";
        complete = false;
    } else {
        // The copy the boot check restores from, refreshed now that the files
        // it is taken from are verified.
        install_package_copy();
        if (!recorded || restored) {
            if (record_bin_files())
                std::cout << "  " << col::tick() << " Recorded the installed files in "
                          << bin_record_path() << "\n";
            else {
                std::cout << "  " << col::cross() << " Could not record the installed files in "
                          << bin_record_path() << "\n";
                complete = false;
            }
        } else {
            std::cout << "  " << col::tick() << " The installed files match the record\n";
        }
    }

    // The verdict comes from the same probe `install --check` uses, so a repair
    // cannot claim more than it fixed.
    const InstallationState after = inspect_installation();
    if (after.problems.empty()) {
        std::cout << "\n  " << col::tick() << " " << col::green() << "Zan-hole is healthy"
                  << col::nc();
        if (restored) std::cout << " (repaired)";
        std::cout << "\n";
        return finish(complete ? 0 : 1, restored ? "healthy, files restored" : "healthy");
    }
    std::cout << "\n  Problems that remain:\n";
    for (const std::string& problem : after.problems)
        std::cout << "      " << col::cross() << " " << problem << "\n";
    std::cout << "  " << col::info()
              << " These need the full in-place repair: zanhole install --repair\n";
    return finish(2,
                  "needs attention: " + to_str(static_cast<long long>(after.problems.size())) +
                      (after.problems.size() == 1 ? " problem remains" : " problems remain"));
#endif
}

}  // namespace zanhole
