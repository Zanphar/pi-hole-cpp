// Zan-hole debug log generator (replaces advanced/Scripts/zanholeDebug.sh).
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/commands.hpp"
#include "zanhole/config.hpp"
#include "zanhole/core.hpp"
#include "zanhole/db.hpp"
#include "zanhole/dns_config.hpp"
#include "zanhole/installer.hpp"
#include "zanhole/json.hpp"
#include "zanhole/platform.hpp"

#include <cstdlib>
#include <fstream>
#include <iostream>

namespace zanhole {

namespace {

std::string tail_text(const std::string& text, std::size_t max_lines) {
    auto lines = split(text, '\n');
    if (lines.size() <= max_lines) return text;
    std::string out;
    for (std::size_t i = lines.size() - max_lines; i < lines.size(); ++i) out += lines[i] + "\n";
    return out;
}

std::string redact(const std::string& text) {
    std::string out;
    for (const auto& line : split(text, '\n')) {
        std::string lowered = lower(line);
        if (contains(lowered, "password") || contains(lowered, "api_key") ||
            contains(lowered, "apitoken") || contains(lowered, "token =")) {
            std::size_t indent_at = line.find_first_not_of(" \t");
            std::string indent =
                indent_at == std::string::npos ? std::string() : line.substr(0, indent_at);
            out += indent + "# (redacted)\n";
        } else {
            out += line + "\n";
        }
    }
    return out;
}

class DebugReport {
  public:
    DebugReport(bool automated, bool check_database)
        : automated_(automated),
          check_database_(check_database),
          windows_(platform::is_windows()) {}

    int generate() {
        log_path_ = paths::log_dir() + "/zanhole_debug.log";
        fsx::mkdir_p(paths::log_dir(), 0755);
        log_.open(log_path_, std::ios::trunc);
        if (!log_) {
            std::cerr << "Unable to open debug log " << log_path_ << "\n";
            return 1;
        }

        write("This process collects information from your Zan-hole, and optionally uploads it "
              "to a unique and random directory on tricorder.zan-hole.net.\n\n"
              "The intent of this script is to allow users to self-diagnose their installations. "
              "This is accomplished by running tests against our software and providing the user "
              "with links to possible repairs. The information collected is then sent to a "
              "central server for Zan-hole developers to review.\n\n"
              "NOTE: All log files auto-delete after 48 hours and ONLY the Zan-hole developers "
              "can access your data due to the random and individualized URL generated.\n\n");
        write("*** [ DIAGNOSING ]: Date\n");
        write(fsx::format_now("%Y-%m-%d %H:%M:%S") + "\n");
        write_date();
        write_versions();
        write_hostname();
        write_os();
        write_selinux();
        write_firewalld();
        write_processor();
        write_hardware();
        write_diskspace();
        write_locale();
        write_networking();
        write_ports();
        write_name_resolution();
        write_dns_check();
        write_processes();
        write_ftl_config();
        write_files();
        write_databases();
        write_log_analysis();

        write("\n*** [ DIAGNOSING ]: End of debug log\n");
        log_.flush();
        log_.close();

        std::cout << "\n  " << col::info() << " Debug log written to " << log_path_ << "\n";

        if (automated_) upload();
        return 0;
    }

  private:
    void write(const std::string& text) {
        std::cout << text;
        log_ << text;
    }

    void command(const std::string& label, const std::vector<std::string>& argv,
                 std::size_t max_lines = 200) {
        write("\n*** [ DIAGNOSING ]: " + label + "\n");
        Proc proc = run_merged(argv);
        std::string output = trim(proc.out);
        if (output.empty()) output = "    (no output)";
        write(tail_text(output, max_lines) + "\n");
    }

    void write_date() {
        write("*** [ DIAGNOSING ]: uptime\n");
        long long seconds = platform::uptime_seconds();
        write(cat("    up ", seconds / 86400, " days, ", (seconds % 86400) / 3600, " hours, ",
                  (seconds % 3600) / 60, " minutes\n"));
    }

    void write_versions() {
        Versions versions = load_versions(paths::versions_file());
        write("\n*** [ DIAGNOSING ]: Zan-hole versions\n");
        write(cat("    Core: ",
                  versions.get("CORE_VERSION").empty() ? "(unknown)"
                                                       : versions.get("CORE_VERSION"),
                  "\n"));
        write(cat("    Web:  ",
                  versions.get("WEB_VERSION").empty() ? "(unknown)"
                                                      : versions.get("WEB_VERSION"),
                  "\n"));
        std::string ftl_version = "(not installed)";
        if (has_command(paths::ftl_binary())) {
            Proc ftl = run({paths::ftl_binary(), "tag"});
            if (!trim(ftl.out).empty()) ftl_version = trim(ftl.out);
        }
        write(cat("    FTL:  ", ftl_version, "\n"));

        for (const auto& dir : {paths::repo_dir(), install::web_interface_dir()}) {
            if (!fsx::is_dir(dir)) continue;
            Proc describe = run({"git", "-C", dir, "describe", "--tags", "--always"});
            Proc branch = run({"git", "-C", dir, "rev-parse", "--abbrev-ref", "HEAD"});
            write(cat("    ", dir, ": ", trim(describe.out), " (", trim(branch.out), ")\n"));
        }
        if (auto branch = fsx::read_file(paths::config_dir() + "/ftlbranch"))
            write(cat("    FTL branch: ", trim(*branch), "\n"));
        else
            write("    FTL branch: master (default)\n");
    }

    void write_hostname() {
        write("\n*** [ DIAGNOSING ]: Hostname\n");
        write(platform::hostname() + "\n");
        if (auto hosts = fsx::read_file(platform::hosts_file())) {
            write("--- " + platform::hosts_file() + " ---\n");
            write(redact(tail_text(*hosts, 50)));
        }
    }

    void write_os() {
        write("\n*** [ DIAGNOSING ]: Operating system\n");
        write("    " + platform::os_description() + "\n");
        if (windows_) {
            command("Windows version", {"cmd", "/c", "ver"});
        } else if (auto release = fsx::read_file("/etc/os-release")) {
            write(tail_text(*release, 40));
            if (has_command("lsb_release")) command("lsb_release", {"lsb_release", "-a"});
        }
        if (fsx::exists("/.dockerenv")) write("    Container detected: Docker\n");
        if (const char* docker = std::getenv("DOCKER_VERSION"))
            write(cat("    DOCKER_VERSION=", docker, "\n"));
    }

    void write_selinux() {
        write("\n*** [ DIAGNOSING ]: SELinux\n");
        if (windows_) {
            write("    Not applicable on Windows\n");
            return;
        }
        if (auto config = fsx::read_file("/etc/selinux/config")) {
            write(redact(tail_text(*config, 20)));
        } else {
            write("    SELinux is not installed\n");
        }
        if (has_command("getenforce")) command("getenforce", {"getenforce"});
    }

    void write_firewalld() {
        write("\n*** [ DIAGNOSING ]: Firewall\n");
        if (windows_) {
            command("Windows Defender Firewall state",
                    {"netsh", "advfirewall", "show", "allprofiles", "state"});
            return;
        }
        if (!has_command("firewall-cmd")) {
            write("    Firewalld is not installed\n");
            return;
        }
        Proc active = run({"systemctl", "is-active", "firewalld"});
        write(cat("    firewalld is ", trim(active.out), "\n"));
        if (trim(active.out) != "active") return;
        command("Firewall services", {"firewall-cmd", "--list-services"});
        for (const char* service : {"dns", "http", "https"}) {
            Proc check = run({"firewall-cmd", "--query-service", service});
            if (!check.ok())
                write(cat("    WARNING: ", service,
                          " is not allowed through the firewall\n"));
        }
    }

    void write_processor() {
        if (windows_) {
            write("\n*** [ DIAGNOSING ]: Processor info\n");
            if (const char* identifier = std::getenv("PROCESSOR_IDENTIFIER"))
                write(cat("    ", identifier, "\n"));
            if (const char* count = std::getenv("NUMBER_OF_PROCESSORS"))
                write(cat("    Logical processors: ", count, "\n"));
            return;
        }
        if (has_command("lscpu")) command("Processor info", {"lscpu"});
    }

    void write_hardware() {
        if (windows_) {
            command("Hardware info", {"wmic", "cpu", "get", "name"});
            return;
        }
        if (has_command("lshw")) command("Hardware info", {"lshw", "-short"});
    }

    void write_diskspace() {
        write("\n*** [ DIAGNOSING ]: Disk usage\n");
        if (windows_) {
            command("Logical disks", {"wmic", "logicaldisk", "get",
                                      "caption,freespace,size"});
            return;
        }
        command("df", {"df", "-h", "/"});
        for (const auto& dir : std::vector<std::string>{paths::config_dir(), paths::log_dir(),
                                                        paths::install_dir()}) {
            if (!fsx::is_dir(dir)) continue;
            Proc usage = run({"du", "-sh", dir});
            write("    " + trim(usage.out) + "\n");
        }
    }

    void write_locale() {
        if (windows_)
            command("Locale", {"powershell", "-NoProfile", "-Command", "Get-Culture"});
        else
            command("Locale", {"locale"});
    }

    void write_networking() {
        write("\n*** [ DIAGNOSING ]: Networking\n");
        if (windows_) {
            command("ipconfig", {"ipconfig", "/all"});
            command("route print", {"route", "print"});
        } else {
            command("ip addr", {"ip", "addr"});
            command("ip route", {"ip", "route"});
            command("ip -6 route", {"ip", "-6", "route"});
        }

        write("\n*** [ DIAGNOSING ]: Ping\n");
        if (!windows_) {
            std::string gateway;
            Proc route = run({"ip", "route", "show", "default"});
            auto fields = split_ws(route.out);
            for (std::size_t i = 0; i + 1 < fields.size(); ++i)
                if (fields[i] == "via") gateway = fields[i + 1];
            if (!gateway.empty()) {
                Proc ping = run({"ping", "-c", "1", "-W", "2", gateway});
                write(cat("    Gateway ", gateway, ": ",
                          ping.ok() ? "reachable" : "unreachable", "\n"));
            }
        }
        for (const char* address : {"8.8.8.8", "1.1.1.1"}) {
            Proc ping = windows_ ? run({"ping", "-n", "1", "-w", "2000", address})
                                 : run({"ping", "-c", "1", "-W", "2", address});
            write(cat("    Internet (", address, "): ",
                      ping.ok() ? "reachable" : "unreachable", "\n"));
        }
        Proc ping6 = windows_ ? run({"ping", "-6", "-n", "1", "-w", "2000",
                                     "2001:4860:4860::8888"})
                              : run({"ping", "-6", "-c", "1", "-W", "2",
                                     "2001:4860:4860::8888"});
        write(cat("    Internet (IPv6): ", ping6.ok() ? "reachable" : "unreachable", "\n"));
    }

    void write_ports() {
        write("\n*** [ DIAGNOSING ]: Ports in use\n");
        if (windows_)
            command("netstat", {"netstat", "-ano"});
        else if (has_command("ss"))
            command("ss", {"ss", "-tulpn"});
        else
            command("netstat", {"netstat", "-tulpn"});
    }

    void write_name_resolution() {
        write("\n*** [ DIAGNOSING ]: Name resolution\n");
        write(cat("    Zan-hole DNS port: ", cfg::dns_port(), "\n"));
        if (has_command("dig")) {
            Proc local = run({"dig", "+short", "+time=2", "+tries=1", "github.com", "@127.0.0.1",
                              "-p", to_str(cfg::dns_port())});
            write(cat("    Local resolver: ",
                      trim(local.out).empty() ? "FAILED" : trim(local.out), "\n"));
            Proc external = run({"dig", "+short", "+time=2", "+tries=1", "github.com", "@1.1.1.1"});
            write(cat("    External resolver: ",
                      trim(external.out).empty() ? "FAILED" : trim(external.out), "\n"));
            return;
        }
        if (has_command("nslookup")) {
            Proc local = run({"nslookup", "github.com", "127.0.0.1"});
            write(cat("    Local resolver: ",
                      local.ok() ? "answered" : "FAILED", "\n"));
            Proc external = run({"nslookup", "github.com", "1.1.1.1"});
            write(cat("    External resolver: ",
                      external.ok() ? "answered" : "FAILED", "\n"));
            return;
        }
        write("    No DNS lookup tool is available\n");
    }

    // Which adapters send this computer's queries to Zan-hole. Blocklists only
    // apply to queries that reach Zan-hole, so an adapter that asks another
    // resolver explains reports of "blocking does not work here". The same
    // check is available as `zanhole dns`.
    void write_dns_check() {
        write("\n*** [ DIAGNOSING ]: Adapter DNS check\n");
        const std::vector<std::string> local = platform::local_addresses();
        const std::vector<dnsconf::Adapter> adapters = dnsconf::adapters();
        if (adapters.empty()) {
            write("    (no network adapter found)\n");
            return;
        }

        const std::vector<dnsconf::Issue> issues = dnsconf::scan(adapters, local);
        const auto issue_for = [&issues](const std::string& name) -> const dnsconf::Issue* {
            for (const auto& issue : issues)
                if (issue.adapter == name) return &issue;
            return nullptr;
        };

        for (const auto& adapter : adapters) {
            const dnsconf::Issue* issue = issue_for(adapter.name);
            const dnsconf::Status status =
                issue != nullptr ? issue->status : dnsconf::classify(adapter, local);
            std::string line = "    " + adapter.name + " [" + dnsconf::status_text(status) +
                               "] (" + dnsconf::server_text(adapter) + ")";
            if (!adapter.connected) line += " (disconnected)";
            write(line + "\n");
            if (issue != nullptr) write("        " + issue->problem + "\n");
        }

        if (issues.empty()) {
            write("    No adapter bypasses Zan-hole\n");
        } else {
            write(cat("    ", issues.size(),
                      " adapter(s) do not use Zan-hole; 'zanhole dns' shows the fixes\n"));
        }
    }

    void write_processes() {
        write("\n*** [ DIAGNOSING ]: Zan-hole processes\n");
        if (windows_) {
            Proc service = run({"sc", "query", "zanhole-FTL"});
            write(cat("    zanhole-FTL service is ",
                      contains(service.out, "RUNNING") ? "running" : "not running/not installed",
                      "\n"));
            command("Task list", {"tasklist"});
        } else {
            Proc active = has_command("systemctl")
                              ? run({"systemctl", "is-active", "zanhole-FTL"})
                              : run({"service", "zanhole-FTL", "status"});
            write(cat("    zanhole-FTL is ",
                      trim(active.out).empty() ? "inactive" : trim(active.out), "\n"));
            command("Process list", {"ps", "aux"});
            Proc pgrep = run({"pgrep", "-a", "zanhole-FTL"});
            write(trim(pgrep.out).empty() ? "    zanhole-FTL is not running\n"
                                          : pgrep.out + "\n");
        }
        write(cat("    FTL PID file: ", paths::pid_file(), " -> ", to_str(get_ftl_pid()), "\n"));
    }

    void write_ftl_config() {
        write("\n*** [ DIAGNOSING ]: Zan-hole configuration\n");
        std::string toml = paths::config_file();
        if (auto content = fsx::read_file(toml)) write(redact(tail_text(*content, 400)));
        else write("    " + std::filesystem::path(toml).filename().string() + " not found\n");
    }

    void write_files() {
        write("\n*** [ DIAGNOSING ]: Contents of Zan-hole directories\n");
        for (const auto& dir : std::vector<std::string>{
                 paths::config_dir(), paths::log_dir(), paths::install_dir(), paths::repo_dir(),
                 install::web_interface_dir()}) {
            write(cat("\n    ", dir, ":\n"));
            if (!fsx::is_dir(dir)) {
                write("        (missing)\n");
                continue;
            }
            for (const auto& entry : fsx::list_dir(dir))
                write(cat("        ", entry.filename().string(), "\n"));
        }

        write("\n*** [ DIAGNOSING ]: Log files\n");
        for (const auto& file : {cfg::dnsmasq_log(), cfg::ftl_log(), cfg::webserver_log()}) {
            write(cat("\n    ", file, ":\n"));
            if (!fsx::exists(file)) {
                write("        (missing)\n");
                continue;
            }
            if (windows_) {
                write(cat("        ", fsx::file_size(file), " bytes\n"));
            } else {
                Proc stat = run({"stat", "-c", "%a %U %G %s bytes", file});
                write("        " + trim(stat.out) + "\n");
            }
            if (auto content = fsx::read_file(file)) write(tail_text(*content, 40));
        }

        write("\n*** [ DIAGNOSING ]: Database files\n");
        for (const auto& file : {cfg::gravity_db(), cfg::ftl_db()}) {
            if (windows_) {
                write(cat("    ", file,
                          fsx::exists(file) ? cat(": ", fsx::file_size(file), " bytes\n")
                                            : ": (missing)\n"));
            } else {
                Proc stat = run({"stat", "-c", "%a %U %G %s bytes", file});
                write(cat("    ", file, ": ",
                          trim(stat.out).empty() ? "(missing)" : trim(stat.out), "\n"));
            }
        }
    }

    void write_databases() {
        write("\n*** [ DIAGNOSING ]: Zan-hole database contents\n");

        if (fsx::exists(cfg::gravity_db())) {
            Db gravity(cfg::gravity_db());
            if (check_database_) {
                if (auto integrity = gravity.value("PRAGMA integrity_check"))
                    write(cat("    gravity integrity_check: ", *integrity, "\n"));
                if (auto foreign = gravity.query("PRAGMA foreign_key_check"))
                    write(cat("    gravity foreign_key_check: ",
                              foreign->empty() ? "ok" : "problems found", "\n"));
            }
            for (const char* table : {"gravity", "domainlist", "adlist", "group", "client"}) {
                if (auto count = gravity.integer(cat("SELECT COUNT(*) FROM ", table)))
                    write(cat("    ", table, " entries: ", *count, "\n"));
            }
        } else {
            write("    gravity.db not found\n");
        }

        if (fsx::exists(cfg::ftl_db())) {
            Db ftl(cfg::ftl_db());
            if (check_database_) {
                if (auto integrity = ftl.value("PRAGMA integrity_check"))
                    write(cat("    FTL integrity_check: ", *integrity, "\n"));
            }
            if (auto queries = ftl.integer("SELECT COUNT(*) FROM query_storage"))
                write(cat("    FTL query_storage entries: ", *queries, "\n"));
        } else {
            write("    zanhole-FTL.db not found\n");
        }
    }

    void write_log_analysis() {
        write("\n*** [ DIAGNOSING ]: Zan-hole log analysis\n");
        auto content = fsx::read_file(cfg::dnsmasq_log());
        if (!content) {
            write("    zanhole.log not found\n");
            return;
        }
        long long blocked = 0;
        long long forwarded = 0;
        long long cached = 0;
        for (const auto& line : split(*content, '\n')) {
            if (contains(line, "gravity blocked")) ++blocked;
            if (contains(line, "forwarded")) ++forwarded;
            if (contains(line, "cached")) ++cached;
        }
        write(cat("    Blocked (gravity): ", blocked, "\n"));
        write(cat("    Forwarded: ", forwarded, "\n"));
        write(cat("    Cached: ", cached, "\n"));
    }

    void upload() {
        write("\n*** [ DIAGNOSING ]: Uploading debug log\n");
        Proc proc = run({"curl", "-sS", "--upload-file", log_path_,
                         "https://tricorder.zan-hole.net/api/v2"});
        std::string token = trim(proc.out);
        if (!token.empty() && token.front() == '{') {
            Json data = Json::parse(token);
            token = data["token"].as_string();
            if (token.empty()) token = data["message"].as_string();
        }
        if (token.empty()) {
            write("    Upload failed. Please try again later.\n");
            return;
        }
        write(cat("    Your debug token is: ", token, "\n"));
        write(cat("    View the debug log at: https://tricorder.zan-hole.net/", token, "/\n"));
    }

    bool automated_;
    bool check_database_;
    bool windows_;
    std::string log_path_;
    std::ofstream log_;
};

}  // namespace

int cmd_debug(const std::vector<std::string>& args) {
    bool automated = false;
    bool check_database = false;
    for (const auto& arg : args) {
        if (arg == "-a" || arg == "--automated") automated = true;
        if (arg == "-c" || arg == "--check-database") check_database = true;
    }
    DebugReport report(automated, check_database);
    return report.generate();
}

}  // namespace zanhole
