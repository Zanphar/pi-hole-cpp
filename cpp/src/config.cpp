// Zan-hole paths, FTL configuration access, and the versions cache.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/config.hpp"

#include "zanhole/core.hpp"
#include "zanhole/platform.hpp"

#include <cctype>
#include <cstdlib>
#include <iostream>
#include <set>

namespace zanhole {

namespace paths {

std::string env_or(std::string_view name, std::string_view fallback) {
    std::string key(name);
    const char* value = std::getenv(key.c_str());
    if (value && *value) return value;
    return std::string(fallback);
}

std::string test_root() { return env_or("ZANHOLE_ROOT", ""); }

std::string service_name() { return env_or("ZANHOLE_SERVICE_NAME", "zanhole-FTL"); }

// The service name an installation carried before the rename, so an upgrade
// still finds and removes it.
std::string legacy_service_name() { return env_or("ZANHOLE_LEGACY_SERVICE_NAME", "pihole"); }

std::string scheduled_task(std::string_view base) {
    return std::string(base) + env_or("ZANHOLE_TASK_SUFFIX", "");
}

namespace {
std::string rooted(std::string_view path) {
    std::string root = test_root();
    if (root.empty()) return std::string(path);
    if (!root.empty() && root.back() == '/') root.pop_back();
    return root + std::string(path);
}
}  // namespace

std::string data_dir() { return env_or("ZANHOLE_DATA_DIR", platform::data_dir()); }

namespace {
// When ZANHOLE_DATA_DIR is set it already names the full data directory (the
// tests point it at a private root), so a default child there must not be
// rooted a second time.
std::string windows_data_subdir(std::string_view suffix) {
    if (!env_or("ZANHOLE_DATA_DIR", "").empty()) return data_dir() + std::string(suffix);
    return rooted(data_dir() + std::string(suffix));
}
}  // namespace

std::string config_dir() {
    return env_or("ZANHOLE_CONFIG_DIR",
                  platform::is_windows() ? windows_data_subdir("\\etc")
                                         : rooted("/etc/zanhole"));
}

std::string install_dir() {
    return env_or("ZANHOLE_INSTALL_DIR",
                  platform::is_windows() ? windows_data_subdir("\\opt")
                                         : rooted("/opt/zanhole"));
}

std::string bin_dir() {
    return env_or("ZANHOLE_BIN_DIR",
                  platform::is_windows() ? windows_data_subdir("\\bin")
                                         : rooted("/usr/local/bin"));
}

std::string repo_dir() {
    return env_or("ZANHOLE_REPO_DIR",
                  platform::is_windows() ? windows_data_subdir("\\.zanhole")
                                         : rooted("/etc/.zanhole"));
}

std::string log_dir() {
    return env_or("ZANHOLE_LOG_DIR",
                  platform::is_windows() ? windows_data_subdir("\\logs")
                                         : rooted("/var/log/zanhole"));
}

// The last good copy of the package the boot check restores from. It lives
// beside the installation rather than beside the executable: the boot task runs
// from the bin directory, where the image it wants to put back is the damaged
// one, and a machine starting up has neither the build tree nor a network.
std::string pkg_dir() {
    const std::string fallback = platform::is_windows() ? windows_data_subdir("\\pkg")
                                                        : install_dir() + "/pkg";
    return env_or("ZANHOLE_PKG_DIR", fallback);
}

std::string run_dir() {
    return env_or("ZANHOLE_RUN_DIR",
                  platform::is_windows() ? windows_data_subdir("\\run") : rooted("/run"));
}

std::string web_root() {
    return env_or("ZANHOLE_WEB_ROOT",
                  platform::is_windows() ? windows_data_subdir("\\www")
                                         : rooted("/var/www/html"));
}

std::string versions_file() { return config_dir() + "/versions"; }

std::string zanhole_binary() {
    std::string name = platform::is_windows() ? "\\zanhole.exe" : "/zanhole";
    return env_or("ZANHOLE_BIN", bin_dir() + name);
}

std::string templates_dir() {
    std::string env = env_or("ZANHOLE_TEMPLATES_DIR", "");
    if (!env.empty()) return env;
    if (platform::is_windows()) {
        std::filesystem::path sibling =
            std::filesystem::path(platform::self_exe()).parent_path() / "templates";
        if (fsx::is_dir(sibling)) return sibling.string();
        return install_dir() + "\\templates";
    }
#ifdef ZANHOLE_DEFAULT_TEMPLATES
    return ZANHOLE_DEFAULT_TEMPLATES;
#else
    return rooted("/opt/zanhole/templates");
#endif
}

std::string ftl_binary() {
    return env_or("ZANHOLE_FTL_BIN", platform::is_windows()
                                          ? bin_dir() + "\\zanhole-FTL.exe"
                                          : "zanhole-FTL");
}
std::string pid_file() {
    return env_or("ZANHOLE_FTL_PID_FILE", run_dir() + (platform::is_windows() ? "\\" : "/") +
                                              "zanhole-FTL.pid");
}

std::string config_file() {
    const std::string sep = platform::is_windows() ? "\\" : "/";
    if (platform::is_windows()) return config_dir() + sep + "zanhole.toml";
    const std::string pihole = config_dir() + sep + "pihole.toml";
    if (fsx::exists(pihole)) return pihole;
    const std::string legacy = config_dir() + sep + "zanhole.toml";
    if (fsx::exists(legacy)) return legacy;
    return pihole;
}

}  // namespace paths

namespace cfg {

namespace {

// zanhole-FTL answers "null" for a key that is not set, and zanhole.toml may
// carry that literal after a save. It means "no value": used as a setting it
// must fall back to its default, and used as a path it must never become a file
// called null in the current directory. That file is why the daemon read a
// different history and log after a reboot: the service starts in System32
// while a shell runs anywhere else.
bool unset_value(std::string_view value) { return value.empty() || value == "null"; }

// Minimal TOML reader covering the zanhole.toml layout (sections + scalars).
class TomlConfig {
  public:
    static TomlConfig load(const std::filesystem::path& file) {
        TomlConfig config;
        auto content = fsx::read_file(file);
        if (!content) return config;
        std::string section;
        for (auto& raw_line : split(*content, '\n')) {
            std::string line = trim(raw_line);
            if (line.empty() || line[0] == '#') continue;
            if (line.front() == '[' && line.back() == ']') {
                section = trim(line.substr(1, line.size() - 2));
                // Support quoted section names such as ["group"]
                if (section.size() >= 2 && section.front() == '"' && section.back() == '"')
                    section = section.substr(1, section.size() - 2);
                continue;
            }
            auto eq = line.find('=');
            if (eq == std::string::npos) continue;
            std::string key = trim(line.substr(0, eq));
            std::string value = trim(line.substr(eq + 1));
            value = strip_inline_comment(value);
            if (value.size() >= 2 && value.front() == '"' && value.back() == '"') {
                std::string quoted = value.substr(1, value.size() - 2);
                value.clear();
                for (std::size_t i = 0; i < quoted.size(); ++i) {
                    if (quoted[i] == '\\' && i + 1 < quoted.size() &&
                        (quoted[i + 1] == '\\' || quoted[i + 1] == '"')) {
                        value += quoted[++i];
                    } else {
                        value += quoted[i];
                    }
                }
            }
            config.values_[section + "." + key] = value;
            config.values_[key] = value;
            // Zan-hole writes inline tables such as
            // "blocking = { active = true, mode = \"NULL\" }". Their leaves
            // are addressed like a section ("dns.blocking.active"), so store
            // them under the dotted name as well.
            if (value.size() >= 2 && value.front() == '{' && value.back() == '}') {
                const std::string prefix = section + "." + key;
                for (const auto& leaf : inline_table_leaves(value.substr(1, value.size() - 2)))
                    config.values_[prefix + "." + leaf.first] = leaf.second;
            }
        }
        return config;
    }

    std::optional<std::string> get(std::string_view key) const {
        auto it = values_.find(std::string(key));
        if (it != values_.end()) return it->second;
        return std::nullopt;
    }

  private:
    // The "name = value" leaves of an inline table body, with surrounding
    // quotes removed. Commas inside a quoted value do not split a leaf.
    static std::vector<std::pair<std::string, std::string>> inline_table_leaves(
        const std::string& body) {
        std::vector<std::pair<std::string, std::string>> leaves;
        std::vector<std::string> parts;
        std::string current;
        bool in_string = false;
        for (char c : body) {
            if (c == '"') in_string = !in_string;
            if (c == ',' && !in_string) {
                parts.push_back(current);
                current.clear();
                continue;
            }
            current += c;
        }
        parts.push_back(current);
        for (const auto& part : parts) {
            const auto eq = part.find('=');
            if (eq == std::string::npos) continue;
            std::string name = trim(part.substr(0, eq));
            std::string leaf = trim(part.substr(eq + 1));
            if (leaf.size() >= 2 && leaf.front() == '"' && leaf.back() == '"')
                leaf = leaf.substr(1, leaf.size() - 2);
            if (!name.empty()) leaves.emplace_back(name, leaf);
        }
        return leaves;
    }

    static std::string strip_inline_comment(const std::string& value) {
        bool in_string = false;
        for (std::size_t i = 0; i < value.size(); ++i) {
            if (value[i] == '"') in_string = !in_string;
            if (!in_string && value[i] == '#') return trim(value.substr(0, i));
        }
        return value;
    }

    std::map<std::string, std::string> values_;
};

std::optional<std::string> toml_value(std::string_view key) {
    TomlConfig config = TomlConfig::load(paths::config_file());
    return config.get(key);
}

std::string format_toml_value(std::string_view value) {
    bool raw = value == "true" || value == "false" || value == "null" ||
               (!value.empty() && (starts_with(value, "[") || starts_with(value, "{")));
    if (!raw) {
        bool numeric = !value.empty();
        for (char c : value) {
            if (!(std::isdigit(static_cast<unsigned char>(c)) || c == '-' || c == '+' ||
                  c == '.'))
                numeric = false;
        }
        raw = numeric;
    }
    if (raw) return std::string(value);

    std::string out = "\"";
    for (char c : value) {
        if (c == '\\' || c == '"') out += '\\';
        out += c;
    }
    out += '"';
    return out;
}

// Updates (or creates) a single key in zanhole.toml. Used when zanhole-FTL is
// not installed, which is the normal case on Windows.
bool toml_set(const std::string& file, std::string_view key, std::string_view value,
              std::string* error) {
    // Use the complete section path (dns.blocking.active lives in [dns.blocking])
    // so nested keys update the existing table instead of adding a duplicate
    // flattened key that the later section would override.
    auto dot = key.rfind('.');
    std::string section = dot == std::string_view::npos ? "" : std::string(key.substr(0, dot));
    std::string name =
        dot == std::string_view::npos ? std::string(key) : std::string(key.substr(dot + 1));
    std::string formatted = format_toml_value(value);

    std::vector<std::string> lines;
    if (auto content = fsx::read_file(file)) lines = split(*content, '\n');
    if (!lines.empty() && lines.back().empty()) lines.pop_back();

    bool in_section = section.empty();
    bool section_seen = section.empty();
    bool written = false;
    std::size_t insert_at = lines.size();

    for (std::size_t i = 0; i < lines.size(); ++i) {
        std::string trimmed = trim(lines[i]);
        if (trimmed.size() >= 2 && trimmed.front() == '[' && trimmed.back() == ']') {
            bool matches = trimmed == "[" + section + "]";
            if (in_section && !written && !section.empty()) insert_at = i;
            in_section = matches;
            if (matches) {
                section_seen = true;
                insert_at = lines.size();
            }
            continue;
        }
        if (!in_section) continue;
        auto eq = trimmed.find('=');
        if (eq == std::string::npos) continue;
        if (trim(trimmed.substr(0, eq)) == name) {
            lines[i] = name + " = " + formatted;
            written = true;
            break;
        }
        insert_at = i + 1;
    }

    if (!written) {
        if (!section_seen && !section.empty()) {
            if (!lines.empty()) lines.push_back("");
            lines.push_back("[" + section + "]");
            lines.push_back(name + " = " + formatted);
        } else {
            if (insert_at > lines.size()) insert_at = lines.size();
            lines.insert(lines.begin() + static_cast<std::ptrdiff_t>(insert_at),
                         name + " = " + formatted);
        }
    }

    std::string content;
    for (const auto& line : lines) content += line + "\n";
    std::error_code ec;
    std::filesystem::create_directories(std::filesystem::path(file).parent_path(), ec);
    // A settings save interrupted by a power cut must not truncate the whole
    // configuration: the old file stays until the new one is safely on disk.
    if (!fsx::write_file_atomic(file, content, 0600)) {
        if (error) *error = cat("cannot write ", file);
        return false;
    }
    return true;
}

}  // namespace

namespace {

// zanhole-FTL serves configuration itself and marks its process in main().
// Shelling out to `zanhole-FTL --config` from inside FTL once re-entered the
// same lookup in every child and spawned thousands of processes, so an FTL
// process must always answer from the file instead of launching a copy.
bool ftl_process() { return std::getenv("ZANHOLE_FTL_INTERNAL") != nullptr; }

// The published pihole-FTL reports its compiled-in paths. Map them to the
// paths Zan-hole uses, just as the shell helpers do.
std::string map_ftl_path(std::string value) {
    const std::string etc = "/etc/pihole";
    if (value == etc) return paths::config_dir();
    if (starts_with(value, etc + "/")) return paths::config_dir() + value.substr(etc.size());
    const std::string log = "/var/log/pihole";
    if (value == log) return paths::log_dir();
    if (starts_with(value, log + "/")) return paths::log_dir() + value.substr(log.size());
    return value;
}

}  // namespace

std::string get(std::string_view key, std::string_view fallback) {
    std::string key_string(key);
    if (!ftl_process() && has_command(paths::ftl_binary())) {
        Proc proc = run({paths::ftl_binary(), "--config", "-q", key_string});
        if (proc.ok()) {
            std::string value = map_ftl_path(rtrim(proc.out));
            if (!unset_value(value)) return value;
        }
    }
    if (auto value = toml_value(key)) {
        if (!unset_value(*value)) return *value;
    }
    return std::string(fallback);
}

int set(std::string_view key, std::string_view value) {
    if (has_command(paths::ftl_binary())) {
        Proc proc = run({paths::ftl_binary(), "--config", std::string(key), std::string(value)});
        if (proc.status == 5) return 5;  // set through an environment variable
        if (proc.ok()) {
            // The CLI writes as root, but the service runs as zanhole. Hand
            // the file back so the unprivileged service can still save it.
            // chown_path uses lchown, so a symlink swapped in by zanhole does
            // not redirect root's chown to another file.
            if (!platform::is_windows() && is_root())
                fsx::chown_path(paths::config_file(), "zanhole", "zanhole");
            return 0;
        }
    }

    // Without a running FTL (always the case on Windows), edit the TOML file.
    std::string error;
    if (toml_set(paths::config_file(), key, value, &error)) {
        request_reload();
        return 0;
    }
    std::cout << "  " << col::cross() << " " << error << "\n";
    return 1;
}

void set_or_exit(std::string_view key, std::string_view value) {
    int status = set(key, value);
    switch (status) {
        case 0:
            return;
        case 5:
            std::cout << "  " << col::cross() << " " << key
                      << " set by environment variable. Please unset it to use this function\n";
            std::exit(5);
        default:
            std::cout << "  " << col::cross() << " Failed to set " << key << ". "
                      << (platform::is_windows() ? "Run this command as Administrator.\n"
                                                 : "Try with sudo power\n");
            std::exit(1);
    }
}

std::string file_get(std::string_view key) {
    auto value = toml_value(key);
    if (!value || unset_value(*value)) return std::string();
    return *value;
}

void request_reload() {
    // The DNS server stats its files once a second, and two writes inside
    // the same filesystem tick share a timestamp, so writers leave the
    // marker it checks instead of relying on the clock alone.
    fsx::mkdir_p(paths::run_dir(), 0755);
    fsx::write_file(paths::run_dir() + "/reload", "1");
}

int file_set(std::string_view key, std::string_view value) {
    std::string error;
    if (toml_set(paths::config_file(), key, value, &error)) {
        request_reload();
        return 0;
    }
    std::cout << "  " << col::cross() << " " << error << "\n";
    return 1;
}

std::string gravity_db() {
    std::string value = get("files.gravity");
    if (unset_value(value)) value = paths::config_dir() + "/gravity.db";
    return value;
}

std::string gravity_tmp_dir() {
    std::string value = get("files.gravity_tmp");
    // FTL reports an unset string key as the literal "null"; that is a normal
    // default, not a broken path.
    if (unset_value(value)) value = std::filesystem::temp_directory_path().string();
    return value;
}

std::string ftl_db() {
    std::string value = get("files.database");
    if (unset_value(value)) value = paths::config_dir() + "/zanhole-FTL.db";
    return value;
}

std::string dnsmasq_log() {
    std::string value = get("files.log.dnsmasq");
    if (unset_value(value)) value = paths::log_dir() + "/zanhole.log";
    return value;
}

std::string ftl_log() {
    std::string value = get("files.log.ftl");
    if (unset_value(value)) value = paths::log_dir() + "/FTL.log";
    return value;
}

std::string webserver_log() {
    std::string value = get("files.log.webserver");
    if (unset_value(value)) value = paths::log_dir() + "/webserver.log";
    return value;
}

int dns_port() {
    std::string value = get("dns.port", "53");
    long long port = 0;
    if (!parse_ll(value, port)) return 53;
    return static_cast<int>(port);
}

std::string webroot() { return get("webserver.paths.webroot", paths::web_root()); }
std::string webhome() { return get("webserver.paths.webhome", "/admin/"); }

std::string web_local_url(std::string_view ports, std::string_view home) {
    // Each entry may carry Zan-hole's flags (":443os") and an optional listen
    // address ("[::]:80o"), so strip both before parsing the port number.
    long long port = 0;
    bool tls = false;
    bool found = false;
    for (const auto& part : split(ports, ',')) {
        std::string entry = trim(part);
        const auto bracket = entry.rfind("]:");
        const auto colon = entry.rfind(':');
        if (bracket != std::string::npos)
            entry.erase(0, bracket + 2);
        else if (colon != std::string::npos)
            entry.erase(0, colon + 1);

        bool entry_tls = false;
        while (!entry.empty()) {
            const char last = entry.back();
            if (last != 'o' && last != 'O' && last != 's' && last != 'S') break;
            if (last == 's' || last == 'S') entry_tls = true;
            entry.pop_back();
        }

        long long value = 0;
        if (parse_ll(entry, value) && value >= 1 && value <= 65535) {
            port = value;
            tls = entry_tls;
            found = true;
            break;
        }
    }
    if (!found) {
        port = 80;
        tls = false;
    }

    std::string path = trim(home);
    if (path.empty()) path = "/admin/";
    if (path.front() != '/') path.insert(path.begin(), '/');

    std::string url = tls ? "https://localhost" : "http://localhost";
    if ((tls && port != 443) || (!tls && port != 80)) url += ":" + to_str(port);
    return url + path;
}

std::string web_local_url() {
    return web_local_url(file_get("webserver.port"), webhome());
}

bool query_logging() { return get("dns.queryLogging", "true") == "true"; }

}  // namespace cfg

std::string Versions::get(std::string_view key) const {
    auto it = values.find(std::string(key));
    return it == values.end() ? std::string() : it->second;
}

void Versions::set(std::string_view key, std::string value) {
    values[std::string(key)] = std::move(value);
}

std::string normalize_version(std::string_view value) {
    if (value.empty() || value == "null") return "N/A";
    return std::string(value);
}

Versions load_versions(const std::filesystem::path& file) {
    static const std::set<std::string> allowed = {
        "CORE_VERSION",          "CORE_BRANCH",          "CORE_HASH",
        "GITHUB_CORE_VERSION",   "GITHUB_CORE_HASH",     "WEB_VERSION",
        "WEB_BRANCH",            "WEB_HASH",             "GITHUB_WEB_VERSION",
        "GITHUB_WEB_HASH",       "FTL_VERSION",          "FTL_BRANCH",
        "FTL_HASH",              "GITHUB_FTL_VERSION",   "GITHUB_FTL_HASH",
        "DOCKER_VERSION",        "GITHUB_DOCKER_VERSION"};

    Versions versions;
    auto content = fsx::read_file(file);
    if (!content) return versions;
    for (auto& raw_line : split(*content, '\n')) {
        std::string line = trim(raw_line);
        if (line.empty() || line[0] == '#') continue;
        auto eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string key = trim(line.substr(0, eq));
        std::string value = trim(line.substr(eq + 1));
        if (key.empty() || !allowed.count(key)) continue;
        bool safe = true;
        for (char c : value) {
            if (!(std::isalnum(static_cast<unsigned char>(c)) || c == '.' || c == '_' ||
                  c == '/' || c == '+' || c == '-')) {
                safe = false;
                break;
            }
        }
        if (!safe) continue;
        versions.set(key, value);
    }
    return versions;
}

bool write_versions_atomic(const std::filesystem::path& file, const Versions& versions,
                           std::string* error) {
    std::string content;
    for (const auto& kv : versions.values) content += kv.first + "=" + kv.second + "\n";

    std::filesystem::path dir = file.parent_path();
    std::error_code ec;
    if (!dir.empty()) std::filesystem::create_directories(dir, ec);

    std::filesystem::path temp = file;
    temp += ".tmp." + fsx::random_token(8);
    if (!fsx::write_file(temp, content, 0644)) {
        if (error) *error = cat("cannot write ", temp.string());
        return false;
    }
    std::filesystem::rename(temp, file, ec);
    if (ec) {
        fsx::remove_file(temp);
        if (error) *error = ec.message();
        return false;
    }
    return true;
}

long long get_ftl_pid() {
    std::string file = paths::pid_file();
    auto content = fsx::read_file(file);
    if (!content) return -1;
    std::string pid = trim(*content);
    long long value = 0;
    if (!parse_ll(pid, value) || value <= 0) return -1;
    if (!platform::process_alive(value)) return -1;
    // A live pid is not proof: the pid may have been recycled for an unrelated
    // program, which used to make that program pass for the daemon. The name
    // of the process has to be zanhole-FTL as well. An unreadable name (another
    // account's process, which the installed service is for an unelevated
    // shell) cannot be checked and is left to the liveness answer above.
    const std::string name = platform::process_name(value);
    if (!name.empty() && !is_ftl_process_name(name)) return -1;
    return value;
}

bool is_ftl_process_name(std::string_view name) {
    if (name.empty()) return false;
    const auto slash = name.find_last_of("/\\");
    std::string base(slash == std::string_view::npos ? name : name.substr(slash + 1));
    if (base.size() > 4 && iequals(base.substr(base.size() - 4), ".exe"))
        base.resize(base.size() - 4);
    return iequals(base, "zanhole-FTL");
}

std::string get_ftl_sigrtmin() {
    if (!has_command(paths::ftl_binary())) return "";
    Proc proc = run({paths::ftl_binary(), "sigrtmin"});
    std::string value = trim(proc.out);
    long long number = 0;
    if (!parse_ll(value, number) || number <= 0) return "";
    return value;
}

}  // namespace zanhole
