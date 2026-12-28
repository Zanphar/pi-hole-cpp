// C++ Zan-hole FTL substitute: config, blocking engine and DNS messages.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/ftl.hpp"

#include "zanhole/config.hpp"
#include "zanhole/core.hpp"
#include "zanhole/db.hpp"
#include "zanhole/gravity.hpp"
#include "zanhole/platform.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <iostream>
#include <set>

#if defined(_WIN32)
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

namespace zanhole {

namespace {

int int_value(const char* key, int fallback) {
    long long value = 0;
    if (parse_ll(trim(cfg::file_get(key)), value)) return static_cast<int>(value);
    return fallback;
}

std::string unquote(std::string value) {
    value = trim(value);
    if (value.size() >= 2 && value.front() == '"' && value.back() == '"')
        value = value.substr(1, value.size() - 2);
    return value;
}

std::vector<std::string> list_value(std::string raw) {
    raw = trim(raw);
    if (!raw.empty() && raw.front() == '[') raw = raw.substr(1);
    if (!raw.empty() && raw.back() == ']') raw.pop_back();
    std::vector<std::string> values;
    std::string current;
    bool quoted = false;
    bool escaped = false;
    for (char c : raw) {
        if (quoted) {
            if (escaped) {
                current += c;
                escaped = false;
            } else if (c == '\\') {
                escaped = true;
            } else if (c == '"') {
                quoted = false;
            } else {
                current += c;
            }
        } else if (c == '"') {
            quoted = true;
        } else if (c == ',') {
            current = trim(current);
            if (!current.empty()) values.push_back(current);
            current.clear();
        } else {
            current += c;
        }
    }
    current = trim(current);
    if (!current.empty()) values.push_back(current);
    return values;
}

std::string local_name(std::string value) {
    value = lower(trim(value));
    while (!value.empty() && value.back() == '.') value.pop_back();
    return value;
}

bool is_loopback_literal(const std::string& address) {
    return address == "::1" || starts_with(address, "127.");
}

// Excludes addresses a remote client cannot use (loopback, unspecified and
// link-local), leaving the LAN addresses of the machine.
bool is_usable_local_address(const std::string& address) {
    if (is_loopback_literal(address) || address == "0.0.0.0" || address == "::")
        return false;
    const std::string folded = lower(address);
    return !starts_with(folded, "169.254.") && !starts_with(folded, "fe80:");
}

int parse_leading_port(const std::string& raw, int fallback) {
    std::string value = unquote(raw);
    std::string digits;
    for (char c : value) {
        if (std::isdigit(static_cast<unsigned char>(c))) {
            digits += c;
        } else if (!digits.empty()) {
            break;
        }
    }
    long long port = 0;
    if (parse_ll(digits, port) && port > 0 && port <= 65535) return static_cast<int>(port);
    return fallback;
}

}  // namespace

std::vector<ApiPort> parse_webserver_ports(const std::string& value) {
    std::vector<ApiPort> ports;
    for (const auto& raw : split(unquote(value), ',')) {
        std::string entry = trim(raw);
        if (entry.empty()) continue;
        // Trailing flags select TLS and an optional listener ("443os"); a
        // leading listen address is ignored because every port is bound on all
        // interfaces here.
        std::string flags;
        while (!entry.empty() && !std::isdigit(static_cast<unsigned char>(entry.back()))) {
            flags.insert(flags.begin(), entry.back());
            entry.pop_back();
        }
        std::size_t digits = entry.size();
        while (digits > 0 && std::isdigit(static_cast<unsigned char>(entry[digits - 1]))) --digits;
        long long number = 0;
        if (digits == entry.size() || !parse_ll(entry.substr(digits), number) || number < 1 ||
            number > 65535)
            continue;
        ApiPort port;
        port.port = static_cast<int>(number);
        for (char flag : flags) {
            if (flag == 's' || flag == 'S') port.tls = true;
            if (flag == 'o' || flag == 'O') port.optional = true;
        }
        ports.push_back(port);
    }
    return ports;
}

ApiPort parse_webserver_port(const std::string& value) {
    const std::vector<ApiPort> ports = parse_webserver_ports(value);
    if (!ports.empty()) return ports.front();
    ApiPort result;
    result.port = parse_leading_port(value, 80);
    return result;
}

std::string tls_certificate_problem(const std::string& path) {
#if defined(_WIN32)
    if (path.empty()) return {};
    // The web server loads a password-less PKCS#12/PFX file, so a mistyped or
    // unreadable path would leave HTTPS without a usable certificate.
    if (!fsx::is_file(path)) return "TLS certificate file not found: " + path;
    if (!fsx::read_file(path)) return "TLS certificate file is not readable: " + path;
    return {};
#else
    (void)path;
    return {};
#endif
}

bool parse_local_host(std::string record, LocalHostRecord& host) {
    const auto comment = record.find('#');
    if (comment != std::string::npos) record.erase(comment);
    auto fields = split_ws(record);
    if (fields.size() < 2) return false;
    host.address = fields.front();
    in_addr v4{};
    in6_addr v6{};
    if (inet_pton(AF_INET, host.address.c_str(), &v4) != 1 &&
        inet_pton(AF_INET6, host.address.c_str(), &v6) != 1)
        return false;
    host.names.clear();
    for (std::size_t i = 1; i < fields.size(); ++i) {
        std::string name = local_name(fields[i]);
        if (!name.empty()) host.names.push_back(name);
    }
    return !host.names.empty();
}

// dnsmasq accepts a lease time as plain seconds or with a unit suffix
bool dhcp_lease_time(const std::string& value) {
    if (value == "infinite") return true;
    std::size_t i = 0;
    while (i < value.size() && std::isdigit(static_cast<unsigned char>(value[i]))) ++i;
    if (i == 0) return false;
    if (i == value.size()) return true;
    return i + 1 == value.size() &&
           std::strchr("smhdw", std::tolower(static_cast<unsigned char>(value[i]))) != nullptr;
}

bool parse_dhcp_host(std::string record, LocalHostRecord& host) {
    const auto comment = record.find('#');
    if (comment != std::string::npos) record.erase(comment);
    auto fields = split(record, ',');
    host.address.clear();
    host.names.clear();

    std::size_t address_index = fields.size();
    for (std::size_t i = 0; i < fields.size(); ++i) {
        const std::string value = trim(fields[i]);
        std::string address = value;
        const bool bracketed = address.size() >= 2 && address.front() == '[' &&
                               address.back() == ']';
        if (bracketed) address = address.substr(1, address.size() - 2);
        // A prefix length or a host-only IPv6 part ("[::56]") does not name a
        // single address, so it cannot answer a query
        if (address.find('/') != std::string::npos || starts_with(address, "::")) continue;
        in_addr v4{};
        in6_addr v6{};
        if (inet_pton(AF_INET, address.c_str(), &v4) != 1 &&
            (!bracketed || inet_pton(AF_INET6, address.c_str(), &v6) != 1))
            continue;
        host.address = address;
        address_index = i;
        break;
    }

    // The hostname follows the address; a line without an address assigns no
    // IP, so there is nothing to route the name to
    if (host.address.empty() || address_index + 1 >= fields.size()) return false;
    const std::string name = local_name(fields[address_index + 1]);
    if (name.empty() || name == "ignore" || dhcp_lease_time(name)) return false;
    host.names.push_back(name);
    return true;
}

bool parse_dhcp_lease(std::string line, long long now, LocalHostRecord& host,
                      long long* expires_out, std::string* hardware_out) {
    const auto fields = split_ws(line);
    if (fields.size() < 4) return false;
    long long expires = 0;
    if (!parse_ll(fields[0], expires)) return false;
    // dnsmasq writes 0 for an infinite lease, and an expired lease must stop
    // answering at once
    if (expires != 0 && expires <= now) return false;
    if (fields[3] == "*") return false;
    const std::string name = local_name(fields[3]);
    if (name.empty()) return false;
    in_addr v4{};
    in6_addr v6{};
    if (inet_pton(AF_INET, fields[2].c_str(), &v4) != 1 &&
        inet_pton(AF_INET6, fields[2].c_str(), &v6) != 1)
        return false;
    host.address = fields[2];
    host.names.clear();
    host.names.push_back(name);
    if (expires_out) *expires_out = expires;
    if (hardware_out) *hardware_out = fields[1];
    return true;
}

FtlConfig load_ftl_config() {
    FtlConfig config;
    config.dns_port = int_value("dns.port", 53);
    // LOCAL is what the settings page offers by default, and it keeps the
    // wildcard socket this port has always used.
    config.listening_mode = upper(trim(cfg::file_get("dns.listeningMode")));
    if (config.listening_mode.empty()) config.listening_mode = "LOCAL";
    config.listening_interface = trim(cfg::file_get("dns.interface"));
    if (config.listening_interface == "null") config.listening_interface.clear();
    config.api_ports = parse_webserver_ports(cfg::file_get("webserver.port"));
    const ApiPort web_port = parse_webserver_port(cfg::file_get("webserver.port"));
    config.api_port = web_port.port;
    config.api_tls = web_port.tls;
    config.tls_cert = cfg::file_get("webserver.tls.cert");
    if (config.tls_cert == "null") config.tls_cert.clear();
    config.blocking = cfg::file_get("dns.blocking.active") != "false";
    config.blocking_mode = upper(trim(cfg::file_get("dns.blocking.mode")));
    if (config.blocking_mode.empty()) config.blocking_mode = "NULL";
    config.block_ttl = int_value("dns.blockTTL", 2);
    if (config.block_ttl <= 0) config.block_ttl = 2;
    config.cache_optimizer = int_value("dns.cache.optimizer", 3600);
    if (config.cache_optimizer < 0) config.cache_optimizer = 0;
    if (config.cache_optimizer > 604800) config.cache_optimizer = 604800;

    // The time server is opt-in: on Windows the in-box Time service already
    // owns UDP 123, and answering for the LAN is a deliberate choice.
    config.ntp_active = cfg::file_get("ntp.ipv4.active") == "true";
    config.ntp_port = int_value("ntp.port", 123);
    if (config.ntp_port < 0 || config.ntp_port > 65535) config.ntp_port = 123;

    // DHCPv4: addresses are validated by the server, which refuses to start
    // with a pool it cannot use rather than handing out nonsense.
    config.dhcp_active = cfg::file_get("dhcp.active") == "true";
    config.dhcp_port = int_value("dhcp.port", 67);
    if (config.dhcp_port < 0 || config.dhcp_port > 65535) config.dhcp_port = 67;
    config.dhcp_start = cfg::file_get("dhcp.start");
    config.dhcp_end = cfg::file_get("dhcp.end");
    config.dhcp_router = cfg::file_get("dhcp.router");
    config.dhcp_netmask = cfg::file_get("dhcp.netmask");
    config.dhcp_domain = cfg::file_get("dhcp.domain");
    if (config.dhcp_domain == "null") config.dhcp_domain.clear();
    long long dhcp_lease = 0;
    if (parse_ll(trim(cfg::file_get("dhcp.leaseTime")), dhcp_lease) && dhcp_lease > 0)
        config.dhcp_lease_time = dhcp_lease;
    config.dhcp_ignore_unknown = cfg::file_get("dhcp.ignoreUnknownClients") == "true";
    config.dhcp_logging = cfg::file_get("dhcp.logging") == "true";
    config.dhcp_lease_file = cfg::file_get("dhcp.leasefile");
    if (config.dhcp_lease_file == "null") config.dhcp_lease_file.clear();
    config.dhcp_hosts = list_value(cfg::file_get("dhcp.hosts"));

    // DHCPv6 has its own pool: an IPv6 range cannot reuse the IPv4 start/end.
    config.dhcp_ipv6 = cfg::file_get("dhcp.ipv6") == "true";
    config.dhcp_ipv6_port = int_value("dhcp.ipv6Port", 547);
    if (config.dhcp_ipv6_port < 0 || config.dhcp_ipv6_port > 65535)
        config.dhcp_ipv6_port = 547;
    config.dhcp_ipv6_start = cfg::file_get("dhcp.ipv6Start");
    config.dhcp_ipv6_end = cfg::file_get("dhcp.ipv6End");
    config.dhcp_ipv6_lease_file = cfg::file_get("dhcp.ipv6LeaseFile");
    if (config.dhcp_ipv6_lease_file == "null") config.dhcp_ipv6_lease_file.clear();

    config.upstreams = list_value(cfg::file_get("dns.upstreams"));
    if (config.upstreams.empty()) {
        config.upstreams = {"1.1.1.1", "1.0.0.1"};
    }

    config.password = cfg::file_get("webserver.api.password");
    if (config.password == "null") config.password.clear();
    config.query_logging = cfg::file_get("dns.queryLogging") != "false";

    for (auto record : list_value(cfg::file_get("dns.hosts"))) {
        LocalHostRecord host;
        if (parse_local_host(record, host)) config.local_hosts.push_back(std::move(host));
    }

    // The DNS side answers the names of static DHCP assignments as well: in
    // this build they are the only place a machine's assigned name is stored
    for (auto record : list_value(cfg::file_get("dhcp.hosts"))) {
        LocalHostRecord host;
        if (parse_dhcp_host(record, host)) config.local_hosts.push_back(std::move(host));
    }

    for (auto record : list_value(cfg::file_get("dns.cnameRecords"))) {
        auto fields = split(record, ',');
        if (fields.size() < 2) continue;
        LocalCnameRecord cname;
        cname.name = local_name(fields[0]);
        cname.target = local_name(fields[1]);
        if (cname.name.empty() || cname.target.empty()) continue;
        if (fields.size() >= 3) {
            long long ttl = 0;
            if (parse_ll(trim(fields[2]), ttl) && ttl >= 0 && ttl <= 2147483647)
                cname.ttl = static_cast<int>(ttl);
        }
        config.local_cnames.push_back(std::move(cname));
    }

    auto replies = list_value(cfg::file_get("dns.reply.blocking"));
    for (const auto& reply : replies) {
        if (reply.empty()) continue;
        if (reply.find(':') != std::string::npos)
            config.blocking_ipv6 = reply;
        else
            config.blocking_ipv4 = reply;
    }

    // Used to answer the machine's own names from other devices
    config.local_addresses = platform::local_addresses();
    return config;
}

std::string normalize_domain(std::string_view domain) {
    std::string out = lower(trim(domain));
    while (!out.empty() && out.back() == '.') out.pop_back();
    return out;
}

namespace {

int int_value_of(const std::string& value, int fallback) {
    long long parsed = 0;
    if (!parse_ll(trim(value), parsed)) return fallback;
    return static_cast<int>(parsed);
}

std::string domain_rule_key(int type, const std::string& rule) {
    return std::string("d") + '\x1f' + to_str(type) + '\x1f' + rule;
}

std::string gravity_rule_key(const std::string& domain) {
    return std::string("g") + '\x1f' + domain;
}

bool only_default_group(const std::vector<int>& groups) {
    return groups.size() == 1 && groups[0] == 0;
}

}  // namespace

void BlockingEngine::clear_unlocked() {
    exact_block_.clear();
    exact_allow_.clear();
    deny_suffix_.clear();
    suffix_block_.clear();
    suffix_block_set_.clear();
    regex_block_.clear();
    regex_allow_.clear();
    rule_groups_.clear();
    client_groups_.clear();
    group_filtering_ = false;
}

void BlockingEngine::add_block_unlocked(const std::string& domain) {
    std::string value = normalize_domain(domain);
    if (starts_with(value, "||")) value = value.substr(2);
    while (!value.empty() && value.back() == '^') value.pop_back();
    auto slash = value.find('/');
    if (slash != std::string::npos) value = value.substr(0, slash);
    if (starts_with(value, "*.")) value = value.substr(2);
    if (value.empty() || !is_valid_domain(value)) return;
    if (suffix_block_set_.insert(value).second) suffix_block_.push_back(value);
}

void BlockingEngine::add_exact_block_unlocked(const std::string& domain) {
    std::string value = normalize_domain(domain);
    if (value.empty() || !is_valid_domain(value)) return;
    exact_block_.insert(value);
    // Blocking a site has to block the site: a denylist entry for example.com
    // also covers www.example.com and every other subdomain of it.
    deny_suffix_.insert(value);
}

void BlockingEngine::add_allow_unlocked(const std::string& domain) {
    std::string value = normalize_domain(domain);
    if (!value.empty() && is_valid_domain(value)) exact_allow_.insert(value);
}

void BlockingEngine::add_regex_unlocked(const std::string& pattern, bool allow) {
    std::string value = trim(pattern);
    if (value.empty()) return;
    try {
        std::regex compiled(value, std::regex::ECMAScript | std::regex::icase);
        if (allow)
            regex_allow_.emplace_back(value, std::move(compiled));
        else
            regex_block_.emplace_back(value, std::move(compiled));
    } catch (const std::regex_error&) {
        std::cerr << "zanhole-FTL: ignoring invalid regex: " << value << "\n";
    }
}

void BlockingEngine::add_block(const std::string& domain) {
    std::lock_guard<std::mutex> lock(mutex_);
    add_block_unlocked(domain);
}

void BlockingEngine::add_exact_block(const std::string& domain) {
    std::lock_guard<std::mutex> lock(mutex_);
    add_exact_block_unlocked(domain);
}

void BlockingEngine::add_allow(const std::string& domain) {
    std::lock_guard<std::mutex> lock(mutex_);
    add_allow_unlocked(domain);
}

void BlockingEngine::add_regex(const std::string& pattern, bool allow) {
    std::lock_guard<std::mutex> lock(mutex_);
    add_regex_unlocked(pattern, allow);
}

void BlockingEngine::load(const FtlConfig& config) {
    (void)config;
    std::lock_guard<std::mutex> lock(mutex_);
    clear_unlocked();

    const std::string gravity = cfg::gravity_db();
    // Empty when the rules were read, otherwise the reason they were not. A
    // database that exists but cannot be read must never look like a healthy
    // but empty one: that is how a damaged gravity.db blocked nothing while the
    // log said "loaded 0 blocked domains".
    std::string gravity_error;
    if (fsx::is_file(gravity) && !Db::sqlite_available())
        gravity_error = "no sqlite3 shell is available";
    if (Db::sqlite_available() && fsx::is_file(gravity)) {
        Db db(gravity);
        // Group assignments per adlist (only those that differ from the
        // default group 0 need to be remembered for filtering).
        std::unordered_map<long long, std::vector<int>> adlist_groups;
        if (auto rows = db.query(
                "SELECT adlist_by_group.adlist_id, adlist_by_group.group_id, "
                "IFNULL(\"group\".enabled, 1) FROM adlist_by_group "
                "LEFT JOIN \"group\" ON \"group\".id = adlist_by_group.group_id;")) {
            for (const auto& row : *rows) {
                if (row.size() < 3) continue;
                long long adlist_id = -1;
                long long group = -1;
                if (!parse_ll(trim(row[0]), adlist_id) ||
                    !parse_ll(trim(row[1]), group))
                    continue;
                if (group < 0 || int_value_of(row[2], 1) == 0) continue;
                adlist_groups[adlist_id].push_back(static_cast<int>(group));
            }
        }

        std::string query_error;
        if (auto rows = db.query(
                "SELECT gravity.domain, gravity.adlist_id FROM gravity "
                "JOIN adlist ON adlist.id = gravity.adlist_id WHERE adlist.enabled = 1;",
                &query_error)) {
            for (const auto& row : *rows) {
                if (row.empty()) continue;
                const std::size_t before = suffix_block_.size();
                add_block_unlocked(row[0]);
                if (suffix_block_.size() == before) continue;
                long long adlist_id = -1;
                if (row.size() > 1) parse_ll(trim(row[1]), adlist_id);
                auto found = adlist_groups.find(adlist_id);
                if (found != adlist_groups.end() && !found->second.empty() &&
                    !only_default_group(found->second))
                    rule_groups_[gravity_rule_key(suffix_block_.back())] = found->second;
            }
        } else {
            gravity_error = query_error.empty() ? "the gravity table could not be read"
                                                : query_error;
        }

        std::unordered_map<std::string, std::vector<int>> assignments;
        if (auto rows = db.query(
                "SELECT domainlist.domain, domainlist.type, "
                "CASE WHEN domainlist_by_group.group_id IS NULL THEN -1 "
                "ELSE domainlist_by_group.group_id END, "
                "IFNULL(\"group\".enabled, 1) FROM domainlist "
                "LEFT JOIN domainlist_by_group "
                "ON domainlist_by_group.domainlist_id = domainlist.id "
                "LEFT JOIN \"group\" ON \"group\".id = domainlist_by_group.group_id "
                "WHERE domainlist.enabled = 1;")) {
            for (const auto& row : *rows) {
                if (row.size() < 4) continue;
                long long type = -1;
                if (!parse_ll(trim(row[1]), type)) continue;
                long long group = -1;
                parse_ll(trim(row[2]), group);
                if (group >= 0 && int_value_of(row[3], 1) == 0) continue;
                auto& groups = assignments[domain_rule_key(static_cast<int>(type), row[0])];
                if (!groups.empty() && group < 0) continue;
                if (group >= 0) groups.push_back(static_cast<int>(group));
            }
        }
        for (const auto& [key, groups] : assignments) {
            const std::size_t first = key.find('\x1f');
            const std::size_t second = key.find('\x1f', first + 1);
            if (first == std::string::npos || second == std::string::npos) continue;
            long long type = -1;
            if (!parse_ll(key.substr(first + 1, second - first - 1), type)) continue;
            const std::string rule = key.substr(second + 1);
            switch (type) {
                case 0: add_allow_unlocked(rule); break;
                case 1: add_exact_block_unlocked(rule); break;
                case 2: add_regex_unlocked(rule, true); break;
                case 3: add_regex_unlocked(rule, false); break;
                default: break;
            }
            if (!groups.empty() && !only_default_group(groups)) rule_groups_[key] = groups;
        }

        if (auto rows = db.query(
                "SELECT client.ip, client_by_group.group_id FROM client "
                "JOIN client_by_group ON client_by_group.client_id = client.id;")) {
            for (const auto& row : *rows) {
                if (row.size() < 2) continue;
                long long group = -1;
                if (!parse_ll(trim(row[1]), group) || group < 0) continue;
                client_groups_[lower(trim(row[0]))].push_back(static_cast<int>(group));
            }
        }
        for (const auto& entry : client_groups_) {
            if (!only_default_group(entry.second)) {
                group_filtering_ = true;
                break;
            }
        }
        if (!rule_groups_.empty()) group_filtering_ = true;
    }

    // Plain-text fallback (also handy without sqlite3): hosts or ABP style.
    std::string blocklist = cfg::file_get("files.blocklist");
    if (blocklist.empty()) blocklist = paths::config_dir() + "/blocklist.txt";
    if (auto content = fsx::read_file(blocklist)) {
        for (auto raw_line : split(*content, '\n')) {
            std::string line = trim(raw_line);
            if (line.empty() || line[0] == '#' || line[0] == '!') continue;
            if (starts_with(line, "regex:")) {
                add_regex_unlocked(line.substr(6), false);
                continue;
            }
            if (starts_with(line, "||")) {
                add_block_unlocked(line);
                continue;
            }
            auto tokens = split_ws(line);
            if (tokens.empty()) continue;
            if (tokens.size() > 1 && looks_like_ip(tokens[0])) {
                for (std::size_t i = 1; i < tokens.size(); ++i) add_block_unlocked(tokens[i]);
            } else {
                add_block_unlocked(tokens[0]);
            }
        }
    }

    if (!gravity_error.empty()) {
        std::cerr << "zanhole-FTL: cannot read the gravity database " << gravity << ": "
                  << gravity_error << "\n";
    }
    const bool have_rules = !suffix_block_.empty() || !exact_block_.empty() ||
                            !exact_allow_.empty() || !regex_block_.empty() ||
                            !regex_allow_.empty();
    // "loaded 0 blocked domains" is only the truth when there really are no
    // rules. An unreadable database reports the error instead, so the cause is
    // visible in the first lines of the log.
    if (gravity_error.empty() || have_rules) {
        std::cerr << "zanhole-FTL: loaded " << suffix_block_.size() << " blocked domains, "
                  << exact_block_.size() << " exact denials, " << regex_block_.size()
                  << " regex denials\n";
    } else {
        std::cerr << "zanhole-FTL: no blocking rules were loaded; lookups are not filtered\n";
    }
}

BlockingEngine::Match BlockingEngine::check(const std::string& domain) const {
    return check(domain, std::string());
}

BlockingEngine::Match BlockingEngine::check(const std::string& domain,
                                            const std::string& client) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const std::string value = normalize_domain(domain);
    if (value.empty()) return {};

    std::vector<int> groups;
    bool restricted = false;
    if (!client.empty() && group_filtering_) {
        restricted = true;
        auto found = client_groups_.find(lower(trim(client)));
        if (found != client_groups_.end())
            groups = found->second;
        else
            groups = {0};  // clients without an entry belong to the default group
    }

    auto applies = [&](const std::string& key) {
        if (!restricted) return true;
        auto found = rule_groups_.find(key);
        if (found == rule_groups_.end())
            return std::find(groups.begin(), groups.end(), 0) != groups.end();
        for (int group : found->second)
            if (std::find(groups.begin(), groups.end(), group) != groups.end()) return true;
        return false;
    };

    if (exact_allow_.count(value) && applies(domain_rule_key(0, value)))
        return {false, value};
    for (const auto& [pattern, regex] : regex_allow_)
        if (std::regex_search(value, regex) && applies(domain_rule_key(2, pattern)))
            return {false, pattern};

    if (exact_block_.count(value) && applies(domain_rule_key(1, value)))
        return {true, value};
    // Denylist entries cover the whole site, so also check the parent domains of
    // the queried name. Without this, blocking example.com still let
    // www.example.com (and every other host of the site) resolve normally.
    for (std::string candidate = value;;) {
        const auto dot = candidate.find('.');
        if (dot == std::string::npos) break;
        candidate.erase(0, dot + 1);
        if (deny_suffix_.count(candidate) && applies(domain_rule_key(1, candidate)))
            return {true, candidate};
    }
    // Walk the queried name and its parent domains instead of scanning the
    // whole gravity list. Gravity databases contain millions of entries, so a
    // linear scan per query burns a core and delays every lookup on the host.
    for (std::string candidate = value;;) {
        if (suffix_block_set_.count(candidate) && applies(gravity_rule_key(candidate)))
            return {true, candidate};
        const auto dot = candidate.find('.');
        if (dot == std::string::npos) break;
        candidate.erase(0, dot + 1);
    }
    for (const auto& [pattern, regex] : regex_block_)
        if (std::regex_search(value, regex) && applies(domain_rule_key(3, pattern)))
            return {true, pattern};
    return {};
}

std::size_t BlockingEngine::block_count() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return suffix_block_.size() + exact_block_.size() + regex_block_.size();
}

bool BlockingEngine::empty() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return suffix_block_.empty() && exact_block_.empty() && regex_block_.empty();
}

std::vector<SearchHit> BlockingEngine::search_unlocked(const std::string& domain, bool partial,
                                                       std::size_t max_results) const {
    const std::string query = normalize_domain(domain);
    std::vector<SearchHit> hits;
    std::set<std::string> seen;
    // True when `candidate` is the queried name or one of its parent domains,
    // i.e. when a denylist or gravity entry for it blocks the queried name.
    auto covers = [&](const std::string& candidate) {
        if (candidate == query) return true;
        if (candidate.empty() || query.size() <= candidate.size()) return false;
        const std::size_t offset = query.size() - candidate.size();
        return query.compare(offset, candidate.size(), candidate) == 0 &&
               query[offset - 1] == '.';
    };
    auto add = [&](const std::string& candidate, bool allow, bool gravity = false) {
        if (hits.size() >= max_results) return;
        // A deny entry blocks the site, so an exact search for a subdomain has
        // to report the parent entry that blocks it (`zanhole query` prints
        // this). Exact allowlist entries only cover the exact hostname.
        const bool matched = allow ? (partial ? contains(candidate, query) : candidate == query)
                                   : (covers(candidate) || (partial && contains(candidate, query)));
        if (!matched) return;
        if (!seen.insert(candidate).second) return;
        hits.push_back({candidate, allow, gravity});
    };

    for (const auto& candidate : exact_allow_) add(candidate, true);
    for (const auto& candidate : exact_block_) add(candidate, false);
    for (const auto& candidate : suffix_block_) add(candidate, false, true);
    return hits;
}

std::vector<SearchHit> BlockingEngine::search(const std::string& domain, bool partial,
                                              std::size_t max_results) const {
    std::lock_guard<std::mutex> lock(mutex_);
    return search_unlocked(domain, partial, max_results);
}

std::vector<std::string> BlockingEngine::list(int type) const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<std::string> values;
    switch (type) {
        case 0: values.assign(exact_allow_.begin(), exact_allow_.end()); break;
        case 1: values.assign(exact_block_.begin(), exact_block_.end()); break;
        case 2:
            for (const auto& entry : regex_allow_) values.push_back(entry.first);
            break;
        case 3:
            for (const auto& entry : regex_block_) values.push_back(entry.first);
            break;
        default: return values;
    }
    std::sort(values.begin(), values.end());
    return values;
}

bool BlockingEngine::add(const std::string& rule, int type) {
    std::lock_guard<std::mutex> lock(mutex_);
    const std::string value = trim(rule);
    if (value.empty()) return false;
    switch (type) {
        case 0: add_allow_unlocked(value); return exact_allow_.count(normalize_domain(value)) > 0;
        case 1:
            add_exact_block_unlocked(value);
            return exact_block_.count(normalize_domain(value)) > 0;
        case 2: add_regex_unlocked(value, true); return true;
        case 3: add_regex_unlocked(value, false); return true;
        default: return false;
    }
}

bool BlockingEngine::remove(const std::string& rule, int type) {
    std::lock_guard<std::mutex> lock(mutex_);
    const std::string value = trim(rule);
    switch (type) {
        case 0: return exact_allow_.erase(normalize_domain(value)) > 0;
        case 1: {
            const std::string domain = normalize_domain(value);
            deny_suffix_.erase(domain);
            return exact_block_.erase(domain) > 0;
        }
        case 2: {
            const auto before = regex_allow_.size();
            std::erase_if(regex_allow_, [&](const auto& entry) { return entry.first == value; });
            return regex_allow_.size() != before;
        }
        case 3: {
            const auto before = regex_block_.size();
            std::erase_if(regex_block_, [&](const auto& entry) { return entry.first == value; });
            return regex_block_.size() != before;
        }
        default: return false;
    }
}

// ---------------------------------------------------------------------------
// DNS wire format
// ---------------------------------------------------------------------------
namespace {

void append_u16(std::vector<std::uint8_t>& out, std::uint16_t value) {
    out.push_back(static_cast<std::uint8_t>(value >> 8));
    out.push_back(static_cast<std::uint8_t>(value & 0xFF));
}

void append_u32(std::vector<std::uint8_t>& out, std::uint32_t value) {
    out.push_back(static_cast<std::uint8_t>(value >> 24));
    out.push_back(static_cast<std::uint8_t>((value >> 16) & 0xFF));
    out.push_back(static_cast<std::uint8_t>((value >> 8) & 0xFF));
    out.push_back(static_cast<std::uint8_t>(value & 0xFF));
}

bool skip_name(const std::vector<std::uint8_t>& packet, std::size_t& offset) {
    while (offset < packet.size()) {
        std::uint8_t length = packet[offset];
        if ((length & 0xC0) == 0xC0) {
            offset += 2;
            return offset <= packet.size();
        }
        if (length == 0) {
            ++offset;
            return true;
        }
        offset += 1 + length;
    }
    return false;
}

std::uint16_t read_u16(const std::vector<std::uint8_t>& packet, std::size_t offset) {
    if (offset + 1 >= packet.size()) return 0;
    return static_cast<std::uint16_t>((packet[offset] << 8) | packet[offset + 1]);
}

}  // namespace

bool parse_dns_question(const std::vector<std::uint8_t>& packet, DnsQuestion& question) {
    if (packet.size() < 12) return false;
    std::size_t offset = 12;
    std::string name;
    while (offset < packet.size()) {
        std::uint8_t length = packet[offset];
        if ((length & 0xC0) != 0 || length == 0) break;
        if (offset + 1 + length > packet.size()) return false;
        if (!name.empty()) name += '.';
        name.append(reinterpret_cast<const char*>(&packet[offset + 1]), length);
        offset += 1 + length;
    }
    if (offset >= packet.size() || packet[offset] != 0) return false;
    ++offset;
    if (offset + 4 > packet.size()) return false;
    question.name = normalize_domain(name);
    question.type = read_u16(packet, offset);
    question.qclass = read_u16(packet, offset + 2);
    question.end = offset + 4;
    return !question.name.empty();
}

std::vector<std::uint8_t> build_dns_response(const std::vector<std::uint8_t>& query,
                                             const DnsQuestion& question, int rcode,
                                             const std::vector<std::string>& a_records,
                                             const std::vector<std::string>& aaaa_records,
                                             const std::vector<std::string>& txt_records,
                                             int ttl) {
    if (query.size() < 12 || question.end > query.size()) return {};
    std::vector<std::uint8_t> out(query.begin(), query.begin() + question.end);
    out[2] = static_cast<std::uint8_t>((out[2] | 0x80) & ~0x02);  // QR, clear TC
    out[3] = static_cast<std::uint8_t>((out[3] & 0xF0) | (rcode & 0x0F));
    out[3] = static_cast<std::uint8_t>(out[3] | 0x80);  // recursion available

    std::vector<std::vector<std::uint8_t>> records;

    for (const auto& address : a_records) {
        in_addr binary{};
        if (inet_pton(AF_INET, address.c_str(), &binary) != 1) continue;
        std::vector<std::uint8_t> record;
        append_u16(record, 0xC00C);
        append_u16(record, 1);
        append_u16(record, question.qclass);
        append_u32(record, static_cast<std::uint32_t>(ttl));
        append_u16(record, 4);
        auto* bytes = reinterpret_cast<const std::uint8_t*>(&binary);
        record.insert(record.end(), bytes, bytes + 4);
        records.push_back(std::move(record));
    }

    for (const auto& address : aaaa_records) {
        in6_addr binary{};
        if (inet_pton(AF_INET6, address.c_str(), &binary) != 1) continue;
        std::vector<std::uint8_t> record;
        append_u16(record, 0xC00C);
        append_u16(record, 28);
        append_u16(record, question.qclass);
        append_u32(record, static_cast<std::uint32_t>(ttl));
        append_u16(record, 16);
        auto* bytes = reinterpret_cast<const std::uint8_t*>(&binary);
        record.insert(record.end(), bytes, bytes + 16);
        records.push_back(std::move(record));
    }

    for (const auto& text : txt_records) {
        std::vector<std::uint8_t> rdata;
        std::size_t offset = 0;
        while (offset < text.size()) {
            std::size_t chunk = std::min<std::size_t>(255, text.size() - offset);
            rdata.push_back(static_cast<std::uint8_t>(chunk));
            rdata.insert(rdata.end(), text.begin() + static_cast<long>(offset),
                         text.begin() + static_cast<long>(offset + chunk));
            offset += chunk;
        }
        std::vector<std::uint8_t> record;
        append_u16(record, 0xC00C);
        append_u16(record, 16);
        append_u16(record, question.qclass);
        append_u32(record, static_cast<std::uint32_t>(ttl));
        append_u16(record, static_cast<std::uint16_t>(rdata.size()));
        record.insert(record.end(), rdata.begin(), rdata.end());
        records.push_back(std::move(record));
    }

    out[6] = static_cast<std::uint8_t>(records.size() >> 8);
    out[7] = static_cast<std::uint8_t>(records.size() & 0xFF);
    out[8] = out[9] = out[10] = out[11] = 0;
    for (const auto& record : records) out.insert(out.end(), record.begin(), record.end());
    return out;
}

namespace {

bool append_dns_name(std::vector<std::uint8_t>& out, std::string name) {
    name = lower(trim(name));
    while (!name.empty() && name.back() == '.') name.pop_back();
    if (name.empty()) return false;
    std::size_t start = 0;
    while (start < name.size()) {
        std::size_t end = name.find('.', start);
        if (end == std::string::npos) end = name.size();
        const std::size_t length = end - start;
        if (length == 0 || length > 63) return false;
        out.push_back(static_cast<std::uint8_t>(length));
        out.insert(out.end(), name.begin() + static_cast<long>(start),
                   name.begin() + static_cast<long>(end));
        start = end + 1;
    }
    out.push_back(0);
    return true;
}

}  // namespace

std::vector<std::uint8_t> build_dns_cname_response(const std::vector<std::uint8_t>& query,
                                                   const DnsQuestion& question,
                                                   const std::string& target, int ttl) {
    if (query.size() < 12 || question.end > query.size()) return {};
    std::vector<std::uint8_t> rdata;
    if (!append_dns_name(rdata, target)) return {};

    std::vector<std::uint8_t> out(query.begin(), query.begin() + question.end);
    out[2] = static_cast<std::uint8_t>((out[2] | 0x80) & ~0x02);  // QR, clear TC
    out[3] = static_cast<std::uint8_t>((out[3] & 0xF0) | 0x80);  // NOERROR, recursion available
    out[6] = 0;
    out[7] = 1;
    out[8] = out[9] = out[10] = out[11] = 0;

    std::vector<std::uint8_t> record;
    append_u16(record, 0xC00C);
    append_u16(record, 5);
    append_u16(record, question.qclass);
    append_u32(record, static_cast<std::uint32_t>(ttl < 0 ? 0 : ttl));
    append_u16(record, static_cast<std::uint16_t>(rdata.size()));
    record.insert(record.end(), rdata.begin(), rdata.end());
    out.insert(out.end(), record.begin(), record.end());
    return out;
}

int dns_message_ttl(const std::vector<std::uint8_t>& packet) {
    if (packet.size() < 12) return 0;
    std::uint16_t questions = read_u16(packet, 4);
    std::uint16_t answers = read_u16(packet, 6);
    std::size_t offset = 12;
    for (std::uint16_t i = 0; i < questions; ++i) {
        if (!skip_name(packet, offset)) return 0;
        offset += 4;
    }
    int minimum = 0;
    for (std::uint16_t i = 0; i < answers; ++i) {
        if (!skip_name(packet, offset)) break;
        offset += 10;
        if (offset > packet.size()) break;
        std::uint16_t type = read_u16(packet, offset - 10);
        std::uint32_t ttl = (static_cast<std::uint32_t>(packet[offset - 6]) << 24) |
                            (static_cast<std::uint32_t>(packet[offset - 5]) << 16) |
                            (static_cast<std::uint32_t>(packet[offset - 4]) << 8) |
                            static_cast<std::uint32_t>(packet[offset - 3]);
        std::uint16_t length = read_u16(packet, offset - 2);
        offset += length;
        if (type == 1 || type == 28 || type == 5 || type == 16) {
            if (minimum == 0 || static_cast<int>(ttl) < minimum) minimum = static_cast<int>(ttl);
        }
        if (offset > packet.size()) break;
    }
    return minimum;
}

int dns_rewrite_ttl(std::vector<std::uint8_t>& packet, int ttl) {
    if (packet.size() < 12 || ttl < 0) return 0;
    const std::uint16_t questions = read_u16(packet, 4);
    const std::uint16_t records =
        static_cast<std::uint16_t>(read_u16(packet, 6) + read_u16(packet, 8) + read_u16(packet, 10));
    std::size_t offset = 12;
    for (std::uint16_t i = 0; i < questions; ++i) {
        if (!skip_name(packet, offset)) return 0;
        offset += 4;
    }

    const std::uint32_t value = static_cast<std::uint32_t>(ttl);
    int rewritten = 0;
    for (std::uint16_t i = 0; i < records; ++i) {
        if (!skip_name(packet, offset)) break;
        if (offset + 10 > packet.size()) break;
        const std::uint16_t type = read_u16(packet, offset);
        const std::uint16_t length = read_u16(packet, offset + 8);
        // OPT (41) stores EDNS flags in the TTL field and must not be changed
        if (type != 41) {
            packet[offset + 4] = static_cast<std::uint8_t>((value >> 24) & 0xFF);
            packet[offset + 5] = static_cast<std::uint8_t>((value >> 16) & 0xFF);
            packet[offset + 6] = static_cast<std::uint8_t>((value >> 8) & 0xFF);
            packet[offset + 7] = static_cast<std::uint8_t>(value & 0xFF);
            ++rewritten;
        }
        offset += 10 + length;
        if (offset > packet.size()) break;
    }
    return rewritten;
}


void LocalRecords::load_hosts(const std::string& content) {
    for (const auto& line : split(content, '\n')) {
        LocalHostRecord host;
        if (!parse_local_host(line, host)) continue;
        const bool ipv6 = host.address.find(':') != std::string::npos;
        for (const auto& name : host.names) {
            // A Local DNS Record or CNAME for the same name is authoritative
            if (names_.count(name)) continue;
            names_.insert(name);
            if (ipv6)
                aaaa_[name].push_back(host.address);
            else
                a_[name].push_back(host.address);
        }
    }
}

void LocalRecords::load(const FtlConfig& config) {
    a_.clear();
    aaaa_.clear();
    cnames_.clear();
    names_.clear();
    local_host_names_.clear();
    lan_v4_.clear();
    for (const auto& host : config.local_hosts) {
        const bool ipv6 = host.address.find(':') != std::string::npos;
        for (const auto& name : host.names) {
            names_.insert(name);
            if (ipv6)
                aaaa_[name].push_back(host.address);
            else
                a_[name].push_back(host.address);
        }
    }
    for (const auto& cname : config.local_cnames) {
        names_.insert(cname.name);
        cnames_[cname.name] = cname;
    }

    // The loopback names must never be forwarded upstream. Windows ships the
    // localhost lines of its hosts file commented out, so seed them here and
    // let an explicit record for the same name win.
    struct LoopbackName {
        const char* name;
        const char* v4;
        const char* v6;
    };
    static const LoopbackName loopback[] = {
        {"localhost", "127.0.0.1", "::1"},
        {"localhost.localdomain", "127.0.0.1", "::1"},
        {"ip6-localhost", nullptr, "::1"},
        {"ip6-loopback", nullptr, "::1"},
    };
    for (const auto& entry : loopback) {
        if (names_.count(entry.name)) continue;
        names_.insert(entry.name);
        if (entry.v4) a_[entry.name].push_back(entry.v4);
        if (entry.v6) aaaa_[entry.name].push_back(entry.v6);
    }

    // dnsmasq also answers names from the system hosts file, so entries are
    // available without copying them into dns.hosts.
    if (auto hosts = fsx::read_file(platform::hosts_file())) load_hosts(*hosts);

    // A machine's own name should work from both sides of the loopback: the
    // host itself uses 127.0.0.1, while other devices need the LAN address.
    const std::string host = local_name(platform::hostname());
    if (!host.empty() && !names_.count(host) && !cnames_.count(host)) {
        names_.insert(host);
        a_[host].push_back("127.0.0.1");
        aaaa_[host].push_back("::1");
    }

    for (const auto& address : config.local_addresses) {
        // The admin server listens on IPv4 only, so an IPv6 LAN answer would
        // send clients to an address that cannot serve the web interface.
        if (address.find(':') != std::string::npos) continue;
        if (!is_usable_local_address(address)) continue;
        if (std::find(lan_v4_.begin(), lan_v4_.end(), address) == lan_v4_.end())
            lan_v4_.push_back(address);
    }

    // Names that resolve only to loopback describe this machine. Keep those
    // addresses for local clients, but give other clients the LAN address.
    static const std::unordered_set<std::string> always_loopback = {
        "localhost",     "localhost.localdomain", "local",        "broadcasthost",
        "ip6-localhost", "ip6-loopback",          "ip6-localnet", "ip6-mcastprefix",
        "ip6-allnodes",  "ip6-allrouters",        "ip6-allhosts"};
    for (const auto& name : names_) {
        if (always_loopback.count(name) || cnames_.count(name)) continue;
        bool any = false;
        bool loopback_only = true;
        auto scan = [&](const std::unordered_map<std::string, std::vector<std::string>>& records) {
            const auto found = records.find(name);
            if (found == records.end()) return;
            for (const auto& address : found->second) {
                any = true;
                if (!is_loopback_literal(address)) loopback_only = false;
            }
        };
        scan(a_);
        scan(aaaa_);
        if (any && loopback_only) local_host_names_.insert(name);
    }
    for (const auto& name : local_host_names_) {
        if (a_[name].empty()) a_[name].push_back("127.0.0.1");
        if (aaaa_[name].empty()) aaaa_[name].push_back("::1");
    }
}

void LocalRecords::load_leases(const std::string& lease_file, long long now) {
    lease_a_.clear();
    lease_aaaa_.clear();
    lease_expiry_.clear();
    auto content = fsx::read_file(lease_file);
    if (!content) return;
    for (const auto& line : split(*content, '\n')) {
        LocalHostRecord host;
        long long expires = 0;
        if (!parse_dhcp_lease(line, now, host, &expires)) continue;
        const bool ipv6 = host.address.find(':') != std::string::npos;
        for (const auto& name : host.names) {
            lease_expiry_[name] = expires;
            if (ipv6)
                lease_aaaa_[name].push_back(host.address);
            else
                lease_a_[name].push_back(host.address);
        }
    }
}

std::vector<std::uint8_t> LocalRecords::reply(const std::vector<std::uint8_t>& packet,
                                              const DnsQuestion& question,
                                              long long now, bool local_client) const {
    auto cname = cnames_.find(question.name);
    if (cname != cnames_.end())
        return build_dns_cname_response(packet, question, cname->second.target,
                                        cname->second.ttl);

    if (local_host_names_.count(question.name)) {
        if (question.type == 1) {
            const auto& addresses = local_client ? a_.at(question.name) : lan_v4_;
            return build_dns_response(packet, question, 0, addresses, {}, {}, 0);
        }
        if (question.type == 28) {
            // Local clients can use the loopback answer, but other clients
            // must not be pointed at an IPv6 address of the IPv4-only admin
            // server. NODATA makes them fall back to the A record.
            if (!local_client) return build_dns_response(packet, question, 0, {}, {}, {}, 0);
            return build_dns_response(packet, question, 0, {}, aaaa_.at(question.name), {}, 0);
        }
        return build_dns_response(packet, question, 0, {}, {}, {}, 0);
    }

    // A name with an explicit record never falls back to a lease, so a
    // corrected Local DNS Record or static assignment always wins
    const bool known = names_.count(question.name) > 0;
    if (!known) {
        const auto expiry = lease_expiry_.find(question.name);
        if (expiry == lease_expiry_.end()) return {};
        // A lease can run out while the server is up, so expiry is checked on
        // every query and not only when the file is read
        if (expiry->second != 0 && expiry->second <= now) return {};
    }

    const auto& a_records = known ? a_ : lease_a_;
    const auto& aaaa_records = known ? aaaa_ : lease_aaaa_;
    if (question.type == 1) {
        auto addresses = a_records.find(question.name);
        if (addresses != a_records.end())
            return build_dns_response(packet, question, 0, addresses->second, {}, {}, 0);
        return build_dns_response(packet, question, 0, {}, {}, {}, 0);
    }
    if (question.type == 28) {
        auto addresses = aaaa_records.find(question.name);
        if (addresses != aaaa_records.end())
            return build_dns_response(packet, question, 0, {}, addresses->second, {}, 0);
        return build_dns_response(packet, question, 0, {}, {}, {}, 0);
    }
    return build_dns_response(packet, question, 0, {}, {}, {}, 0);
}

bool LocalRecords::empty() const { return names_.empty() && lease_expiry_.empty(); }

std::unordered_map<std::string, LocalClientIdentity> local_clients(
    const std::vector<LocalHostRecord>& hosts, const std::string& lease_file, long long now) {
    std::unordered_map<std::string, LocalClientIdentity> clients;
    for (const auto& host : hosts) {
        if (host.address.empty() || host.names.empty()) continue;
        auto& identity = clients[host.address];
        if (identity.name.empty()) identity.name = host.names.front();
    }
    // A lease names a machine the administrator never configured and is the only
    // place the MAC address behind an address is written down. Expired leases
    // describe nobody.
    if (auto content = fsx::read_file(lease_file)) {
        for (const auto& line : split(*content, '\n')) {
            LocalHostRecord host;
            std::string hardware;
            if (parse_dhcp_lease(line, now, host, nullptr, &hardware)) {
                auto& identity = clients[host.address];
                if (identity.name.empty()) identity.name = host.names.front();
                if (identity.hardware.empty()) identity.hardware = hardware;
                continue;
            }
            // A client that sent no hostname still has a MAC address, which is
            // what a client entry may be keyed by. Only the hardware address is
            // taken from such a lease.
            const auto fields = split_ws(line);
            if (fields.size() < 3) continue;
            long long expires = 0;
            if (!parse_ll(fields[0], expires)) continue;
            if (expires != 0 && expires <= now) continue;
            in_addr v4{};
            in6_addr v6{};
            if (inet_pton(AF_INET, fields[2].c_str(), &v4) != 1 &&
                inet_pton(AF_INET6, fields[2].c_str(), &v6) != 1)
                continue;
            auto& identity = clients[fields[2]];
            if (identity.hardware.empty()) identity.hardware = fields[1];
        }
    }
    return clients;
}

bool address_in_subnet(const std::string& address, const std::string& subnet) {
    const auto slash = subnet.find('/');
    if (slash == std::string::npos) return false;
    long long prefix = 0;
    if (!parse_ll(trim(subnet.substr(slash + 1)), prefix)) return false;
    const std::string network = trim(subnet.substr(0, slash));

    in_addr v4_address{};
    in_addr v4_network{};
    if (inet_pton(AF_INET, address.c_str(), &v4_address) == 1 &&
        inet_pton(AF_INET, network.c_str(), &v4_network) == 1) {
        if (prefix < 0 || prefix > 32) return false;
        // A /0 mask would shift a 32-bit value by 32, which is undefined
        const std::uint32_t mask =
            prefix == 0 ? 0 : 0xFFFFFFFFu << static_cast<int>(32 - prefix);
        return (ntohl(v4_address.s_addr) & mask) == (ntohl(v4_network.s_addr) & mask);
    }

    in6_addr v6_address{};
    in6_addr v6_network{};
    if (inet_pton(AF_INET6, address.c_str(), &v6_address) != 1 ||
        inet_pton(AF_INET6, network.c_str(), &v6_network) != 1)
        return false;
    if (prefix < 0 || prefix > 128) return false;
    int remaining = static_cast<int>(prefix);
    for (int i = 0; i < 16 && remaining > 0; ++i) {
        const int bits = remaining >= 8 ? 8 : remaining;
        const std::uint8_t mask = static_cast<std::uint8_t>(0xFF << (8 - bits));
        if ((v6_address.s6_addr[i] & mask) != (v6_network.s6_addr[i] & mask)) return false;
        remaining -= bits;
    }
    return true;
}

bool adapter_is_pseudo(const platform::NetworkAdapter& adapter) {
    // Loopback and Teredo addresses are never the destination of a query from
    // another device, so the adapters holding them would only clutter the list.
    // A tunnel adapter keeps a link-local address next to its tunnel address,
    // so the name is checked as well: that address alone must not make the
    // adapter look like a real interface.
    const std::string name = lower(adapter.name);
    if (contains(name, "teredo") || contains(name, "isatap") || contains(name, "6to4") ||
        contains(name, "loopback") || contains(name, "pseudo-interface"))
        return true;
    for (const auto& candidate : adapter.addresses) {
        const std::string address = trim(candidate);
        if (address.empty()) continue;
        if (address_in_subnet(address, "127.0.0.0/8")) continue;
        if (address_in_subnet(address, "::1/128")) continue;
        if (address_in_subnet(address, "2001::/32")) continue;  // Teredo
        if (address_in_subnet(address, "fe80::/10")) continue;  // link-local
        return false;
    }
    // No usable address, so either none at all or only pseudo ones.
    return true;
}

std::string interface_for_address(const std::vector<platform::NetworkAdapter>& adapters,
                                  const std::string& address) {
    // Adapter addresses are compared as binary, not as text: the same IPv6
    // address has several spellings and the system's one need not be ours.
    in_addr v4{};
    in6_addr v6{};
    const bool v4_literal = inet_pton(AF_INET, address.c_str(), &v4) == 1;
    const bool v6_literal =
        !v4_literal && inet_pton(AF_INET6, address.c_str(), &v6) == 1;
    if (!v4_literal && !v6_literal) return {};
    for (const auto& adapter : adapters) {
        for (const auto& candidate : adapter.addresses) {
            const std::string value = trim(candidate);
            in_addr other_v4{};
            in6_addr other_v6{};
            if (v4_literal && inet_pton(AF_INET, value.c_str(), &other_v4) == 1 &&
                other_v4.s_addr == v4.s_addr)
                return adapter.name;
            if (v6_literal && inet_pton(AF_INET6, value.c_str(), &other_v6) == 1 &&
                std::memcmp(&other_v6, &v6, sizeof(v6)) == 0)
                return adapter.name;
        }
    }
    return {};
}

}  // namespace zanhole
