// Gravity blocklist parsing.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/gravity.hpp"

#include "zanhole/core.hpp"

#include <algorithm>
#include <cctype>
#include <set>
#include <vector>

namespace zanhole {

namespace {

const std::set<std::string>& local_hostnames() {
    static const std::set<std::string> names = {
        "localhost",      "localhost.localdomain", "local",        "broadcasthost",
        "ip6-localhost",  "ip6-loopback",          "ip6-localnet", "ip6-mcastprefix",
        "ip6-allnodes",   "ip6-allrouters",        "ip6-allhosts", "0.0.0.0"};
    return names;
}

std::string strip_inline_comment(std::string_view line) {
    std::size_t pos = line.find('#');
    if (pos != std::string_view::npos) line = line.substr(0, pos);
    pos = line.find('!');
    if (pos != std::string_view::npos) line = line.substr(0, pos);
    return std::string(line);
}

}  // namespace

bool looks_like_ip(std::string_view token) {
    if (token.find(':') != std::string_view::npos) return true;
    auto parts = split(token, '.');
    if (parts.size() != 4) return false;
    for (const auto& part : parts) {
        if (part.empty() || part.size() > 3) return false;
        long long value = 0;
        if (!parse_ll(part, value) || value < 0 || value > 255) return false;
    }
    return true;
}

bool is_valid_domain(std::string_view domain) {
    if (domain.empty() || domain.size() > 253) return false;
    if (domain.front() == '.' || domain.back() == '.') return false;

    std::string_view rest = domain;
    if (starts_with(rest, "*.")) rest = rest.substr(2);

    for (auto label : split(rest, '.')) {
        if (label.empty() || label.size() > 63) return false;
        for (std::size_t i = 0; i < label.size(); ++i) {
            unsigned char c = static_cast<unsigned char>(label[i]);
            bool okay = std::isalnum(c) || c == '-' || c == '_';
            if (!okay) return false;
            if ((i == 0 || i + 1 == label.size()) && c == '-') return false;
        }
    }
    return true;
}

std::string url_host(std::string_view url) {
    std::string work(url);
    auto scheme = work.find("://");
    if (scheme != std::string::npos) work = work.substr(scheme + 3);
    // Remove optional credentials, but keep other '@' characters.
    auto at = work.find('@');
    if (at != std::string::npos) {
        auto delimiter = work.find_first_of("/?#", 0);
        if (delimiter == std::string::npos || at < delimiter) work = work.substr(at + 1);
    }
    std::size_t end = work.find_first_of("/:?#");
    std::string host = end == std::string::npos ? work : work.substr(0, end);
    return host.empty() ? "local" : host;
}

std::string sanitize_filename(std::string_view name) {
    std::string out;
    out.reserve(name.size());
    for (char c : name) {
        unsigned char uc = static_cast<unsigned char>(c);
        if (std::isalnum(uc) || c == '.' || c == '-' || c == '_')
            out += c;
        else
            out += '_';
    }
    if (out.empty()) out = "local";
    return out;
}

ListParseResult parse_list_file(Db& db, const std::string& table, const std::string& path,
                                long long adlist_id, const std::string& url) {
    ListParseResult result;
    auto content = fsx::read_file(path);
    if (!content) {
        result.error = "cannot read " + path;
        return result;
    }

    const bool abp_table = table == "gravity" || table == "antigravity";
    std::string insert_prefix = "INSERT INTO " + table + " (domain, adlist_id) VALUES ";
    std::vector<std::string> values;
    long long id = adlist_id;

    auto flush = [&]() -> bool {
        if (values.empty()) return true;
        std::string sql = insert_prefix + join(values, ",") + ";";
        std::string error;
        if (!db.exec(sql, &error)) {
            result.error = error;
            return false;
        }
        values.clear();
        return true;
    };

    for (auto& raw_line : split(*content, '\n')) {
        std::string line = trim(raw_line);
        if (line.empty() || line[0] == '#' || line[0] == '!' || line[0] == ';') continue;

        std::vector<std::string> domains;
        if (starts_with(line, "||")) {
            if (starts_with(line, "@@")) continue;  // ABP exception rule
            std::string body = line.substr(2);
            std::size_t end = body.find_first_of("^/$");
            std::string domain = lower(trim(body.substr(0, end)));
            if (domain.empty()) {
                ++result.invalid;
                continue;
            }
            if (!is_valid_domain(domain)) {
                ++result.invalid;
                continue;
            }
            domains.push_back("||" + domain + "^");
            ++result.abp;
        } else {
            std::string cleaned = strip_inline_comment(line);
            auto tokens = split_ws(cleaned);
            if (tokens.empty()) continue;
            if (looks_like_ip(tokens[0])) {
                domains.assign(tokens.begin() + 1, tokens.end());
            } else if (abp_table) {
                domains.push_back(tokens[0]);
            } else {
                domains.push_back(tokens[0]);
            }
        }

        for (auto domain : domains) {
            domain = lower(trim(domain));
            while (!domain.empty() && domain.back() == '.') domain.pop_back();
            if (domain.empty()) continue;
            // ABP-style entries are stored as "||domain^" (the DNS engine strips
            // the markers when it loads the gravity table) so the database keeps
            // track of where an entry came from. Validate the bare domain in
            // between - checking the marked form would count every ABP entry as
            // an invalid domain and leave the list with no domains at all.
            std::string candidate = domain;
            if (starts_with(candidate, "||")) candidate = candidate.substr(2);
            while (!candidate.empty() && candidate.back() == '^') candidate.pop_back();
            if (local_hostnames().count(candidate)) continue;
            if (!is_valid_domain(candidate)) {
                ++result.invalid;
                continue;
            }
            values.push_back(cat("(", Db::quote(domain), ",", id, ")"));
            ++result.valid;
            if (values.size() >= 1000 && !flush()) return result;
        }
    }
    if (!flush()) return result;

    bool have_number = db.column_exists("adlist", "number");
    bool have_invalid = db.column_exists("adlist", "invalid_domains");
    bool have_abp = db.column_exists("adlist", "abp_entries");
    // The lists page shows when a subscription was last ingested as well as
    // how many domains it holds, so the adlist row is refreshed along with the
    // parsed entries. Domain lists (allow/deny) are not adlist rows.
    bool have_updated =
        abp_table && id > 0 && db.column_exists("adlist", "date_updated");
    if (have_number || have_invalid || have_abp || have_updated) {
        std::string sql = "UPDATE adlist SET ";
        std::vector<std::string> assignments;
        if (have_number) assignments.push_back("number = " + to_str(result.valid));
        if (have_invalid) assignments.push_back("invalid_domains = " + to_str(result.invalid));
        if (have_abp) assignments.push_back("abp_entries = " + to_str(result.abp));
        if (have_updated) assignments.push_back("date_updated = " + to_str(fsx::now_epoch()));
        sql += join(assignments, ", ");
        sql += " WHERE id = " + to_str(id) + ";";
        db.exec(sql);
    }

    result.ok = true;
    return result;
}

}  // namespace zanhole
