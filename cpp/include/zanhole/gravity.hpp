// Gravity blocklist parsing and database migration.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#pragma once

#include <string>
#include <string_view>

#include "zanhole/db.hpp"

namespace zanhole {

struct ListParseResult {
    bool ok = false;
    long long valid = 0;
    long long invalid = 0;
    long long abp = 0;
    std::string error;
};

// Parses a hosts-format, plain-domain, or ABP blocklist into gravity/antigravity.
ListParseResult parse_list_file(Db& db, const std::string& table, const std::string& path,
                                long long adlist_id, const std::string& url);

bool is_valid_domain(std::string_view domain);
bool looks_like_ip(std::string_view token);
std::string url_host(std::string_view url);
std::string sanitize_filename(std::string_view name);

// The gravity.db schema this build writes, upgrades to and reads.
inline constexpr long long kGravitySchemaVersion = 24;

// Applies every missing migration up to the current schema version.
bool upgrade_gravity_db(const std::string& database, std::string* error = nullptr);

}  // namespace zanhole
