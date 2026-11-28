// Gravity database schema migration (replaces gravity-db.sh).
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/gravity.hpp"

#include "zanhole/config.hpp"
#include "zanhole/core.hpp"

#include <iostream>

namespace zanhole {

bool upgrade_gravity_db(const std::string& database, std::string* error) {
    if (!fsx::exists(database)) return true;

    Db db(database);
    auto version_value = db.value("SELECT \"value\" FROM \"info\" WHERE \"property\" = 'version';");
    if (!version_value) {
        if (error) *error = "unable to read gravity database version";
        return false;
    }
    long long version = 0;
    if (!parse_ll(*version_value, version)) {
        if (error) *error = "invalid gravity database version: " + *version_value;
        return false;
    }

    const std::string directory = paths::templates_dir() + "/migrations";
    while (version < kGravitySchemaVersion) {
        std::string file = cat(directory, "/", version, "_to_", version + 1, ".sql");
        std::cout << "  " << col::info() << " Upgrading gravity database from version "
                  << version << " to " << version + 1 << "\n";
        if (!fsx::exists(file)) {
            if (error) *error = cat("missing migration script ", file);
            return false;
        }
        std::string sql_error;
        if (!db.exec_file(file, &sql_error)) {
            if (error) *error = sql_error;
            return false;
        }
        ++version;
    }
    return true;
}

}  // namespace zanhole
