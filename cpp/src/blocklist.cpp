// Recording the shipped default blocklists.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/blocklist.hpp"

#include "zanhole/core.hpp"
#include "zanhole/db.hpp"

#include <string>

namespace zanhole {
namespace {

bool list_file_has(const std::string& list_file, const std::string& address) {
    const auto text = fsx::read_file(list_file);
    return text && contains(*text, address);
}

// Adds the address to the file the gravity run migrates, unless it is there
// already.
bool add_to_list_file(const std::string& list_file, const std::string& address) {
    if (list_file_has(list_file, address)) return true;
    std::string text = fsx::read_file(list_file).value_or(std::string());
    if (!text.empty() && text.back() != '\n') text.push_back('\n');
    text += address + "\n";
    return fsx::write_file(list_file, text, 0644);
}

}  // namespace

DefaultBlocklist record_default_blocklist(const std::string& list_file,
                                          const std::string& database,
                                          const std::string& address) {
    if (Db::sqlite_available() && fsx::is_file(database)) {
        Db db(database);
        const std::string quoted = Db::quote(address);
        // A failed lookup means the database has no usable adlist table, which
        // is not an error here: the file below carries the subscription and the
        // gravity run migrates it once the database can take it.
        if (auto present = db.integer(
                cat("SELECT COUNT(*) FROM adlist WHERE address = ", quoted, ";"))) {
            if (*present > 0) return DefaultBlocklist::already_present;
            const long long now = fsx::now_epoch();
            if (db.exec(cat("INSERT INTO adlist "
                            "(address, enabled, date_added, date_modified, comment, type) "
                            "VALUES (",
                            quoted, ", 1, ", now, ", ", now, ", 'Default blocklist', 0);"))) {
                if (auto id = db.integer(cat("SELECT id FROM adlist WHERE address = ", quoted,
                                             " LIMIT 1;")))
                    db.exec(cat("INSERT OR IGNORE INTO adlist_by_group "
                                "(adlist_id, group_id) VALUES (",
                                *id, ", 0);"));
                return DefaultBlocklist::recorded_in_database;
            }
        }
    }

    const bool had_it = list_file_has(list_file, address);
    if (!add_to_list_file(list_file, address)) return DefaultBlocklist::could_not_record;
    return had_it ? DefaultBlocklist::already_present
                  : DefaultBlocklist::recorded_in_list_file;
}

}  // namespace zanhole
