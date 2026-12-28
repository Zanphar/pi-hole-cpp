// SQLite access for the gravity database.
// Uses the sqlite3 shell bundled with zanhole-FTL (or a system sqlite3), exactly
// like the shell implementation did, and uses the native library when the port
// is built with SQLite3 development headers available.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#pragma once

#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace zanhole {

class Db {
  public:
    using Row = std::vector<std::string>;
    using Rows = std::vector<Row>;

    explicit Db(std::string path);

    const std::string& path() const { return path_; }

    bool exec(std::string_view sql, std::string* error = nullptr);
    bool exec_file(const std::filesystem::path& file, std::string* error = nullptr);
    std::optional<Rows> query(std::string_view sql, std::string* error = nullptr);
    std::optional<std::string> value(std::string_view sql, std::string* error = nullptr);
    std::optional<long long> integer(std::string_view sql, std::string* error = nullptr);
    bool import_csv(const std::filesystem::path& file, std::string_view table,
                    std::string* error = nullptr);
    bool column_exists(std::string_view table, std::string_view column);
    bool table_exists(std::string_view table);

    // SQL literal / identifier helpers.
    static std::string quote(std::string_view value);
    static std::string ident(std::string_view value);
    // The sqlite3 shell this port is configured to use. Empty when none is
    // found. Resolved on every call, so a value written after start-up is
    // honoured.
    static std::string sqlite_binary();
    static bool sqlite_available();
    // argv for a sqlite3 session against `database`, with the FTL subcommand
    // added when `binary` is the zanhole-FTL wrapper.
    static std::vector<std::string> shell_command(const std::string& binary,
                                                  const std::string& database);
    // The command `zanhole -g -r recover` runs, so it uses the configured shell
    // instead of one that happens to come first on PATH. Empty when none is
    // found.
    static std::vector<std::string> recover_command(const std::string& database);

  private:
    std::string path_;
};

// Shared sqlite3 shell lookup order: ZANHOLE_SQLITE, the sqlite3 installed
// beside the binaries (and Windows data/install directories), the zanhole-FTL
// wrapper when allow_ftl_wrapper is true, then sqlite3 from PATH. The current
// executable is never returned. Empty when none is found.
std::string resolve_sqlite3(bool allow_ftl_wrapper = true);

}  // namespace zanhole
