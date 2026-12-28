// SQLite access for the gravity database.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/db.hpp"

#include "zanhole/config.hpp"
#include "zanhole/core.hpp"
#include "zanhole/platform.hpp"

#include <vector>

namespace zanhole {

namespace {

bool is_ftl(const std::string& binary) { return contains(binary, "zanhole-FTL"); }

}  // namespace

std::string resolve_sqlite3(bool allow_ftl_wrapper) {
    const std::string forced = paths::env_or("ZANHOLE_SQLITE", "");
    if (!forced.empty()) return forced;

    const bool windows = platform::is_windows();
    const std::string sep = windows ? "\\" : "/";
    std::vector<std::string> candidates{
        paths::bin_dir() + sep + (windows ? "sqlite3.exe" : "sqlite3")};
    if (windows) {
        candidates.push_back(paths::data_dir() + "\\sqlite3.exe");
        candidates.push_back(paths::install_dir() + "\\sqlite3.exe");
    }
    for (const std::string& candidate : candidates) {
        if (fsx::is_file(candidate) && !iequals(candidate, platform::self_exe()))
            return candidate;
    }

    if (allow_ftl_wrapper) {
        if (windows) {
            const std::string wrapper = paths::ftl_binary();
            if (fsx::is_file(wrapper) && !iequals(wrapper, platform::self_exe()))
                return wrapper;
        } else if (has_command("zanhole-FTL")) {
            return std::string("zanhole-FTL");
        }
    }

    if (auto found = fsx::which("sqlite3")) {
        if (!iequals(found->string(), platform::self_exe())) return found->string();
    }
    return std::string();
}

std::string Db::sqlite_binary() { return resolve_sqlite3(true); }

std::vector<std::string> Db::shell_command(const std::string& binary,
                                           const std::string& database) {
    // sqlite3 rejects "-ni"; -batch is the non-interactive mode it accepts.
    if (is_ftl(binary)) return {binary, "sqlite3", "-batch", database};
    return {binary, "-batch", database};
}

std::vector<std::string> Db::recover_command(const std::string& database) {
    const std::string binary = sqlite_binary();
    if (binary.empty()) return {};
    std::vector<std::string> args = shell_command(binary, database);
    args.push_back(".recover");
    return args;
}

namespace {

// The sqlite3 shell is driven through dot-commands so both the FTL wrapper and
// a plain sqlite3 understand the invocation.
std::string shell_preamble() {
    std::string preamble = ".timeout 30000\n.headers off\n.mode list\n.separator \"";
    preamble += '\x1f';
    preamble += "\"\n";
    return preamble;
}

std::vector<std::string> parse_rows(const std::string& output) {
    std::vector<std::string> lines = split(output, '\n');
    if (!lines.empty() && lines.back().empty()) lines.pop_back();
    return lines;
}

}  // namespace

Db::Db(std::string path) : path_(std::move(path)) {}

bool Db::sqlite_available() { return !sqlite_binary().empty(); }

std::string Db::quote(std::string_view value) {
    std::string out = "'";
    for (char c : value) {
        if (c == '\'')
            out += "''";
        else if (c == '\0')
            out += ' ';
        else
            out += c;
    }
    out += '\'';
    return out;
}

std::string Db::ident(std::string_view value) {
    std::string out = "\"";
    for (char c : value) {
        if (c == '"')
            out += "\"\"";
        else if (c == '\0')
            out += ' ';
        else
            out += c;
    }
    out += '"';
    return out;
}

bool Db::exec(std::string_view sql, std::string* error) {
    std::string binary = Db::sqlite_binary();
    if (binary.empty()) {
        if (error) *error = "no sqlite3 implementation available (zanhole-FTL or sqlite3)";
        return false;
    }
    std::string script = shell_preamble();
    script.append(sql);
    script += ";\n";
    Proc proc = run(shell_command(binary, path_), script);
    if (!proc.ok()) {
        if (error) *error = trim(proc.err.empty() ? proc.out : proc.err);
        return false;
    }
    return true;
}

bool Db::exec_file(const std::filesystem::path& file, std::string* error) {
    auto content = fsx::read_file(file);
    if (!content) {
        if (error) *error = cat("cannot read ", file.string());
        return false;
    }
    return exec(*content, error);
}

std::optional<Db::Rows> Db::query(std::string_view sql, std::string* error) {
    std::string binary = Db::sqlite_binary();
    if (binary.empty()) {
        if (error) *error = "no sqlite3 implementation available (zanhole-FTL or sqlite3)";
        return std::nullopt;
    }
    std::string script = shell_preamble();
    script.append(sql);
    script += ";\n";
    Proc proc = run(shell_command(binary, path_), script);
    if (!proc.ok()) {
        if (error) *error = trim(proc.err.empty() ? proc.out : proc.err);
        return std::nullopt;
    }
    Rows rows;
    for (const auto& line : parse_rows(proc.out)) {
        std::string cleaned = line;
        if (!cleaned.empty() && cleaned.back() == '\r') cleaned.pop_back();
        rows.push_back(split(cleaned, '\x1f'));
    }
    return rows;
}

std::optional<std::string> Db::value(std::string_view sql, std::string* error) {
    auto rows = query(sql, error);
    if (!rows || rows->empty() || (*rows)[0].empty()) return std::nullopt;
    return (*rows)[0][0];
}

std::optional<long long> Db::integer(std::string_view sql, std::string* error) {
    auto text = value(sql, error);
    if (!text) return std::nullopt;
    long long out = 0;
    if (!parse_ll(*text, out)) return std::nullopt;
    return out;
}

bool Db::import_csv(const std::filesystem::path& file, std::string_view table,
                    std::string* error) {
    std::string binary = Db::sqlite_binary();
    if (binary.empty()) {
        if (error) *error = "no sqlite3 implementation available (zanhole-FTL or sqlite3)";
        return false;
    }
    // The sqlite3 shell treats a backslash inside a quoted dot-command argument
    // as an escape, which would turn C:\Users into C:Users, so the path is given
    // to it with forward slashes.
    std::string script = ".timeout 30000\n.mode csv\n.import \"";
    for (char c : file.generic_string()) {
        if (c == '"')
            script += "\"\"";
        else if (c == '\\')
            script += "\\\\";
        else
            script += c;
    }
    script += "\" ";
    script += ident(table);
    script += "\n";
    Proc proc = run(shell_command(binary, path_), script);
    if (!proc.ok()) {
        if (error) *error = trim(proc.err.empty() ? proc.out : proc.err);
        return false;
    }
    return true;
}

bool Db::column_exists(std::string_view table, std::string_view column) {
    std::string sql = cat("SELECT EXISTS(SELECT * FROM pragma_table_info(", quote(table),
                          ") WHERE name=", quote(column), ");");
    auto result = value(sql);
    return result && *result == "1";
}

bool Db::table_exists(std::string_view table) {
    std::string sql = cat("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=",
                          quote(table), ";");
    auto result = integer(sql);
    return result && *result > 0;
}

}  // namespace zanhole
