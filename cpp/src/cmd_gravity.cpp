// Gravity: build gravity.db from configured blocklists (replaces gravity.sh).
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/commands.hpp"
#include "zanhole/config.hpp"
#include "zanhole/core.hpp"
#include "zanhole/db.hpp"
#include "zanhole/dns.hpp"
#include "zanhole/gravity.hpp"
#include "zanhole/net.hpp"
#include "zanhole/platform.hpp"

#include <chrono>
#include <iomanip>
#include <iostream>
#include <regex>
#include <set>
#include <sstream>
#include <thread>

#if !defined(_WIN32)
#include <sys/statvfs.h>
#endif

namespace zanhole {

namespace {

struct GravityContext {
    std::string zanhole_dir;
    std::string gravity_db;
    std::string gravity_db_default;
    std::string gravity_temp;
    std::string gravity_dir;
    std::string gravity_old;
    std::string backup_dir;
    std::string backup_file;
    std::string lists_cache;
    std::string schema;
    std::string copy_sql;
    std::string tmp_dir;
    bool force = false;
    bool timed = false;
    bool download_done = false;
    std::set<std::string> active_domains;
    std::set<std::string> saved_files;
};

std::string self_executable() { return platform::self_exe(); }

bool zanhole_user_exists() {
    static const bool exists = [] {
        Proc proc = run({"getent", "passwd", "zanhole"});
        return proc.ok();
    }();
    return exists;
}

GravityContext make_context() {
    GravityContext ctx;
    ctx.zanhole_dir = paths::config_dir();
    ctx.gravity_db = cfg::gravity_db();
    ctx.gravity_db_default = ctx.zanhole_dir + "/gravity.db";
    ctx.gravity_temp = ctx.gravity_db + "_temp";
    ctx.gravity_dir = std::filesystem::path(ctx.gravity_db).parent_path().string();
    if (ctx.gravity_dir.empty()) ctx.gravity_dir = ".";
    ctx.gravity_old = ctx.gravity_dir + "/gravity_old.db";
    ctx.backup_dir = ctx.gravity_dir + "/gravity_backups";
    ctx.backup_file = ctx.backup_dir + "/gravity.db";
    ctx.lists_cache = ctx.gravity_dir + "/listsCache";
    ctx.schema = paths::templates_dir() + "/gravity.db.sql";
    ctx.copy_sql = paths::templates_dir() + "/gravity_copy.sql";
    ctx.tmp_dir = cfg::gravity_tmp_dir();

    if (!fsx::is_dir(ctx.tmp_dir) || !fsx::is_writable(ctx.tmp_dir)) {
        std::error_code ec;
        const std::filesystem::path fallback = std::filesystem::temp_directory_path(ec);
        const std::string fallback_dir = ec ? std::string("/tmp") : fallback.string();
        std::cout << "  " << col::red() << "Gravity temporary directory \"" << ctx.tmp_dir
                  << "\" does not exist or is not writable, falling back to " << fallback_dir
                  << ". " << col::nc() << "\n";
        ctx.tmp_dir = fallback_dir;
    }
    return ctx;
}

long long now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

template <typename F>
auto timeit(GravityContext& ctx, F&& fn) -> decltype(fn()) {
    long long start = now_ms();
    auto result = fn();
    if (ctx.timed) {
        long long elapsed = now_ms() - start;
        std::ostringstream os;
        os << "  " << col::blue() << "--> took " << elapsed / 1000 << "." << std::setw(3)
           << std::setfill('0') << elapsed % 1000 << " seconds" << col::nc() << "\n";
        std::cout << os.str();
    }
    return result;
}

void fix_permissions(const std::string& path) {
    if (zanhole_user_exists() && has_command("chown")) {
        run({"chown", "zanhole:zanhole", path});
        run({"chown", "zanhole:zanhole",
             std::filesystem::path(path).parent_path().string()});
    }
    fsx::chmod_path(path, 0664);
}

void cleanup(GravityContext& ctx, bool error);

bool generate_database(GravityContext& ctx, const std::string& path) {
    Db db(path);
    std::string error;
    if (!db.exec_file(ctx.schema, &error)) {
        std::cout << "   " << col::cross() << " Unable to create " << path << "\n";
        std::cout << "  " << col::cross() << " " << error << "\n";
        cleanup(ctx, true);
        return false;
    }
    fix_permissions(path);
    return true;
}

bool build_tree(GravityContext& ctx, const std::string& table) {
    std::string str = "Building " + table + " tree";
    std::cout << "  " << col::info() << " " << str << "...";
    std::cout.flush();

    Db temp(ctx.gravity_temp);
    std::string error;
    std::string sql = cat("CREATE INDEX idx_", table, " ON ", table, " (domain, adlist_id);");
    if (!temp.exec(sql, &error)) {
        std::cout << "\n  " << col::cross() << " Unable to build " << table << " tree in "
                  << ctx.gravity_temp << "\n";
        std::cout << "  " << col::cross() << " " << error << "\n";
        std::cout << "  " << col::info()
                  << " If you have a large amount of domains, make sure your Zan-hole has enough "
                     "RAM available\n";
        cleanup(ctx, true);
        return false;
    }
    std::cout << col::over() << "  " << col::tick() << " " << str << "\n";
    return true;
}

void rotate_backups(GravityContext& ctx) {
    for (int i = 9; i >= 1; --i) {
        std::string from = ctx.backup_file + "." + to_str(i);
        std::string to = ctx.backup_file + "." + to_str(i + 1);
        if (fsx::exists(from)) fsx::rename_path(from, to);
    }
}

bool swap_databases(GravityContext& ctx) {
    std::string str = "Swapping databases";
    std::cout << "  " << col::info() << " " << str << "...";
    std::cout.flush();

    bool keep_old = false;
    if (fsx::is_file(ctx.gravity_db)) {
#if !defined(_WIN32)
        struct statvfs info {};
        if (::statvfs(ctx.gravity_dir.c_str(), &info) == 0) {
            std::uintmax_t blocks = (fsx::file_size(ctx.gravity_db) + 511) / 512;
            keep_old = info.f_bavail > blocks * 2;
        }
#else
        keep_old = true;
#endif
        if (keep_old) fsx::copy_file(ctx.gravity_db, ctx.gravity_old);
    }

    if (fsx::is_file(ctx.gravity_db)) {
        Db current(ctx.gravity_db);
        std::string error;
        if (!current.exec("DROP TABLE IF EXISTS gravity; DROP TABLE IF EXISTS antigravity; VACUUM;",
                          &error)) {
            std::cout << "\n  " << col::cross() << " Unable to clean current database for backup\n";
            std::cout << "  " << col::cross() << " " << error << "\n";
        } else {
            if (!fsx::is_dir(ctx.backup_dir)) {
                fsx::mkdir_p(ctx.backup_dir, 0755);
                if (zanhole_user_exists() && has_command("chown"))
                    run({"chown", "zanhole:zanhole", ctx.backup_dir});
            }
            rotate_backups(ctx);
            // Copy rather than move: the new database is renamed over this one
            // below, so a power cut during the swap can never leave the machine
            // with no gravity.db at all (which would block nothing after the
            // reboot).
            if (!fsx::copy_file(ctx.gravity_db, ctx.backup_file + ".1"))
                std::cout << "\n  " << col::cross()
                          << " Unable to back up the current database\n";
        }
    }

    if (!fsx::rename_path(ctx.gravity_temp, ctx.gravity_db)) {
        std::cout << "\n  " << col::cross() << " Unable to move new database into place\n";
        cleanup(ctx, true);
        return false;
    }
    fix_permissions(ctx.gravity_db);
    std::cout << col::over() << "  " << col::tick() << " " << str << "\n";
    if (keep_old) std::cout << "  " << col::tick() << " The old database remains available\n";
    return true;
}

bool update_gravity_timestamp(GravityContext& ctx) {
    Db temp(ctx.gravity_temp);
    std::string error;
    if (!temp.exec(
            "INSERT OR REPLACE INTO info (property,value) VALUES ('updated',"
            "cast(strftime('%s','now') as int));",
            &error)) {
        std::cout << "\n  " << col::cross() << " Unable to update gravity timestamp in database "
                  << ctx.gravity_temp << "\n";
        std::cout << "  " << col::cross() << " " << error << "\n";
        cleanup(ctx, true);
        return false;
    }
    return true;
}

std::string csv_escape(const std::string& value) {
    std::string out;
    for (char c : value) {
        if (c == '"')
            out += "\"\"";
        else
            out += c;
    }
    return out;
}

bool database_table_from_file(GravityContext& ctx, const std::string& table,
                              const std::string& src) {
    std::string table_name = table;
    std::string list_type;
    if (table == "whitelist") {
        list_type = "0";
        table_name = "domainlist";
    } else if (table == "blacklist") {
        list_type = "1";
        table_name = "domainlist";
    } else if (table == "regex") {
        list_type = "3";
        table_name = "domainlist";
    }

    long long rowid = 1;
    if (table_name == "domainlist") {
        Db db(ctx.gravity_db);
        rowid = db.integer("SELECT MAX(id) FROM domainlist;").value_or(0) + 1;
    }
    const long long timestamp = fsx::now_epoch();

    auto content = fsx::read_file(src);
    if (!content) return false;
    std::string csv;
    for (const auto& raw_line : split(*content, '\n')) {
        std::string domain = trim(raw_line);
        if (domain.empty() || domain[0] == '#') continue;
        if (table_name == "adlist") {
            csv += cat(rowid, ",\"", csv_escape(domain), "\",1,", timestamp, ",", timestamp,
                       ",\"Migrated from ", csv_escape(src), "\",,0,0,0,0,0\n");
        } else {
            csv += cat(rowid, ",", list_type, ",\"", csv_escape(domain), "\",1,", timestamp, ",",
                       timestamp, ",\"Migrated from ", csv_escape(src), "\"\n");
        }
        ++rowid;
    }

    std::string tmp = fsx::temp_file("zanhole-migrate-", ".gravity");
    if (!fsx::write_file(tmp, csv, 0600)) return false;
    Db db(ctx.gravity_db);
    std::string error;
    bool okay = db.import_csv(tmp, table_name, &error);
    fsx::remove_file(tmp);
    if (!okay) {
        std::cout << "\n  " << col::cross() << " Unable to fill table " << table_name
                  << list_type << " in database " << ctx.gravity_db << "\n";
        std::cout << "  " << col::cross() << " " << error << "\n";
        cleanup(ctx, true);
        return false;
    }

    std::string backup_dir = ctx.zanhole_dir + "/migration_backup";
    fsx::mkdir_p(backup_dir, 0755);
    std::string backup_file = backup_dir + "/" + std::filesystem::path(src).filename().string();
    if (!fsx::rename_path(src, backup_file))
        std::cout << "  " << col::cross() << " Unable to backup " << src << " to " << backup_dir
                  << "\n";
    return true;
}

bool migrate_to_database(GravityContext& ctx) {
    if (!fsx::exists(ctx.gravity_db)) {
        std::cout << "  " << col::info() << " Creating new gravity database\n";
        if (!generate_database(ctx, ctx.gravity_db)) return false;
        std::string error;
        if (!upgrade_gravity_db(ctx.gravity_db, &error)) {
            std::cout << "   " << col::cross() << " Error upgrading gravity database: " << error
                      << "\n";
            return false;
        }

        struct LegacyFile {
            const char* table;
            std::string path;
        };
        std::vector<LegacyFile> legacy = {
            {"adlist", ctx.zanhole_dir + "/adlists.list"},
            {"blacklist", ctx.zanhole_dir + "/blacklist.txt"},
            {"whitelist", ctx.zanhole_dir + "/whitelist.txt"},
            {"regex", ctx.zanhole_dir + "/regex.list"},
        };
        for (const auto& entry : legacy) {
            if (!fsx::exists(entry.path)) continue;
            std::cout << "  " << col::info() << " Migrating content of " << entry.path
                      << " into new database\n";
            if (!database_table_from_file(ctx, entry.table, entry.path)) return false;
        }
    }
    std::string error;
    if (!upgrade_gravity_db(ctx.gravity_db, &error)) {
        std::cout << "   " << col::cross() << " Unable to upgrade gravity database: " << error
                  << "\n";
        return false;
    }
    return true;
}

bool migrate_lists_cache(GravityContext& ctx) {
    if (fsx::is_dir(ctx.lists_cache)) return true;

    std::string str = "Migrating the list's cache directory to new location";
    std::cout << "  " << col::info() << " " << str << "...";
    std::cout.flush();
    fsx::mkdir_p(ctx.lists_cache, 0755);
    if (zanhole_user_exists() && has_command("chown"))
        run({"chown", "zanhole:zanhole", ctx.lists_cache});

    bool migrated = false;
    for (const auto& entry : fsx::list_dir(ctx.zanhole_dir)) {
        std::string name = entry.filename().string();
        if (!starts_with(name, "list.")) continue;
        if (fsx::rename_path(entry.string(), ctx.lists_cache + "/" + name)) migrated = true;
    }

    auto fix_sha1 = [&](const std::string& from) {
        for (const auto& entry : fsx::list_dir(ctx.lists_cache)) {
            if (!ends_with(entry.filename().string(), ".sha1")) continue;
            auto data = fsx::read_file(entry);
            if (!data) continue;
            std::string updated = replace_all(*data, from, ctx.lists_cache + "/");
            if (updated != *data) fsx::write_file(entry, updated, 0644);
        }
    };
    fix_sha1(ctx.zanhole_dir + "/");

    std::string old_cache = ctx.zanhole_dir + "/listsCache";
    // Compare real paths: zanhole_dir and the gravity directory can be the same
    // directory written with different separators (C:\...\etc vs C:/.../etc).
    // A plain string compare made the legacy cleanup below delete the cache
    // directory that was just created, so every list was then skipped.
    std::error_code current_error;
    std::error_code legacy_error;
    const auto current_cache = std::filesystem::weakly_canonical(ctx.lists_cache, current_error);
    const auto legacy_cache = std::filesystem::weakly_canonical(old_cache, legacy_error);
    const bool different_directories =
        current_error || legacy_error || current_cache != legacy_cache;
    if (different_directories && fsx::is_dir(old_cache)) {
        for (const auto& entry : fsx::list_dir(old_cache)) {
            if (fsx::rename_path(entry.string(),
                                 ctx.lists_cache + "/" + entry.filename().string()))
                migrated = true;
        }
        fix_sha1(old_cache + "/");
        fsx::remove_file(old_cache);
    }

    std::cout << col::over() << "  " << (migrated ? col::tick() : col::cross()) << " " << str
              << "\n";
    return true;
}

bool restore_backup(GravityContext& ctx, int number) {
    std::string filename = ctx.backup_file + "." + to_str(number);
    if (!fsx::exists(filename)) {
        std::cout << "  " << col::cross() << " Backup no. " << number << " not available\n";
        return false;
    }

    std::cout << "  " << col::info() << " Attempting to restore previous database from backup no. "
              << number << "\n";
    fsx::copy_file(filename, ctx.gravity_db);

    std::string copy_sql = fsx::read_file(ctx.copy_sql).value_or("");
    // The template attaches the POSIX default path; point it at the real
    // database (C:\\ProgramData\\... on Windows) before running it, otherwise
    // the OLD schema never attaches and every copy statement fails.
    copy_sql = replace_all(copy_sql, "/etc/zanhole/gravity.db", ctx.gravity_db);
    if (ctx.gravity_db != ctx.gravity_db_default)
        copy_sql = replace_all(copy_sql, ctx.gravity_db_default, ctx.gravity_db);

    Db temp(ctx.gravity_temp);
    std::string error;
    if (!temp.exec(copy_sql, &error)) {
        std::cout << "\n  " << col::cross() << " Unable to copy data from " << ctx.gravity_db
                  << " to " << ctx.gravity_temp << "\n";
        std::cout << "  " << col::cross() << " " << error << "\n";
        return false;
    }

    std::string timestamp = fsx::file_mtime_human(filename);
    temp.exec("INSERT OR REPLACE INTO info (property,value) VALUES ('gravity_restored'," +
              Db::quote(timestamp) + ");");
    std::cout << "  " << col::tick() << " Successfully restored from backup (" << filename
              << " at " << timestamp << ")\n";
    return true;
}

void set_adlist_status(GravityContext& ctx, long long id, int status) {
    Db temp(ctx.gravity_temp);
    if (!temp.column_exists("adlist", "status")) return;
    std::string error;
    if (!temp.exec(cat("UPDATE adlist SET status = ", status, " WHERE id = ", id, ";"), &error)) {
        std::cout << "\n  " << col::cross() << " Unable to update status of adlist with ID " << id
                  << " in database " << ctx.gravity_temp << "\n";
        std::cout << "  " << col::cross() << " " << error << "\n";
        cleanup(ctx, true);
    }
}

void set_adlist_number(GravityContext& ctx, long long id, long long number, long long invalid) {
    Db temp(ctx.gravity_temp);
    if (!temp.column_exists("adlist", "number")) return;
    std::string error;
    if (!temp.exec(cat("UPDATE adlist SET number = ", number, ", invalid_domains = ", invalid,
                       " WHERE id = ", id, ";"),
                   &error)) {
        std::cout << "\n  " << col::cross() << " Unable to update number of domains in adlist with "
                  << "ID " << id << " in database " << ctx.gravity_temp << "\n";
        std::cout << "  " << col::cross() << " " << error << "\n";
        cleanup(ctx, true);
    }
}

void compare_lists(GravityContext& ctx, long long adlist_id, const std::string& target) {
    std::string checksum_file = target + ".sha1";
    auto content = fsx::read_file(target);
    if (!content) return;
    std::string digest = Sha1::hex(*content);

    bool unchanged = false;
    if (fsx::has_content(checksum_file)) {
        auto stored = fsx::read_file(checksum_file);
        if (stored) {
            auto fields = split_ws(*stored);
            unchanged = !fields.empty() && fields[0] == digest;
        }
    }

    fsx::write_file(checksum_file, digest + "  " + target + "\n", 0644);
    fix_permissions(checksum_file);

    if (!fsx::has_content(checksum_file)) {
        set_adlist_status(ctx, adlist_id, 1);
        return;
    }
    if (unchanged) {
        std::cout << "  " << col::info() << " List stayed unchanged\n";
        set_adlist_status(ctx, adlist_id, 2);
    } else {
        if (fsx::file_size(checksum_file) > 0 && fsx::exists(target))
            std::cout << "  " << col::info() << " List has been updated\n";
        set_adlist_status(ctx, adlist_id, 1);
    }
}

void apply_blocked_resolver(const std::string& url, const std::string& domain,
                            HttpOptions& options) {
    if (domain.empty()) return;
    if (platform::is_windows()) return;
    std::string mode = cfg::get("dns.blocking.mode", "NULL");
    bool blocked = false;
    Proc lookup = run({"dig", "+short", domain});

    if (mode == "NXDOMAIN") {
        Proc full = run({"dig", domain});
        blocked = contains(full.out, "NXDOMAIN");
    } else if (mode == "NODATA") {
        Proc full = run({"dig", domain});
        blocked = contains(full.out, "NOERROR") && trim(lookup.out).empty();
    } else if (mode == "IP" || mode == "IP-NODATA-AAAA") {
        std::string ip = trim(lookup.out);
        if (!ip.empty()) {
            Proc addresses = run({"ip", "a"});
            blocked = contains(addresses.out, "inet " + ip) || contains(addresses.out, "inet6 " + ip);
        }
    } else {
        blocked = contains(lookup.out, "0.0.0.0");
    }
    if (!blocked) return;

    std::string upstreams = cfg::get("dns.upstreams");
    std::size_t open = upstreams.find('[');
    std::size_t close = upstreams.find(']');
    std::string first = upstreams;
    if (open != std::string::npos)
        first = upstreams.substr(open + 1, close == std::string::npos ? std::string::npos
                                                                      : close - open - 1);
    first = trim(split(first, ',')[0]);
    first = trim(first.substr(0, first.find('#') == std::string::npos ? first.size()
                                                                     : first.find('#')));

    std::string port = "53";
    std::size_t hash = upstreams.find('#');
    if (hash != std::string::npos) {
        port.clear();
        for (std::size_t i = hash + 1; i < upstreams.size() && std::isdigit(
                 static_cast<unsigned char>(upstreams[i])); ++i)
            port += upstreams[i];
        if (port.empty()) port = "53";
    }
    if (first.empty()) return;

    Proc resolved = run({"dig", "@" + first, "-p", port, "+short", domain});
    std::string address = trim(resolved.out);
    auto lines = split(address, '\n');
    if (!lines.empty()) address = trim(lines.back());
    if (address.empty()) return;

    std::string target_port = starts_with(url, "https") ? "443" : "80";
    options.resolve = domain + ":" + target_port + ":" + address;
    std::cout << col::over() << "  " << col::cross() << " Status: " << domain
              << " is blocked by one of your lists. Using DNS server " << first << "#" << port
              << " instead\n";
    std::cout << "  " << col::info() << " Status: Pending...";
    std::cout.flush();
}

bool download_one(GravityContext& ctx, const std::string& url, long long adlist_id,
                  const std::string& save_location, const std::string& table,
                  const std::string& domain) {
    const bool local = starts_with(url, "file:");
    std::string body;
    bool success = false;
    bool done = false;
    long status = 0;

    std::cout << "  " << col::info() << " Status: Pending...";
    std::cout.flush();

    if (local) {
        // file:///C:/path, file://C:/path and file:/path all name the same
        // local file; the extra slashes used to leave a leading "/C:/..."
        // that never exists. UNC paths (//server/share) stay untouched.
        std::string file_path = url.substr(5);
#if defined(_WIN32)
        const std::size_t first = file_path.find_first_not_of("/\\");
        if (first != std::string::npos && first + 1 < file_path.size() &&
            std::isalpha(static_cast<unsigned char>(file_path[first])) &&
            file_path[first + 1] == ':')
            file_path = file_path.substr(first);
#else
        if (starts_with(file_path, "//")) file_path = file_path.substr(2);
#endif
        if (!fsx::is_file(file_path)) {
            std::cout << col::over() << "  " << col::cross() << " " << file_path
                      << " does not exist\n";
        } else if (!fsx::is_readable(file_path)) {
            std::cout << col::over() << "  " << col::cross()
                      << " Cannot read file (user '" << current_user()
                      << "' lacks read permission)\n";
        } else {
            std::cout << col::over() << "  " << col::info() << " Using local file " << file_path
                      << "\n";
            auto content = fsx::read_file(file_path);
            if (content && !content->empty()) {
                body = *content;
                std::cout << col::over() << "  " << col::tick()
                          << " Status: Retrieval successful\n";
                success = true;
            } else {
                std::cout << col::over() << "  " << col::cross()
                          << " Status: Retrieval failed / empty list\n";
            }
        }
    } else if (!(starts_with(url, "http") || starts_with(url, "ftp") ||
                 starts_with(url, "sftp"))) {
        std::cout << col::over() << "  " << col::cross()
                  << " Status: Invalid protocol specified. Ignoring list.\n";
        std::cout << "      Ensure your URL starts with a valid protocol like http:// , "
                     "https:// or file:// .\n";
    } else {
        HttpOptions options;
        options.connect_timeout = 10;
        options.fail_on_error = true;
        options.compressed = true;
        options.insecure = true;
        options.follow = true;
        options.etag_save = save_location + ".etag";
        if (fsx::exists(save_location + ".etag")) options.etag_compare = save_location + ".etag";
        if (fsx::exists(save_location)) options.if_modified_since_file = save_location;

        apply_blocked_resolver(url, domain, options);

        // A single failed lookup or dropped connection used to mark the whole
        // list as failed and shrink the gravity database for that run, so
        // temporary failures are retried a few times before giving up.
        constexpr int kDownloadAttempts = 3;
        HttpResponse response;
        for (int attempt = 1;; ++attempt) {
            response = http_request(url, options);
            status = response.status;
            body = response.body;
            if (attempt >= kDownloadAttempts || !retryable_http_failure(response)) break;
            std::cout << col::over() << "  " << col::info() << " Retrying download (attempt "
                      << attempt + 1 << " of " << kDownloadAttempts << ")...";
            std::cout.flush();
            std::this_thread::sleep_for(std::chrono::seconds(2 * attempt));
        }

        if (response.transport_ok()) {
            if (status == 200)
                std::cout << col::over() << "  " << col::tick() << " Status: Retrieval successful\n";
            else if (status == 304)
                std::cout << col::over() << "  " << col::tick() << " Status: No changes detected\n";
            else
                std::cout << col::over() << "  " << col::tick() << " Status: Success (http_code="
                          << col::cyan() << status << col::nc() << ")\n";
            success = true;
        } else {
            switch (status) {
                case 403:
                    std::cout << col::over() << "  " << col::cross() << " Status: Forbidden\n";
                    break;
                case 404:
                    std::cout << col::over() << "  " << col::cross() << " Status: Not found\n";
                    break;
                case 408:
                    std::cout << col::over() << "  " << col::cross() << " Status: Time-out\n";
                    break;
                case 451:
                    std::cout << col::over() << "  " << col::cross()
                              << " Status: Unavailable For Legal Reasons\n";
                    break;
                case 500:
                    std::cout << col::over() << "  " << col::cross()
                              << " Status: Internal Server Error\n";
                    break;
                case 504:
                    std::cout << col::over() << "  " << col::cross()
                              << " Status: Connection Timed Out (Gateway)\n";
                    break;
                case 521:
                    std::cout << col::over() << "  " << col::cross()
                              << " Status: Web Server Is Down (Cloudflare)\n";
                    break;
                case 522:
                    std::cout << col::over() << "  " << col::cross()
                              << " Status: Connection Timed Out (Cloudflare)\n";
                    break;
                default:
                    std::cout << col::over() << "  " << col::cross()
                              << " Status: Retrieval failed (exit_code=" << col::cyan()
                              << response.exit_code << col::nc() << " Msg: " << col::cyan()
                              << response.error << col::nc() << ")\n";
                    break;
            }
        }
    }

    Db temp(ctx.gravity_temp);
    if (success) {
        if (status == 304) {
            set_adlist_status(ctx, adlist_id, 2);
            parse_list_file(temp, table, save_location, adlist_id, url);
            done = true;
        } else if (!body.empty()) {
            if (!fsx::write_file(save_location, body, 0644)) {
                std::cout << "  " << col::cross() << " Unable to write " << save_location << "\n";
            } else {
                fix_permissions(save_location);
                compare_lists(ctx, adlist_id, save_location);
                if (fsx::exists(save_location + ".etag"))
                    fix_permissions(save_location + ".etag");
                ListParseResult parsed =
                    parse_list_file(temp, table, save_location, adlist_id, url);
                if (!parsed.ok)
                    std::cout << "  " << col::cross() << " Unable to parse " << save_location
                              << ": " << parsed.error << "\n";
                done = true;
            }
        } else {
            std::cout << "  " << col::info() << " Received empty file\n";
        }
    }

    if (!done) {
        if (fsx::is_readable(save_location)) {
            std::cout << "  " << col::cross() << " List download failed: " << col::green()
                      << "using previously cached list" << col::nc() << "\n";
            set_adlist_status(ctx, adlist_id, 3);
            parse_list_file(temp, table, save_location, adlist_id, url);
        } else {
            std::cout << "  " << col::cross() << " List download failed: " << col::red()
                      << "no cached list available" << col::nc() << "\n";
            set_adlist_number(ctx, adlist_id, 0, 0);
            set_adlist_status(ctx, adlist_id, 4);
        }
    }
    ctx.saved_files.insert(save_location);
    return done;
}

bool resolution_available() {
    if (has_command("getent")) {
        std::vector<std::string> argv;
        if (has_command("timeout"))
            argv = {"timeout", "4", "getent", "hosts", "raw.githubusercontent.com"};
        else
            argv = {"getent", "hosts", "raw.githubusercontent.com"};
        if (run(argv).ok()) return true;
    }
    if (has_command("nslookup")) {
        Proc proc = run({"nslookup", "raw.githubusercontent.com"});
        std::string out = lower(proc.out);
        if (proc.ok() && !contains(out, "can't find") && !contains(out, "nxdomain")) return true;
    }
    return !dns::system_first_a("raw.githubusercontent.com").empty();
}

bool check_dns_resolution() {
    if (resolution_available()) {
        std::cout << col::over() << "  " << col::tick() << " DNS resolution is available\n\n";
        return true;
    }
    std::cout << "  " << col::cross() << " DNS resolution is currently unavailable\n";
    std::string str = "Waiting up to 120 seconds for DNS resolution...";
    std::cout << "  " << col::info() << " " << str;
    std::cout.flush();

    for (int i = 0; i < 40; ++i) {
        if (resolution_available()) {
            std::cout << col::over() << "  " << col::tick() << " DNS resolution is available\n";
            return true;
        }
        std::cout << ".";
        std::cout.flush();
        std::this_thread::sleep_for(std::chrono::seconds(1));
    }
    std::cout << "   " << col::cross()
              << " No DNS resolution available. Please contact support.\n";
    return false;
}

bool download_blocklists(GravityContext& ctx) {
    std::cout << "  " << col::info() << " " << col::bold() << "Neutrino emissions detected"
              << col::nc() << "...\n";
    if (ctx.gravity_db != ctx.gravity_db_default)
        std::cout << "  " << col::info() << " Storing gravity database in " << col::bold()
                  << ctx.gravity_db << col::nc() << "\n";
    std::cout << "\n";

    std::string str = "Preparing new gravity database";
    std::cout << "  " << col::info() << " " << str << "...";
    std::cout.flush();
    fsx::remove_file(ctx.gravity_temp);
    Db temp(ctx.gravity_temp);
    std::string error;
    if (!temp.exec_file(ctx.schema, &error)) {
        std::cout << "\n  " << col::cross() << " Unable to create new database " << ctx.gravity_temp
                  << "\n";
        std::cout << "  " << col::cross() << " " << error << "\n";
        cleanup(ctx, true);
        return false;
    }
    std::cout << col::over() << "  " << col::tick() << " " << str << "\n";

    str = "Creating new gravity databases";
    std::cout << "  " << col::info() << " " << str << "...";
    std::cout.flush();

    std::string copy_sql = fsx::read_file(ctx.copy_sql).value_or("");
    // The template attaches the POSIX default path; point it at the real
    // database (C:\\ProgramData\\... on Windows) before running it, otherwise
    // the OLD schema never attaches and every copy statement fails.
    copy_sql = replace_all(copy_sql, "/etc/zanhole/gravity.db", ctx.gravity_db);
    if (ctx.gravity_db != ctx.gravity_db_default)
        copy_sql = replace_all(copy_sql, ctx.gravity_db_default, ctx.gravity_db);

    if (!temp.exec(copy_sql, &error)) {
        std::cout << "\n  " << col::cross() << " Unable to copy data from " << ctx.gravity_db
                  << " to " << ctx.gravity_temp << "\n";
        std::cout << "  " << col::cross() << " " << error << "\n";

        bool restored = false;
        if (fsx::is_dir(ctx.backup_dir)) {
            for (int i = 1; i <= 10; ++i) {
                if (restore_backup(ctx, i)) {
                    restored = true;
                    break;
                }
            }
        }
        if (!restored) {
            temp.exec("INSERT OR REPLACE INTO info (property,value) VALUES ('gravity_restored',"
                      "'failed');");
            std::cout << "   " << col::cross()
                      << " Unable to create gravity database. Please try again later. If the "
                         "problem persists, please contact support.\n";
            cleanup(ctx, true);
            return false;
        }
        std::cout << "  " << col::tick() << " " << str << "\n";
    } else {
        std::cout << col::over() << "  " << col::tick() << " " << str << "\n";
    }

    struct Source {
        std::string address;
        long long id = 0;
        long long type = 0;
        std::string domain;
    };
    std::vector<Source> sources;
    Db database(ctx.gravity_db);
    auto rows = database.query("SELECT address, id, type FROM vw_adlist;");
    if (rows) {
        for (const auto& row : *rows) {
            if (row.size() < 3) continue;
            Source source;
            source.address = row[0];
            parse_ll(row[1], source.id);
            parse_ll(row[2], source.type);
            source.domain = sanitize_filename(url_host(source.address));
            sources.push_back(std::move(source));
        }
    }

    // The list cache is where downloads are written; recreate it when it is
    // missing instead of skipping every subscription for lack of a directory.
    if (!fsx::is_dir(ctx.lists_cache)) fsx::mkdir_p(ctx.lists_cache, 0755);

    std::cout << col::over() << "  " << col::tick()
              << " Pulling blocklist source list into range\n";
    if (sources.empty()) {
        std::cout << "  " << col::info() << " No source list found, or it is empty\n\n";
    }

    bool compressed = false;
    Proc curl_version = run({"curl", "-V"});
    compressed = contains(curl_version.out, " libz");
    std::cout << "  " << col::info()
              << (compressed ? "Using libz compression" : "Libz compression not available")
              << "\n\n";

    const bool etag_support = curl_supports("etag-save");
    const std::regex invalid_url(R"([^a-zA-Z0-9:/?&%=~._();-])");

    for (const auto& source : sources) {
        std::string table = source.type == 0 ? "gravity" : "antigravity";
        std::string save_location =
            cat(ctx.lists_cache, "/list.", source.id, ".", source.domain, ".domains");
        ctx.active_domains.insert(save_location);

        std::string directory = std::filesystem::path(save_location).parent_path().string();
        if (!fsx::is_writable(directory)) {
            std::cout << "  " << col::cross() << " Unable to write to " << directory << "\n";
            std::cout << "      Please run zanhole -g as root\n\n";
            continue;
        }
        if (fsx::exists(save_location) && !fsx::is_writable(save_location)) {
            std::cout << "  " << col::cross() << " Unable to write to " << save_location << "\n";
            std::cout << "      Please run zanhole -g as root\n\n";
            continue;
        }

        std::cout << "  " << col::info() << " Target: " << source.address << "\n";

        std::string check_url = source.address;
        try {
            check_url = std::regex_replace(
                source.address, std::regex(R"(([^:/]*://)?([^/]+)@)"), "$1$2");
        } catch (const std::regex_error&) {
        }
        if (std::regex_search(check_url, invalid_url)) {
            std::cout << "  " << col::cross() << " Invalid Target\n";
        } else {
            if (!etag_support) {
                // ETag files are optional; plain requests still work.
            }
            timeit(ctx, [&] {
                return download_one(ctx, source.address, source.id, save_location, table,
                                    source.domain);
            });
        }
        std::cout << "\n";
    }

    ctx.download_done = true;
    return true;
}

void table_count(GravityContext& ctx, const std::string& table, const std::string& label) {
    Db temp(ctx.gravity_temp);
    auto count = temp.integer("SELECT COUNT(*) FROM " + table + ";").value_or(0);
    if (table == "gravity" || table == "antigravity") {
        auto unique = temp
                          .integer("SELECT COUNT(*) FROM (SELECT DISTINCT domain FROM " + table +
                                   ");")
                          .value_or(0);
        std::cout << "  " << col::info() << " Number of " << label << ": " << count << " ("
                  << col::bold() << unique << " unique domains" << col::nc() << ")\n";
        temp.exec("INSERT OR REPLACE INTO info (property,value) VALUES ('" + table +
                  "_count'," + to_str(unique) + ");");
    } else {
        std::cout << "  " << col::info() << " Number of " << label << ": " << count << "\n";
    }
}

void show_counts(GravityContext& ctx) {
    std::cout << "\n";
    table_count(ctx, "gravity", "gravity domains");
    table_count(ctx, "antigravity", "antigravity domains");
    table_count(ctx, "domainlist WHERE type = 1 AND enabled = 1", "exact denied domains");
    table_count(ctx, "domainlist WHERE type = 3 AND enabled = 1", "regex denied filters");
    table_count(ctx, "domainlist WHERE type = 0 AND enabled = 1", "exact allowed domains");
    table_count(ctx, "domainlist WHERE type = 2 AND enabled = 1", "regex allowed filters");
    std::cout << "\n";
}

bool optimize_database(GravityContext& ctx) {
    std::string str = "Optimizing database";
    std::cout << "  " << col::info() << " " << str << "...";
    std::cout.flush();
    Db temp(ctx.gravity_temp);
    std::string error;
    if (!temp.exec("PRAGMA analysis_limit=0; ANALYZE;", &error)) {
        std::cout << "\n  " << col::cross() << " Unable to optimize database " << ctx.gravity_temp
                  << "\n";
        std::cout << "  " << col::cross() << " " << error << "\n";
        cleanup(ctx, true);
        return false;
    }
    std::cout << col::over() << "  " << col::tick() << " " << str << "\n";
    return true;
}

bool database_recovery(GravityContext& ctx, bool force) {
    std::string str = "Checking integrity of existing gravity database (this can take a while)";
    std::cout << "  " << col::info() << " " << str << "...";
    std::cout.flush();

    Db database(ctx.gravity_db);
    std::string error;
    auto result = database.value("PRAGMA integrity_check;", &error);
    if (!result) result = error;
    bool integrity_ok = *result == "ok";

    if (integrity_ok) {
        std::cout << col::over() << "  " << col::tick() << " " << str
                  << " - no errors found\n";
        str = "Checking foreign keys of existing gravity database (this can take a while)";
        std::cout << "  " << col::info() << " " << str << "...";
        std::cout.flush();
        auto foreign = database.query("PRAGMA foreign_key_check;", &error);
        bool foreign_ok = foreign && foreign->empty();
        if (foreign_ok) {
            std::cout << col::over() << "  " << col::tick() << " " << str
                      << " - no errors found\n";
            if (!force) return true;
        } else {
            std::cout << col::over() << "  " << col::cross() << " " << str
                      << " - errors found:\n";
            if (foreign) {
                for (const auto& row : *foreign) std::cout << "  - " << join(row, "|") << "\n";
            }
        }
    } else {
        std::cout << col::over() << "  " << col::cross() << " " << str << " - errors found:\n";
        for (const auto& line : split(*result, '\n')) std::cout << "  - " << line << "\n";
    }

    str = "Trying to recover existing gravity database";
    std::cout << "  " << col::info() << " " << str << "...";
    std::cout.flush();

    std::string recovered = ctx.gravity_db + ".recovered";
    fsx::remove_file(recovered);

    // Use the shell the port is configured for, never one that merely comes
    // first on PATH: a damaged sqlite3.exe there once shadowed the working copy
    // and made every recovery fail with "the .recover command failed".
    std::vector<std::string> recover_args = Db::recover_command(ctx.gravity_db);
    if (recover_args.empty()) {
        std::cout << col::over() << "  " << col::cross() << " " << str
                  << " - no sqlite3 shell is configured or found\n";
        std::cout << "  " << col::cross() << " Recovery failed. Try \"zanhole -g -r recreate\" "
                                                "instead.\n";
        cleanup(ctx, true);
        return false;
    }
    Proc recover = run(recover_args);
    if (!recover.ok()) {
        std::cout << col::over() << "  " << col::cross() << " " << str
                  << " - .recover command failed\n";
        std::cout << "  " << col::cross() << " Recovery failed. Try \"zanhole -g -r recreate\" "
                                                "instead.\n";
        cleanup(ctx, true);
        return false;
    }

    Db recovered_db(recovered);
    std::string recover_error;
    if (!recovered_db.exec(recover.out, &recover_error)) {
        std::cout << col::over() << "  " << col::cross() << " " << str
                  << " - the following errors happened:\n";
        for (const auto& line : split(recover_error, '\n')) std::cout << "  - " << line << "\n";
        std::cout << "  " << col::cross() << " Recovery failed. Try \"zanhole -g -r recreate\" "
                                                "instead.\n";
        cleanup(ctx, true);
        return false;
    }

    std::cout << col::over() << "  " << col::tick() << " " << str << " - success\n";
    // Keep the damaged file as a copy so the recovered database can replace it
    // in one step instead of leaving no database in place between two renames.
    if (!fsx::copy_file(ctx.gravity_db, ctx.gravity_db + ".old"))
        std::cout << "  " << col::cross() << " Unable to keep a copy of the damaged database\n";
    fsx::rename_path(recovered, ctx.gravity_db);
    std::cout << " " << col::info() << " " << ctx.gravity_db << " has been recovered\n";
    std::cout << " " << col::info() << " The old " << ctx.gravity_db << " has been moved to "
              << ctx.gravity_db << ".old\n\n";
    return true;
}

void cleanup(GravityContext& ctx, bool error) {
    std::string str = "Cleaning up stray matter";
    std::cout << "  " << col::info() << " " << str << "...";
    std::cout.flush();

    for (const auto& entry : fsx::list_dir(ctx.zanhole_dir)) {
        std::string name = entry.filename().string();
        if (starts_with(name, "zanhole.") && ends_with(name, ".txt")) fsx::remove_file(entry);
        if (ends_with(name, ".tmp")) fsx::remove_file(entry);
    }
    for (const auto& entry : fsx::list_dir(ctx.tmp_dir)) {
        std::string name = entry.filename().string();
        if (ends_with(name, ".phgpb") || ends_with(name, ".gravity")) fsx::remove_file(entry);
    }

    if (ctx.download_done && fsx::is_dir(ctx.lists_cache)) {
        for (const auto& entry : fsx::list_dir(ctx.lists_cache)) {
            std::string name = entry.filename().string();
            if (!ends_with(name, ".domains")) continue;
            if (ctx.active_domains.count(entry.string())) continue;
            fsx::remove_file(entry);
            fsx::remove_file(entry.string() + ".sha1");
            fsx::remove_file(entry.string() + ".etag");
        }
    }

    fsx::remove_file(ctx.gravity_temp);
    std::cout << col::over() << "  " << col::tick() << " " << str << "\n";

    if (error) {
        cmd_status({});
    }
}

void print_repair_usage() {
    std::cout << "Usage: zanhole -g -r {recover,recreate}\n"
                 "Attempt to repair gravity database\n\n"
                 "Available options:\n"
                 "  zanhole -g -r recover        Try to recover a damaged gravity database file.\n"
                 "                              Zan-hole tries to restore as much as possible\n"
                 "                              from a corrupted gravity database.\n\n"
                 "  zanhole -g -r recover force  Zan-hole will run the recovery process even when\n"
                 "                              no damage is detected. This option is meant to be\n"
                 "                              a last resort. Recovery is a fragile task\n"
                 "                              consuming a lot of resources and shouldn't be\n"
                 "                              performed unnecessarily.\n\n"
                 "  zanhole -g -r recreate       Create a new gravity database file from scratch.\n"
                 "                              This will remove your existing gravity database\n"
                 "                              and create a new file from scratch. If you still\n"
                 "                              have the migration backup created when migrating\n"
                 "                              to Zan-hole v5.0, Zan-hole will import these files.\n";
}

}  // namespace

int cmd_gravity(const std::vector<std::string>& args) {
    GravityContext ctx = make_context();

    // Windows has no zanhole service user and ships a sudo.exe that does not
    // understand `-u`; run gravity in-process as the administrator instead.
    if (!platform::is_windows() && is_root() && has_command("sudo")) {
        if (zanhole_user_exists() && has_command("chown"))
            run({"chown", "zanhole:zanhole", ctx.zanhole_dir});
        std::vector<std::string> argv{"sudo", "-u", "zanhole", self_executable(), "-g"};
        argv.insert(argv.end(), args.begin(), args.end());
        return run_inherit(argv);
    }

    bool recover = false;
    bool recreate = false;
    bool recover_force = false;

    for (std::size_t i = 0; i < args.size(); ++i) {
        const std::string& arg = args[i];
        if (arg == "-f" || arg == "--force") {
            ctx.force = true;
        } else if (arg == "-t" || arg == "--timeit") {
            ctx.timed = true;
        } else if (arg == "-r" || arg == "--repair") {
            if (i + 1 < args.size()) {
                if (args[i + 1] == "recover")
                    recover = true;
                else if (args[i + 1] == "recreate")
                    recreate = true;
                else {
                    print_repair_usage();
                    return 0;
                }
                if (i + 2 < args.size() && args[i + 2] == "force") recover_force = true;
            } else {
                print_repair_usage();
                return 0;
            }
        } else if (arg == "-u" || arg == "--upgrade") {
            std::string error;
            if (!upgrade_gravity_db(ctx.gravity_db, &error)) {
                std::cerr << error << "\n";
                return 1;
            }
            return 0;
        } else if (arg == "-h" || arg == "--help") {
            std::cout << "Usage: zanhole -g\n"
                         "Update domains from blocklists specified in adlists.list\n\n"
                         "Options:\n"
                         "  -f, --force          Force the download of all specified blocklists\n"
                         "  -t, --timeit         Time the gravity update process\n"
                         "  -h, --help           Show this help dialog\n";
            return 0;
        }
    }

    if (!timeit(ctx, [] { return check_dns_resolution(); })) {
        cleanup(ctx, true);
        return 1;
    }

    fsx::remove_file(ctx.gravity_old);

    if (recreate) {
        std::string str = "Recreating gravity database from migration backup";
        std::cout << "  " << col::info() << " " << str << "...";
        std::cout.flush();
        fsx::remove_file(ctx.gravity_db);
        std::string backup = ctx.zanhole_dir + "/migration_backup";
        if (fsx::is_dir(backup)) {
            for (const auto& entry : fsx::list_dir(backup))
                fsx::copy_file(entry, ctx.zanhole_dir + "/" + entry.filename().string());
        }
        std::cout << col::over() << "  " << col::tick() << " " << str << "\n";
    }

    if (recover) {
        if (!timeit(ctx, [&] { return database_recovery(ctx, recover_force); })) return 1;
    }

    migrate_lists_cache(ctx);

    if (!timeit(ctx, [&] { return migrate_to_database(ctx); })) {
        std::cout << "   " << col::cross()
                  << " Unable to migrate to database. Please contact support.\n";
        cleanup(ctx, true);
        return 1;
    }

    if (ctx.force) {
        std::string str = "Deleting existing list cache";
        std::cout << "  " << col::info() << " " << str << "...";
        std::cout.flush();
        if (fsx::is_dir(ctx.lists_cache)) {
            for (const auto& entry : fsx::list_dir(ctx.lists_cache)) {
                if (starts_with(entry.filename().string(), "list.")) fsx::remove_file(entry);
            }
        }
        std::cout << col::over() << "  " << col::tick() << " " << str << "\n";
    }

    if (!download_blocklists(ctx)) return 1;
    if (!update_gravity_timestamp(ctx)) return 1;
    fix_permissions(ctx.gravity_temp);

    if (!timeit(ctx, [&] { return build_tree(ctx, "gravity"); })) return 1;
    if (!timeit(ctx, [&] { return build_tree(ctx, "antigravity"); })) return 1;

    timeit(ctx, [&] {
        show_counts(ctx);
        return true;
    });
    if (!timeit(ctx, [&] { return optimize_database(ctx); })) return 1;
    if (!timeit(ctx, [&] { return swap_databases(ctx); })) return 1;

    timeit(ctx, [&] {
        cleanup(ctx, false);
        return true;
    });
    std::cout << "\n  " << col::tick() << " Done.\n";
    return 0;
}

}  // namespace zanhole
