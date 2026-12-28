// Unit tests for the Zan-hole C++ core.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/blocklist.hpp"
#include "zanhole/config.hpp"
#include "zanhole/core.hpp"
#include "zanhole/dns_config.hpp"
#include "zanhole/ftl_log.hpp"
#include "zanhole/gravity.hpp"
#include "zanhole/image_swap.hpp"
#include "zanhole/installer.hpp"
#include "zanhole/json.hpp"
#include "zanhole/net.hpp"
#include "zanhole/service_state.hpp"

#include <cstdlib>
#include <iostream>
#include <sstream>

#if !defined(_WIN32)
#include <grp.h>
#include <pwd.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

using namespace zanhole;

namespace {

int failures = 0;

void check(bool condition, const std::string& what) {
    if (!condition) {
        std::cerr << "FAIL: " << what << "\n";
        ++failures;
    }
}

void eq_str(const std::string& actual, const std::string& expected, const std::string& what) {
    check(actual == expected, what + " (got '" + actual + "', expected '" + expected + "')");
}

void test_strings() {
    eq_str(trim("  a b \n"), "a b", "trim");
    eq_str(ltrim("  x "), "x ", "ltrim");
    eq_str(rtrim(" x  "), " x", "rtrim");
    eq_str(lower("Zan-Hole"), "zan-hole", "lower");
    eq_str(upper("Zan-Hole"), "ZAN-HOLE", "upper");
    check(starts_with("zanhole", "zan"), "starts_with");
    check(!starts_with("zan", "zanhole"), "starts_with longer prefix");
    check(ends_with("zanhole", "hole"), "ends_with");
    check(contains("gravity.db", "db"), "contains");
    check(iequals("Zan-Hole", "zan-hole"), "iequals");

    auto parts = split("a,b,,c", ',');
    check(parts.size() == 4, "split size");
    eq_str(parts[2], "", "split empty field");
    eq_str(join({"a", "b", "c"}, "-"), "a-b-c", "join");
    eq_str(replace_all("a.b.a", ".", "/"), "a/b/a", "replace_all");
    eq_str(join(split_ws("  a  b\tc "), "|"), "a|b|c", "split_ws");
    eq_str(cat("a", 1, "b"), "a1b", "cat");

    long long value = 0;
    check(parse_ll("42", value) && value == 42, "parse_ll positive");
    check(parse_ll("-7", value) && value == -7, "parse_ll negative");
    check(!parse_ll("12x", value), "parse_ll rejects trailing garbage");
    eq_str(to_str(42), "42", "to_str");
}

void test_sha1() {
    eq_str(Sha1::hex(""), "da39a3ee5e6b4b0d3255bfef95601890afd80709", "SHA-1 empty");
    eq_str(Sha1::hex("abc"), "a9993e364706816aba3e25717850c26c9cd0d89d", "SHA-1 abc");
    eq_str(Sha1::hex("The quick brown fox jumps over the lazy dog"),
           "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12", "SHA-1 fox");

    Sha1 streaming;
    streaming.update("The quick brown fox ");
    streaming.update("jumps over the lazy dog");
    eq_str(streaming.hex_digest(), "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12",
           "SHA-1 streaming");
}

void test_json() {
    std::string error;
    Json parsed = Json::parse(
        R"({"a":[1,2,{"b":"x"}],"c":true,"d":null,"n":1.5,"s":"h\u00e9llo \ud83d\ude00"})",
        &error);
    check(error.empty(), "JSON parse succeeds");
    eq_str(parsed["a"][2]["b"].as_string(), "x", "nested JSON value");
    eq_str(parsed["a"][0].dump(), "1", "JSON integer");
    eq_str(parsed["c"].dump(), "true", "JSON boolean");
    eq_str(parsed["d"].dump(), "null", "JSON null");
    eq_str(parsed["s"].as_string(), "h\xc3\xa9llo \xf0\x9f\x98\x80", "JSON unicode escapes");
    eq_str(parsed["missing"].as_string(), "", "missing JSON key");
    eq_str(parsed["missing"]["deeper"].dump(), "null", "missing nested JSON key");
    // The dumper emits UTF-8 directly; the result must still be valid JSON.
    eq_str(parsed.dump(),
           "{\"a\":[1,2,{\"b\":\"x\"}],\"c\":true,\"d\":null,\"n\":1.5,\"s\":"
           "\"h\xc3\xa9llo \xf0\x9f\x98\x80\"}",
           "JSON round trip");
    std::string round_error;
    Json reparsed = Json::parse(parsed.dump(), &round_error);
    check(round_error.empty(), "re-parsing dumped JSON");
    eq_str(reparsed["s"].as_string(), parsed["s"].as_string(), "JSON dump preserves text");

    Json empty = Json::parse("", &error);
    check(!error.empty(), "invalid JSON reports an error");
    check(empty.dump() == "null", "invalid JSON yields null");
}

void test_domains() {
    check(is_valid_domain("example.com"), "valid domain");
    check(is_valid_domain("sub.example.co.uk"), "valid multi-label domain");
    check(is_valid_domain("*.example.com"), "valid wildcard domain");
    check(is_valid_domain("_dmarc.example.com"), "valid underscore domain");
    check(!is_valid_domain("-bad.com"), "reject leading hyphen");
    check(!is_valid_domain("bad-.com"), "reject trailing hyphen");
    check(!is_valid_domain("exa mple.com"), "reject spaces");
    check(!is_valid_domain(""), "reject empty domain");
    check(!is_valid_domain(std::string(64, 'a') + ".com"), "reject long label");

    check(looks_like_ip("0.0.0.0"), "IPv4 zero");
    check(looks_like_ip("192.168.1.1"), "IPv4 address");
    check(looks_like_ip("::1"), "IPv6 address");
    check(!looks_like_ip("1.2.3.4.5"), "reject five-part IPv4");
    check(!looks_like_ip("256.1.1.1"), "reject out-of-range IPv4");
    check(!looks_like_ip("example.com"), "domain is not an IP");

    eq_str(url_host("https://example.com/list.txt"), "example.com", "url_host");
    eq_str(url_host("https://user:pass@example.com:8080/x"), "example.com",
           "url_host with credentials");
    eq_str(sanitize_filename("example.com:8080"), "example.com_8080", "sanitize_filename");
}

void test_versions() {
    std::string file = fsx::temp_file("zanhole-versions-", ".conf");
    fsx::write_file(file,
                    "CORE_VERSION=v6.0\n"
                    "WEB_VERSION=v6.0\n"
                    "FTL_VERSION=$(touch /tmp/pwned)\n"
                    "GITHUB_CORE_VERSION=abc123\n"
                    "UNKNOWN_KEY=value\n",
                    0644);

    Versions versions = load_versions(file);
    eq_str(versions.get("CORE_VERSION"), "v6.0", "allowed version key");
    eq_str(versions.get("GITHUB_CORE_VERSION"), "abc123", "allowed github version key");
    eq_str(versions.get("FTL_VERSION"), "", "reject shell content in version file");
    eq_str(versions.get("UNKNOWN_KEY"), "", "reject unknown version key");

    Versions updated;
    updated.set("CORE_VERSION", "v6.1");
    updated.set("WEB_VERSION", "v6.1");
    std::string error;
    check(write_versions_atomic(file, updated, &error), "write_versions_atomic: " + error);
    Versions reloaded = load_versions(file);
    eq_str(reloaded.get("CORE_VERSION"), "v6.1", "atomic version rewrite");
    fsx::remove_file(file);
}

void set_env(const char* name, const char* value) {
#if defined(_WIN32)
    _putenv_s(name, value);
#else
    setenv(name, value, 1);
#endif
}

void unset_env(const char* name) {
#if defined(_WIN32)
    _putenv_s(name, "");
#else
    unsetenv(name);
#endif
}

void test_paths() {
#if defined(_WIN32)
    check(contains(paths::config_dir(), "Zan-hole"), "Windows config dir is under ProgramData");
    check(contains(paths::log_dir(), "logs"), "Windows log dir");
    check(ends_with(paths::zanhole_binary(), "zanhole.exe"), "Windows binary name");
    check(contains(paths::run_dir(), "run"), "Windows run dir");
#else
    eq_str(paths::config_dir(), "/etc/zanhole", "POSIX config dir");
    eq_str(paths::log_dir(), "/var/log/zanhole", "POSIX log dir");
    check(ends_with(paths::zanhole_binary(), "/zanhole"), "POSIX binary name");
#endif
}

// zanhole.toml editing is the configuration path used when FTL is absent
// (the normal case on Windows).
void test_toml_fallback() {
    std::filesystem::path dir = std::filesystem::temp_directory_path() /
                                ("zanhole-config-" + fsx::random_token(8));
    fsx::mkdir_p(dir, 0755);
    set_env("ZANHOLE_CONFIG_DIR", dir.string().c_str());

    check(cfg::set("dns.upstreams", "[ \"9.9.9.9\" ]") == 0, "cfg::set writes zanhole.toml");
    check(cfg::set("webserver.api.password", "p@ss\\word") == 0,
          "cfg::set quotes a string value");
    check(cfg::set("misc.privacylevel", "2") == 0, "cfg::set writes a number");

    eq_str(cfg::get("dns.upstreams"), "[ \"9.9.9.9\" ]", "cfg::get array after toml set");
    eq_str(cfg::get("webserver.api.password"), "p@ss\\word",
           "cfg::get unescapes a quoted value");
    eq_str(cfg::get("misc.privacylevel"), "2", "cfg::get number after toml set");

    auto content = fsx::read_file(dir / "zanhole.toml");
    check(content && contains(*content, "upstreams = [ \"9.9.9.9\" ]"), "toml array line");
    check(content && contains(*content, "privacylevel = 2"), "toml number line");

    // Nested keys must update their own table instead of creating a flattened
    // duplicate (which a later [section] would silently override).
    fsx::write_file(dir / "zanhole.toml",
                    "[dns]\nport = 53\n\n[dns.blocking]\nactive = true\nmode = \"NULL\"\n",
                    0600);
    check(cfg::set("dns.blocking.active", "false") == 0, "cfg::set updates a nested key");
    eq_str(cfg::get("dns.blocking.active"), "false", "nested key after toml set");
    auto nested = fsx::read_file(dir / "zanhole.toml");
    check(nested && !contains(*nested, "blocking.active"), "no flattened duplicate key");
    check(nested && contains(*nested, "[dns.blocking]"), "nested section preserved");

    // Zan-hole's own zanhole.toml writes inline tables; their leaves are
    // addressed like a section, which `zanhole status` relies on for
    // dns.blocking.active.
    fsx::write_file(dir / "zanhole.toml",
                    "[dns]\nport = 53\nblocking = { active = true, mode = \"NULL\" }\n", 0600);
    eq_str(cfg::get("dns.blocking.active"), "true", "an inline table leaf is readable");
    eq_str(cfg::get("dns.blocking.mode"), "NULL",
           "an inline table leaf with a quoted value is readable");

    unset_env("ZANHOLE_CONFIG_DIR");
    fsx::remove_all(dir);
}

void test_config_file() {
    std::filesystem::path dir = std::filesystem::temp_directory_path() /
                                ("zanhole-config-file-" + fsx::random_token(8));
    fsx::mkdir_p(dir, 0755);
    set_env("ZANHOLE_CONFIG_DIR", dir.string().c_str());
#if defined(_WIN32)
    check(ends_with(paths::config_file(), "zanhole.toml"), "Windows uses zanhole.toml");
#else
    check(ends_with(paths::config_file(), "/pihole.toml"),
          "POSIX defaults to pihole.toml");
    fsx::write_file(dir / "zanhole.toml", "[dns]\n", 0600);
    check(ends_with(paths::config_file(), "/zanhole.toml"),
          "POSIX accepts a legacy zanhole.toml");
    fsx::write_file(dir / "pihole.toml", "[dns]\n", 0600);
    check(ends_with(paths::config_file(), "/pihole.toml"),
          "pihole.toml wins when both exist");
#endif
    unset_env("ZANHOLE_CONFIG_DIR");
    fsx::remove_all(dir);
}

void test_chown_does_not_follow_symlink() {
#if !defined(_WIN32)
    if (::geteuid() != 0) return;
    struct passwd* pw = ::getpwnam("zanhole");
    struct group* gr = ::getgrnam("zanhole");
    if (!pw || !gr) return;

    std::filesystem::path dir = std::filesystem::temp_directory_path() /
                                ("zanhole-chown-" + fsx::random_token(8));
    fsx::mkdir_p(dir, 0755);
    const std::filesystem::path target = dir / "secret";
    const std::filesystem::path link = dir / "config-link";
    check(fsx::write_file(target, "secret", 0600), "chown test writes a target file");
    check(::chown(target.c_str(), pw->pw_uid, gr->gr_gid) == 0,
          "chown test gives the target to zanhole");
    check(fsx::create_symlink(target, link), "chown test creates a symlink");

    check(fsx::chown_path(link, "root", "root"), "chown_path changes a symlink owner");
    struct stat link_stat {};
    struct stat target_stat {};
    check(::lstat(link.c_str(), &link_stat) == 0 && link_stat.st_uid == 0 &&
              link_stat.st_gid == 0,
          "chown_path changes the symlink itself");
    check(::stat(target.c_str(), &target_stat) == 0 && target_stat.st_uid == pw->pw_uid &&
              target_stat.st_gid == gr->gr_gid,
          "chown_path does not follow the symlink to its target");
    fsx::remove_all(dir);
#endif
}

void test_web_url() {
    eq_str(cfg::web_local_url("80", "/admin/"), "http://localhost/admin/",
           "web url default port");
    eq_str(cfg::web_local_url("8080", "/admin/"), "http://localhost:8080/admin/",
           "web url custom port");
    eq_str(cfg::web_local_url("443s", "/admin/"), "https://localhost/admin/",
           "web url TLS default port");
    eq_str(cfg::web_local_url("8443s", "/admin/"), "https://localhost:8443/admin/",
           "web url TLS custom port");
    eq_str(cfg::web_local_url("80o,443os,[::]:80o,[::]:443os", "/admin/"),
           "http://localhost/admin/", "web url ignores optional and IPv6 entries");
    eq_str(cfg::web_local_url("443os", "/admin/"), "https://localhost/admin/",
           "web url TLS with optional flag");
    eq_str(cfg::web_local_url("[::]:8080o", "/admin/"), "http://localhost:8080/admin/",
           "web url parses a bracketed address");
    eq_str(cfg::web_local_url("bogus", ""), "http://localhost/admin/",
           "web url falls back on an invalid port");
    eq_str(cfg::web_local_url("80", "admin"), "http://localhost/admin",
           "web url adds a leading slash to webhome");
}

void test_time() {
    eq_str(fsx::format_utc(0, "%Y-%m-%d"), "1970-01-01", "format_utc epoch");
    check(!fsx::format_now("%Y").empty(), "format_now");
}

#if defined(_WIN32)
void test_windows_sqlite_copy() {
    namespace fs = std::filesystem;
    const fs::path root =
        fs::temp_directory_path() / ("zanhole-sqlite-copy-" + fsx::random_token(8));
    const fs::path choco_bin = root / "choco" / "bin";
    const fs::path choco_tools = root / "choco" / "lib" / "SQLite" / "tools";
    const fs::path bin = root / "bin";
    fsx::mkdir_p(choco_bin, 0755);
    fsx::mkdir_p(choco_tools, 0755);
    fsx::mkdir_p(bin, 0755);

    const std::string shim = (choco_bin / "sqlite3.exe").string();
    const std::string shim_tool = (choco_tools / "sqlite3.exe").string();
    check(fsx::copy_file(ZANHOLE_FAKE_CHOCO_SHIM_EXE, shim),
          "test setup: the Chocolatey-style shim is written");
    check(fsx::write_file(shim_tool, "placeholder\n", 0644),
          "test setup: the shim's relative tool exists");
    Proc in_place = run({shim, "--version"});
    check(in_place.ok() && contains(in_place.out, "choco-shim"),
          "test setup: the shim runs where it sits");

    const std::string previous_path = paths::env_or("PATH", "");
    const std::string previous_bin = paths::env_or("ZANHOLE_BIN_DIR", "");
    set_env("ZANHOLE_BIN_DIR", bin.string().c_str());
    set_env("PATH", choco_bin.string().c_str());

    const std::string target = (bin / "sqlite3.exe").string();
    const std::string staging = target + ".new.exe";
    check(install::install_windows_sqlite_shell() ==
              install::SqliteShellResult::copy_does_not_run,
          "a shim that fails after copying is not installed");
    check(!fsx::is_file(target), "no broken sqlite3.exe is left in the bin directory");
    check(!fsx::is_file(staging), "the failed staging copy is removed");

    check(fsx::copy_file(ZANHOLE_FAKE_SQLITE_EXE, target),
          "test setup: a working sqlite3.exe is installed");
    check(install::install_windows_sqlite_shell() == install::SqliteShellResult::kept,
          "a shim that fails after copying does not replace a working copy");
    Proc kept = run({target, "--version"});
    check(kept.ok() && contains(kept.out, "working"),
          "the working sqlite3.exe still runs after the failed copy");

    fsx::remove_file(target);
    const fs::path good_dir = root / "good";
    fsx::mkdir_p(good_dir, 0755);
    const std::string good_shell = (good_dir / "sqlite3.exe").string();
    check(fsx::copy_file(ZANHOLE_FAKE_SQLITE_EXE, good_shell),
          "test setup: a working PATH copy is written");
    set_env("PATH", good_dir.string().c_str());
    check(install::install_windows_sqlite_shell() == install::SqliteShellResult::installed,
          "a PATH copy that still runs after copying is installed");
    Proc installed = run({target, "--version"});
    check(installed.ok() && contains(installed.out, "working"),
          "the installed sqlite3.exe runs");

    if (previous_path.empty())
        unset_env("PATH");
    else
        set_env("PATH", previous_path.c_str());
    if (previous_bin.empty())
        unset_env("ZANHOLE_BIN_DIR");
    else
        set_env("ZANHOLE_BIN_DIR", previous_bin.c_str());
    fsx::remove_all(root);
}
#endif

void test_gravity_tmp() {
    std::filesystem::path dir = std::filesystem::temp_directory_path() /
                                ("zanhole-gravity-tmp-" + fsx::random_token(8));
    fsx::mkdir_p(dir, 0755);
    set_env("ZANHOLE_CONFIG_DIR", dir.string().c_str());
    // Keep the installed FTL out of the lookup so zanhole.toml is read directly.
    set_env("ZANHOLE_BIN_DIR", (dir / "bin").string().c_str());

    const std::string fallback = std::filesystem::temp_directory_path().string();
    const std::filesystem::path toml = dir / "zanhole.toml";

    fsx::write_file(toml, "[files]\ngravity_tmp = \"null\"\n", 0644);
    eq_str(cfg::gravity_tmp_dir(), fallback,
           "null gravity_tmp falls back to the OS temp directory");

    fsx::write_file(toml, "[files]\ngravity_tmp = \"/custom/gravity\"\n", 0644);
    eq_str(cfg::gravity_tmp_dir(), "/custom/gravity", "configured gravity_tmp is used");

    fsx::write_file(toml, "[files]\ngravity = \"x\"\n", 0644);
    eq_str(cfg::gravity_tmp_dir(), fallback,
           "unset gravity_tmp falls back to the OS temp directory");

    unset_env("ZANHOLE_BIN_DIR");
    unset_env("ZANHOLE_CONFIG_DIR");
    fsx::remove_all(dir);
}

// zanhole-FTL answers "null" for a key it has no value for, and installations
// written by earlier builds stored that literal as their database and log
// paths. Used as a path it becomes a file called null in the current working
// directory, so the daemon read a different history and log after a reboot
// (the service starts in System32, a shell runs anywhere else).
void test_null_config_paths() {
    std::filesystem::path dir = std::filesystem::temp_directory_path() /
                                ("zanhole-null-paths-" + fsx::random_token(8));
    fsx::mkdir_p(dir, 0755);
    set_env("ZANHOLE_CONFIG_DIR", dir.string().c_str());
    set_env("ZANHOLE_RUN_DIR", (dir / "run").string().c_str());
    // Keep the installed FTL out of the lookup so zanhole.toml is read directly.
    set_env("ZANHOLE_BIN_DIR", (dir / "bin").string().c_str());

    const std::filesystem::path toml = dir / "zanhole.toml";
    fsx::write_file(toml,
                    "[files]\ngravity = \"null\"\ndatabase = \"null\"\n"
                    "[files.log]\ndnsmasq = \"null\"\nftl = \"null\"\nwebserver = \"null\"\n",
                    0644);

    eq_str(cfg::ftl_db(), paths::config_dir() + "/zanhole-FTL.db",
           "a null database path falls back to zanhole-FTL.db");
    eq_str(cfg::gravity_db(), paths::config_dir() + "/gravity.db",
           "a null gravity path falls back to gravity.db");
    eq_str(cfg::dnsmasq_log(), paths::log_dir() + "/zanhole.log",
           "a null dnsmasq log path falls back to the log directory");
    eq_str(cfg::ftl_log(), paths::log_dir() + "/FTL.log",
           "a null FTL log path falls back to the log directory");
    eq_str(cfg::webserver_log(), paths::log_dir() + "/webserver.log",
           "a null webserver log path falls back to the log directory");
    eq_str(cfg::get("files.database", "/fallback"), "/fallback",
           "cfg::get treats a null value as unset");
    eq_str(cfg::file_get("files.database"), "", "file_get treats a null value as unset");

    fsx::write_file(toml, "[files]\ndatabase = \"/custom/zanhole-FTL.db\"\n", 0644);
    eq_str(cfg::ftl_db(), "/custom/zanhole-FTL.db", "a configured database path is used");

    // A settings save must be atomic: the new contents in place, no temporary
    // file left behind for a reboot to trip over.
    check(cfg::set("misc.privacylevel", "2") == 0, "cfg::set saves zanhole.toml");
    auto saved = fsx::read_file(toml);
    check(saved && contains(*saved, "privacylevel = 2"), "the saved setting is in zanhole.toml");
    bool leftovers = false;
    for (const auto& entry : fsx::list_dir(dir))
        if (contains(entry.filename().string(), ".tmp.")) leftovers = true;
    check(!leftovers, "a settings save leaves no temporary file behind");

    unset_env("ZANHOLE_BIN_DIR");
    unset_env("ZANHOLE_RUN_DIR");
    unset_env("ZANHOLE_CONFIG_DIR");
    fsx::remove_all(dir);
}

void test_gravity_parse() {
    if (!Db::sqlite_available()) {
        std::cout << "Skipping gravity parse test (sqlite3 unavailable)\n";
        return;
    }

    std::filesystem::path dir = std::filesystem::temp_directory_path() /
                                ("zanhole-gravity-" + fsx::random_token(8));
    fsx::mkdir_p(dir, 0755);

    const auto list = dir / "list.txt";
    fsx::write_file(list,
                    "# comment\n"
                    "0.0.0.0 ads.example\n"
                    "tracker.example\n"
                    "||abp.example^\n"
                    "||abp2.example^$third-party\n",
                    0644);

    Db db((dir / "gravity.db").string());
    check(db.exec("CREATE TABLE adlist (id INTEGER PRIMARY KEY, "
                  "number INTEGER DEFAULT 0, invalid_domains INTEGER DEFAULT 0, "
                  "abp_entries INTEGER DEFAULT 0, date_updated INTEGER DEFAULT 0);"),
          "gravity parse test creates adlist");
    check(db.exec("INSERT INTO adlist (id) VALUES (1);"), "gravity parse test seeds a list");
    check(db.exec("CREATE TABLE gravity (domain TEXT NOT NULL, adlist_id INTEGER NOT NULL);"),
          "gravity parse test creates gravity");

    const ListParseResult parsed =
        parse_list_file(db, "gravity", list.string(), 1, "https://example/list.txt");
    check(parsed.ok, "parse_list_file parses a list with ABP-style entries");
    check(parsed.valid == 4, "ABP-style entries are counted as domains");
    check(parsed.abp == 2, "ABP-style entries are counted separately");
    check(parsed.invalid == 0, "ABP markers do not make an entry invalid");

    if (auto rows = db.integer("SELECT COUNT(*) FROM gravity;"))
        check(*rows == 4, "ABP-style entries are stored in the gravity table");
    if (auto rows = db.integer("SELECT COUNT(*) FROM gravity WHERE domain LIKE '||%';"))
        check(*rows == 2, "ABP-style entries keep their markers in the database");
    if (auto number = db.integer("SELECT number FROM adlist WHERE id = 1;"))
        check(*number == 4, "adlist number counts the parsed domains");
    if (auto updated = db.integer("SELECT date_updated FROM adlist WHERE id = 1;"))
        check(*updated > 0, "adlist date_updated marks the list as ingested");

    fsx::remove_all(dir);
}

void test_default_blocklist() {
    if (!Db::sqlite_available()) {
        std::cout << "Skipping default blocklist test (sqlite3 unavailable)\n";
        return;
    }

    std::filesystem::path dir = std::filesystem::temp_directory_path() /
                                ("zanhole-blocklist-" + fsx::random_token(8));
    fsx::mkdir_p(dir, 0755);
    const std::string list_file = (dir / "adlists.list").string();
    const std::string absent = (dir / "absent.db").string();

    // No database yet: the subscriptions go to the file the gravity run
    // migrates, and a second run changes nothing.
    for (const char* address : kDefaultBlocklistAddresses)
        check(record_default_blocklist(list_file, absent, address) ==
                  DefaultBlocklist::recorded_in_list_file,
              "a shipped default blocklist is recorded in adlists.list without a database");
    const auto listed = fsx::read_file(list_file);
    for (const char* address : kDefaultBlocklistAddresses)
        check(listed && contains(*listed, address),
              "adlists.list carries every shipped default blocklist address");
    check(record_default_blocklist(list_file, absent, kMobileAdsBlocklistAddress) ==
              DefaultBlocklist::already_present,
          "recording the default blocklists twice changes nothing");

    // A database that cannot take the rows is what an interrupted gravity run
    // leaves behind. It used to end the repair with exit 1 after everything had
    // already been installed.
    const std::string broken = (dir / "broken.db").string();
    Db broken_db(broken);
    check(broken_db.exec("CREATE TABLE sentinel (marker TEXT);"),
          "test setup: a database without the adlist table");
    fsx::remove_file(list_file);
    for (const char* address : kDefaultBlocklistAddresses)
        check(record_default_blocklist(list_file, broken, address) ==
                  DefaultBlocklist::recorded_in_list_file,
              "a database without the adlist table falls back to adlists.list");
    const auto fallback = fsx::read_file(list_file);
    for (const char* address : kDefaultBlocklistAddresses)
        check(fallback && contains(*fallback, address),
              "the fallback records every default blocklist address");

    // A usable database takes the rows and needs no file entry.
    const std::string usable = (dir / "usable.db").string();
    Db usable_db(usable);
    check(usable_db.exec("CREATE TABLE adlist (id INTEGER PRIMARY KEY, address TEXT, "
                         "enabled INTEGER, date_added INTEGER, date_modified INTEGER, "
                         "comment TEXT, type INTEGER);"),
          "test setup: the adlist table exists");
    check(usable_db.exec("CREATE TABLE adlist_by_group (adlist_id INTEGER, group_id INTEGER);"),
          "test setup: the adlist_by_group table exists");
    fsx::remove_file(list_file);
    const long long expected = static_cast<long long>(kDefaultBlocklistAddresses.size());
    for (const char* address : kDefaultBlocklistAddresses)
        check(record_default_blocklist(list_file, usable, address) ==
                  DefaultBlocklist::recorded_in_database,
              "a usable database gets every default blocklist row");
    check(usable_db.integer("SELECT COUNT(*) FROM adlist;").value_or(0) == expected,
          "each default blocklist is inserted once");
    check(usable_db
                  .integer("SELECT COUNT(*) FROM adlist_by_group WHERE group_id = 0;")
                  .value_or(0) == expected,
          "each default blocklist is assigned to the default group");
    check(record_default_blocklist(list_file, usable, kDefaultBlocklistAddress) ==
              DefaultBlocklist::already_present,
          "a recorded row is not inserted twice");
    check(!fsx::exists(list_file),
          "a database that took the rows needs no adlists.list entry");

    // An unwritable adlists.list is reported, never thrown or returned as a
    // failed installation.
    const std::string blocked = (dir / "blocked.list").string();
    fsx::mkdir_p(blocked, 0755);
    check(record_default_blocklist(blocked, absent, kDefaultBlocklistAddress) ==
              DefaultBlocklist::could_not_record,
          "an unwritable adlists.list is reported without failing the install");

    fsx::remove_all(dir);
}

void test_retryable_http_failure() {
    // Blocklist downloads are retried for temporary failures only: one failed
    // lookup used to drop a list for the whole gravity run.
    HttpResponse lookup_failed;
    lookup_failed.exit_code = 6;
    lookup_failed.error = "Could not resolve host";
    check(retryable_http_failure(lookup_failed), "a failed lookup is retried");

    HttpResponse timed_out;
    timed_out.timed_out = true;
    check(retryable_http_failure(timed_out), "a timed out download is retried");

    // Exactly the temporary statuses gravity.sh retries, so the C++ and shell
    // downloaders keep making the same decision
    for (long status : {408L, 425L, 429L, 500L, 502L, 503L, 504L, 521L, 522L, 524L}) {
        HttpResponse temporary;
        temporary.status = status;
        temporary.exit_code = 22;
        check(retryable_http_failure(temporary),
              "HTTP " + std::to_string(status) + " is retried");
    }
    for (long status : {400L, 401L, 403L, 404L, 410L, 451L, 200L, 301L, 304L}) {
        HttpResponse permanent;
        permanent.status = status;
        permanent.exit_code = 22;
        check(!retryable_http_failure(permanent),
              "HTTP " + std::to_string(status) + " is final");
    }

    HttpResponse ok;
    ok.status = 200;
    check(!retryable_http_failure(ok), "a successful download is not retried");

    HttpResponse unchanged;
    unchanged.status = 304;
    check(!retryable_http_failure(unchanged), "an unchanged list is not retried");
}

void test_netstat_ports() {
    // `zanhole status` names the protocol/family combinations the DNS port is
    // served on. Matching the port anywhere in a netstat line also matched
    // ":5353" and outgoing connections to port 53, so only the local address
    // column may count.
    bool udp = false, v6 = false;
    check(netstat_local_socket("  UDP    0.0.0.0:53       *:*                    4604", 53, udp, v6) &&
              udp && !v6,
          "a UDP socket on the DNS port is IPv4");
    check(netstat_local_socket("  UDP    [::]:53          *:*                    4604", 53, udp,
                               v6) &&
              udp && v6,
          "a UDP socket on the DNS port is IPv6 when its local address is");
    check(netstat_local_socket(
              "  TCP    0.0.0.0:53       0.0.0.0:0        LISTENING     4604", 53, udp, v6) &&
              !udp && !v6,
          "a listening TCP socket on the DNS port is TCP");
    check(netstat_local_socket(
              "  TCP    [::]:53          [::]:0           LISTENING     4604", 53, udp, v6) &&
              !udp && v6,
          "a listening TCP socket on the DNS port is IPv6 when its local address is");

    check(!netstat_local_socket(
              "  TCP    192.168.0.5:53    192.168.0.9:50123  ESTABLISHED   1234", 53, udp, v6),
          "an established TCP connection on the DNS port is not a listening socket");
    check(!netstat_local_socket(
              "  TCP    192.168.0.5:53    192.168.0.9:50124  TIME_WAIT     4604", 53, udp, v6),
          "a closing TCP connection on the DNS port is not a listening socket");
    // Windows reports a freshly started listener as CLOSED until it has seen a
    // connection, so the wildcard peer is what identifies it.
    check(netstat_local_socket(
              "  TCP    0.0.0.0:53        0.0.0.0:0        CLOSED        4604", 53, udp, v6) &&
              !udp && !v6,
          "a freshly started Windows listener still counts");

    check(!netstat_local_socket("  UDP    0.0.0.0:5353    *:*                    4604", 53, udp, v6),
          "port 5353 is not the DNS port");
    check(!netstat_local_socket(
              "  TCP    192.168.0.5:53000  10.0.0.20:443    ESTABLISHED   1234", 53, udp, v6),
          "a local port starting with the DNS port digits is not the DNS port");
    check(!netstat_local_socket(
              "  TCP    192.168.0.5:50123  1.1.1.1:53       ESTABLISHED   1234", 53, udp, v6),
          "a remote address on the DNS port does not mean this computer listens on it");
    check(!netstat_local_socket("Active Connections", 53, udp, v6),
          "a netstat heading is not a socket");
    check(!netstat_local_socket("", 53, udp, v6), "an empty line is not a socket");
}

}  // namespace

void test_dns_fix_refusal() {
    // `zanhole dns --fix` must not fail on a machine that is already right, and
    // must not pretend to fix what it may not touch. The refusal is captured as
    // text rather than printed, so the wording and the failure it stands for can
    // be checked on a machine that has neither adapters nor administrator
    // rights.
    using dnsconf::fix_needs_elevation;
    using dnsconf::fix_refusal_text;

    check(fix_refusal_text(false, 0, false, "--fix").empty(),
          "a fix with nothing to change is not refused");
    check(fix_refusal_text(true, 2, false, "--fix").empty(),
          "a dry run never needs administrator rights");
    check(fix_refusal_text(false, 2, true, "--fix").empty(),
          "an elevated fix is not refused");

    const std::string refused = fix_refusal_text(false, 1, false, "--adapter Ethernet");
    check(!refused.empty(), "a fix that would change an adapter is refused");
    check(refused.find(fix_needs_elevation) != std::string::npos,
          "the refusal quotes the sentence the web panel shows");
    check(refused.find("zanhole dns --adapter Ethernet") != std::string::npos,
          "the refusal prints the command to re-run as it is");
    check(refused.find("Administrator") != std::string::npos,
          "the refusal says how to get the rights");
}

void test_dns_resolvers() {
    // `zanhole dns --set` gives every adapter this Zan-hole first and a backup
    // second. The list and the commands it produces are checked here, so the
    // netsh form does not depend on a machine that lets the test change it.
    using dnsconf::ResolverList;
    using dnsconf::is_resolver_address;

    check(is_resolver_address("1.1.1.1", false), "an IPv4 address is a resolver");
    check(!is_resolver_address("1.1.1.1", true),
          "an IPv4 address is not an IPv6 resolver");
    check(is_resolver_address("2606:4700:4700::1111", true),
          "an IPv6 address is a resolver");
    check(!is_resolver_address("::1", false), "an IPv6 address is not an IPv4 resolver");
    check(!is_resolver_address("dns.example.com", false),
          "a resolver host name is refused");
    check(!is_resolver_address("1.1.1.1 ", true), "an IPv4 address is not IPv6 input");
    check(!is_resolver_address("", false), "an empty resolver is refused");

    ResolverList list;
    list.backup_v4 = "1.1.1.1";
    check(list.text() == "127.0.0.1, 1.1.1.1, ::1",
          "the default list is Zan-hole, the backup, then the IPv6 Zan-hole");

    const std::vector<dnsconf::Command> commands = dnsconf::set_commands("Ethernet", list);
    check(commands.size() == 3, "one set per family and one add for the backup");
    check(commands[0].text() ==
              "netsh interface ipv4 set dnsservers name=Ethernet source=static "
              "address=127.0.0.1 register=primary validate=no",
          "the IPv4 primary is this Zan-hole");
    check(commands[1].text() ==
              "netsh interface ipv4 add dnsservers name=Ethernet address=1.1.1.1 "
              "index=2 validate=no",
          "the backup is added as the second IPv4 server");
    check(commands[2].text() ==
              "netsh interface ipv6 set dnsservers name=Ethernet source=static "
              "address=::1 register=primary validate=no",
          "the IPv6 primary is the local Zan-hole");

    // An adapter name with a space has to stay one argument for netsh.
    const std::vector<dnsconf::Command> spaced =
        dnsconf::set_commands("Local Area Connection* 1", list);
    check(spaced[0].argv[5] == "name=Local Area Connection* 1",
          "the adapter name is a single netsh argument");
    check(spaced[0].text().find("\"name=Local Area Connection* 1\"") != std::string::npos,
          "the printed command quotes the adapter name");

    ResolverList zanhole_only;
    check(dnsconf::set_commands("Wi-Fi", zanhole_only).size() == 2,
          "without a backup only the two primary servers are set");

    ResolverList both;
    both.backup_v4 = "1.1.1.1";
    both.backup_v6 = "2606:4700:4700::1111";
    check(dnsconf::set_commands("Ethernet", both).size() == 4,
          "both backups add one command each");
    check(both.text() == "127.0.0.1, 1.1.1.1, ::1, 2606:4700:4700::1111",
          "the report lists the IPv4 servers before the IPv6 ones");
}

void test_path_entries() {
    check(path_entry_add("C:\\a;C:\\b", "C:\\c") == "C:\\a;C:\\b;C:\\c",
          "adding a PATH directory appends it");
    check(path_entry_add("C:\\a;C:\\b", "c:\\A\\") == "C:\\a;C:\\b",
          "adding a directory already on PATH changes nothing");
    check(path_entry_add("", "C:\\z") == "C:\\z", "adding to an empty PATH starts it");
    check(path_entry_contains("C:\\a;C:\\b", "C:\\B\\"),
          "a PATH entry is found regardless of case or a trailing separator");
    check(path_entry_remove("C:\\a;C:\\z;C:\\b", "C:\\Z") == "C:\\a;C:\\b",
          "removing a PATH directory drops it");
    check(path_entry_remove("C:\\a;C:\\b", "C:\\z") == "C:\\a;C:\\b",
          "removing a directory that is not on PATH changes nothing");
    check(path_entry_remove(";;C:\\a", "C:\\z") == "C:\\a",
          "empty PATH segments are dropped");
}

void test_service_state() {
    using install::ServiceEnabled;
    const std::string service = "zanhole-FTL";

    // OpenRC: `rc-update show` lists the service in the first column.
    check(install::openrc_enabled_from_listing(
              "            zanhole-FTL | default\n            sshd | default\n", service),
          "rc-update show marks a service listed in a runlevel as enabled");
    check(!install::openrc_enabled_from_listing("            sshd | default\n", service),
          "rc-update show without the service means disabled");
    check(!install::openrc_enabled_from_listing("", service),
          "an empty rc-update listing means disabled");
    check(!install::openrc_enabled_from_listing("            zanhole-FTLX | default\n", service),
          "a longer service name is not a match");

    // SysV: the start links in /etc/rc*.d.
    check(install::sysv_enabled_from_dirs({{"S01zanhole-FTL", "README"}}, service) ==
              ServiceEnabled::yes,
          "an S01 start link means enabled");
    check(install::sysv_enabled_from_dirs({{"README"}, {"S20zanhole-FTL"}}, service) ==
              ServiceEnabled::yes,
          "a start link in any runlevel is enough");
    check(install::sysv_enabled_from_dirs({{"K01zanhole-FTL", "README"}}, service) ==
              ServiceEnabled::no,
          "a K01 stop link alone means disabled");
    check(install::sysv_enabled_from_dirs({{"Sxxzanhole-FTL"}}, service) == ServiceEnabled::no,
          "a non-numeric start order is not a start link");
    check(install::sysv_enabled_from_dirs({{"S01my-zanhole-FTL"}}, service) ==
              ServiceEnabled::no,
          "a different service that ends with the name is not a match");
    check(install::sysv_enabled_from_dirs({{}, {}}, service) == ServiceEnabled::no,
          "runlevel directories without the link mean disabled");
    check(install::sysv_enabled_from_dirs({}, service) == ServiceEnabled::unknown,
          "no runlevel directory at all means the init system could not be asked");
}

// An interrupted swap must never cost the installation its image: the served
// path has to keep a startable one, because that is what the service launches
// after a reboot.
void test_image_swap() {
    std::filesystem::path dir =
        std::filesystem::temp_directory_path() / ("zanhole-swap-" + fsx::random_token(8));
    fsx::mkdir_p(dir, 0755);
    const std::string source = (dir / "new.exe").string();
    const std::string target = (dir / "zanhole-FTL.exe").string();
    const std::string staged = target + ".new";

    fsx::write_file(source, "the new image", 0755);

    // A fresh installation has no image to displace.
    image::SwapResult fresh = image::replace_image(source, target);
    check(fresh.installed && fresh.error.empty(), "a missing image is installed");
    eq_str(fsx::read_file(target).value_or(""), "the new image", "installed image content");

    // An installed image is replaced and the previous one removed.
    fsx::write_file(source, "the newer image", 0755);
    image::SwapResult replaced = image::replace_image(source, target);
    check(replaced.installed && replaced.leftover.empty(),
          "an installed image is replaced and cleaned up");
    eq_str(fsx::read_file(target).value_or(""), "the newer image", "replaced image content");
    check(!fsx::exists(target + ".old"), "the replaced image leaves no backup");

    // The copy dies half-way, as a stopped deploy or a full disk would: the
    // served path keeps the old image, so the service still starts.
    const std::string startable = fsx::read_file(target).value_or("");
    fsx::write_file(source, "the interrupted image", 0755);
    image::SwapResult interrupted =
        image::replace_image(source, target,
                             [&](const std::string&, const std::string& to) {
                                 fsx::write_file(to, "half", 0755);
                                 return false;
                             });
    check(!interrupted.installed, "an interrupted copy is not reported as installed");
    eq_str(fsx::read_file(target).value_or(""), startable,
           "an interrupted copy leaves the startable image in place");
    check(!fsx::exists(staged), "an interrupted copy leaves no staged file");

    // The copy claims success but the bytes never landed (a truncated file, a
    // volume that lied): still not an install.
    image::SwapResult truncated =
        image::replace_image(source, target, [&](const std::string&, const std::string& to) {
            return fsx::write_file(to, "half", 0755);
        });
    check(!truncated.installed, "a truncated image is not reported as installed");
    eq_str(fsx::read_file(target).value_or(""), startable,
           "a truncated image keeps the startable image");

    // A swap killed between its two renames leaves the image under `.old` with
    // nothing at the served path: the next run puts it back, so the machine can
    // start even when that run then fails for another reason.
    check(fsx::rename_path(target, target + ".old"), "the swap window is simulated");
    image::SwapResult recovered =
        image::replace_image((dir / "absent.exe").string(), target);
    check(!recovered.installed, "a missing new image is not installed");
    check(recovered.restored, "the image left under .old is put back");
    eq_str(fsx::read_file(target).value_or(""), startable,
           "the image recovered from .old is the startable one");

    fsx::remove_all(dir);
}

// A service's stdout is discarded by the SCM, so the daemon mirrors its own
// messages into FTL.log: a start that fails at boot has to say why somewhere.
void test_ftl_log() {
    std::filesystem::path dir =
        std::filesystem::temp_directory_path() / ("zanhole-log-" + fsx::random_token(8));
    fsx::mkdir_p(dir, 0755);
    const std::string path = (dir / "FTL.log").string();

    check(ftllog::attach(path), "the log attaches");
    std::cout << "a line for the log\n";
    std::cerr << "an error for the log\n";
    std::cout.flush();
    std::cerr.flush();
    ftllog::detach();

    const std::string text = fsx::read_file(path).value_or("");
    check(contains(text, "a line for the log"), "stdout reaches FTL.log");
    check(contains(text, "an error for the log"), "stderr reaches FTL.log");

    // A restart appends: the failure being investigated must survive the next
    // start, and messages still reach the console while the log is attached.
    check(ftllog::attach(path), "the log attaches again");
    std::cout << "a line from the next run\n";
    std::cout.flush();
    ftllog::detach();
    const std::string appended = fsx::read_file(path).value_or("");
    check(contains(appended, "a line for the log") &&
              contains(appended, "a line from the next run"),
          "a restart appends to the log instead of replacing it");

    fsx::remove_all(dir);
}

int main() {
    test_paths();
    test_path_entries();
    test_strings();
    test_dns_fix_refusal();
    test_dns_resolvers();
    test_sha1();
    test_json();
    test_domains();
    test_versions();
    test_toml_fallback();
    test_config_file();
    test_chown_does_not_follow_symlink();
    test_web_url();
    test_gravity_tmp();
    test_null_config_paths();
    test_time();
    test_gravity_parse();
    test_default_blocklist();
    test_retryable_http_failure();
    test_netstat_ports();
    test_service_state();
    test_image_swap();
    test_ftl_log();
#if defined(_WIN32)
    test_windows_sqlite_copy();
#endif

    if (failures == 0) {
        std::cout << "All core tests passed\n";
        return 0;
    }
    std::cerr << failures << " test(s) failed\n";
    return 1;
}
