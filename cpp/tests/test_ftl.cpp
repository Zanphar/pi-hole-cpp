// Unit tests for the C++ FTL clone.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#if defined(_WIN32)
// Winsock has to be included before windows.h, which the headers may pull in.
#include <winsock2.h>
#include <ws2tcpip.h>
#include <aclapi.h>
#include <process.h>
#include <windows.h>
#include <wincrypt.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#endif

#include "../src/ftl_net.hpp"
#include "../src/ftl_sqlite.hpp"
#include "zanhole/config.hpp"
#include "zanhole/core.hpp"
#include "zanhole/dhcp.hpp"
#include "zanhole/dns.hpp"
#include "zanhole/firewall.hpp"
#include "zanhole/dhcpv6.hpp"
#include "zanhole/query_store.hpp"
#include "zanhole/ftl.hpp"
#include "zanhole/db.hpp"
#include "zanhole/dns_config.hpp"
#include "zanhole/dns_monitor.hpp"
#include "zanhole/net.hpp"
#include "zanhole/ntp.hpp"
#include "zanhole/platform.hpp"
#include "zanhole/totp.hpp"
#include "zanhole/platform.hpp"
#include "zanhole/web_admin.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <sstream>
#include <thread>
#include <vector>

#if defined(_WIN32)
namespace {

using namespace zanhole;

// Name of the temporary rule the real-netsh test currently owns. A console
// control handler removes it when an operator interrupts the test (Ctrl+C,
// closing the console, logoff), which skips destructors entirely.
std::string g_firewall_test_rule;

// Kept separate from the console handler so the cleanup path can be checked
// with a fake netsh runner without administrator rights.
void remove_owned_firewall_test_rule(const FirewallCommandRunner& runner = FirewallCommandRunner()) {
    if (g_firewall_test_rule.empty()) return;
    remove_firewall_rule(g_firewall_test_rule, runner);
    g_firewall_test_rule.clear();
}

BOOL WINAPI remove_firewall_test_rule_on_interrupt(DWORD event) {
    if (event == CTRL_C_EVENT || event == CTRL_BREAK_EVENT || event == CTRL_CLOSE_EVENT ||
        event == CTRL_LOGOFF_EVENT || event == CTRL_SHUTDOWN_EVENT) {
        remove_owned_firewall_test_rule();
    }
    return FALSE;  // the default handler still ends the process
}

// A force-killed earlier run cannot clean up after itself, so a new run sweeps
// away rules carrying the test's prefix before creating its own.
void remove_stale_firewall_test_rules() {
    const Proc listed =
        run({"netsh", "advfirewall", "firewall", "show", "rule", "name=all"});
    if (!listed.ok()) return;
    static const std::string prefix = "Zan-hole firewall test ";
    for (const auto& line : split(listed.out, '\n')) {
        const std::string trimmed = trim(line);
        if (trimmed.rfind("Rule Name:", 0) != 0) continue;
        const std::string name = trim(trimmed.substr(std::string("Rule Name:").size()));
        if (name.rfind(prefix, 0) == 0) remove_firewall_rule(name);
    }
}

}  // namespace
#endif

#ifndef ZANHOLE_FTL_EXE
#define ZANHOLE_FTL_EXE "zanhole-FTL"
#endif

// The real CLI, so the tests below read the output and exit status a shell sees.
#ifndef ZANHOLE_CLI_EXE
#define ZANHOLE_CLI_EXE "zanhole"
#endif

// Source templates, so the test looks at what the installer ships rather than
// at the copy made in the build tree.
#ifndef ZANHOLE_SOURCE_TEMPLATES_DIR
#define ZANHOLE_SOURCE_TEMPLATES_DIR "templates"
#endif

// The login pages as they live in the source tree, so the test notices a web
// asset sync that replaces them with the unmodified upstream copies.
#ifndef ZANHOLE_SOURCE_WEB_ADMIN_DIR
#define ZANHOLE_SOURCE_WEB_ADMIN_DIR "web/admin"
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

std::vector<std::uint8_t> make_query(const std::string& name, std::uint16_t type = 1,
                                     std::uint16_t qclass = 1) {
    std::vector<std::uint8_t> packet{0x12, 0x34, 0x01, 0x00, 0x00, 0x01,
                                     0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    for (const auto& label : split(name, '.')) {
        packet.push_back(static_cast<std::uint8_t>(label.size()));
        packet.insert(packet.end(), label.begin(), label.end());
    }
    packet.push_back(0);
    packet.push_back(static_cast<std::uint8_t>(type >> 8));
    packet.push_back(static_cast<std::uint8_t>(type & 0xFF));
    packet.push_back(static_cast<std::uint8_t>(qclass >> 8));
    packet.push_back(static_cast<std::uint8_t>(qclass & 0xFF));
    return packet;
}

void test_engine() {
    BlockingEngine engine;
    engine.add_block("ads.example");
    check(engine.check("ads.example").blocked, "exact gravity match");
    check(engine.check("sub.ads.example").blocked, "subdomain gravity match");
    check(!engine.check("notads.example").blocked, "unrelated domain allowed");
    check(!engine.check("ads.example.net").blocked, "suffix must be a label boundary");

    engine.add_allow("allowed.ads.example");
    check(!engine.check("allowed.ads.example").blocked, "allowlist wins over gravity");

    engine.add_exact_block("exact.example");
    check(engine.check("exact.example").blocked, "exact denylist match");
    check(engine.check("sub.exact.example").blocked,
          "denylist entry blocks the site's subdomains");
    check(!engine.check("exact.example.net").blocked,
          "denylist suffix must end on a label boundary");

    engine.add_allow("safe.exact.example");
    check(!engine.check("safe.exact.example").blocked,
          "exact allowlist carves out a host of a blocked site");
    check(engine.check("other.exact.example").blocked,
          "allowlisting one host keeps the rest of the site blocked");

    engine.add_exact_block("remove.example");
    check(engine.check("www.remove.example").blocked, "denylist covers the site before removal");
    check(engine.remove("remove.example", 1), "denylist entry is removed");
    check(!engine.check("www.remove.example").blocked,
          "removing a denylist entry unblocks the site");

    engine.add_regex("^tracker[0-9]+\\.example$", false);
    check(engine.check("tracker12.example").blocked, "regex block match");
    check(!engine.check("tracker.example").blocked, "regex block miss");

    engine.add_regex("^safe\\.", true);
    check(!engine.check("safe.tracker12.example").blocked, "regex allow has priority");

    auto hits = engine.search("ads", true, 10);
    check(!hits.empty(), "partial search returns hits");
    check(engine.block_count() >= 3, "block count");
}

void test_query_search_reports_blocked_subdomain() {
    // `zanhole query` prints whatever the search endpoint returns, so an exact
    // search for a subdomain has to report the denylist entry that blocks it.
    BlockingEngine engine;
    engine.add_exact_block("blockedsite.example");
    engine.add_allow("www.blockedsite.example");

    const auto hits = engine.search("www.blockedsite.example", false, 10);
    bool denied_parent = false;
    bool allowed_host = false;
    for (const auto& hit : hits) {
        if (hit.domain == "blockedsite.example" && !hit.allow) denied_parent = true;
        if (hit.domain == "www.blockedsite.example" && hit.allow) allowed_host = true;
    }
    check(denied_parent, "exact search reports the denylist entry blocking a subdomain");
    check(allowed_host, "exact search reports an allowlist entry for the queried host");

    // An exact allow on a parent domain does not allow its subdomains, so it
    // must not be reported as an allow match for the subdomain.
    auto hits_for_allowed_child = engine.search("child.www.blockedsite.example", false, 10);
    bool allowed_parent = false;
    for (const auto& hit : hits_for_allowed_child)
        if (hit.domain == "www.blockedsite.example" && hit.allow) allowed_parent = true;
    check(!allowed_parent, "exact allow entries do not cover subdomains in search results");

    check(engine.search("blockedsite.example.net", false, 10).empty(),
          "exact search respects label boundaries");
}

void test_question_and_response() {
    auto query = make_query("ads.example");
    DnsQuestion question;
    check(parse_dns_question(query, question), "parse question");
    check(question.name == "ads.example", "question name");
    check(question.type == 1 && question.qclass == 1, "question type/class");
    check(question.end == query.size(), "question end");

    auto response = build_dns_response(query, question, 0, {"0.0.0.0"}, {}, {}, 2);
    check(response.size() == query.size() + 16, "A answer size");
    check((response[2] & 0x80) != 0, "QR bit set");
    check((response[3] & 0x0F) == 0, "NOERROR rcode");
    check(response[6] == 0 && response[7] == 1, "one answer");
    check(response[response.size() - 4] == 0 && response[response.size() - 3] == 0 &&
              response[response.size() - 2] == 0 && response[response.size() - 1] == 0,
          "0.0.0.0 rdata");
    check(dns_message_ttl(response) == 2, "TTL extraction");

    auto nxdomain = build_dns_response(query, question, 3, {}, {}, {}, 2);
    check((nxdomain[3] & 0x0F) == 3, "NXDOMAIN rcode");
    check(nxdomain[7] == 0, "NXDOMAIN has no answers");

    auto txt = build_dns_response(query, question, 0, {}, {}, {"http://127.0.0.1/api/"}, 0);
    check(txt.size() > query.size(), "TXT answer built");
    check(dns_message_ttl(txt) == 0, "TXT TTL zero");

    auto v6 = build_dns_response(query, question, 0, {}, {"::"}, {}, 2);
    check(v6.size() == query.size() + 28, "AAAA answer size");

    auto cname = build_dns_cname_response(query, question, "target.example", 60);
    check(cname.size() > query.size(), "CNAME answer built");
    check(cname[7] == 1, "CNAME has one answer");
    check(dns_message_ttl(cname) == 60, "CNAME TTL");

    auto stale = build_dns_response(query, question, 0, {"1.2.3.4"}, {"::1"}, {}, 120);
    check(dns_message_ttl(stale) == 120, "TTL before rewrite");
    check(dns_rewrite_ttl(stale, 30) == 2, "both answer TTLs rewritten");
    check(dns_message_ttl(stale) == 30, "TTL shortened for stale serving");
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

void test_unreadable_gravity_database_is_reported() {
    // A gravity.db that exists but cannot be read must be named in the log. The
    // old line said "loaded 0 blocked domains", which read as a healthy but
    // empty database and hid a damaged one while every lookup went unblocked.
    if (!Db::sqlite_available()) return;

    std::string dir = fsx::temp_file("zanhole-gravity-read-", ".dir");
    fsx::remove_file(dir);
    fsx::mkdir_p(dir, 0755);
    const std::string database = dir + "/gravity.db";
    check(fsx::write_file(database, "this is not a sqlite database\n"),
          "test setup: a file that is not a database is written");
    // cfg::gravity_db() falls back to <config dir>/gravity.db, so no settings
    // file is needed to point the engine at it.
    set_env("ZANHOLE_CONFIG_DIR", dir.c_str());

    std::ostringstream captured;
    std::streambuf* previous = std::cerr.rdbuf(captured.rdbuf());
    BlockingEngine engine;
    FtlConfig config;
    engine.load(config);
    std::cerr.rdbuf(previous);

    const std::string output = captured.str();
    check(contains(output, "cannot read the gravity database"),
          "an unreadable gravity database is reported as an error");
    check(contains(output, database), "the error names the database that could not be read");
    check(!contains(output, "loaded 0 blocked domains"),
          "an unreadable database does not log a healthy zero count");
    check(contains(output, "lookups are not filtered"),
          "the log says that nothing is being blocked");

    unset_env("ZANHOLE_CONFIG_DIR");
    fsx::remove_all(dir);
}

void test_gravity_repair_uses_configured_sqlite() {
    // `zanhole -g -r recover` used to run whichever `zanhole-FTL` or `sqlite3`
    // came first on PATH. A damaged sqlite3.exe there made every recovery fail
    // while the working copy beside the binaries was never tried.
    std::string dir = fsx::temp_file("zanhole-sqlite-", ".dir");
    fsx::remove_file(dir);
    fsx::mkdir_p(dir, 0755);
#if defined(_WIN32)
    const std::string shell = dir + "\\sqlite3.exe";
#else
    const std::string shell = dir + "/sqlite3";
#endif
    check(fsx::write_file(shell, "stub"), "test setup: a configured shell is written");
    const std::string database = dir + "/gravity.db";

    const std::string previous_sqlite = paths::env_or("ZANHOLE_SQLITE", "");
    const std::string previous_bin = paths::env_or("ZANHOLE_BIN_DIR", "");

    set_env("ZANHOLE_SQLITE", shell.c_str());
    check(Db::sqlite_binary() == shell, "ZANHOLE_SQLITE selects the sqlite3 binary");
    const auto command = Db::recover_command(database);
    check(!command.empty(), "a recovery command is produced");
    check(!command.empty() && command.front() == shell,
          "the recovery runs the configured binary, not one from PATH");
    check(!command.empty() && command.back() == ".recover",
          "the recovery asks sqlite3 for .recover");

#if defined(_WIN32)
    // Without the override the shell installed beside the binaries wins, even
    // when PATH holds a sqlite3 that would answer first.
    unset_env("ZANHOLE_SQLITE");
    set_env("ZANHOLE_BIN_DIR", dir.c_str());
    check(Db::sqlite_binary() == shell,
          "the sqlite3.exe beside the binaries is used before a PATH copy");
    const auto installed = Db::recover_command(database);
    check(!installed.empty() && installed.front() == shell,
          "the repair uses that installed shell");
#endif

    const auto wrapped = Db::shell_command("zanhole-FTL", database);
    check(wrapped.size() == 4 && wrapped[1] == "sqlite3",
          "the FTL wrapper is still given the sqlite3 subcommand");

    if (previous_sqlite.empty())
        unset_env("ZANHOLE_SQLITE");
    else
        set_env("ZANHOLE_SQLITE", previous_sqlite.c_str());
    if (previous_bin.empty())
        unset_env("ZANHOLE_BIN_DIR");
    else
        set_env("ZANHOLE_BIN_DIR", previous_bin.c_str());
    fsx::remove_all(dir);
}

void test_ftl_sqlite_lookup_order() {
    // `zanhole-FTL sqlite3` used to ask PATH first, so a damaged sqlite3.exe
    // there shadowed the working copy installed beside the binaries. The lookup
    // now uses the same order as the shared Db code.
    std::string root = fsx::temp_file("zanhole-ftl-sqlite-", ".dir");
    fsx::remove_file(root);
    fsx::mkdir_p(root, 0755);
    const std::string installed_dir = root + "/bin";
    const std::string path_dir = root + "/path";
    fsx::mkdir_p(installed_dir, 0755);
    fsx::mkdir_p(path_dir, 0755);
#if defined(_WIN32)
    const std::string name = "\\sqlite3.exe";
    const char path_sep = ';';
#else
    const std::string name = "/sqlite3";
    const char path_sep = ':';
#endif
    const std::string installed = installed_dir + name;
    const std::string on_path = path_dir + name;
    check(fsx::write_file(installed, "stub", 0755),
          "test setup: the shell beside the binaries is written");
    check(fsx::write_file(on_path, "stub", 0755), "test setup: the PATH shell is written");

    const std::string previous_sqlite = paths::env_or("ZANHOLE_SQLITE", "");
    const std::string previous_bin = paths::env_or("ZANHOLE_BIN_DIR", "");
    const std::string previous_data = paths::env_or("ZANHOLE_DATA_DIR", "");
    const std::string previous_install = paths::env_or("ZANHOLE_INSTALL_DIR", "");
    const std::string previous_path = paths::env_or("PATH", "");

    unset_env("ZANHOLE_SQLITE");
    set_env("ZANHOLE_BIN_DIR", installed_dir.c_str());
    set_env("ZANHOLE_DATA_DIR", root.c_str());
    set_env("ZANHOLE_INSTALL_DIR", root.c_str());
    set_env("PATH", (path_dir + path_sep + previous_path).c_str());
    check(find_sqlite3() == installed,
          "zanhole-FTL uses the sqlite3 beside the binaries before a PATH copy");
    check(Db::sqlite_binary() == installed,
          "Db uses the sqlite3 beside the binaries before a PATH copy");
    check(Db::sqlite_binary() == find_sqlite3(),
          "Db and zanhole-FTL choose the same installed shell");

    // The explicit override still wins over both copies.
    set_env("ZANHOLE_SQLITE", on_path.c_str());
    check(find_sqlite3() == on_path, "ZANHOLE_SQLITE still overrides the installed shell");
    check(Db::sqlite_binary() == on_path,
          "ZANHOLE_SQLITE also overrides the shell for Db");
    check(Db::sqlite_binary() == find_sqlite3(),
          "Db and zanhole-FTL choose the same override");

    // With no installed copy, both fall through to PATH in the same order.
    unset_env("ZANHOLE_SQLITE");
    fsx::remove_file(installed);
    set_env("PATH", path_dir.c_str());
    check(find_sqlite3() == on_path,
          "zanhole-FTL falls back to the sqlite3 on PATH");
    check(Db::sqlite_binary() == on_path,
          "Db falls back to the sqlite3 on PATH in the same order");

    if (previous_sqlite.empty())
        unset_env("ZANHOLE_SQLITE");
    else
        set_env("ZANHOLE_SQLITE", previous_sqlite.c_str());
    if (previous_bin.empty())
        unset_env("ZANHOLE_BIN_DIR");
    else
        set_env("ZANHOLE_BIN_DIR", previous_bin.c_str());
    if (previous_data.empty())
        unset_env("ZANHOLE_DATA_DIR");
    else
        set_env("ZANHOLE_DATA_DIR", previous_data.c_str());
    if (previous_install.empty())
        unset_env("ZANHOLE_INSTALL_DIR");
    else
        set_env("ZANHOLE_INSTALL_DIR", previous_install.c_str());
    set_env("PATH", previous_path.c_str());
    fsx::remove_all(root);
}

void test_web_admin_asset() {
    const std::string html = web_admin_html();
    const auto help_page = web_asset("help.html");
    check(help_page.has_value(), "help page is embedded");
    check(help_page && help_page->find("<h1>Help</h1>") != std::string::npos,
          "help page has a Help heading");
    check(help_page && help_page->find("Why a blocked domain still opens") != std::string::npos,
          "help page explains why blocked domains can still open");
    check(help_page && help_page->find("/admin/groups/domains") != std::string::npos,
          "help page links to the domain management page");
    check(html.find("Total queries") != std::string::npos,
          "upstream dashboard markup is embedded");
    check(html.find("/admin/scripts/js/index.js") != std::string::npos,
          "dashboard loads the upstream chart code");
    check(html.find("Query Log") != std::string::npos,
          "upstream navigation is embedded");
    check(html.find("Update Gravity") != std::string::npos,
          "upstream tools navigation is embedded");
    const auto groups_page = web_asset("groups.html");
    check(groups_page.has_value() &&
              groups_page->find("id=\"defaultGroupDescription\"") != std::string::npos,
          "the groups page has a place for the Default group description");
    const auto groups_script = web_asset("scripts/js/groups.js");
    check(groups_script.has_value() &&
              groups_script->find("#defaultGroupDescription") != std::string::npos,
          "the groups page fills the Default group description from the API");

    check(web_asset("style/zan-hole.css").has_value(), "upstream stylesheet is embedded");
    const auto modern = web_asset("style/modern.css");
    check(modern.has_value() && modern->find("--ph-surface") != std::string::npos,
          "modern skin stylesheet is embedded");
    check(modern.has_value() &&
              modern->find("body:not(.sidebar-collapse) .main-sidebar") != std::string::npos,
          "sidebar stays in view while the page content scrolls");
    check(modern.has_value() && modern->find("overflow: clip") != std::string::npos,
          "wrapper no longer cancels the sticky header");
    const auto base_css = web_asset("style/zan-hole.css");
    check(base_css && base_css->find(".settings-level-basic {") == std::string::npos &&
              base_css->find(".settings-level-expert {") == std::string::npos,
          "settings level classes do not hide the settings boxes");
    check(base_css && base_css->find(".d-none {") != std::string::npos,
          "d-none helper hides the boxes scripts toggle");
    check(modern.has_value() &&
              modern->find("body.sidebar-open .content-wrapper") != std::string::npos,
          "the mobile drawer overlays the page instead of shifting it sideways");
    check(modern.has_value() && modern->find("env(safe-area-inset-bottom") != std::string::npos,
          "fixed controls keep clear of the phone edges and page content");
    const auto footer_script = web_asset("scripts/js/footer.js");
    check(footer_script && footer_script->find("closeMobileSidebar") != std::string::npos,
          "tapping the page closes the mobile navigation drawer");
    check(footer_script && footer_script->find("renderIcons") != std::string::npos,
          "icons already in the page are converted to svg on load");
    check(footer_script && footer_script->find("zanhole-sidebar-collapsed") != std::string::npos,
          "sidebar collapse state is remembered across page loads");
    const auto queriesScript = web_asset("scripts/js/queries.js");
    check(queriesScript && queriesScript->find("\"/config/dns/dnssec\"") == std::string::npos,
          "the query log reads the DNS settings under the path the API serves");
    check(queriesScript && queriesScript->find("+ clientInterface +") != std::string::npos,
          "the query details row names the interface next to the client");
    const auto dnsRecordsScript = web_asset("scripts/js/settings-dns-records.js");
    check(dnsRecordsScript &&
              dnsRecordsScript->find("function editHosts") != std::string::npos &&
              dnsRecordsScript->find("edithosts") != std::string::npos,
          "local DNS records can be edited in place");
    const auto themeScript = web_asset("scripts/js/theme.js");
    check(themeScript.has_value() && themeScript->find("zanhole-theme") != std::string::npos,
          "light/dark preference script is embedded");
    check(web_asset("vendor/jquery/jquery.min.js").has_value(),
          "upstream JavaScript dependencies are embedded");

    const auto admin_page = web_asset("admin.html");
    check(admin_page && admin_page->find(R"(id="admin-username")") != std::string::npos &&
              admin_page->find(R"(id="password-form")") != std::string::npos,
          "the admin page has a username and a password form");
    check(web_asset("scripts/js/admin.js").has_value(),
          "the admin page script is embedded");
    check(footer_script && footer_script->find("/admin/admin") != std::string::npos,
          "the sidebar links to the admin page");
    const auto login_page_markup = web_asset("login.html");
    check(login_page_markup &&
              login_page_markup->find(R"(id="username-field")") != std::string::npos,
          "the login page can ask for a username");
    // The login template and the page the API serves must carry one footer
    // paragraph, version text and port line included: a sync that replaces our
    // pages with the upstream ones drops it silently. The API only serves the
    // copies resources/web_assets.rc embeds under the ids in web_assets.inc, so
    // those are checked as well.
    const std::string port_line = "C++ port of the Zan-hole software";
    auto footer = [&](const std::optional<std::string>& page) -> std::optional<std::string> {
        if (!page) return std::nullopt;
        const auto at = page->find("Zan-hole. Version ");
        const auto end = at == std::string::npos ? at : page->find("</small>", at);
        if (end == std::string::npos) return std::nullopt;
        std::string paragraph = page->substr(at, end - at);
        if (paragraph.find(port_line) == std::string::npos) return std::nullopt;
        return paragraph;
    };
    std::vector<std::string> footers;
    for (const char* page : {"login.html", "login.lp"}) {
        const std::string name(page);
        const auto source =
            fsx::read_file(std::string(ZANHOLE_SOURCE_WEB_ADMIN_DIR) + "/" + page);
        const auto embedded = web_asset(page);
        check(source.has_value(), name + " is in the source tree");
        check(embedded.has_value(), name + " is embedded for the API");
        check(footer(source).has_value(),
              name + " carries the version footer and the " + port_line);
        const auto served = footer(embedded);
        check(served.has_value(),
              name + " is embedded with the version footer and the " + port_line);
        if (served) footers.push_back(*served);
    }
    check(footers.size() == 2 && footers[0] == footers[1],
          "the login template and the served page share one footer paragraph");
    const auto login_script = web_asset("scripts/js/login.js");
    check(login_script && login_script->find("username_required") != std::string::npos &&
              login_script->find(R"(username: $("#username").val())") !=
                  std::string::npos,
          "the login script sends the username when it is asked for");
    check(web_asset("scripts/js/index.js").has_value(),
          "upstream dashboard script is embedded");
    check(web_asset("queries.html").has_value(), "upstream query log page is embedded");
    const auto dns_settings = web_asset("settings-dns.html");
    check(dns_settings && dns_settings->find("dns.monitor.enabled") != std::string::npos &&
              dns_settings->find("dns.monitor.restore") != std::string::npos &&
              dns_settings->find("dns.monitor.adapters") != std::string::npos,
          "DNS settings page offers adapter DNS monitoring");
    check(html.find("dns-monitor-warning") != std::string::npos,
          "dashboard can warn about changed adapter DNS settings");
    check(html.find("dns-monitor-warning") < html.find("id=\"dns-check\""),
          "the change warning sits above the adapter DNS check");
    check(html.find("dns-monitor-offline") < html.find("id=\"dns-check\""),
          "the paused notice sits above the adapter DNS check as well");
    const auto dashboard_script = web_asset("scripts/js/index.js");
    check(dashboard_script && dashboard_script->find("renderDnsMonitor") != std::string::npos,
          "dashboard script renders the adapter change warning");
    check(dashboard_script && dashboard_script->find("no longer present") != std::string::npos,
          "the dashboard warning names adapters that disappeared");
    check(html.find("dns-monitor-offline") != std::string::npos &&
              dashboard_script->find(" is disconnected") != std::string::npos,
          "dashboard warns when a watched adapter is disconnected");
    check(dashboard_script->find("monitor.paused") != std::string::npos,
          "the paused warning waits until no watched adapter is up");
    check(html.find(R"(id="dns-check")") != std::string::npos &&
              html.find("dns-check-refresh") != std::string::npos,
          "the dashboard has an adapter DNS check panel that can be re-run");
    check(html.find("dns-check-fix-all") != std::string::npos &&
              html.find("Fix All") != std::string::npos,
          "the adapter DNS check offers Fix All beside Re-check");
    check(html.find("id=\"dns-check\" style=\"display: none;\"") != std::string::npos,
          "the adapter DNS check panel starts hidden");
    const auto dns_check_script = web_asset("scripts/js/dns-check.js");
    check(dns_check_script && dns_check_script->find("renderDnsCheck") != std::string::npos &&
              dns_check_script->find("/dns/check") != std::string::npos &&
              dns_check_script->find("/dns/fix") != std::string::npos,
          "the adapter panel lists the problems and offers the fix");
    check(dns_check_script && dns_check_script->find("runDnsFixAll") != std::string::npos &&
              dns_check_script->find("all: true") != std::string::npos &&
              dns_check_script->find("#dns-check-fix-all") != std::string::npos,
          "Fix All asks the server for every adapter in one request");
    check(dns_check_script &&
              dns_check_script->find(R"($("#dns-check").toggle(problems.length > 0))") !=
                  std::string::npos,
          "the adapter check only appears when an adapter needs attention");
    check(dns_check_script &&
              dns_check_script->find("now sends its DNS queries to Zan-hole.") != std::string::npos,
          "the adapter DNS check says so when a fix resolved an adapter");
    check(dns_check_script->find(dnsconf::fix_needs_elevation) != std::string::npos,
          "the adapter panel says up front that a fix needs an elevated Zan-hole");
    check(html.find("scripts/js/dns-check.js") != std::string::npos &&
              html.find(R"(id="dns-check-result")") != std::string::npos,
          "the dashboard loads the shared adapter check panel");
    // The fix belongs where this computer's DNS settings are: Settings -> DNS.
    check(dns_settings && dns_settings->find(R"(id="dns-check")") != std::string::npos &&
              dns_settings->find("dns-check-problems") != std::string::npos &&
              dns_settings->find("dns-check-fix-all") != std::string::npos &&
              dns_settings->find("scripts/js/dns-check.js") != std::string::npos,
          "DNS settings offer the adapter check with its fix buttons");
    check(dns_settings && dns_settings->find("DNS monitoring") <
                                  dns_settings->find("Adapter DNS check"),
          "the adapter check follows the DNS monitoring box in the same column");
    const auto dns_script = web_asset("scripts/js/settings-dns.js");
    check(dns_script && dns_script->find("revServersTextarea") != std::string::npos &&
              dns_script->find("$(\".revServers\")") == std::string::npos,
          "conditional forwarding selects the revServers textarea by its id");
    check(dns_settings && dns_settings->find("dns-monitor-adapters") != std::string::npos,
          "DNS settings offer the installed adapters as a picker");
    check(dns_settings && dns_settings->find("DNS monitoring") <
                                  dns_settings->find("Interface settings"),
          "DNS monitoring sits in the column beside the upstream servers");
    check(dns_script && dns_script->find("renderAdapterChoices") != std::string::npos &&
              dns_script->find("available_adapters") != std::string::npos,
          "the adapter picker lists every installed adapter");
    check(dns_script && dns_script->find("is-disconnected") != std::string::npos &&
              dns_script->find("\"Disconnected\"") != std::string::npos,
          "the adapter picker shows whether each adapter is connected");
    check(modern.has_value() &&
              modern->find(".dns-monitor-adapters .checkbox input[type=\"checkbox\"]") !=
                  std::string::npos &&
              modern->find("position: static") != std::string::npos,
          "adapter checkboxes sit inside the box padding instead of hanging left");
    const auto tools_page = web_asset("tools.html");
    check(tools_page && tools_page->find("tool-ping") != std::string::npos &&
              tools_page->find("tool-tracert") != std::string::npos &&
              tools_page->find("tool-netstat") != std::string::npos &&
              tools_page->find("tool-whois") != std::string::npos,
          "Tools page offers ping, traceroute, netstat and whois sections");
    const auto tools_script = web_asset("scripts/js/tools.js");
    check(tools_script && tools_script->find("/tools/") != std::string::npos,
          "the network tool sections run through the API");
    check(tools_script && tools_script->find("/tools/stream") != std::string::npos &&
              tools_script->find("getReader") != std::string::npos,
          "ping, traceroute and netstat output is read as it is produced");
    check(footer_script && footer_script->find("Network tools") != std::string::npos,
          "the Tools menu links to the network tools page");
    check(footer_script && footer_script->find("addCategoryEntry(\n    \"Main\"") !=
                                   std::string::npos,
          "the Help link is added to the Main menu category");
}

void test_network_counter_table() {
    // Regression: the Network page has to keep showing the per-interface
    // counters (bytes, packets and errors in both directions). The markup and
    // the script that fills it are separate assets, so both are checked here.
    const auto page = web_asset("network.html");
    check(page.has_value(), "network page is embedded");
    if (!page) return;

    check(page->find("id=\"interface-entries\"") != std::string::npos,
          "network page keeps the interface counter table");
    check(page->find("id=\"interface-entries-body\"") != std::string::npos,
          "network page keeps the body the counter rows are written into");
    check(page->find("Throughput (RX/TX)") != std::string::npos,
          "network page keeps the throughput column");

    for (const auto* column : {"RX bytes", "TX bytes", "RX packets", "TX packets", "RX errors",
                               "TX errors"}) {
        check(page->find(column) != std::string::npos,
              std::string("network page keeps the ") + column + " counter column");
    }

    check(page->find("data-sort=\"rx_rate\"") != std::string::npos &&
              page->find("data-sort=\"tx_rate\"") != std::string::npos,
          "network page keeps the sortable rate columns");

    const auto script = web_asset("scripts/js/network.js");
    check(script.has_value(), "network page script is embedded");
    if (!script) return;

    for (const auto* field : {"rx_bytes", "tx_bytes", "rx_packets", "tx_packets", "rx_errors",
                              "tx_errors"}) {
        check(script->find(field) != std::string::npos,
              std::string("network script fills the ") + field + " counter");
    }
}

void test_persistent_query_history() {
    std::string dir = fsx::temp_file("zanhole-ftl-history-", ".dir");
    fsx::remove_file(dir);
    fsx::mkdir_p(dir, 0755);
    set_env("ZANHOLE_DATA_DIR", dir.c_str());

    FtlState state;
    for (int i = 0; i < 2005; ++i) {
        QueryRecord record;
        record.timestamp = 1000000 + i;
        record.domain = cat("domain", i, ".example");
        record.client = "127.0.0.1";
        record.interface_name = i % 2 ? "eth0" : "";
        record.type = "A";
        record.status = i % 2 ? "blocked" : "forwarded";
        record.rule = i % 2 ? "gravity" : "1.1.1.1";
        record.duration_ms = i;
        append_history_record(state, record);
        append_query_history(state, record);
    }
    check(history_unique_domains(state) == 2000, "unique domains follow the trimmed ring");
    check(history_unique_clients(state) == 1, "unique clients follow the trimmed ring");
    check(fsx::is_file(query_history_file()), "query history sidecar is written");

    FtlState restored;
    load_query_history(restored);
    check(restored.history.size() == 2000, "query history reloads the capped ring");
    check(restored.history.front().domain == "domain5.example",
          "query history keeps the newest records");
    check(restored.history.front().interface_name == "eth0",
          "query history keeps the interface a query arrived on");
    check(restored.history.back().domain == "domain2004.example",
          "query history reloads in order");
    check(restored.queries.load() == 2000, "query counter is restored from history");
    check(restored.blocked.load() == 1000, "blocked counter is restored from history");
    check(restored.forwarded.load() == 1000, "forwarded counter is restored from history");
    check(restored.lifetime_queries.load() == 2000, "lifetime total is seeded from history");
    check(restored.lifetime_blocked.load() == 1000, "lifetime blocked total is seeded from history");
    check(history_unique_domains(restored) == 2000, "unique domain count is restored from history");
    check(history_unique_clients(restored) == 1, "unique client count is restored from history");

    clear_query_history(restored);
    check(restored.history.empty(), "clearing removes the query history");
    check(restored.queries.load() == 0, "clearing resets the history-derived counters");
    check(history_unique_domains(restored) == 0, "clearing resets the unique domain count");
    check(history_unique_clients(restored) == 0, "clearing resets the unique client count");
    check(restored.lifetime_queries.load() == 2000, "clearing keeps the lifetime query total");
    check(restored.lifetime_blocked.load() == 1000, "clearing keeps the lifetime blocked total");
    check(restored.lifetime_forwarded.load() == 1000,
          "clearing keeps the lifetime forwarded total");

    unset_env("ZANHOLE_DATA_DIR");
    fsx::remove_all(dir);
}

void test_day_totals() {
    std::string dir = fsx::temp_file("zanhole-ftl-day-", ".dir");
    fsx::remove_file(dir);
    fsx::mkdir_p(dir, 0755);
    set_env("ZANHOLE_DATA_DIR", dir.c_str());

    FtlState state;
    const long long now = fsx::now_epoch();
    for (int i = 0; i < 2500; ++i) {
        QueryRecord record;
        record.timestamp = now;
        record.domain = cat("day", i, ".example");
        record.client = "127.0.0.1";
        record.type = "A";
        record.status = i % 10 == 0 ? "blocked" : "forwarded";
        append_history_record(state, record);
        count_day_query(state, record.status == "blocked");
    }

    DayTotals totals = day_totals(state);
    check(totals.queries == 2500, "today counters count past the history cap");
    check(totals.blocked == 250, "today counters count blocked queries");
    check(state.history.size() == 2000, "history ring stays capped");

    clear_query_history(state);
    totals = day_totals(state);
    check(totals.queries == 2500, "today counters survive clearing the query log");
    check(totals.blocked == 250, "today blocked counters survive clearing the query log");

    unset_env("ZANHOLE_DATA_DIR");
    fsx::remove_all(dir);
}

void test_persistent_counters() {
    std::string dir = fsx::temp_file("zanhole-ftl-counters-", ".dir");
    fsx::remove_file(dir);
    fsx::mkdir_p(dir, 0755);
    set_env("ZANHOLE_DATA_DIR", dir.c_str());

    FtlState state;
    count_day_query(state, false);
    count_day_query(state, true);
    count_day_query(state, true);
    state.lifetime_queries.store(9000);
    state.lifetime_blocked.store(4000);
    state.lifetime_cached.store(500);
    save_query_counters(state);
    check(fsx::is_file(query_counters_file()), "counter state sidecar is written");

    FtlState restored;
    load_query_history(restored);
    DayTotals totals = day_totals(restored);
    check(totals.queries == 3, "today counters are restored from the sidecar");
    check(totals.blocked == 2, "today blocked counters are restored from the sidecar");
    check(restored.lifetime_queries.load() == 9000,
          "lifetime query total is restored from the sidecar");
    check(restored.lifetime_blocked.load() == 4000,
          "lifetime blocked total is restored from the sidecar");
    check(restored.lifetime_cached.load() == 500,
          "lifetime cached total is restored from the sidecar");

    // A sidecar saved on an earlier day must not leak into today's tiles
    {
        std::lock_guard<std::mutex> lock(restored.day_mutex);
        restored.day.start -= 86400;
    }
    save_query_counters(restored);
    FtlState next_day;
    load_query_history(next_day);
    totals = day_totals(next_day);
    check(totals.queries == 0 && totals.blocked == 0,
          "stale day counters are not restored into the new day");
    check(next_day.lifetime_queries.load() == 9000, "lifetime totals survive a day change");

    // Clearing the log drops the records but not what was counted today
    count_day_query(next_day, true);
    clear_query_history(next_day);
    save_query_counters(next_day);
    FtlState after_clear;
    load_query_history(after_clear);
    totals = day_totals(after_clear);
    check(totals.queries == 1 && totals.blocked == 1,
          "today counters survive clearing the log and a reload");
    check(after_clear.lifetime_queries.load() == 9000,
          "clearing the log keeps the persisted lifetime total");

    unset_env("ZANHOLE_DATA_DIR");
    fsx::remove_all(dir);
}

void test_webserver_port_parsing() {
    const ApiPort plain = parse_webserver_port("80");
    check(plain.port == 80 && !plain.tls, "plain web port stays HTTP");

    const ApiPort secure = parse_webserver_port("443s");
    check(secure.port == 443 && secure.tls, "port with s suffix enables HTTPS");
    check(parse_webserver_port("8443S").tls, "uppercase S suffix enables HTTPS");
    check(parse_webserver_port("\"443s\"").port == 443, "quoted port is parsed");
    check(!parse_webserver_port("80r").tls, "redirect suffix does not enable TLS");

    const ApiPort list = parse_webserver_port("80r,443s");
    check(list.port == 80 && !list.tls, "first comma-separated port is used");
    check(parse_webserver_port("not-a-port").port == 80, "invalid port falls back to 80");

    const std::vector<ApiPort> both = parse_webserver_ports("80o,443os");
    check(both.size() == 2, "a comma-separated port list yields one listener per entry");
    check(both.size() == 2 && both[0].port == 80 && !both[0].tls && both[0].optional,
          "the plain port stays HTTP and is optional");
    check(both.size() == 2 && both[1].port == 443 && both[1].tls && both[1].optional,
          "the s suffix on a listed port enables HTTPS");
    check(parse_webserver_ports("[::]:8443s").size() == 1 &&
              parse_webserver_ports("[::]:8443s").front().tls,
          "a listen address on a listed port is ignored");
    check(parse_webserver_ports("80,not-a-port").size() == 1,
          "an unusable entry is dropped from the list");
}

void test_tls_certificate_problem() {
    check(tls_certificate_problem("").empty(),
          "an empty TLS certificate path selects the generated certificate");

#if defined(_WIN32)
    check(!tls_certificate_problem("C:/definitely/not/here/zanhole-cert.pfx").empty(),
          "a missing TLS certificate file is reported");

    const std::string file = fsx::temp_file("zanhole-ftl-cert-", ".pfx");
    check(fsx::write_file(file, "not really a pfx", 0600),
          "temporary certificate file is created");
    check(tls_certificate_problem(file).empty(),
          "an existing TLS certificate file is accepted");
    fsx::remove_file(file);
#endif
}

void test_dns_local_detection() {
    // The dashboard warns when this computer asks another resolver: blocklists
    // only work for clients whose queries reach Zan-hole.
    check(platform::dns_points_to_local({"127.0.0.1"}, {}),
          "loopback DNS points at the local Zan-hole");
    check(platform::dns_points_to_local({"::1"}, {}),
          "IPv6 loopback DNS points at the local Zan-hole");
    check(platform::dns_points_to_local({"192.168.4.36"}, {"192.168.4.36"}),
          "a local interface address points at the local Zan-hole");
    check(!platform::dns_points_to_local({"192.168.4.1"}, {"192.168.4.36"}),
          "a router DNS server is reported as bypassing Zan-hole");
    check(!platform::dns_points_to_local({}, {"127.0.0.1"}),
          "no configured DNS server is reported as bypassing Zan-hole");
    check(platform::dns_points_to_local({"192.168.4.1", "127.0.0.1"}, {}),
          "Zan-hole among several DNS servers is enough");
}

void test_dns_monitor_compare() {
    // Monitoring must notice a changed adapter DNS setting and stay silent
    // while the settings are unchanged.
    using zanhole::dnsmon::AdapterSnapshot;
    const std::vector<AdapterSnapshot> recorded = {
        {"Ethernet", {"127.0.0.1"}},
        {"Wi-Fi", {}},
    };

    check(dnsmon::compare(recorded, recorded).empty(),
          "unchanged adapter DNS settings report no change");

    const auto changes =
        dnsmon::compare(recorded, {{"Ethernet", {"192.168.4.1"}}, {"Wi-Fi", {}}});
    check(changes.size() == 1, "a changed adapter is reported once");
    check(!changes.empty() && changes[0].adapter == "Ethernet",
          "the changed adapter is reported by name");
    check(!changes.empty() && changes[0].before == std::vector<std::string>{"127.0.0.1"},
          "the previous DNS server is reported");
    check(!changes.empty() && changes[0].after == std::vector<std::string>{"192.168.4.1"},
          "the new DNS server is reported");

    const auto reordered = dnsmon::compare({{"Ethernet", {"127.0.0.1", "1.1.1.1"}}},
                                          {{"Ethernet", {"1.1.1.1", "127.0.0.1"}}});
    check(reordered.empty(), "reordered DNS servers are not a change");

    // The report carries the recorded order into the restore, so a sorted list
    // here would put the backup resolver ahead of Zan-hole on the next pass.
    const auto ordered = dnsmon::compare({{"Ethernet", {"::1", "127.0.0.1", "1.1.1.1"}}},
                                         {{"Ethernet", {"8.8.8.8"}}});
    check(ordered.size() == 1 &&
              ordered[0].before == std::vector<std::string>{"::1", "127.0.0.1", "1.1.1.1"},
          "the change report keeps the recorded server order");

    check(dnsmon::select(recorded, {}).size() == 2, "an empty filter watches every adapter");
    check(dnsmon::select(recorded, {"wi-fi"}).size() == 1,
          "the adapter filter matches names case-insensitively");
    check(dnsmon::select(recorded, {"Ethernet"})[0].name == "Ethernet",
          "the adapter filter keeps the named adapter");
    check(dnsmon::select(recorded, {"missing"}).empty(),
          "the adapter filter drops adapters that are not listed");

    const auto gone = dnsmon::compare({{"Ethernet", {"127.0.0.1"}}}, {});
    check(gone.size() == 1, "a watched adapter that disappeared is reported");
    check(!gone.empty() && gone[0].missing, "the disappearance is flagged as missing");
    check(!gone.empty() && gone[0].adapter == "Ethernet" &&
              gone[0].before == std::vector<std::string>{"127.0.0.1"} && gone[0].after.empty(),
          "a missing adapter keeps its last known DNS servers");
    check(dnsmon::compare({{"Ethernet", {"127.0.0.1"}}}, {{"Ethernet", {"127.0.0.1"}}})
              .empty(),
          "an adapter that is still present is not reported as missing");

    // Windows fills these in by itself; an adapter that starts advertising them
    // still has no DNS server, so it is not a change worth warning about.
    check(dnsmon::compare({{"Local Area Connection* 2", {}}},
                          {{"Local Area Connection* 2",
                            {"fec0:0:0:ffff::1", "fec0:0:0:ffff::2", "fec0:0:0:ffff::3"}}})
              .empty(),
          "Windows placeholder resolvers are not reported as a DNS change");
    check(!dnsmon::compare({{"Local Area Connection* 2", {}}},
                           {{"Local Area Connection* 2", {"192.168.4.1"}}})
               .empty(),
          "a real resolver replacing no server is still reported");
}

void test_dns_config_check() {
    // Windows configures three deprecated site-local IPv6 addresses when an
    // interface has no IPv6 resolver. Nothing answers on them, so they must
    // never be counted as a DNS server.
    check(dnsconf::is_placeholder_server("fec0:0:0:ffff::1"),
          "the first Windows placeholder is recognised");
    check(dnsconf::is_placeholder_server("FEC0:0:0:FFFF::3%12"),
          "a placeholder is recognised in any case and with a scope index");
    check(dnsconf::is_placeholder_server("fec0:0:0:ffff:0:0:0:2"),
          "an expanded spelling of a placeholder is recognised");
    check(!dnsconf::is_placeholder_server("fec0:0:0:ffff::4"),
          "a fourth site-local address is not a placeholder");
    check(!dnsconf::is_placeholder_server("1.1.1.1"), "an IPv4 resolver is not a placeholder");
    check(!dnsconf::is_placeholder_server("fd00::1"),
          "a configured IPv6 resolver is not a placeholder");
    check(!dnsconf::is_placeholder_server(""), "an empty entry is not a placeholder");

    check(dnsconf::without_placeholders({"fec0:0:0:ffff::1", "::1"}) ==
              std::vector<std::string>{"::1"},
          "placeholders are dropped from a server list");

    using dnsconf::Adapter;
    using dnsconf::Status;

    Adapter placeholder;
    placeholder.name = "Local Area Connection* 2";
    placeholder.connected = true;
    placeholder.v6 = {"fec0:0:0:ffff::1", "fec0:0:0:ffff::2", "fec0:0:0:ffff::3"};
    check(dnsconf::classify(placeholder, {"127.0.0.1"}) == Status::no_servers,
          "an adapter with only placeholders has no usable DNS server");
    check(placeholder.configured_servers().size() == 3,
          "the report keeps the addresses Windows really configured");
    check(placeholder.servers().empty(), "no usable resolver is reported for them");
    // Nothing is stored for these addresses, so neither netsh nor
    // Set-DnsClientServerAddress removes them: reporting them as fixable sent
    // the user to a command that changed nothing.
    check(dnsconf::scan({placeholder}, {"127.0.0.1"}).empty(),
          "placeholder-only adapters are not reported as a fixable problem");

    check(dnsconf::server_text(placeholder) ==
              "no DNS server (Windows lists fec0:0:0:ffff::1-3)",
          "a placeholder-only adapter reads as having no DNS server");
    Adapter none;
    none.name = "Wi-Fi";
    check(dnsconf::server_text(none) == "no DNS server",
          "an adapter without any DNS entry reads as having no DNS server");
    Adapter zanhole_only;
    zanhole_only.v4 = {"127.0.0.1"};
    zanhole_only.v6 = {"::1"};
    check(dnsconf::server_text(zanhole_only) == "127.0.0.1, ::1",
          "the report lists the resolvers of both families");

    dnsconf::Command printed;
    printed.argv = {"netsh", "interface", "ipv6", "set", "dnsservers",
                    "name=Local Area Connection* 2", "source=static", "address=::1"};
    check(printed.text() ==
              "netsh interface ipv6 set dnsservers \"name=Local Area Connection* 2\" "
              "source=static address=::1",
          "the adapter name is quoted in the printed command");

    // The adapter that carries the default route asks the router: the fix points
    // it at this Zan-hole.
    Adapter bypass;
    bypass.name = "Wi-Fi";
    bypass.connected = true;
    bypass.default_route = true;
    bypass.v4 = {"192.168.4.1"};
    check(dnsconf::classify(bypass, {"192.168.4.36"}) == Status::foreign,
          "a router resolver on an active adapter bypasses Zan-hole");

    const auto bypass_issues = dnsconf::scan({bypass}, {"192.168.4.36"});
    check(bypass_issues.size() == 1 && bypass_issues[0].fixable() &&
              bypass_issues[0].fix_v4 && !bypass_issues[0].fix_v6,
          "a bypassing adapter with a default route is fixed on IPv4");
    const auto bypass_commands = dnsconf::fix_commands(bypass_issues[0]);
    check(bypass_commands.size() == 2 &&
              bypass_commands[0].argv == std::vector<std::string>{"netsh", "interface", "ipv4",
                                                                  "set", "dnsservers",
                                                                  "name=Wi-Fi", "source=static",
                                                                  "address=127.0.0.1",
                                                                  "register=primary",
                                                                  "validate=no"} &&
              bypass_commands[1].argv == std::vector<std::string>{"netsh", "interface", "ipv4",
                                                                  "add", "dnsservers",
                                                                  "name=Wi-Fi",
                                                                  "address=1.1.1.1", "index=2",
                                                                  "validate=no"},
          "the fix points IPv4 at the local Zan-hole and keeps a backup behind it");

    // A VPN or virtual adapter without a gateway may keep its own resolvers.
    Adapter vpn = bypass;
    vpn.name = "VPN";
    vpn.default_route = false;
    const auto vpn_issues = dnsconf::scan({vpn}, {"192.168.4.36"});
    check(vpn_issues.size() == 1 && !vpn_issues[0].fixable(),
          "resolvers on an adapter without a default route are left alone");

    // Zan-hole first with a public resolver behind it: this is exactly what
    // `zanhole dns --set --backup 1.1.1.1` installs. Windows asks the second one
    // only when Zan-hole does not answer, so it is a fallback, not a bypass.
    Adapter fallback;
    fallback.name = "Ethernet";
    fallback.connected = true;
    fallback.default_route = true;
    fallback.v4 = {"127.0.0.1", "1.1.1.1"};
    fallback.v6 = {"::1"};
    check(dnsconf::classify(fallback, {"192.168.4.36"}) == Status::ok,
          "a resolver behind Zan-hole is a fallback, not a bypass");
    check(dnsconf::scan({fallback}, {"192.168.4.36"}).empty(),
          "an adapter with a fallback resolver needs no fix");

    // The same two servers the other way round: Windows asks 1.1.1.1 first.
    Adapter leading_foreign = fallback;
    leading_foreign.v4 = {"1.1.1.1", "127.0.0.1"};
    check(dnsconf::classify(leading_foreign, {"192.168.4.36"}) == Status::mixed,
          "another resolver ahead of Zan-hole is still a mixed setup");
    const auto leading_issues = dnsconf::scan({leading_foreign}, {"192.168.4.36"});
    check(leading_issues.size() == 1 && leading_issues[0].fix_v4 &&
              !leading_issues[0].fix_v6,
          "a leading foreign resolver is corrected on its own family");

    // One family may have a fallback while the other bypasses Zan-hole: only the
    // family that starts somewhere else is fixed, so the fallback survives.
    Adapter v6_bypass = fallback;
    v6_bypass.v6 = {"2606:4700:4700::1111"};
    check(dnsconf::classify(v6_bypass, {"192.168.4.36"}) == Status::mixed,
          "an IPv6 resolver that is not Zan-hole is a mixed setup");
    const auto v6_issues = dnsconf::scan({v6_bypass}, {"192.168.4.36"});
    check(v6_issues.size() == 1 && !v6_issues[0].fix_v4 && v6_issues[0].fix_v6,
          "only the family that bypasses Zan-hole is fixed");

    // Zan-hole alone answers: filtering works until the service stops, and
    // then this computer has no resolver at all. That is the state the fix has
    // to correct, so it is a problem rather than a healthy setup.
    Adapter good = fallback;
    good.v4 = {"127.0.0.1"};
    check(dnsconf::classify(good, {"192.168.4.36"}) == Status::no_fallback,
          "an adapter that uses only Zan-hole has no fallback resolver");
    check(std::string(dnsconf::status_text(Status::no_fallback)) == "NO FALLBACK",
          "the state has its own label");
    const auto good_issues = dnsconf::scan({good}, {"192.168.4.36"});
    check(good_issues.size() == 1 && good_issues[0].fixable() && good_issues[0].fix_v4 &&
              good_issues[0].fix_v6,
          "an adapter without a fallback is a fixable problem on both families");
    const auto good_commands = dnsconf::fix_commands(good_issues[0]);
    check(good_commands.size() == 2 &&
              good_commands[0].argv == std::vector<std::string>{"netsh", "interface", "ipv4",
                                                                "add", "dnsservers",
                                                                "name=Ethernet",
                                                                "address=1.1.1.1", "index=2",
                                                                "validate=no"} &&
              good_commands[1].argv == std::vector<std::string>{
                  "netsh", "interface", "ipv6", "add", "dnsservers", "name=Ethernet",
                  "address=2606:4700:4700::1111", "index=2", "validate=no"},
          "the fix adds a backup to both families and leaves Zan-hole first");

    // `--set` and the fix install the same fallback: one shared list carries
    // both addresses, each in the family it belongs to.
    const dnsconf::ResolverList shared = dnsconf::default_resolvers();
    check(shared.primary_v4 == "127.0.0.1" && shared.backup_v4 == "1.1.1.1" &&
              shared.primary_v6 == "::1" && shared.backup_v6 == "2606:4700:4700::1111",
          "the default list is Zan-hole with the shared fallback behind it");
    const auto shared_set = dnsconf::set_commands("Wi-Fi", shared);
    check(shared_set.size() == 4 &&
              shared_set[1].text() ==
                  "netsh interface ipv4 add dnsservers name=Wi-Fi address=1.1.1.1 index=2 "
                  "validate=no" &&
              shared_set[3].text() ==
                  "netsh interface ipv6 add dnsservers name=Wi-Fi address=2606:4700:4700::1111 "
                  "index=2 validate=no",
          "--set installs the shared fallback in both families");

    // `--backup none` is a deliberate choice: the fix leaves an adapter that
    // already uses Zan-hole alone as it is, and still points a bypassing
    // adapter at Zan-hole, just without anything behind it.
    dnsconf::ResolverList alone = shared;
    alone.backup_v4.clear();
    alone.backup_v6.clear();
    check(dnsconf::fix_commands(good_issues[0], alone).empty(),
          "--backup none leaves a Zan-hole-only adapter alone");
    const auto bypass_alone = dnsconf::fix_commands(bypass_issues[0], alone);
    check(bypass_alone.size() == 1 && bypass_alone[0].argv[3] == "set",
          "a bypassing adapter is still pointed at Zan-hole without a backup");

    // Once the backup is there the adapter is healthy, so `--fix` can run again
    // without changing anything.
    Adapter guarded = good;
    guarded.v4 = {"127.0.0.1", "1.1.1.1"};
    guarded.v6 = {"::1", "2606:4700:4700::1111"};
    check(dnsconf::scan({guarded}, {"192.168.4.36"}).empty(),
          "the fallback the fix installs leaves nothing for a second fix to do");

    // An adapter that already resolves through Zan-hole gets the fallback even
    // when it is not the current way out: a laptop that switches from Ethernet
    // to Wi-Fi must not inherit an adapter without a resolver.
    Adapter virtual_only = good;
    virtual_only.name = "Wi-Fi";
    virtual_only.default_route = false;
    check(dnsconf::scan({virtual_only}, {"192.168.4.36"}).size() == 1,
          "an adapter without a default route still gets the fallback");

    // An adapter with only an IPv6 resolver gets the IPv6 fallback.
    Adapter v6_only;
    v6_only.name = "Ethernet";
    v6_only.connected = true;
    v6_only.default_route = true;
    v6_only.v6 = {"::1"};
    const auto v6_only_issues = dnsconf::scan({v6_only}, {"192.168.4.36"});
    check(v6_only_issues.size() == 1 && !v6_only_issues[0].fix_v4 &&
              v6_only_issues[0].fix_v6,
          "an IPv6-only adapter is fixed on IPv6");
    const auto v6_only_commands = dnsconf::fix_commands(v6_only_issues[0]);
    check(v6_only_commands.size() == 1 &&
              v6_only_commands[0].text() ==
                  "netsh interface ipv6 add dnsservers name=Ethernet "
                  "address=2606:4700:4700::1111 index=2 validate=no",
          "the IPv6 fallback is Cloudflare's IPv6 resolver");

    // Delegating the choice to DHCP is not a problem by itself.
    Adapter unconfigured;
    unconfigured.name = "Wi-Fi";
    check(dnsconf::classify(unconfigured, {}) == Status::no_servers,
          "an adapter without DNS servers has nothing configured");
    check(dnsconf::scan({unconfigured}, {}).empty(),
          "an adapter without DNS servers is not reported");
}

void test_dns_monitor_restore() {
    // The monitor puts the recorded settings back, so what it restores has to be
    // exactly what --set installed: Zan-hole first, the backup behind it.
    const auto recorded = dnsmon::resolvers_of({"127.0.0.1", "1.1.1.1", "::1"});
    check(recorded.primary_v4 == "127.0.0.1" && recorded.backup_v4 == "1.1.1.1",
          "the first recorded IPv4 server stays the primary and the next one the backup");
    check(recorded.primary_v6 == "::1" && recorded.backup_v6.empty(),
          "the recorded IPv6 server becomes the IPv6 primary");

    // Windows reports the IPv6 resolver first; reading per family still has to
    // keep Zan-hole ahead of the backup.
    const auto interleaved = dnsmon::resolvers_of({"::1", "127.0.0.1", "1.1.1.1"});
    check(interleaved.primary_v4 == "127.0.0.1" && interleaved.backup_v4 == "1.1.1.1",
          "an interleaved recording still restores Zan-hole first");

    const auto foreign = dnsmon::resolvers_of({"8.8.8.8", "1.1.1.1"});
    check(foreign.primary_v4 == "8.8.8.8" && foreign.backup_v4 == "1.1.1.1",
          "the recorded order is kept even when it does not point at Zan-hole");
    check(dnsmon::resolvers_of({"fec0:0:0:ffff::1", "fec0:0:0:ffff::2"}).servers().empty(),
          "a recording of Windows placeholders has nothing to put back");

    std::vector<std::vector<std::string>> calls;
    const dnsmon::CommandRunner fake = [&calls](const std::vector<std::string>& argv) {
        calls.push_back(argv);
        return true;
    };

    dnsmon::Change drifted;
    drifted.adapter = "Ethernet";
    drifted.before = {"127.0.0.1", "1.1.1.1"};
    drifted.after = {"8.8.8.8"};
    dnsmon::Change gone;
    gone.adapter = "Wi-Fi";
    gone.before = {"127.0.0.1"};
    gone.missing = true;

    const auto restored = dnsmon::restore_changes({drifted, gone}, fake);
    check(restored.size() == 1 && restored[0].adapter == "Ethernet" &&
              restored[0].servers == std::vector<std::string>{"127.0.0.1", "1.1.1.1"},
          "only the adapter whose settings changed is put back");
    check(calls.size() == 2 &&
              calls[0] == std::vector<std::string>{"netsh", "interface", "ipv4", "set",
                                                 "dnsservers", "name=Ethernet", "source=static",
                                                 "address=127.0.0.1", "register=primary",
                                                 "validate=no"} &&
              calls[1] == std::vector<std::string>{"netsh", "interface", "ipv4", "add",
                                                 "dnsservers", "name=Ethernet",
                                                 "address=1.1.1.1", "index=2",
                                                 "validate=no"},
          "the restore sets Zan-hole and adds the fallback behind it");

    // An adapter that is gone cannot be configured; it is reported as a change
    // by the dashboard instead of being restored into thin air.
    check(dnsmon::restore_changes({gone}, fake).empty() && calls.size() == 2,
          "an adapter that is no longer present is not restored");

    calls.clear();
    const dnsmon::CommandRunner refused = [&calls](const std::vector<std::string>& argv) {
        calls.push_back(argv);
        return false;
    };
    check(dnsmon::restore_changes({drifted}, refused).empty(),
          "a restore that netsh refused is not reported as done");
    check(calls.size() == 1,
          "a refused restore stops instead of running the rest of the commands");

    // A recording that holds nothing usable (only the addresses Windows invents)
    // is not a setting that can be put back.
    calls.clear();
    dnsmon::Change placeholders;
    placeholders.adapter = "Local Area Connection* 2";
    placeholders.before = {"fec0:0:0:ffff::1"};
    placeholders.after = {"192.168.4.1"};
    check(dnsmon::restore_changes({placeholders}, fake).empty() && calls.empty(),
          "a recording of placeholders restores nothing");
}

void test_dns_listen_interface() {
    // ALL and LOCAL have always taken the wildcard socket and keep it.
    platform::NetworkAdapter ethernet;
    ethernet.name = "Ethernet";
    ethernet.addresses = {"192.168.4.36", "fe80::1234", "2001:db8::5", "192.168.4.37"};
    const std::vector<platform::NetworkAdapter> adapters = {ethernet};

    const auto every = listen_addresses("ALL", "Ethernet", adapters);
    check(every.v4.empty() && every.v6.empty() && !every.interface_missing,
          "the default mode listens on every address");
    const auto local = listen_addresses("local", std::string(), adapters);
    check(local.v4.empty() && local.v6.empty(), "local requests keep the wildcard socket");

    // SINGLE and BIND listen on the chosen adapter's addresses alone, minus the
    // link-local ones that cannot be bound without a scope id.
    const auto single = listen_addresses("SINGLE", "ethernet", adapters);
    check(single.v4 == std::vector<std::string>{"192.168.4.36", "192.168.4.37"} &&
              single.v6 == std::vector<std::string>{"2001:db8::5"},
          "single listens on the chosen interface's addresses");
    check(!single.interface_missing, "an adapter that is up is not reported missing");
    const auto bound = listen_addresses("bind", "Ethernet", adapters);
    check(bound.v4 == single.v4 && bound.v6 == single.v6,
          "bind listens on the same addresses as single");

    // Nothing to bind to: the caller keeps the wildcard rather than serving
    // nobody, and the reason is reported.
    const auto missing = listen_addresses("SINGLE", "Wi-Fi 2", adapters);
    check(missing.interface_missing && missing.v4.empty() && missing.v6.empty(),
          "an adapter that is not up falls back to every address");
    check(listen_addresses("SINGLE", std::string(), adapters).interface_missing,
          "a named mode without an interface falls back to every address");

    // An adapter with only link-local addresses has nothing that can be bound.
    platform::NetworkAdapter link_local;
    link_local.name = "Wi-Fi";
    link_local.addresses = {"fe80::1", "fe80::2%12"};
    check(listen_addresses("BIND", "Wi-Fi", {link_local}).interface_missing,
          "link-local addresses alone are not something to listen on");
}

void test_query_upstream_filter() {
    // The dashboard's "Queries Blocked" card links to the query log with
    // upstream=blocklist. Matching that against the stored rule (a domain) left
    // the table empty even though blocked queries were there.
    QueryRecord blocked;
    blocked.timestamp = 1;
    blocked.domain = "doubleclick.net";
    blocked.client = "127.0.0.1";
    blocked.type = "A";
    blocked.status = "blocked";
    blocked.rule = "doubleclick.net";
    check(query_matches_upstream(blocked, "blocklist"),
          "the blocklist upstream filter selects blocked queries");
    check(!query_matches_upstream(blocked, "cache"),
          "the cache upstream filter rejects a blocked query");

    QueryRecord forwarded = blocked;
    forwarded.domain = "example.com";
    forwarded.status = "forwarded";
    forwarded.rule = "1.1.1.1";
    check(query_matches_upstream(forwarded, "1.1.1.1"),
          "a resolver address selects the queries it answered");
    check(!query_matches_upstream(forwarded, "blocklist"),
          "the blocklist filter rejects forwarded queries");
    check(!query_matches_upstream(forwarded, "9.9.9.9"),
          "another resolver does not match");
    check(query_matches_upstream(forwarded, ""),
          "an empty upstream filter keeps every query");

    QueryRecord cached = forwarded;
    cached.status = "cached";
    cached.rule.clear();
    check(query_matches_upstream(cached, "cache"),
          "the cache upstream filter selects cached queries");
}

void test_local_host_records() {
    LocalHostRecord host;
    check(parse_local_host("192.0.2.10 mysite.lan", host),
          "a local record with an IPv4 address parses");
    check(host.address == "192.0.2.10" && host.names.size() == 1 &&
              host.names[0] == "mysite.lan",
          "the parsed record keeps its address and name");

    check(parse_local_host("192.0.2.10 a.lan b.lan # lab server", host),
          "several names and a trailing comment parse");
    check(host.names.size() == 2 && host.names[0] == "a.lan" && host.names[1] == "b.lan",
          "every name of a record is kept and the comment is dropped");

    check(parse_local_host("MYSITE.lan", host) == false, "an address is required");
    check(parse_local_host("2001:db8::1 nas.lan", host) && host.address == "2001:db8::1",
          "an IPv6 local record parses");
    check(parse_local_host("192.0.2.10 NAS.lan", host) && host.names[0] == "nas.lan",
          "record names are lower-cased");

    // These used to be accepted and stored, leaving a record that is listed in
    // the UI but can never answer a query.
    check(!parse_local_host("notanip foo.lan", host),
          "a record without a valid address is rejected");
    check(!parse_local_host("192.0.2.300 invalid.lan", host),
          "an out-of-range IPv4 address is rejected");
    check(!parse_local_host("192.0.2.10", host), "a record without a name is rejected");

    // Static DHCP assignments name a machine as well, so the DNS side answers
    // them with the address they were assigned
    LocalHostRecord dhcp;
    check(parse_dhcp_host("00:20:e0:3b:13:af,192.168.0.123,laptop,infinite", dhcp),
          "a static DHCP assignment with an address and name parses");
    check(dhcp.address == "192.168.0.123" && dhcp.names.size() == 1 &&
              dhcp.names[0] == "laptop",
          "the static assignment keeps its address and name");
    check(parse_dhcp_host("id:01:02:03:04,192.168.0.124,LAPTOP.lan,2d", dhcp) &&
              dhcp.address == "192.168.0.124" && dhcp.names[0] == "laptop.lan",
          "a client identifier and lease time do not disturb the record");
    check(parse_dhcp_host("00:20:e0:3b:13:af,[2001:db8::2],nas", dhcp) &&
              dhcp.address == "2001:db8::2" && dhcp.names[0] == "nas",
          "a bracketed IPv6 assignment is kept without its brackets");
    check(!parse_dhcp_host("00:20:e0:3b:13:af,[1234:50/126],nas", dhcp),
          "an IPv6 prefix range does not answer a query");
    check(!parse_dhcp_host("00:20:e0:3b:13:af,192.168.0.123,infinite", dhcp),
          "a lease time is not mistaken for a hostname");
    check(!parse_dhcp_host("00:20:e0:3b:13:af,laptop", dhcp),
          "an assignment without an address is not answered");
    check(!parse_dhcp_host("00:20:e0:3b:13:af,ignore", dhcp),
          "an ignored host has no DNS record");

    const auto script = web_asset("scripts/js/settings-dns-records.js");
    check(script.has_value() && script->find("function isHostAddress") != std::string::npos,
          "the local DNS form validates the address before saving");
}

void test_dhcp_lease_records() {
    // A dynamic lease names a client until it expires, and that name answers in
    // DNS like it does in dnsmasq
    const long long now = 1000;
    LocalHostRecord lease;
    check(parse_dhcp_lease("2000 00:11:22:33:44:55 192.168.0.200 leasedhost *", now, lease),
          "an unexpired lease with a hostname parses");
    check(lease.address == "192.168.0.200" && lease.names.size() == 1 &&
              lease.names[0] == "leasedhost",
          "the lease keeps its address and hostname");
    check(parse_dhcp_lease("0 aa:bb:cc:dd:ee:ff 192.168.0.201 forever.lan *", now, lease),
          "an infinite lease (expiry 0) is kept");
    check(parse_dhcp_lease("2000 aa:bb:cc:dd:ee:ff 2001:db8::5 v6.lan *", now, lease) &&
              lease.address == "2001:db8::5",
          "an IPv6 lease is kept");
    check(!parse_dhcp_lease("999 aa:bb:cc:dd:ee:ff 192.168.0.202 old.lan *", now, lease),
          "an expired lease does not answer");
    check(!parse_dhcp_lease("2000 aa:bb:cc:dd:ee:ff 192.168.0.203 * *", now, lease),
          "a client without a hostname is not registered");
    check(!parse_dhcp_lease("2000 aa:bb:cc:dd:ee:ff notanip name.lan *", now, lease),
          "a lease with an invalid address is ignored");
    check(!parse_dhcp_lease("2000 aa:bb:cc:dd:ee:ff 192.168.0.204", now, lease),
          "a truncated lease line is ignored");
    check(parse_dhcp_lease("2000 aa:bb:cc:dd:ee:ff 192.168.0.205 UPPER.lan *", now, lease) &&
              lease.names[0] == "upper.lan",
          "lease hostnames are lower-cased");

    long long expires = -1;
    check(parse_dhcp_lease("4321 aa:bb:cc:dd:ee:ff 192.168.0.206 timed.lan *", now, lease,
                           &expires) &&
              expires == 4321,
          "the lease expiry is reported for query-time checks");
}

void test_local_dns_answers() {
    // The local answer path is consulted before blocking and forwarding, so it
    // is exercised here directly instead of through a live listener.
    FtlConfig config;
    LocalHostRecord site;
    LocalHostRecord nas;
    LocalHostRecord laptop;
    LocalHostRecord pi_hole;
    check(parse_local_host("192.0.2.10 mysite.lan", site), "test setup: A record parses");
    check(parse_local_host("2001:db8::1 nas.lan", nas), "test setup: AAAA record parses");
    check(parse_dhcp_host("00:11:22:33:44:55,192.168.0.123,laptop", laptop),
          "test setup: static assignment parses");
    check(parse_local_host("127.0.0.1 zan-hole", pi_hole),
          "test setup: loopback alias parses");
    config.local_hosts = {site, nas, laptop, pi_hole};
    config.local_addresses = {"127.0.0.1", "::1", "192.0.2.50", "2001:db8::50"};
    LocalCnameRecord alias;
    alias.name = "alias.lan";
    alias.target = "mysite.lan";
    alias.ttl = 60;
    config.local_cnames = {alias};

    const long long now = 1000000;
    const std::string lease_file = fsx::temp_file("zanhole-lease-", ".tmp");
    fsx::write_file(lease_file,
                    "2000000 aa:bb:cc:dd:ee:ff 192.168.0.50 leased.lan *\n"
                    "999 aa:bb:cc:dd:ee:01 192.168.0.51 old.lan *\n"
                    "2000000 aa:bb:cc:dd:ee:02 10.1.1.1 mysite.lan *\n"
                    "2000000 aa:bb:cc:dd:ee:03 10.8.8.8 laptop *\n"
                    "1500000 aa:bb:cc:dd:ee:04 192.168.0.52 expiring.lan *\n"
                    "0 aa:bb:cc:dd:ee:05 192.168.0.53 forever.lan *\n");

    LocalRecords records;
    records.load(config);
    records.load_leases(lease_file, now);
    records.load_hosts("192.0.2.30 hosts.lan\n"
                       "# 192.0.2.31 commented.lan\n"
                       "2001:db8::9 hosts6.lan\n");
    fsx::remove_file(lease_file);
    check(!records.empty(), "the local record table is not empty");

    DnsQuestion question;
    auto ask = [&](const std::string& name, std::uint16_t type, long long when,
                   bool local_client = true) {
        auto query = make_query(name, type);
        if (!parse_dns_question(query, question)) return std::vector<std::uint8_t>{};
        return records.reply(query, question, when, local_client);
    };

    auto a = ask("mysite.lan", 1, now);
    check(!a.empty() && a[7] == 1, "a local A record answers");
    check(a.size() >= 4 && a[a.size() - 4] == 192 && a[a.size() - 3] == 0 &&
              a[a.size() - 2] == 2 && a[a.size() - 1] == 10,
          "the A answer carries the configured address, not the lease for the same name");

    const std::vector<std::uint8_t> expected_v6{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
                                                0,    0,    0,    0,    0, 0, 0, 0x01};
    auto v6 = ask("nas.lan", 28, now);
    check(!v6.empty() && v6[7] == 1, "a local AAAA record answers");
    check(v6.size() >= expected_v6.size() &&
              std::equal(expected_v6.begin(), expected_v6.end(), v6.end() - 16),
          "the AAAA answer carries the configured address");

    auto nodata = ask("nas.lan", 1, now);
    check(!nodata.empty() && nodata[7] == 0 && (nodata[3] & 0x0F) == 0,
          "a local name without that address family answers NODATA");
    check(ask("unknown.lan", 1, now).empty(),
          "an unknown name is left to blocking and the upstreams");

    auto loopback = ask("localhost", 1, now);
    check(!loopback.empty() && loopback[7] == 1 && loopback[loopback.size() - 4] == 127 &&
              loopback[loopback.size() - 3] == 0 && loopback[loopback.size() - 2] == 0 &&
              loopback[loopback.size() - 1] == 1,
          "localhost resolves to 127.0.0.1");
    auto loopback6 = ask("localhost", 28, now);
    check(!loopback6.empty() && loopback6[7] == 1 && loopback6.size() >= 16 &&
              std::all_of(loopback6.end() - 16, loopback6.end() - 1,
                          [](std::uint8_t byte) { return byte == 0; }) &&
              loopback6.back() == 1,
          "localhost resolves to ::1");
    auto ip6_localhost = ask("ip6-localhost", 28, now);
    check(!ip6_localhost.empty() && ip6_localhost[7] == 1 && ip6_localhost.back() == 1,
          "ip6-localhost resolves to ::1");

    auto hosts = ask("hosts.lan", 1, now);
    check(!hosts.empty() && hosts[7] == 1 && hosts.back() == 30,
          "a name from the system hosts file answers");
    auto hosts6 = ask("hosts6.lan", 28, now);
    check(!hosts6.empty() && hosts6[7] == 1 && hosts6.back() == 9,
          "an IPv6 name from the system hosts file answers");
    check(ask("commented.lan", 1, now).empty(),
          "a commented hosts-file line is not registered");

    auto local_pi_hole = ask("zan-hole", 1, now);
    check(!local_pi_hole.empty() && local_pi_hole[7] == 1 &&
              local_pi_hole[local_pi_hole.size() - 4] == 127 &&
              local_pi_hole[local_pi_hole.size() - 3] == 0 &&
              local_pi_hole[local_pi_hole.size() - 2] == 0 &&
              local_pi_hole[local_pi_hole.size() - 1] == 1,
          "the Zan-hole name returns the loopback address to local clients");
    auto local_pi_hole6 = ask("zan-hole", 28, now);
    check(!local_pi_hole6.empty() && local_pi_hole6[7] == 1 &&
              local_pi_hole6.size() >= 16 &&
              std::all_of(local_pi_hole6.end() - 16, local_pi_hole6.end() - 1,
                          [](std::uint8_t byte) { return byte == 0; }) &&
              local_pi_hole6.back() == 1,
          "the Zan-hole name returns ::1 to local clients");

    auto remote_pi_hole = ask("zan-hole", 1, now, false);
    check(!remote_pi_hole.empty() && remote_pi_hole[7] == 1 &&
              remote_pi_hole[remote_pi_hole.size() - 4] == 192 &&
              remote_pi_hole[remote_pi_hole.size() - 3] == 0 &&
              remote_pi_hole[remote_pi_hole.size() - 2] == 2 &&
              remote_pi_hole[remote_pi_hole.size() - 1] == 50,
          "the Zan-hole name returns the LAN address to other clients");
    auto remote_pi_hole6 = ask("zan-hole", 28, now, false);
    check(!remote_pi_hole6.empty() && remote_pi_hole6[7] == 0,
          "a remote AAAA query gets NODATA because the admin server is IPv4-only");

    auto remote_localhost = ask("localhost", 1, now, false);
    check(!remote_localhost.empty() && remote_localhost.back() == 1 &&
              remote_localhost[remote_localhost.size() - 4] == 127,
          "localhost stays a loopback name for other clients");

    records.load_hosts("192.0.2.99 mysite.lan\n");
    auto configured = ask("mysite.lan", 1, now);
    check(!configured.empty() && configured.back() == 10,
          "a Local DNS Record wins over the system hosts file");

    auto cname = ask("alias.lan", 1, now);
    check(!cname.empty() && cname[7] == 1, "a local CNAME answers with one record");
    check(cname.size() > question.end + 3 && cname[question.end + 2] == 0 &&
              cname[question.end + 3] == 5,
          "the local alias answer has type CNAME");
    check(dns_message_ttl(cname) == 60, "the CNAME keeps its configured TTL");

    auto leased = ask("leased.lan", 1, now);
    check(!leased.empty() && leased[7] == 1 && leased[leased.size() - 1] == 50,
          "a lease hostname answers while the lease is running");
    check(ask("old.lan", 1, now).empty(), "an already expired lease does not answer");
    auto expiring = ask("expiring.lan", 1, now);
    check(!expiring.empty() && expiring[7] == 1, "a lease that is still valid answers");
    check(ask("expiring.lan", 1, 1600000).empty(),
          "a lease that runs out while the server is up stops answering");
    auto forever = ask("forever.lan", 1, now);
    check(!forever.empty() && forever[7] == 1, "an infinite lease answers");

    auto static_host = ask("laptop", 1, now);
    check(!static_host.empty() && static_host[static_host.size() - 1] == 123,
          "a static assignment wins over a lease for the same name");
}

void test_local_records_api() {
    // The settings pages and the `zanhole` CLI change local records and leases
    // through the API, so the add, edit and delete round trips are exercised
    // against the real HTTP server running inside this process.
    std::string dir = fsx::temp_file("zanhole-ftl-api-", ".dir");
    fsx::remove_file(dir);
    fsx::mkdir_p(dir, 0755);
    set_env("ZANHOLE_DATA_DIR", dir.c_str());
    set_env("ZANHOLE_CONFIG_DIR", dir.c_str());

    const std::string lease_file = dir + "/dhcp.leases";
    const long long now = fsx::now_epoch();
    check(fsx::write_file(lease_file,
                          cat(now + 3600, " aa:bb:cc:dd:ee:01 192.168.0.77 first.lan *\n",
                              now + 3600, " aa:bb:cc:dd:ee:02 192.168.0.78 second.lan *\n")),
          "test setup: a lease file is written");
    check(fsx::write_file(dir + "/zanhole.toml",
                          cat("[dns]\nhosts = [ ]\ncnameRecords = [ ]\n\n", "[dhcp]\nleasefile = \"",
                              lease_file, "\"\n")),
          "test setup: a config file is written");

    FtlConfig config = load_ftl_config();
    // An ephemeral port keeps the test independent of whatever else is running
    config.api_port = 0;
    BlockingEngine engine;
    FtlState state;
    ApiServer server(config, engine, state);
    check(server.start(), "the API server starts inside the test process");

    std::string base = server.url();
    check(base.rfind("http://", 0) == 0, "the API server reports its URL");
    // A listener on the wildcard address is reached over loopback
    const std::string wildcard = "0.0.0.0";
    const auto wildcard_at = base.find(wildcard);
    if (wildcard_at != std::string::npos)
        base.replace(wildcard_at, wildcard.size(), "127.0.0.1");

    // url() points at the API root, and the paths below use full paths
    const std::string api_root = "/api/";
    if (base.size() >= api_root.size() &&
        base.compare(base.size() - api_root.size(), api_root.size(), api_root) == 0)
        base.resize(base.size() - api_root.size());

    auto request = [&](const std::string& method, const std::string& path) {
        HttpOptions options;
        options.method = method;
        options.timeout = 5;
        return http_request(base + path, options);
    };
    auto encode = [](const std::string& value) {
        std::string out;
        for (const char c : value) {
            if (c == ' ')
                out += "%20";
            else if (c == ',')
                out += "%2C";
            else
                out += c;
        }
        return out;
    };
    auto body_of = [&](const std::string& path) { return request("GET", path).body; };

    const std::string hosts = "/api/config/dns/hosts";
    const std::string record = "192.0.2.10 mysite.lan";
    auto added = request("PUT", hosts + "/" + encode(record));
    check(added.transport_ok() && added.status == 201,
          "a local DNS record can be added over the API");
    check(body_of(hosts).find(record) != std::string::npos,
          "the added local record is listed by the API");

    // Saving the same record twice must not duplicate it, which is what the
    // edit dialog does when nothing about the address changed.
    request("PUT", hosts + "/" + encode(record));
    std::string body = body_of(hosts);
    const std::size_t first = body.find(record);
    check(first != std::string::npos &&
              body.find(record, first + record.size()) == std::string::npos,
          "saving the same record twice keeps a single entry");

    const std::string edited = "192.0.2.11 mysite.lan";
    check(request("PUT", hosts + "/" + encode(edited)).status == 201,
          "an edited local record can be added");
    check(request("DELETE", hosts + "/" + encode(record)).status == 204,
          "the old local record can be deleted");
    body = body_of(hosts);
    check(body.find(edited) != std::string::npos && body.find(record) == std::string::npos,
          "the edit leaves only the new record");
    check(request("DELETE", hosts + "/" + encode(record)).status == 404,
          "deleting a record that is gone is reported");
    check(request("PUT", hosts + "/" + encode("notanip foo.lan")).status == 400,
          "the API rejects a local record without a valid address");

    const std::string cname = "alias.lan,mysite.lan,60";
    const std::string cnames = "/api/config/dns/cnameRecords";
    check(request("PUT", cnames + "/" + encode(cname)).status == 201,
          "a local CNAME can be added over the API");
    check(body_of(cnames).find(cname) != std::string::npos,
          "the added CNAME is listed by the API");
    check(request("PUT", cnames + "/" + encode("alias.lan")).status == 400,
          "the API rejects a CNAME without a target");
    check(request("DELETE", cnames + "/" + encode(cname)).status == 204,
          "a local CNAME can be deleted");
    check(body_of(cnames).find(cname) == std::string::npos, "the deleted CNAME is gone");

    auto saved = fsx::read_file(dir + "/zanhole.toml");
    check(saved && saved->find(edited) != std::string::npos,
          "the edited record is written to zanhole.toml");
    check(saved && saved->find(record) == std::string::npos,
          "the deleted record is removed from zanhole.toml");

    const std::string leases_path = "/api/dhcp/leases";
    body = body_of(leases_path);
    check(body.find("192.168.0.77") != std::string::npos &&
              body.find("first.lan") != std::string::npos,
          "the API lists the leases on disk");
    check(request("DELETE", leases_path + "/192.168.0.77").status == 204,
          "a lease can be deleted over the API");
    body = body_of(leases_path);
    check(body.find("192.168.0.77") == std::string::npos &&
              body.find("192.168.0.78") != std::string::npos,
          "the deleted lease is gone and the other lease stays");
    check(request("DELETE", leases_path + "/192.168.0.77").status == 404,
          "deleting a lease that is gone is reported");
    auto leases = fsx::read_file(lease_file);
    check(leases && leases->find("192.168.0.77") == std::string::npos &&
              leases->find("192.168.0.78") != std::string::npos,
          "the deleted lease is removed from the lease file");

    // The Clients page offers devices from /api/clients/_suggestions, so that
    // list has to contain every client device the network table knows about -
    // but not this machine's own addresses, loopback or a gateway.
    QueryRecord self_query;
    self_query.timestamp = now;
    self_query.domain = "self-check.lan";
    self_query.client = "127.0.0.1";
    self_query.type = "A";
    self_query.status = "forwarded";
    append_history_record(state, self_query);

    const std::string devices_body = body_of("/api/network/devices");
    const std::string suggestions_body = body_of("/api/clients/_suggestions");
    const std::string gateway_body = body_of("/api/network/gateway");
    const std::string ip_key = "\"ip\":\"";
    const std::string suggestion_key = "\"hwaddr\":\"IP-";

    std::vector<std::string> non_client_addresses;
    for (const auto& adapter : platform::network_adapters())
        for (const auto& address : adapter.addresses) non_client_addresses.push_back(address);
    const std::string gateway_key = "\"address\":\"";
    std::size_t gateway_at = gateway_body.find(gateway_key);
    while (gateway_at != std::string::npos) {
        const std::size_t start = gateway_at + gateway_key.size();
        const std::size_t end = gateway_body.find('"', start);
        if (end == std::string::npos) break;
        non_client_addresses.push_back(gateway_body.substr(start, end - start));
        gateway_at = gateway_body.find(gateway_key, end);
    }
    auto is_non_client_address = [&](const std::string& ip) {
        if (ip.rfind("127.", 0) == 0 || ip == "::1" || ip == "0.0.0.0" || ip == "::") return true;
        return std::find(non_client_addresses.begin(), non_client_addresses.end(), ip) !=
               non_client_addresses.end();
    };

    std::size_t at = devices_body.find(ip_key);
    std::size_t compared = 0;
    std::size_t missing = 0;
    while (at != std::string::npos) {
        const std::size_t start = at + ip_key.size();
        const std::size_t end = devices_body.find('"', start);
        if (end == std::string::npos) break;
        const std::string ip = devices_body.substr(start, end - start);
        at = devices_body.find(ip_key, end);
        if (is_non_client_address(ip)) continue;
        ++compared;
        if (suggestions_body.find(suggestion_key + ip + "\"") == std::string::npos) ++missing;
    }
    check(missing == 0,
          "every client address in the network table is offered as a client suggestion");
    check(compared == 0 || suggestions_body.find(suggestion_key) != std::string::npos,
          "the client suggestion list is built from the network devices");
    check(suggestions_body.find(suggestion_key + "127.0.0.1\"") == std::string::npos,
          "loopback is not offered as a client suggestion");
    for (const auto& address : non_client_addresses)
        check(suggestions_body.find(suggestion_key + address + "\"") == std::string::npos,
              "a local or gateway address is not offered as a client suggestion: " + address);
    // An entry keyed by an interface is written with a leading colon, so the
    // add form can offer one for every adapter this machine has.
    bool real_adapter = false;
    for (const auto& adapter : platform::network_adapters())
        if (!adapter_is_pseudo(adapter)) real_adapter = true;
    check(!real_adapter || suggestions_body.find("\"hwaddr\":\":") != std::string::npos,
          "the client suggestions offer interface entries");
    // A pseudo-adapter has no address a query can be sent to, so it is left out
    // even when the query log still remembers it.
    for (const auto& adapter : platform::network_adapters()) {
        if (!adapter_is_pseudo(adapter)) continue;
        check(suggestions_body.find(":" + adapter.name + "\"") == std::string::npos,
              "pseudo-adapters are left out of the client suggestions: " + adapter.name);
    }
    // A machine that only its DHCP lease or a Local DNS Record names is
    // connected all the same, so its address is offered even when the network
    // table has neither a neighbor entry nor a query for it.
    check(suggestions_body.find("\"hwaddr\":\"IP-192.168.0.78\",\"names\":\"second.lan\"") !=
              std::string::npos,
          "a leased address is offered with the host name of its lease");
    check(suggestions_body.find("\"hwaddr\":\"IP-192.0.2.11\",\"names\":\"mysite.lan\"") !=
              std::string::npos,
          "a Local DNS Record address is offered with its name");
    const auto clients_script = web_asset("scripts/js/groups-clients.js");
    check(clients_script && clients_script->find("data-hostname") != std::string::npos,
          "the Known clients selection carries its hostname into the Name field");

    // Diagnostics: every rule Zan-hole installs is listed, whether or not this
    // machine has it, so a missing rule is visible instead of silent.
    auto firewall = request("GET", "/api/diagnostics/firewall");
    check(firewall.transport_ok() && firewall.status == 200,
          "the diagnostics endpoint answers");
    check(firewall.body.find("\"supported\"") != std::string::npos &&
              firewall.body.find("\"installed\"") != std::string::npos,
          "the firewall report says whether each rule is installed");
    check(firewall.body.find("Zan-hole DNS (UDP)") != std::string::npos &&
              firewall.body.find("Zan-hole DNS (TCP)") != std::string::npos &&
              firewall.body.find("Zan-hole Web Interface") != std::string::npos &&
              firewall.body.find("Zan-hole DHCP") != std::string::npos &&
              firewall.body.find("Zan-hole NTP") != std::string::npos,
          "the firewall report lists the DNS, web, DHCP and NTP rules");

    server.stop();
    unset_env("ZANHOLE_CONFIG_DIR");
    unset_env("ZANHOLE_DATA_DIR");
    fsx::remove_all(dir);
}

void test_settings_api() {
    // The settings pages save through the generic config endpoint, so every
    // section is round-tripped through the real HTTP server in this process.
    std::string dir = fsx::temp_file("zanhole-ftl-settings-", ".dir");
    fsx::remove_file(dir);
    fsx::mkdir_p(dir, 0755);
    set_env("ZANHOLE_DATA_DIR", dir.c_str());
    set_env("ZANHOLE_CONFIG_DIR", dir.c_str());
    const std::string toml_path = dir + "/zanhole.toml";
    check(fsx::write_file(toml_path, R"toml([dns]
port = 53
upstreams = [ "1.1.1.1" ]

[webserver]
port = "80"
)toml"),
          "test setup: a settings file is written");

    FtlConfig config = load_ftl_config();
    config.api_port = 0;
    BlockingEngine engine;
    FtlState state;
    ApiServer server(config, engine, state);
    check(server.start(), "the API server starts for the settings test");

    std::string base = server.url();
    const std::string wildcard = "0.0.0.0";
    const auto wildcard_at = base.find(wildcard);
    if (wildcard_at != std::string::npos)
        base.replace(wildcard_at, wildcard.size(), "127.0.0.1");
    const std::string api_root = "/api/";
    if (base.size() >= api_root.size() &&
        base.compare(base.size() - api_root.size(), api_root.size(), api_root) == 0)
        base.resize(base.size() - api_root.size());

    auto call = [&](const std::string& method, const std::string& path,
                    const std::string& body = std::string()) {
        HttpOptions options;
        options.method = method;
        options.headers.emplace_back("Content-Type", "application/json");
        options.body = body;
        options.timeout = 5;
        return http_request(base + path, options);
    };
    auto body_of = [&](const std::string& path) { return call("GET", path).body; };

    std::string body = body_of("/api/config");
    check(body.find(R"("port":53)") != std::string::npos,
          "the config endpoint reports the DNS port");
    check(body.find("1.1.1.1") != std::string::npos,
          "the config endpoint reports the upstream servers");

    auto patched = call("PATCH", "/api/config",
                        R"json({"config":{"webserver":{"port":"8081s"}}})json");
    check(patched.transport_ok() && patched.status == 200,
          "the web server port can be changed");
    check(patched.body.find(R"("restart_required":true)") != std::string::npos,
          "changing the web server port asks for a restart");
    auto saved = fsx::read_file(toml_path);
    check(saved && saved->find("8081s") != std::string::npos,
          "the new web server port is saved");
    check(body_of("/api/config/webserver").find("8081s") != std::string::npos,
          "the detailed web server section reports the new port");
    check(call("PATCH", "/api/config", R"json({"config":{"webserver":{"port":"no"}}})json")
                  .status == 400,
          "an invalid web server port is rejected");
    saved = fsx::read_file(toml_path);
    check(saved && saved->find("8081s") != std::string::npos &&
              saved->find(R"(port = "no")") == std::string::npos,
          "a rejected web server port leaves the saved value alone");

    check(call("PATCH", "/api/config",
               R"json({"config":{"dns":{"upstreams":["9.9.9.9","149.112.112.112"]}}})json")
                  .status == 200,
          "the upstream DNS servers can be changed");
    body = body_of("/api/config");
    check(body.find("9.9.9.9") != std::string::npos &&
              body.find("149.112.112.112") != std::string::npos,
          "the config endpoint reports the new upstream servers");
    check(call("PATCH", "/api/config", R"json({"config":{"dns":{"upstreams":[]}}})json")
                  .status == 400,
          "an empty upstream list is rejected");
    body = body_of("/api/config");
    check(body.find("9.9.9.9") != std::string::npos,
          "a rejected upstream list leaves the saved servers alone");

    patched = call("PATCH", "/api/config", R"json({"config":{"dns":{"port":5353}}})json");
    check(patched.status == 200 &&
              patched.body.find(R"("restart_required":true)") != std::string::npos,
          "the DNS port can be changed");
    check(body_of("/api/config").find(R"("port":5353)") != std::string::npos,
          "the config endpoint reports the new DNS port");
    check(call("PATCH", "/api/config", R"json({"config":{"dns":{"port":0}}})json").status ==
              400,
          "an out-of-range DNS port is rejected");

    check(call("PATCH", "/api/config",
               R"json({"config":{"dns":{"blocking":{"mode":"NXDOMAIN"}}}})json")
                  .status == 200,
          "the blocking mode can be changed");
    check(body_of("/api/config").find("NXDOMAIN") != std::string::npos,
          "the config endpoint reports the new blocking mode");
    check(call("PATCH", "/api/config",
               R"json({"config":{"dns":{"blocking":{"mode":"WHATEVER"}}}})json")
                  .status == 400,
          "an unknown blocking mode is rejected");
    check(call("PATCH", "/api/config", R"json({"config":{"dns":{"blockTTL":90000}}})json")
                  .status == 400,
          "an out-of-range blocking TTL is rejected");

    patched = call("PATCH", "/api/config",
                   R"json({"config":{"dhcp":{"active":true,"leaseTime":3600}}})json");
    check(patched.status == 200, "the DHCP settings can be changed");
    body = body_of("/api/config");
    check(body.find(R"("active":true)") != std::string::npos &&
              body.find(R"("leaseTime":3600)") != std::string::npos,
          "the config endpoint reports the new DHCP settings");
    check(call("PATCH", "/api/config", R"json({"config":{"dhcp":{"leaseTime":10}}})json")
                  .status == 400,
          "an out-of-range DHCP lease time is rejected");
    check(call("PATCH", "/api/config", R"json({"config":{"dhcp":{"start":"not-an-ip"}}})json")
                  .status == 400,
          "a DHCP range that is not an address is rejected");

    check(call("PATCH", "/api/config",
               R"json({"config":{"database":{"maxDBdays":30},"misc":{"privacylevel":2}}})json")
                  .status == 200,
          "the database and privacy settings can be changed");
    body = body_of("/api/config");
    check(body.find(R"("maxDBdays":30)") != std::string::npos,
          "the config endpoint reports the new database retention");
    check(body.find(R"("privacylevel":2)") != std::string::npos,
          "the config endpoint reports the new privacy level");
    check(call("PATCH", "/api/config", R"json({"config":{"misc":{"privacylevel":9}}})json")
                  .status == 400,
          "an unknown privacy level is rejected");

    for (const auto* section : {"dns", "dhcp", "webserver", "database", "misc"}) {
        const auto section_response = call("GET", std::string("/api/config/") + section);
        check(section_response.status == 200 && section_response.body.size() > 20,
              std::string("the detailed ") + section + " settings can be read");
    }

    check(call("PATCH", "/api/config", "not json").status == 400,
          "a malformed settings body is rejected");

    server.stop();
    unset_env("ZANHOLE_CONFIG_DIR");
    unset_env("ZANHOLE_DATA_DIR");
    fsx::remove_all(dir);
}

#if defined(_WIN32)
// True when a file or folder names only SYSTEM, Administrators and the account
// running the tests in its allow entries.  A file that inherited the list is
// not marked SE_DACL_PROTECTED, so files are judged by their entries alone.
bool hotspot_administrators_only(const std::wstring& path, bool* protected_dacl = nullptr) {
    if (protected_dacl) *protected_dacl = false;
    SID_IDENTIFIER_AUTHORITY authority = SECURITY_NT_AUTHORITY;
    PSID system = nullptr;
    PSID admins = nullptr;
    if (!AllocateAndInitializeSid(&authority, 1, SECURITY_LOCAL_SYSTEM_RID, 0, 0, 0, 0, 0, 0,
                                  0, &system))
        return false;
    if (!AllocateAndInitializeSid(&authority, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                  DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &admins)) {
        FreeSid(system);
        return false;
    }
    std::vector<unsigned char> token_buffer;
    PSID user = nullptr;
    HANDLE token = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        DWORD size = 0;
        GetTokenInformation(token, TokenUser, nullptr, 0, &size);
        if (size > 0) {
            token_buffer.resize(size);
            DWORD got = size;
            if (GetTokenInformation(token, TokenUser, token_buffer.data(), size, &got))
                user = reinterpret_cast<TOKEN_USER*>(token_buffer.data())->User.Sid;
        }
        CloseHandle(token);
    }
    if (user == nullptr) {
        FreeSid(admins);
        FreeSid(system);
        return false;
    }

    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    bool allowed_only = false;
    if (GetNamedSecurityInfoW(const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
                              DACL_SECURITY_INFORMATION, nullptr, nullptr, &dacl, nullptr,
                              &descriptor) == ERROR_SUCCESS) {
        if (protected_dacl) {
            SECURITY_DESCRIPTOR_CONTROL control = 0;
            DWORD revision = 0;
            if (GetSecurityDescriptorControl(descriptor, &control, &revision))
                *protected_dacl = (control & SE_DACL_PROTECTED) != 0;
        }
        ACL_SIZE_INFORMATION size{};
        if (dacl != nullptr &&
            GetAclInformation(dacl, &size, sizeof(size), AclSizeInformation) &&
            size.AceCount > 0) {
            allowed_only = true;
            for (DWORD index = 0; index < size.AceCount && allowed_only; ++index) {
                void* raw = nullptr;
                if (!GetAce(dacl, index, &raw)) {
                    allowed_only = false;
                    break;
                }
                const auto* header = static_cast<const ACE_HEADER*>(raw);
                // A deny entry only takes access away.
                if (header->AceType == ACCESS_DENIED_ACE_TYPE) continue;
                if (header->AceType != ACCESS_ALLOWED_ACE_TYPE) {
                    allowed_only = false;
                    break;
                }
                const PSID sid =
                    reinterpret_cast<PSID>(&static_cast<ACCESS_ALLOWED_ACE*>(raw)->SidStart);
                allowed_only = EqualSid(sid, system) || EqualSid(sid, admins) ||
                               EqualSid(sid, user);
            }
        }
        LocalFree(descriptor);
    }
    FreeSid(admins);
    FreeSid(system);
    return allowed_only;
}

// Widens a folder to Everyone, the way an administrator might have: the state
// the hotspot save path has to replace rather than trust.
bool hotspot_widen_everyone(const std::wstring& path) {
    SID_IDENTIFIER_AUTHORITY authority = SECURITY_WORLD_SID_AUTHORITY;
    PSID everyone = nullptr;
    if (!AllocateAndInitializeSid(&authority, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0,
                                  &everyone))
        return false;
    EXPLICIT_ACCESSW entry{};
    entry.grfAccessPermissions = GENERIC_ALL;
    entry.grfAccessMode = SET_ACCESS;
    entry.grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
    entry.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    entry.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
    entry.Trustee.ptstrName = reinterpret_cast<LPWSTR>(everyone);
    PACL acl = nullptr;
    bool ok = false;
    if (SetEntriesInAclW(1, &entry, nullptr, &acl) == ERROR_SUCCESS) {
        ok = SetNamedSecurityInfoW(const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
                                   DACL_SECURITY_INFORMATION |
                                       UNPROTECTED_DACL_SECURITY_INFORMATION,
                                   nullptr, nullptr, acl, nullptr) == ERROR_SUCCESS;
        LocalFree(acl);
    }
    FreeSid(everyone);
    return ok;
}

std::string hotspot_ini_value(const std::string& text, const std::string& key) {
    std::size_t position = 0;
    while (position <= text.size()) {
        const std::size_t end = text.find('\n', position);
        const std::string line = trim(text.substr(
            position, end == std::string::npos ? std::string::npos : end - position));
        position = end == std::string::npos ? text.size() + 1 : end + 1;
        const std::size_t equals = line.find('=');
        if (equals == std::string::npos || equals == 0) continue;
        if (lower(trim(line.substr(0, equals))) == key) return trim(line.substr(equals + 1));
    }
    return {};
}

// Reads the stored password the way the panel does, so a save that only the
// web interface wrote is proven to be usable by the panel.
std::string hotspot_decrypt_password(const std::string& base64) {
    auto digit = [](char ch) {
        if (ch >= 'A' && ch <= 'Z') return static_cast<int>(ch) - 'A';
        if (ch >= 'a' && ch <= 'z') return static_cast<int>(ch) - 'a' + 26;
        if (ch >= '0' && ch <= '9') return static_cast<int>(ch) - '0' + 52;
        if (ch == '+') return 62;
        if (ch == '/') return 63;
        return -1;
    };
    std::string blob;
    unsigned buffer = 0;
    int bits = 0;
    for (char ch : base64) {
        if (ch == '=' || ch == '\r' || ch == '\n' || ch == ' ') continue;
        const int value = digit(ch);
        if (value < 0) return {};
        buffer = (buffer << 6) | static_cast<unsigned>(value);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            blob.push_back(static_cast<char>((buffer >> bits) & 0xFF));
        }
    }
    if (blob.empty()) return {};
    DATA_BLOB input{};
    input.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(blob.data()));
    input.cbData = static_cast<DWORD>(blob.size());
    DATA_BLOB output{};
    if (!CryptUnprotectData(&input, nullptr, nullptr, nullptr, nullptr,
                            CRYPTPROTECT_UI_FORBIDDEN, &output))
        return {};
    std::string password;
    const std::wstring wide(reinterpret_cast<const wchar_t*>(output.pbData),
                            output.cbData / sizeof(wchar_t));
    SecureZeroMemory(output.pbData, output.cbData);
    LocalFree(output.pbData);
    if (!wide.empty()) {
        const int size = WideCharToMultiByte(CP_UTF8, 0, wide.data(),
                                             static_cast<int>(wide.size()), nullptr, 0, nullptr,
                                             nullptr);
        if (size > 0) {
            password.resize(static_cast<std::size_t>(size));
            WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()),
                                password.data(), size, nullptr, nullptr);
        }
    }
    return password;
}
#endif

void test_hotspot_config_api() {
#if !defined(_WIN32)
    // The hotspot is a Windows feature; there is no folder to protect elsewhere.
    return;
#else
    std::string dir = fsx::temp_file("zanhole-ftl-hotspot-", ".dir");
    fsx::remove_file(dir);
    fsx::mkdir_p(dir, 0755);
    set_env("ZANHOLE_DATA_DIR", dir.c_str());
    set_env("ZANHOLE_CONFIG_DIR", dir.c_str());
    check(fsx::write_file(dir + "/zanhole.toml", "[webserver]\nport = \"80\"\n"),
          "test setup: a settings file is written for the hotspot test");

    // The panel keeps its settings under %ProgramData%, so the test points that
    // at a private root and restores it afterwards.
    std::string root = fsx::temp_file("zanhole-ftl-hotspot-root-", ".dir");
    fsx::remove_file(root);
    fsx::mkdir_p(root, 0755);
    char previous[MAX_PATH]{};
    const DWORD previous_length = GetEnvironmentVariableA("ProgramData", previous, MAX_PATH);
    const std::string previous_value =
        previous_length > 0 && previous_length < MAX_PATH ? std::string(previous, previous_length)
                                                         : std::string();
    set_env("ProgramData", root.c_str());

    std::error_code ignored;
    const std::filesystem::path hotspot_dir = std::filesystem::path(root) / "Zan-hole" / "Hotspot";
    const std::filesystem::path hotspot_file = hotspot_dir / "hotspot.ini";
    std::filesystem::create_directories(hotspot_dir, ignored);
    check(fsx::is_dir(hotspot_dir), "test setup: the Hotspot folder already exists");
    check(hotspot_widen_everyone(hotspot_dir.wstring()),
          "test setup: the existing Hotspot folder is widened to Everyone");
    check(!hotspot_administrators_only(hotspot_dir.wstring()),
          "an unprotected existing Hotspot folder is not administrator-only");

    FtlConfig config = load_ftl_config();
    config.api_port = 0;
    BlockingEngine engine;
    FtlState state;
    ApiServer server(config, engine, state);
    check(server.start(), "the API server starts for the hotspot test");

    std::string base = server.url();
    const std::string wildcard = "0.0.0.0";
    const auto wildcard_at = base.find(wildcard);
    if (wildcard_at != std::string::npos)
        base.replace(wildcard_at, wildcard.size(), "127.0.0.1");
    const std::string api_root = "/api/";
    if (base.size() >= api_root.size() &&
        base.compare(base.size() - api_root.size(), api_root.size(), api_root) == 0)
        base.resize(base.size() - api_root.size());

    auto call = [&](const std::string& method, const std::string& path,
                    const std::string& body = std::string()) {
        HttpOptions options;
        options.method = method;
        options.headers.emplace_back("Content-Type", "application/json");
        options.body = body;
        options.timeout = 60;
        return http_request(base + path, options);
    };

    // The page itself must be reachable, or the settings have no way in.
    auto page = call("GET", "/admin/hotspot");
    check(page.transport_ok() && page.status == 200,
          "the Hotspot page is served at /admin/hotspot");
    check(page.body.find("hotspot.js") != std::string::npos,
          "the Hotspot page loads its script");
    check(page.body.find("id=\"hotspot-start\"") != std::string::npos &&
              page.body.find("id=\"hotspot-stop\"") != std::string::npos &&
              page.body.find("id=\"hotspot-restart\"") != std::string::npos,
          "the Hotspot page has Start, Stop and Restart controls");
    check(page.body.find("ms-settings:network-mobilehotspot") != std::string::npos,
          "the Hotspot page links to Mobile hotspot settings");
    check(page.body.find("reporting Unknown") != std::string::npos &&
              page.body.find("Settings toggle recovers it") != std::string::npos,
          "the Hotspot page explains the Unknown state and recovery");

    auto bad_control = call("POST", "/api/hotspot/control", R"json({"action":"explode"})json");
    check(bad_control.transport_ok() && bad_control.status == 400,
          "an unknown hotspot control action is refused");
    auto no_control = call("POST", "/api/hotspot/control", R"json({})json");
    check(no_control.transport_ok() && no_control.status == 400,
          "a hotspot control request without an action is refused");

    // A fresh setup has no password to write, so it is refused before anything
    // is created.
    auto missing = call("POST", "/api/hotspot/config", R"json({"ssid":"Zan-hole Test"})json");
    check(missing.transport_ok() && missing.status == 409,
          "a setup without a password is refused");
    check(missing.body.find("password_required") != std::string::npos,
          "the refusal names the missing password");
    check(!fsx::exists(hotspot_file), "the refused setup writes no settings");

    auto saved = call(
        "POST", "/api/hotspot/config",
        R"json({"ssid":"Zan-hole Test","password":"fresh setup password","security":"wpa2","band":"auto","autostart":false})json");
    check(saved.transport_ok() && saved.status == 200, "the hotspot settings are saved");
    check(saved.body.find("fresh setup password") == std::string::npos,
          "the save response does not echo the password");
    check(saved.body.find(R"("created":true)") != std::string::npos,
          "the first save reports that it created the settings");

    bool folder_protected = false;
    check(hotspot_administrators_only(hotspot_dir.wstring(), &folder_protected),
          "saving the first password seals the existing folder to administrators");
    check(folder_protected, "the sealed folder no longer inherits a wider list");
    check(hotspot_administrators_only(hotspot_file.wstring()),
          "hotspot.ini inherits the administrator-only list");

    auto text = fsx::read_file(hotspot_file);
    check(text && text->find("ssid=Zan-hole Test") != std::string::npos,
          "the settings file carries the network name");
    check(text && text->find("passphrase_dpapi=") != std::string::npos,
          "the settings file carries the encrypted password");
    check(!text || text->find("fresh setup password") == std::string::npos,
          "the settings file never stores the password in plain text");
    const std::string blob = text ? hotspot_ini_value(*text, "passphrase_dpapi") : std::string();
    check(!blob.empty() && hotspot_decrypt_password(blob) == "fresh setup password",
          "the saved password decrypts the way the panel reads it");

    // The advanced choices are accepted as a group and stored with the rest.
    auto advanced = call(
        "POST", "/api/hotspot/config",
        R"json({"ssid":"Zan-hole Test","source":"80d6e870-eaf8-49aa-8c5b-037a703375e8","adapter":"66de96f7-5edc-44d3-ba2d-5880aca30df9","auto_off":"on","performance":"tethering"})json");
    check(advanced.transport_ok() && advanced.status == 200,
          "the advanced hotspot choices are saved");
    text = fsx::read_file(hotspot_file);
    check(text && text->find("source=80d6e870-eaf8-49aa-8c5b-037a703375e8") !=
                      std::string::npos,
          "the share source is stored");
    check(text && text->find("adapter=66de96f7-5edc-44d3-ba2d-5880aca30df9") !=
                      std::string::npos,
          "the broadcast adapter is stored");
    check(text && text->find("auto_off=on") != std::string::npos,
          "the idle turn-off choice is stored");
    check(text && text->find("performance=tethering") != std::string::npos,
          "the tethering priority is stored");
    check(call("POST", "/api/hotspot/config", R"json({"source":"not-a-guid"})json").status ==
              400,
          "an invalid share source is refused");
    check(call("POST", "/api/hotspot/config", R"json({"adapter":"not-a-guid"})json").status ==
              400,
          "an invalid broadcast adapter is refused");
    check(call("POST", "/api/hotspot/config", R"json({"auto_off":"sometimes"})json").status ==
              400,
          "an unknown idle turn-off choice is refused");
    check(call("POST", "/api/hotspot/config", R"json({"performance":"fast"})json").status ==
              400,
          "an unknown tethering priority is refused");

    auto report = call("GET", "/api/diagnostics/hotspot");
    check(report.transport_ok() && report.status == 200,
          "the hotspot report can be read");
    check(report.body.find(R"("ssid":"Zan-hole Test")") != std::string::npos,
          "the report returns the saved network name");
    check(report.body.find(R"("password_set":true)") != std::string::npos,
          "the report says a password is set");
    check(report.body.find("fresh setup password") == std::string::npos,
          "the report never returns the password");
    // CMake builds the component beside this test binary before it runs.
    check(report.body.find(R"("installed":true)") != std::string::npos,
          "the report finds the Hotspot component built beside FTL");
    check(report.body.find(R"("sources":[)") != std::string::npos &&
              report.body.find(R"("adapters":[)") != std::string::npos,
          "the report lists sharing sources and broadcast adapters");
    check(report.body.find(R"("client_list":[)") != std::string::npos,
          "the report lists connected-device details");

    // A blank password means "keep the saved one", and the save still replaces
    // a folder list an administrator widened.
    check(hotspot_widen_everyone(hotspot_dir.wstring()),
          "test setup: the saved folder is widened again");
    auto kept = call("POST", "/api/hotspot/config",
                     R"json({"ssid":"Zan-hole Test Two","password":"","autostart":true})json");
    check(kept.transport_ok() && kept.status == 200, "a save without a password is accepted");
    text = fsx::read_file(hotspot_file);
    check(text && text->find("ssid=Zan-hole Test Two") != std::string::npos,
          "the second save is written");
    const std::string kept_blob =
        text ? hotspot_ini_value(*text, "passphrase_dpapi") : std::string();
    check(!kept_blob.empty() &&
              hotspot_decrypt_password(kept_blob) == "fresh setup password",
          "a blank password keeps the stored one");
    check(text && text->find("autostart=1") != std::string::npos,
          "the autostart choice is saved");
    check(hotspot_administrators_only(hotspot_dir.wstring()),
          "a save without a password seals the widened folder again");
    check(hotspot_administrators_only(hotspot_file.wstring()),
          "the rewritten settings file stays administrator-only");

    // A rule violation is refused and changes nothing.
    auto short_password =
        call("POST", "/api/hotspot/config", R"json({"ssid":"Changed","password":"short"})json");
    check(short_password.status == 400, "a short password is refused");
    text = fsx::read_file(hotspot_file);
    check(text && text->find("ssid=Zan-hole Test Two") != std::string::npos,
          "a refused password leaves the settings alone");
    check(call("POST", "/api/hotspot/config", R"json({"security":"wep"})json").status == 400,
          "an unknown security type is refused");
    check(call("POST", "/api/hotspot/config", R"json({"band":"7"})json").status == 400,
          "an unknown band is refused");

    // An older file may still carry the plain-text key, which must not survive
    // a web save now that an encrypted value exists.
    text = fsx::read_file(hotspot_file);
    std::string legacy = text ? *text : std::string();
    legacy += "passphrase=legacy plain text\r\n";
    check(fsx::write_file(hotspot_file, legacy),
          "test setup: a legacy plain-text password is added");
    auto migrated = call("POST", "/api/hotspot/config", R"json({"ssid":"Zan-hole Test Two"})json");
    check(migrated.transport_ok() && migrated.status == 200, "the legacy file can be saved");
    text = fsx::read_file(hotspot_file);
    check(text && text->find("passphrase=legacy") == std::string::npos,
          "the legacy plain-text password is removed");
    const std::string migrated_blob =
        text ? hotspot_ini_value(*text, "passphrase_dpapi") : std::string();
    check(!migrated_blob.empty() &&
              hotspot_decrypt_password(migrated_blob) == "fresh setup password",
          "the encrypted password survives the migration");

    server.stop();
    unset_env("ZANHOLE_DATA_DIR");
    unset_env("ZANHOLE_CONFIG_DIR");
    if (previous_value.empty())
        unset_env("ProgramData");
    else
        set_env("ProgramData", previous_value.c_str());
    fsx::remove_all(std::filesystem::path(root));
    fsx::remove_file(dir);
#endif
}

void test_dns_reload_without_restart() {
    // A record or lease edited while FTL runs must change DNS answers without
    // a restart: the server watches zanhole.toml and the lease file, so the API
    // and the lease writer are the only things a settings change needs.
    std::string dir = fsx::temp_file("zanhole-ftl-reload-", ".dir");
    fsx::remove_file(dir);
    fsx::mkdir_p(dir, 0755);
    set_env("ZANHOLE_DATA_DIR", dir.c_str());
    set_env("ZANHOLE_CONFIG_DIR", dir.c_str());
    set_env("ZANHOLE_LOG_DIR", (dir + "/logs").c_str());
    set_env("ZANHOLE_RUN_DIR", (dir + "/run").c_str());

    const std::string toml_path = dir + "/zanhole.toml";
    const std::string lease_path = dir + "/dhcp.leases";
    const std::string newline(1, static_cast<char>(10));
    check(fsx::write_file(lease_path, std::string()),
          "test setup: an empty lease file is written");
    const std::string toml_text =
        std::string(R"toml([dns]
port = 53
upstreams = [ "127.0.0.1#9" ]
hosts = [ "192.0.2.99 probe.local" ]
blocking = { active = false }

[dhcp]
leasefile = ")toml") + lease_path + R"toml("
)toml";
    check(fsx::write_file(toml_path, toml_text),
          "test setup: the reload config is written");

    FtlConfig config = load_ftl_config();
    config.api_port = 0;
    BlockingEngine engine;
    FtlState state;
    ApiServer api(config, engine, state);
    check(api.start(), "the API server starts for the reload test");

    std::string base = api.url();
    const std::string wildcard = "0.0.0.0";
    const auto wildcard_at = base.find(wildcard);
    if (wildcard_at != std::string::npos)
        base.replace(wildcard_at, wildcard.size(), "127.0.0.1");
    const std::string api_root = "/api/";
    if (base.size() >= api_root.size() &&
        base.compare(base.size() - api_root.size(), api_root.size(), api_root) == 0)
        base.resize(base.size() - api_root.size());

    auto patch = [&](const std::string& body) {
        HttpOptions options;
        options.method = "PATCH";
        options.headers.emplace_back("Content-Type", "application/json");
        options.body = body;
        options.timeout = 5;
        return http_request(base + "/api/config", options);
    };

    // Pick a free port by starting the real DNS server and asking it a record
    // from the config file, so the test needs no fixed port.
    std::thread dns_thread;
    int dns_port = 0;
    for (int candidate = 15400; candidate < 15410 && dns_port == 0; ++candidate) {
        config.dns_port = candidate;
        state.running = true;
        dns_thread = std::thread([&config, &engine, &state] { run_dns(config, engine, state); });
        for (int attempt = 0; attempt < 10; ++attempt) {
            auto answer = dns::a("probe.local", "127.0.0.1", candidate);
            if (!answer.empty() && answer[0] == "192.0.2.99") {
                dns_port = candidate;
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(150));
        }
        if (dns_port == 0) {
            state.running = false;
            dns_thread.join();
        }
    }
    check(dns_port != 0, "an isolated DNS server answers on a test port");
    if (dns_port != 0) {
        check(dns::responds("127.0.0.1", dns_port, 2000),
              "the smoke probe sees a running DNS server");
        check(!dns::responds("127.0.0.1", 1, 300),
              "the smoke probe rejects a port nothing listens on");
    }

    // Another resolver can take the DNS port while Zan-hole fails to bind; it
    // answers every query, but not with Zan-hole's own local.api.ftl record, so
    // the probe must not call it healthy.
    ftlnet::socket_t decoy = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    sockaddr_in decoy_address{};
    decoy_address.sin_family = AF_INET;
    decoy_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(decoy, reinterpret_cast<sockaddr*>(&decoy_address), sizeof(decoy_address));
    socklen_t decoy_length = sizeof(decoy_address);
    getsockname(decoy, reinterpret_cast<sockaddr*>(&decoy_address), &decoy_length);
    const int decoy_port = ntohs(decoy_address.sin_port);
    check(decoy_port > 0, "the decoy resolver has a port");
    if (decoy_port > 0) {
        std::atomic<bool> decoy_done{false};
        std::thread decoy_thread([&decoy, &decoy_done] {
            ftlnet::set_timeout(decoy, 200);
            while (!decoy_done.load()) {
                std::vector<std::uint8_t> reply(512, 0);
                sockaddr_in peer{};
                socklen_t peer_length = sizeof(peer);
                const int received = static_cast<int>(
                    recvfrom(decoy, reinterpret_cast<char*>(reply.data()),
                             static_cast<int>(reply.size()), 0,
                             reinterpret_cast<sockaddr*>(&peer), &peer_length));
                if (received < 12) continue;
                reply.resize(static_cast<std::size_t>(received));
                reply[2] = 0x81;  // response, recursion desired
                reply[3] = 0x80;  // recursion available, NOERROR
                for (std::size_t index = 6; index < 12; ++index) reply[index] = 0;
                sendto(decoy, reinterpret_cast<const char*>(reply.data()), received, 0,
                       reinterpret_cast<sockaddr*>(&peer), peer_length);
            }
        });
        check(!dns::responds("127.0.0.1", decoy_port, 800),
              "a resolver that does not serve Zan-hole's record is not accepted");
        decoy_done = true;
        decoy_thread.join();
    }
    ftlnet::close_socket(decoy);
    if (dns_port == 0) {
        api.stop();
        unset_env("ZANHOLE_RUN_DIR");
        unset_env("ZANHOLE_LOG_DIR");
        unset_env("ZANHOLE_CONFIG_DIR");
        unset_env("ZANHOLE_DATA_DIR");
        fsx::remove_all(dir);
        return;
    }

    auto answers = [&](const std::string& name, const std::string& expected) {
        const auto addresses = dns::a(name, "127.0.0.1", dns_port);
        return !addresses.empty() && addresses[0] == expected;
    };
    auto awaited = [&](const std::string& name, const std::string& expected) {
        for (int attempt = 0; attempt < 25; ++attempt) {
            if (answers(name, expected)) return true;
            std::this_thread::sleep_for(std::chrono::milliseconds(150));
        }
        return false;
    };
    // Emptiness alone could be a timeout, so the server has to be answering a
    // known name in the same round before a missing answer counts.
    auto awaited_gone = [&](const std::string& name) {
        for (int attempt = 0; attempt < 25; ++attempt) {
            if (answers("probe.local", "192.0.2.99") &&
                dns::a(name, "127.0.0.1", dns_port).empty())
                return true;
            std::this_thread::sleep_for(std::chrono::milliseconds(150));
        }
        return false;
    };

    auto patched = patch(
        R"json({"config":{"dns":{"hosts":["192.0.2.99 probe.local","192.0.2.50 live.local"]}}})json");
    check(patched.transport_ok() && patched.status == 200,
          "a local record can be added while the server runs");
    check(patched.body.find(R"("restart_required":false)") != std::string::npos,
          "adding a local record does not ask for a restart");
    check(answers("live.local", "192.0.2.50"),
          "a record added through the API answers on the very next lookup");
    check(awaited("live.local", "192.0.2.50"),
          "a record added through the API answers without a restart");

    patched = patch(
        R"json({"config":{"dns":{"hosts":["192.0.2.99 probe.local","192.0.2.51 live.local"]}}})json");
    check(patched.status == 200, "the local record can be corrected while the server runs");
    check(answers("live.local", "192.0.2.51"),
          "an edited record answers on the very next lookup");
    check(awaited("live.local", "192.0.2.51"),
          "an edited record answers with the new address without a restart");

    const std::string lease_line =
        cat(fsx::now_epoch() + 3600,
            " aa:bb:cc:dd:ee:09 192.168.0.99 leasedlive.lan *") +
        newline;
    check(fsx::write_file(lease_path, lease_line),
          "test setup: a lease is written while the server runs");
    check(awaited("leasedlive.lan", "192.168.0.99"),
          "a lease written while the server runs answers without a restart");

    check(patch(R"json({"config":{"dns":{"hosts":["192.0.2.99 probe.local"]}}})json").status ==
              200,
          "the added record can be removed while the server runs");
    check(answers("probe.local", "192.0.2.99") &&
              dns::a("live.local", "127.0.0.1", dns_port).empty(),
          "a record removed through the API stops answering on the very next lookup");
    check(awaited_gone("live.local"),
          "a record removed through the API stops answering without a restart");

    state.running = false;
    if (dns_thread.joinable()) dns_thread.join();
    api.stop();
    unset_env("ZANHOLE_RUN_DIR");
    unset_env("ZANHOLE_LOG_DIR");
    unset_env("ZANHOLE_CONFIG_DIR");
    unset_env("ZANHOLE_DATA_DIR");
    fsx::remove_all(dir);
}

void test_api_requires_password() {
    // With webserver.api.password set, every settings endpoint has to reject a
    // request without a session and accept the one a login hands out.
    std::string dir = fsx::temp_file("zanhole-ftl-auth-", ".dir");
    fsx::remove_file(dir);
    fsx::mkdir_p(dir, 0755);
    set_env("ZANHOLE_DATA_DIR", dir.c_str());
    set_env("ZANHOLE_CONFIG_DIR", dir.c_str());
    set_env("ZANHOLE_RUN_DIR", (dir + "/run").c_str());
    const std::string toml_path = dir + "/zanhole.toml";
    check(fsx::write_file(toml_path, R"toml([dns]
port = 53
upstreams = [ "127.0.0.1#9" ]
blocking = { active = false }

[webserver]
port = "0"

[webserver.api]
password = "correct horse"
)toml"),
          "test setup: a password-protected config is written");

    FtlConfig config = load_ftl_config();
    config.api_port = 0;
    BlockingEngine engine;
    FtlState state;
    ApiServer server(config, engine, state);
    check(server.start(), "the API server starts with a password configured");

    std::string base = server.url();
    const std::string wildcard = "0.0.0.0";
    const auto wildcard_at = base.find(wildcard);
    if (wildcard_at != std::string::npos)
        base.replace(wildcard_at, wildcard.size(), "127.0.0.1");
    const std::string api_root = "/api/";
    if (base.size() >= api_root.size() &&
        base.compare(base.size() - api_root.size(), api_root.size(), api_root) == 0)
        base.resize(base.size() - api_root.size());

    auto call = [&](const std::string& method, const std::string& path,
                    const std::string& body = std::string(),
                    const std::string& sid = std::string()) {
        HttpOptions options;
        options.method = method;
        options.headers.emplace_back("Content-Type", "application/json");
        if (!sid.empty()) options.headers.emplace_back("sid", sid);
        options.body = body;
        options.timeout = 5;
        return http_request(base + path, options);
    };
    auto sid_from = [](const std::string& body) {
        const std::string key = R"("sid":")";
        const auto at = body.find(key);
        if (at == std::string::npos) return std::string();
        const auto start = at + key.size();
        const auto end = body.find('"', start);
        if (end == std::string::npos) return std::string();
        return body.substr(start, end - start);
    };

    auto config_get = call("GET", "/api/config");
    check(config_get.status == 401, "an unauthenticated settings request is rejected");
    check(config_get.body.find("unauthorized") != std::string::npos,
          "the rejection names the request as unauthorized");
    check(call("GET", "/api/stats/summary").status == 401,
          "an unauthenticated statistics request is rejected");
    check(call("GET", "/api/auth").status == 401,
          "the session endpoint reports that a password is required");
    check(call("GET", "/api/info/login").status == 200,
          "the login page information stays public");
    check(call("GET", "/api/stats/today").status == 200,
          "the public status counters stay public");

    const std::string record = "192.0.2.30 authproof.lan";
    const std::string patch_body =
        cat(R"json({"config":{"dns":{"hosts":[")json", record, R"json("]}}})json");
    check(call("PATCH", "/api/config", patch_body).status == 401,
          "an unauthenticated settings change is rejected");
    auto saved = fsx::read_file(toml_path);
    check(saved && saved->find("authproof.lan") == std::string::npos,
          "the rejected change did not reach zanhole.toml");

    check(call("POST", "/api/auth", R"json({"password":"wrong horse"})json").status == 401,
          "a wrong password is rejected");
    auto login = call("POST", "/api/auth", R"json({"password":"correct horse"})json");
    check(login.status == 200, "the correct password is accepted");
    check(login.body.find(R"("valid":true)") != std::string::npos,
          "the login response reports a valid session");
    const std::string sid = sid_from(login.body);
    check(!sid.empty(), "the login hands out a session id");

    check(call("GET", "/api/config", std::string(), sid).status == 200,
          "the settings can be read with the session");
    check(call("GET", "/api/config", std::string(), "not-a-session").status == 401,
          "an invented session id is rejected");
    check(call("PATCH", "/api/config", patch_body, sid).status == 200,
          "the settings change is accepted with the session");
    check(call("GET", "/api/config", std::string(), sid).body.find("authproof.lan") !=
              std::string::npos,
          "the change made with the session is visible");

    check(call("DELETE", "/api/auth", std::string(), sid).status == 204,
          "logout ends the session");
    check(call("GET", "/api/config", std::string(), sid).status == 401,
          "the session no longer works after logout");

    server.stop();
    unset_env("ZANHOLE_RUN_DIR");
    unset_env("ZANHOLE_CONFIG_DIR");
    unset_env("ZANHOLE_DATA_DIR");
    fsx::remove_all(dir);
}

void test_login_page_flow() {
    // The browser flow: an admin page redirects to the login page, the login
    // page is public, and a successful login sets the session cookie that the
    // pages and the API then accept.
    std::string dir = fsx::temp_file("zanhole-ftl-login-", ".dir");
    fsx::remove_file(dir);
    fsx::mkdir_p(dir, 0755);
    set_env("ZANHOLE_DATA_DIR", dir.c_str());
    set_env("ZANHOLE_CONFIG_DIR", dir.c_str());
    set_env("ZANHOLE_RUN_DIR", (dir + "/run").c_str());
    check(fsx::write_file(dir + "/zanhole.toml", R"toml([dns]
port = 53
upstreams = [ "127.0.0.1#9" ]
blocking = { active = false }

[webserver]
port = "0"

[webserver.api]
password = "correct horse"
)toml"),
          "test setup: a password-protected config is written");

    FtlConfig config = load_ftl_config();
    config.api_port = 0;
    BlockingEngine engine;
    FtlState state;
    ApiServer server(config, engine, state);
    check(server.start(), "the API server starts for the login flow test");

    std::string base = server.url();
    const std::string wildcard = "0.0.0.0";
    const auto wildcard_at = base.find(wildcard);
    if (wildcard_at != std::string::npos)
        base.replace(wildcard_at, wildcard.size(), "127.0.0.1");
    const std::string api_root = "/api/";
    if (base.size() >= api_root.size() &&
        base.compare(base.size() - api_root.size(), api_root.size(), api_root) == 0)
        base.resize(base.size() - api_root.size());

    // The browser exchange needs the redirect target and the session cookie,
    // which the HTTP client now returns from its own response headers.
    auto fetch = [&](const std::string& method, const std::string& path,
                     const std::string& body, const std::string& cookie) {
        HttpOptions options;
        options.method = method;
        options.follow = false;
        options.capture_headers = true;
        if (!body.empty()) {
            options.headers.emplace_back("Content-Type", "application/json");
            options.body = body;
        }
        if (!cookie.empty()) options.headers.emplace_back("Cookie", cookie);
        options.timeout = 5;
        return http_request(base + path, options);
    };
    auto cookie_value = [](const HttpResponse& response) {
        const std::string header = response.header("Set-Cookie");
        const std::string prefix = "sid=";
        if (!starts_with(header, prefix)) return std::string();
        const auto end = header.find(';', prefix.size());
        return header.substr(prefix.size(), end == std::string::npos
                                                 ? std::string::npos
                                                 : end - prefix.size());
    };

    auto page = fetch("GET", "/admin/", std::string(), std::string());
    check(page.transport_ok(), "the admin page request is served");
    check(page.status == 302, "an admin page without a session redirects");
    check(page.header("Location") == "/admin/login", "the redirect points at the login page");

    page = fetch("GET", "/admin/login", std::string(), std::string());
    check(page.transport_ok(), "the login page request is served");
    check(page.status == 200, "the login page is public");
    check(page.body.find(R"(id="loginform")") != std::string::npos &&
              page.body.find(R"(id="current-password")") != std::string::npos,
          "the login page has the password form the script submits");

    page = fetch("GET", "/admin/scripts/js/login.js", std::string(), std::string());
    check(page.transport_ok() && page.status == 200 &&
              page.body.find("doLogin") != std::string::npos,
          "the login script is public and posts the password");

    page = fetch("POST", "/api/auth", R"json({"password":"wrong horse"})json", std::string());
    check(page.transport_ok(), "the failed login is served");
    check(page.status == 401 && cookie_value(page).empty(),
          "a wrong password gets no session cookie");

    page = fetch("POST", "/api/auth", R"json({"password":"correct horse"})json", std::string());
    check(page.transport_ok(), "the login request is served");
    check(page.status == 200, "the login succeeds");
    const std::string sid = cookie_value(page);
    check(!sid.empty(), "a successful login sets the session cookie");
    const std::string cookie_header = page.header("Set-Cookie");
    check(cookie_header.find("HttpOnly") != std::string::npos &&
              cookie_header.find("SameSite=Lax") != std::string::npos &&
              cookie_header.find("Max-Age=") != std::string::npos,
          "the session cookie is HttpOnly, SameSite and time-limited");
    check(page.body.find(R"("valid":true)") != std::string::npos,
          "the login response reports a valid session");

    page = fetch("GET", "/admin/", std::string(), "sid=" + sid);
    check(page.transport_ok(), "the admin page is served with the cookie");
    check(page.status == 200 && page.body.find("<html") != std::string::npos,
          "the session cookie opens the dashboard");

    page = fetch("GET", "/admin/", std::string(), "sid=stale");
    check(page.transport_ok() && page.status == 302,
          "an unknown session cookie still redirects to the login page");

    page = fetch("DELETE", "/api/auth", std::string(), "sid=" + sid);
    check(page.transport_ok() && page.status == 204, "logout through the cookie succeeds");

    page = fetch("GET", "/admin/", std::string(), "sid=" + sid);
    check(page.transport_ok() && page.status == 302,
          "the cookie no longer opens the dashboard after logout");

    server.stop();
    unset_env("ZANHOLE_RUN_DIR");
    unset_env("ZANHOLE_CONFIG_DIR");
    unset_env("ZANHOLE_DATA_DIR");
    fsx::remove_all(dir);
}

void test_password_change_invalidates_sessions() {
    // Saving a new admin password has to end every session, so a stolen cookie
    // or another open browser cannot keep using the old login.
    std::string dir = fsx::temp_file("zanhole-ftl-reauth-", ".dir");
    fsx::remove_file(dir);
    fsx::mkdir_p(dir, 0755);
    set_env("ZANHOLE_DATA_DIR", dir.c_str());
    set_env("ZANHOLE_CONFIG_DIR", dir.c_str());
    set_env("ZANHOLE_RUN_DIR", (dir + "/run").c_str());
    const std::string toml_path = dir + "/zanhole.toml";
    check(fsx::write_file(toml_path, R"toml([dns]
port = 53
upstreams = [ "127.0.0.1#9" ]
blocking = { active = false }

[webserver]
port = "0"

[webserver.api]
password = "first password"
)toml"),
          "test setup: a config with a first password is written");

    FtlConfig config = load_ftl_config();
    config.api_port = 0;
    BlockingEngine engine;
    FtlState state;
    ApiServer server(config, engine, state);
    check(server.start(), "the API server starts for the password change test");

    std::string base = server.url();
    const std::string wildcard = "0.0.0.0";
    const auto wildcard_at = base.find(wildcard);
    if (wildcard_at != std::string::npos)
        base.replace(wildcard_at, wildcard.size(), "127.0.0.1");
    const std::string api_root = "/api/";
    if (base.size() >= api_root.size() &&
        base.compare(base.size() - api_root.size(), api_root.size(), api_root) == 0)
        base.resize(base.size() - api_root.size());

    auto call = [&](const std::string& method, const std::string& path,
                    const std::string& body = std::string(),
                    const std::string& sid = std::string()) {
        HttpOptions options;
        options.method = method;
        options.headers.emplace_back("Content-Type", "application/json");
        if (!sid.empty()) options.headers.emplace_back("sid", sid);
        options.body = body;
        options.timeout = 5;
        return http_request(base + path, options);
    };
    auto sid_from = [](const std::string& body) {
        const std::string key = R"("sid":")";
        const auto at = body.find(key);
        if (at == std::string::npos) return std::string();
        const auto start = at + key.size();
        const auto end = body.find('"', start);
        if (end == std::string::npos) return std::string();
        return body.substr(start, end - start);
    };

    const auto first = call("POST", "/api/auth", R"json({"password":"first password"})json");
    check(first.status == 200, "the first password logs in");
    const std::string first_sid = sid_from(first.body);
    const auto second = call("POST", "/api/auth", R"json({"password":"first password"})json");
    const std::string second_sid = sid_from(second.body);
    check(!first_sid.empty() && !second_sid.empty() && first_sid != second_sid,
          "each login gets its own session");
    check(call("GET", "/api/config", std::string(), first_sid).status == 200 &&
              call("GET", "/api/config", std::string(), second_sid).status == 200,
          "both sessions work before the password changes");

    auto changed = call(
        "PATCH", "/api/config",
        R"json({"config":{"webserver":{"api":{"password":"second password"}}}})json",
        first_sid);
    check(changed.status == 200, "the password can be changed with a session");
    check(changed.body.find(R"("reauth":true)") != std::string::npos,
          "the password change asks the caller to log in again");
    auto saved = fsx::read_file(toml_path);
    check(saved && saved->find("second password") != std::string::npos,
          "the new password is stored");

    check(call("GET", "/api/config", std::string(), first_sid).status == 401,
          "the session that changed the password is revoked");
    check(call("GET", "/api/config", std::string(), second_sid).status == 401,
          "every other open session is revoked");
    HttpOptions page_options;
    page_options.follow = false;
    page_options.headers.emplace_back("Cookie", "sid=" + second_sid);
    page_options.timeout = 5;
    check(http_request(base + "/admin/", page_options).status == 302,
          "a revoked session cookie no longer opens the dashboard");

    check(call("POST", "/api/auth", R"json({"password":"first password"})json").status == 401,
          "the old password no longer logs in");
    const auto relogin = call("POST", "/api/auth", R"json({"password":"second password"})json");
    check(relogin.status == 200, "the new password logs in");
    const std::string new_sid = sid_from(relogin.body);
    check(!new_sid.empty() && call("GET", "/api/config", std::string(), new_sid).status == 200,
          "the session from the new password works");

    server.stop();
    unset_env("ZANHOLE_RUN_DIR");
    unset_env("ZANHOLE_CONFIG_DIR");
    unset_env("ZANHOLE_DATA_DIR");
    fsx::remove_all(dir);
}

void test_session_expires_after_timeout() {
    // A session must end once webserver.session.timeout elapses without
    // activity, and the expired cookie has to ask for a fresh login.
    std::string dir = fsx::temp_file("zanhole-ftl-expiry-", ".dir");
    fsx::remove_file(dir);
    fsx::mkdir_p(dir, 0755);
    set_env("ZANHOLE_DATA_DIR", dir.c_str());
    set_env("ZANHOLE_CONFIG_DIR", dir.c_str());
    set_env("ZANHOLE_RUN_DIR", (dir + "/run").c_str());
    check(fsx::write_file(dir + "/zanhole.toml", R"toml([dns]
port = 53
upstreams = [ "127.0.0.1#9" ]
blocking = { active = false }

[webserver]
port = "0"

[webserver.api]
password = "correct horse"

[webserver.session]
timeout = 2
)toml"),
          "test setup: a config with a one second session timeout is written");

    FtlConfig config = load_ftl_config();
    config.api_port = 0;
    BlockingEngine engine;
    FtlState state;
    ApiServer server(config, engine, state);
    check(server.start(), "the API server starts for the session expiry test");

    std::string base = server.url();
    const std::string wildcard = "0.0.0.0";
    const auto wildcard_at = base.find(wildcard);
    if (wildcard_at != std::string::npos)
        base.replace(wildcard_at, wildcard.size(), "127.0.0.1");
    const std::string api_root = "/api/";
    if (base.size() >= api_root.size() &&
        base.compare(base.size() - api_root.size(), api_root.size(), api_root) == 0)
        base.resize(base.size() - api_root.size());

    auto call = [&](const std::string& method, const std::string& path,
                    const std::string& body = std::string(),
                    const std::string& sid = std::string()) {
        HttpOptions options;
        options.method = method;
        options.headers.emplace_back("Content-Type", "application/json");
        if (!sid.empty()) options.headers.emplace_back("sid", sid);
        options.body = body;
        options.timeout = 5;
        return http_request(base + path, options);
    };
    auto sid_from = [](const std::string& body) {
        const std::string key = R"("sid":")";
        const auto at = body.find(key);
        if (at == std::string::npos) return std::string();
        const auto start = at + key.size();
        const auto end = body.find('"', start);
        if (end == std::string::npos) return std::string();
        return body.substr(start, end - start);
    };

    const auto login = call("POST", "/api/auth", R"json({"password":"correct horse"})json");
    check(login.status == 200, "the configured password logs in");
    check(login.body.find(R"("validity":2)") != std::string::npos,
          "the login reports the configured session timeout");
    const std::string sid = sid_from(login.body);
    check(!sid.empty(), "the login sets a session");
    check(call("GET", "/api/config", std::string(), sid).status == 200,
          "the session works while it is fresh");

    // That request slid the deadline forward, so wait past one full timeout
    // without activity before expecting the session to be gone.
    std::this_thread::sleep_for(std::chrono::milliseconds(2500));

    check(call("GET", "/api/config", std::string(), sid).status == 401,
          "the session is rejected after the configured timeout");

    HttpOptions page;
    page.follow = false;
    page.capture_headers = true;
    page.headers.emplace_back("Cookie", "sid=" + sid);
    const HttpResponse redirected = http_request(base + "/admin/", page);
    check(redirected.transport_ok() && redirected.status == 302 &&
              redirected.header("Location") == "/admin/login",
          "the expired cookie cannot open the dashboard");

    const auto fresh = call("POST", "/api/auth", R"json({"password":"correct horse"})json");
    const std::string fresh_sid = sid_from(fresh.body);
    check(fresh.status == 200 && !fresh_sid.empty(),
          "a fresh login is accepted after the session expired");
    check(fresh_sid != sid, "the fresh login gets its own session");
    check(call("GET", "/api/config", std::string(), fresh_sid).status == 200,
          "the fresh session works");

    server.stop();
    unset_env("ZANHOLE_RUN_DIR");
    unset_env("ZANHOLE_CONFIG_DIR");
    unset_env("ZANHOLE_DATA_DIR");
    fsx::remove_all(dir);
}

void test_admin_credentials() {
    // The admin page manages the credentials the login page asks for. A
    // username is optional; when it is set, a login has to name it as well and
    // changing either credential revokes every open session.
    std::string dir = fsx::temp_file("zanhole-ftl-admin-", ".dir");
    fsx::remove_file(dir);
    fsx::mkdir_p(dir, 0755);
    set_env("ZANHOLE_DATA_DIR", dir.c_str());
    set_env("ZANHOLE_CONFIG_DIR", dir.c_str());
    set_env("ZANHOLE_RUN_DIR", (dir + "/run").c_str());
    const std::string toml_path = dir + "/zanhole.toml";
    check(fsx::write_file(toml_path, R"toml([dns]
port = 53
upstreams = [ "127.0.0.1#9" ]
blocking = { active = false }

[webserver]
port = "0"

[webserver.api]
username = "alice"
password = "correct horse"
)toml"),
          "test setup: a config with a username and password is written");

    FtlConfig config = load_ftl_config();
    config.api_port = 0;
    BlockingEngine engine;
    FtlState state;
    ApiServer server(config, engine, state);
    check(server.start(), "the API server starts for the admin credential test");

    std::string base = server.url();
    const std::string wildcard = "0.0.0.0";
    const auto wildcard_at = base.find(wildcard);
    if (wildcard_at != std::string::npos)
        base.replace(wildcard_at, wildcard.size(), "127.0.0.1");
    const std::string api_root = "/api/";
    if (base.size() >= api_root.size() &&
        base.compare(base.size() - api_root.size(), api_root.size(), api_root) == 0)
        base.resize(base.size() - api_root.size());

    auto call = [&](const std::string& method, const std::string& path,
                    const std::string& body = std::string(),
                    const std::string& sid = std::string()) {
        HttpOptions options;
        options.method = method;
        options.headers.emplace_back("Content-Type", "application/json");
        if (!sid.empty()) options.headers.emplace_back("sid", sid);
        options.body = body;
        options.timeout = 5;
        return http_request(base + path, options);
    };
    auto sid_from = [](const std::string& body) {
        const std::string key = R"("sid":")";
        const auto at = body.find(key);
        if (at == std::string::npos) return std::string();
        const auto start = at + key.size();
        const auto end = body.find('"', start);
        if (end == std::string::npos) return std::string();
        return body.substr(start, end - start);
    };

    const auto info = call("GET", "/api/info/login");
    check(info.status == 200 &&
              info.body.find(R"("username_required":true)") != std::string::npos,
          "the login page is told that a username is required");

    check(call("POST", "/api/auth",
               R"json({"username":"bob","password":"correct horse"})json").status == 401,
          "a wrong username is rejected");
    check(call("POST", "/api/auth",
               R"json({"username":"alice","password":"wrong horse"})json").status == 401,
          "a wrong password is still rejected");
    const auto login =
        call("POST", "/api/auth", R"json({"username":"alice","password":"correct horse"})json");
    check(login.status == 200, "the configured username and password log in");
    const std::string sid = sid_from(login.body);
    check(!sid.empty(), "the login with a username hands out a session");

    HttpOptions page_options;
    page_options.follow = false;
    page_options.headers.emplace_back("sid", sid);
    page_options.timeout = 5;
    check(http_request(base + "/admin/admin", page_options).status == 200,
          "the admin page is served to a logged-in admin");
    HttpOptions anonymous;
    anonymous.follow = false;
    anonymous.timeout = 5;
    check(http_request(base + "/admin/admin", anonymous).status == 302,
          "the admin page redirects without a session");

    const auto snapshot = call("GET", "/api/config", std::string(), sid);
    check(snapshot.status == 200 &&
              snapshot.body.find(R"("username":"alice")") != std::string::npos,
          "the settings report the configured username");

    check(call("PATCH", "/api/config",
               R"json({"config":{"webserver":{"api":{"username":"bad name"}}}})json", sid)
                  .status == 400,
          "a username with unsupported characters is rejected");
    auto saved = fsx::read_file(toml_path);
    check(saved && saved->find("bad name") == std::string::npos,
          "the rejected username did not reach zanhole.toml");

    auto renamed = call("PATCH", "/api/config",
                        R"json({"config":{"webserver":{"api":{"username":"bob"}}}})json", sid);
    check(renamed.status == 200, "the username can be changed with a session");
    check(renamed.body.find(R"("reauth":true)") != std::string::npos,
          "changing the username asks the caller to log in again");
    saved = fsx::read_file(toml_path);
    check(saved && saved->find(R"(username = "bob")") != std::string::npos,
          "the new username is stored");
    check(call("GET", "/api/config", std::string(), sid).status == 401,
          "the session that changed the username is revoked");
    check(call("POST", "/api/auth",
               R"json({"username":"alice","password":"correct horse"})json").status == 401,
          "the old username no longer logs in");
    const auto relogin =
        call("POST", "/api/auth", R"json({"username":"bob","password":"correct horse"})json");
    check(relogin.status == 200, "the new username and the password log in");
    const std::string new_sid = sid_from(relogin.body);
    check(!new_sid.empty(), "the login with the new username hands out a session");

    auto cleared = call("PATCH", "/api/config",
                        R"json({"config":{"webserver":{"api":{"username":""}}}})json", new_sid);
    check(cleared.status == 200, "the username can be cleared");
    check(call("GET", "/api/info/login").body.find(R"("username_required":false)") !=
              std::string::npos,
          "the login page is told that no username is required");
    check(call("POST", "/api/auth", R"json({"password":"correct horse"})json").status == 200,
          "without a username the password alone logs in");

    server.stop();
    unset_env("ZANHOLE_RUN_DIR");
    unset_env("ZANHOLE_CONFIG_DIR");
    unset_env("ZANHOLE_DATA_DIR");
    fsx::remove_all(dir);
}

void test_dashboard_api() {
    // The dashboard polls these routes on timers and drives the blocking
    // toggle from the sidebar and the footer, so their wiring and the toggle's
    // state changes are pinned here. The server runs on a temporary config, so
    // toggling blocking touches nothing on this computer.
    std::string dir = fsx::temp_file("zanhole-ftl-dashboard-", ".dir");
    fsx::remove_file(dir);
    fsx::mkdir_p(dir, 0755);
    set_env("ZANHOLE_DATA_DIR", dir.c_str());
    set_env("ZANHOLE_CONFIG_DIR", dir.c_str());
    set_env("ZANHOLE_LOG_DIR", (dir + "/logs").c_str());
    set_env("ZANHOLE_RUN_DIR", (dir + "/run").c_str());
    check(fsx::write_file(dir + "/zanhole.toml", R"toml([dns]
port = 53
upstreams = [ "127.0.0.1#9" ]
blocking = { active = true }

[webserver]
port = "0"
)toml"),
          "test setup: the dashboard config is written");

    FtlConfig config = load_ftl_config();
    config.api_port = 0;
    BlockingEngine engine;
    FtlState state;
    ApiServer server(config, engine, state);
    check(server.start(), "the API server starts for the dashboard test");

    std::string base = server.url();
    const std::string wildcard = "0.0.0.0";
    const auto wildcard_at = base.find(wildcard);
    if (wildcard_at != std::string::npos)
        base.replace(wildcard_at, wildcard.size(), "127.0.0.1");
    const std::string api_root = "/api/";
    if (base.size() >= api_root.size() &&
        base.compare(base.size() - api_root.size(), api_root.size(), api_root) == 0)
        base.resize(base.size() - api_root.size());

    auto call = [&](const std::string& method, const std::string& path,
                    const std::string& body = std::string()) {
        HttpOptions options;
        options.method = method;
        options.headers.emplace_back("Content-Type", "application/json");
        options.body = body;
        options.timeout = 5;
        return http_request(base + path, options);
    };
    auto has = [](const std::string& body, const std::string& key) {
        return body.find("\"" + key + "\":") != std::string::npos;
    };

    // Today's counters stay readable without a session: the cards on the web
    // root keep counting from them while the dashboard's session is expired.
    const auto today = call("GET", "/api/stats/today");
    check(today.status == 200, "GET /api/stats/today answers without a session");
    for (const char* key : {"start", "queries", "blocked", "percent_blocked"})
        check(has(today.body, key), std::string("today's counters report ") + key);

    // The tiles, the charts and the top tables the dashboard refreshes.
    const auto summary = call("GET", "/api/stats/summary");
    check(summary.status == 200, "GET /api/stats/summary answers");
    for (const char* key : {"queries", "today", "gravity", "clients"})
        check(has(summary.body, key), std::string("the summary reports ") + key);
    check(summary.body.find(R"("status":"enabled")") != std::string::npos,
          "the summary reports the query engine as enabled");

    for (const char* path : {"/api/stats/query_types", "/api/stats/upstreams",
                             "/api/stats/top_domains", "/api/stats/top_clients",
                             "/api/history", "/api/info/status"}) {
        const auto polled = call("GET", path);
        check(polled.status == 200, std::string("GET ") + path + " answers");
        check(!polled.body.empty() && polled.body.front() == '{',
              std::string(path) + " answers with a JSON object");
    }

    // The blocking toggle, used by both the sidebar and the footer.
    const auto before = call("GET", "/api/dns/blocking");
    check(before.status == 200 &&
              before.body.find(R"("blocking":"enabled")") != std::string::npos,
          "blocking starts enabled");
    check(before.body.find(R"("timer":null)") != std::string::npos,
          "no timer is reported while blocking is simply enabled");

    const auto disabled = call("POST", "/api/dns/blocking", R"json({"blocking":false})json");
    check(disabled.status == 200 &&
              disabled.body.find(R"("blocking":"disabled")") != std::string::npos,
          "POST disables blocking");
    check(!state.blocking.load(), "the disabled state reaches the engine");

    const auto timed =
        call("POST", "/api/dns/blocking", R"json({"blocking":false,"timer":120})json");
    check(timed.status == 200 &&
              timed.body.find(R"("blocking":"disabled")") != std::string::npos,
          "a timer keeps blocking disabled");
    check(has(timed.body, "timer") &&
              timed.body.find(R"("timer":null)") == std::string::npos,
          "the disable timer is reported");

    const auto enabled = call("POST", "/api/dns/blocking", R"json({"blocking":true})json");
    check(enabled.status == 200 &&
              enabled.body.find(R"("blocking":"enabled")") != std::string::npos,
          "POST enables blocking again");
    check(enabled.body.find(R"("timer":null)") != std::string::npos,
          "enabling again clears the timer");
    check(state.blocking.load(), "the enabled state reaches the engine");

    const auto malformed = call("POST", "/api/dns/blocking", "{\"blocking\":");
    check(malformed.status == 400 &&
              malformed.body.find(R"("key":"bad_request")") != std::string::npos,
          "a malformed toggle body is a 400");
    check(call("PUT", "/api/dns/blocking").status == 405,
          "the blocking route rejects other methods with 405");

    server.stop();
    unset_env("ZANHOLE_RUN_DIR");
    unset_env("ZANHOLE_CONFIG_DIR");
    unset_env("ZANHOLE_DATA_DIR");
    unset_env("ZANHOLE_LOG_DIR");
    fsx::remove_all(dir);
}

void test_dns_issue_text() {
    // `zanhole status` prints one line per adapter that needs attention, so the
    // wording of that line is part of the output rather than an internal
    // detail.
    dnsconf::Adapter wifi;
    wifi.name = "Wi-Fi";
    wifi.connected = true;
    wifi.default_route = true;
    wifi.v4 = {"192.168.4.1"};

    dnsconf::Issue foreign;
    foreign.adapter = "Wi-Fi";
    foreign.status = dnsconf::Status::foreign;
    foreign.problem = "Queries from this computer bypass Zan-hole";
    check(dnsconf::issue_text(wifi, foreign) ==
              "Wi-Fi (192.168.4.1): Queries from this computer bypass Zan-hole",
          "the status line names the adapter, its resolvers and the problem");

    dnsconf::Issue mixed = foreign;
    mixed.status = dnsconf::Status::mixed;
    mixed.problem = "Zan-hole is configured, but other resolvers are used as well";
    check(dnsconf::issue_text(wifi, mixed) ==
              "Wi-Fi (192.168.4.1): Zan-hole is configured, but other resolvers are used as "
              "well",
          "the status line reports a mixed adapter");

    dnsconf::Adapter ethernet;
    ethernet.name = "Ethernet";
    ethernet.v6 = {"fec0:0:0:ffff::1", "fec0:0:0:ffff::2"};
    dnsconf::Issue quiet;
    quiet.adapter = "Ethernet";
    quiet.status = dnsconf::Status::no_servers;
    check(dnsconf::issue_text(ethernet, quiet) ==
              "Ethernet (no DNS server (Windows lists fec0:0:0:ffff::1-3))",
          "a placeholder-only adapter reads as having no DNS server");

    // `zanhole status` lists only the adapters that need attention, in the order
    // the adapters were found, so a healthy machine prints nothing extra.
    dnsconf::Adapter healthy;
    healthy.name = "Ethernet";
    healthy.connected = true;
    healthy.default_route = true;
    healthy.v4 = {"127.0.0.1", "1.1.1.1"};
    check(dnsconf::issue_lines({healthy}, {"127.0.0.1"}).empty(),
          "a healthy adapter produces no status line");

    // Zan-hole alone works only while the service runs, so the line says what
    // goes wrong when it does not.
    dnsconf::Adapter only_zanhole;
    only_zanhole.name = "Ethernet";
    only_zanhole.connected = true;
    only_zanhole.default_route = true;
    only_zanhole.v4 = {"127.0.0.1"};
    const std::vector<std::string> lonely = dnsconf::issue_lines({only_zanhole}, {"127.0.0.1"});
    check(lonely.size() == 1 &&
              lonely[0] ==
                  "Ethernet (127.0.0.1): Zan-hole is the only resolver, so a stopped service "
                  "takes DNS down with it",
          "an adapter without a fallback is listed with the reason");

    dnsconf::Adapter offline;
    offline.name = "Bluetooth Network Connection";
    const std::vector<std::string> lines =
        dnsconf::issue_lines({healthy, ethernet, wifi, offline}, {"127.0.0.1"});
    check(lines.size() == 1,
          "the status list holds only the adapters that need attention");
    check(!lines.empty() &&
              lines[0] == "Wi-Fi (192.168.4.1): Queries from this computer bypass Zan-hole",
          "the status list names the bypassing adapter and its resolvers");
}

void test_queries_endpoint() {
    // The query page is a DataTables grid: it asks for one page (start/length),
    // applies one filter per column and needs the number of matches so it can
    // paginate. These are the requests it really sends.
    std::string dir = fsx::temp_file("zanhole-ftl-queries-", ".dir");
    fsx::remove_file(dir);
    fsx::mkdir_p(dir, 0755);
    set_env("ZANHOLE_DATA_DIR", dir.c_str());
    set_env("ZANHOLE_CONFIG_DIR", dir.c_str());
    set_env("ZANHOLE_LOG_DIR", (dir + "/logs").c_str());
    set_env("ZANHOLE_RUN_DIR", (dir + "/run").c_str());
    check(fsx::write_file(dir + "/zanhole.toml", R"toml([dns]
port = 53
upstreams = [ "127.0.0.1#9" ]
blocking = { active = true }
hosts = [ "192.0.2.10 laptop.lan" ]

[webserver]
port = "0"
)toml"),
          "test setup: the query log config is written");

    FtlConfig config = load_ftl_config();
    config.api_port = 0;
    BlockingEngine engine;
    FtlState state;
    ApiServer server(config, engine, state);
    check(server.start(), "the API server starts for the query log test");

    std::string base = server.url();
    const std::string wildcard = "0.0.0.0";
    const auto wildcard_at = base.find(wildcard);
    if (wildcard_at != std::string::npos)
        base.replace(wildcard_at, wildcard.size(), "127.0.0.1");
    const std::string api_root = "/api/";
    if (base.size() >= api_root.size() &&
        base.compare(base.size() - api_root.size(), api_root.size(), api_root) == 0)
        base.resize(base.size() - api_root.size());

    auto call = [&](const std::string& method, const std::string& path) {
        HttpOptions options;
        options.method = method;
        options.headers.emplace_back("Content-Type", "application/json");
        options.timeout = 5;
        return http_request(base + path, options);
    };

    auto add = [&](long long timestamp, const char* domain, const char* client, const char* type,
                   const char* status, const char* rule, const char* interface_name = "") {
        QueryRecord record;
        record.timestamp = timestamp;
        record.domain = domain;
        record.client = client;
        record.interface_name = interface_name;
        record.type = type;
        record.status = status;
        record.rule = rule;
        append_history_record(state, record);
    };
    add(100, "ads.example.com", "192.0.2.10", "A", "blocked", "ads.example.com");
    add(101, "example.com", "192.0.2.10", "A", "forwarded", "1.1.1.1");
    add(102, "cached.example.org", "192.0.2.11", "AAAA", "cached", "");
    add(103, "stale.example.org", "192.0.2.11", "A", "optimized", "");
    add(104, "failed.example.net", "192.0.2.12", "TXT", "failed", "");
    add(105, "local.example.lan", "192.0.2.10", "A", "answered", "local", "eth0");

    // One entry carries exactly one "domain" field, so counting those counts
    // the rows the page received.
    auto entries = [](const std::string& body) {
        std::size_t count = 0;
        for (std::size_t at = body.find(R"("domain":)"); at != std::string::npos;
             at = body.find(R"("domain":)", at + 9))
            ++count;
        return count;
    };

    const auto all = call("GET", "/api/queries");
    check(all.status == 200, "GET /api/queries answers");
    check(all.body.find(R"("recordsTotal":6)") != std::string::npos,
          "the query log reports how many rows there are");
    check(entries(all.body) == 6, "the query log returns every row by default");
    check(all.body.find(R"("domain":"local.example.lan")") <
              all.body.find(R"("domain":"ads.example.com")"),
          "the query log lists the newest query first");
    check(all.body.find(R"("interface":"eth0")") != std::string::npos,
          "the query log reports the interface each query arrived on");
    check(all.body.find(R"("interface":null)") != std::string::npos,
          "a query without a reported interface says so instead of guessing");

    // Pagination: one page of two, then the next one.
    const auto first_page = call("GET", "/api/queries?length=2");
    check(entries(first_page.body) == 2, "length limits the page to two rows");
    check(first_page.body.find(R"("recordsTotal":6)") != std::string::npos,
          "the total ignores the page size so the pager can count the pages");
    check(first_page.body.find(R"("domain":"local.example.lan")") != std::string::npos &&
              first_page.body.find(R"("domain":"failed.example.net")") != std::string::npos,
          "the first page holds the two newest queries");

    const auto second_page = call("GET", "/api/queries?length=2&start=2");
    check(second_page.body.find(R"("domain":"stale.example.org")") != std::string::npos &&
              second_page.body.find(R"("domain":"cached.example.org")") != std::string::npos,
          "start skips the rows of the previous pages");
    check(second_page.body.find(R"("domain":"local.example.lan")") == std::string::npos,
          "the next page does not repeat the first one");
    check(second_page.body.find(R"("id":2)") != std::string::npos,
          "the row ids continue from the requested offset");

    // DataTables sends length=0 for "all", and a page size above the cap is
    // clamped instead of being refused.
    check(entries(call("GET", "/api/queries?length=0").body) == 6,
          "length=0 falls back to the default page instead of returning no rows");
    check(entries(call("GET", "/api/queries?length=5000").body) == 6,
          "a length above the cap still returns the rows that exist");
    check(entries(call("GET", "/api/queries?start=-5&length=1").body) == 1,
          "a negative offset starts at the first row");
    check(entries(call("GET", "/api/queries?length=abc").body) == 6,
          "an unparsable length keeps the default page");

    // The date range picker sends epoch seconds; the rows outside the range are
    // left out and the total follows so the pager counts the matching rows.
    const auto ranged = call("GET", "/api/queries?from=102&until=104");
    check(entries(ranged.body) == 3, "the date range keeps the queries inside it");
    check(ranged.body.find(R"("recordsTotal":3)") != std::string::npos,
          "the ranged total lets the pager count the matching rows");
    check(ranged.body.find(R"("domain":"ads.example.com")") == std::string::npos,
          "a query older than the range is left out");
    check(entries(call("GET", "/api/queries?until=102").body) == 3,
          "an open start still honours the end of the range");
    check(entries(call("GET", "/api/queries?from=104").body) == 2,
          "an open end still honours the start of the range");

    // Paging starts from the newest query on the first page, so queries logged
    // while the reader is on a later page cannot move its rows.
    const auto anchored = call("GET", "/api/queries?length=2");
    check(anchored.body.find(R"("cursor":105)") != std::string::npos,
          "a page reports the newest query it was built from");
    const auto frozen = call("GET", "/api/queries?cursor=103");
    check(entries(frozen.body) == 4 &&
              frozen.body.find(R"("recordsTotal":4)") != std::string::npos,
          "a cursor leaves out the queries logged after the page was loaded");
    check(frozen.body.find(R"("domain":"local.example.lan")") == std::string::npos,
          "a query newer than the cursor is not part of the page");
    check(frozen.body.find(R"("cursor":103)") != std::string::npos,
          "the API repeats the cursor so the next page shows the same queries");
    const auto frozen_page = call("GET", "/api/queries?cursor=103&start=2&length=2");
    check(entries(frozen_page.body) == 2 &&
              frozen_page.body.find(R"("id":2)") != std::string::npos &&
              frozen_page.body.find(R"("domain":"ads.example.com")") != std::string::npos,
          "a later page inside the cursor starts where the previous page stopped");

    // One filter per column of the query table.
    check(entries(call("GET", "/api/queries?domain=cached").body) == 1,
          "the domain filter matches part of a name");
    check(entries(call("GET", "/api/queries?client_ip=192.0.2.11").body) == 2,
          "the client filter selects the queries of one address");
    check(entries(call("GET", "/api/queries?interface=eth0").body) == 1,
          "the interface filter selects the queries of one adapter");
    check(entries(call("GET", "/api/queries?interface=ETH").body) == 1,
          "the interface filter matches part of a name, case-insensitively");
    check(entries(call("GET", "/api/queries?interface=wlan0").body) == 0,
          "the interface filter leaves out queries that arrived elsewhere");
    check(call("GET", "/api/queries/suggestions").body.find(R"("interface":["eth0"])") !=
              std::string::npos,
          "the interface filter is offered the adapters queries arrived on");
    check(entries(call("GET", "/api/queries?type=TXT").body) == 1,
          "the type filter is matched case-insensitively");
    check(entries(call("GET", "/api/queries?status=blocked").body) == 1,
          "the status filter selects blocked queries");
    check(entries(call("GET", "/api/queries?status=allowed").body) == 5,
          "the allowed status is everything that was not blocked");
    check(entries(call("GET", "/api/queries?status=cache").body) == 2,
          "the cache status covers both cached and stale answers");
    check(entries(call("GET", "/api/queries?upstream=1.1.1.1").body) == 1,
          "the upstream filter selects the queries one resolver answered");
    check(entries(call("GET", "/api/queries?upstream=blocklist").body) == 1,
          "the upstream filter understands the blocklist shortcut");
    // The browser encodes the brackets of the search parameter, so the server
    // has to decode the parameter name and not just its value.
    const auto searched = call("GET", "/api/queries?search%5Bvalue%5D=failed");
    check(entries(searched.body) == 1 &&
              searched.body.find(R"("domain":"failed.example.net")") != std::string::npos,
          "the search box filters across the columns");
    check(call("GET", "/api/queries?draw=7").body.find(R"("draw":7)") != std::string::npos,
          "the draw counter is echoed back to the table");
    check(call("GET", "/api/queries?status=blocked").body.find(R"("recordsFiltered":1)") !=
              std::string::npos,
          "the filtered total is reported so the pager shrinks with the filter");

    // A client is named from its Local DNS Record even though it was never
    // added under Clients, so the client column and its filter use the name.
    check(all.body.find(R"("name":"laptop.lan")") != std::string::npos,
          "the query log names a client from its Local DNS Record");
    check(entries(call("GET", "/api/queries?client_name=laptop").body) == 3,
          "the client name filter selects the queries of that name");
    check(entries(call("GET", "/api/queries?client_name=192.0.2.12").body) == 1,
          "the client name filter still accepts an address");
    check(entries(call("GET", "/api/queries?search%5Bvalue%5D=laptop").body) == 3,
          "the search box finds a client by its name");

    server.stop();
    unset_env("ZANHOLE_RUN_DIR");
    unset_env("ZANHOLE_CONFIG_DIR");
    unset_env("ZANHOLE_DATA_DIR");
    unset_env("ZANHOLE_LOG_DIR");
    fsx::remove_all(dir);
}

// The server reports the wildcard listen address, while requests have to go to
// the loopback one, and the port is only known from the URL it returns.
std::string loopback_api_base(std::string url) {
    const std::string wildcard = "0.0.0.0";
    const auto wildcard_at = url.find(wildcard);
    if (wildcard_at != std::string::npos)
        url.replace(wildcard_at, wildcard.size(), "127.0.0.1");
    const std::string api_root = "/api/";
    if (url.size() >= api_root.size() &&
        url.compare(url.size() - api_root.size(), api_root.size(), api_root) == 0)
        url.resize(url.size() - api_root.size());
    return url;
}

int api_port_of(const std::string& base) {
    const auto colon = base.rfind(':');
    long long port = 0;
    if (colon != std::string::npos) parse_ll(base.substr(colon + 1), port);
    return port > 0 && port <= 65535 ? static_cast<int>(port) : 0;
}

// http_request() waits for a complete response, so a server-sent event stream
// needs its own socket: this helper reads no further than a marker.
class StreamSocket {
  public:
    ~StreamSocket() { close(); }

    bool open(int port) {
#if defined(_WIN32)
        handle_ = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (handle_ == INVALID_SOCKET) return false;
#else
        handle_ = ::socket(AF_INET, SOCK_STREAM, 0);
        if (handle_ < 0) return false;
#endif
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_port = htons(static_cast<unsigned short>(port));
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (::connect(handle_, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
            close();
            return false;
        }
        set_timeout_ms(5000);
        return true;
    }

    bool send_text(const std::string& text) {
        return ::send(handle_, text.data(), static_cast<int>(text.size()), 0) ==
               static_cast<int>(text.size());
    }

    // Reads until the marker arrives, so a stream that never sends it fails the
    // check instead of hanging the suite.
    bool read_until(const std::string& marker, std::string* seen) {
        char buffer[4096];
        while (seen->find(marker) == std::string::npos) {
            const int got = static_cast<int>(::recv(handle_, buffer, sizeof(buffer), 0));
            if (got <= 0) return false;
            seen->append(buffer, static_cast<std::size_t>(got));
        }
        return true;
    }

    // Reads and discards for a while, the way the page keeps reading. Closing a
    // stream that was left unread is not the same situation: the server's write
    // then blocks on a full window and cannot notice the peer is gone.
    void drain_for(int ms) {
        set_timeout_ms(100);
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
        char buffer[4096];
        while (std::chrono::steady_clock::now() < deadline) {
            if (::recv(handle_, buffer, sizeof(buffer), 0) <= 0) break;
        }
        set_timeout_ms(5000);
    }

    void close() {
#if defined(_WIN32)
        if (handle_ != INVALID_SOCKET) {
            ::closesocket(handle_);
            handle_ = INVALID_SOCKET;
        }
#else
        if (handle_ >= 0) {
            ::close(handle_);
            handle_ = -1;
        }
#endif
    }

  private:
    void set_timeout_ms(int ms) {
#if defined(_WIN32)
        ::setsockopt(handle_, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&ms),
                     sizeof(ms));
#else
        timeval value{};
        value.tv_sec = ms / 1000;
        value.tv_usec = (ms % 1000) * 1000;
        ::setsockopt(handle_, SOL_SOCKET, SO_RCVTIMEO, &value, sizeof(value));
#endif
    }

#if defined(_WIN32)
    SOCKET handle_ = INVALID_SOCKET;
#else
    int handle_ = -1;
#endif
};

void test_blocking_stream() {
    // footer.js keeps the sidebar in sync from this stream: the browser opens
    // one EventSource and expects every blocking change to be pushed to it,
    // while the server keeps answering other requests on the same instance.
    std::string dir = fsx::temp_file("zanhole-ftl-stream-", ".dir");
    fsx::remove_file(dir);
    fsx::mkdir_p(dir, 0755);
    set_env("ZANHOLE_DATA_DIR", dir.c_str());
    set_env("ZANHOLE_CONFIG_DIR", dir.c_str());
    set_env("ZANHOLE_LOG_DIR", (dir + "/logs").c_str());
    set_env("ZANHOLE_RUN_DIR", (dir + "/run").c_str());
    check(fsx::write_file(dir + "/zanhole.toml", R"toml([dns]
port = 53
upstreams = [ "127.0.0.1#9" ]
blocking = { active = true }

[webserver]
port = "0"
)toml"),
          "test setup: the blocking stream config is written");

    FtlConfig config = load_ftl_config();
    config.api_port = 0;
    BlockingEngine engine;
    FtlState state;
    ApiServer server(config, engine, state);
    check(server.start(), "the API server starts for the blocking stream test");

    std::string base = server.url();
    const std::string wildcard = "0.0.0.0";
    const auto wildcard_at = base.find(wildcard);
    if (wildcard_at != std::string::npos)
        base.replace(wildcard_at, wildcard.size(), "127.0.0.1");
    const std::string api_root = "/api/";
    if (base.size() >= api_root.size() &&
        base.compare(base.size() - api_root.size(), api_root.size(), api_root) == 0)
        base.resize(base.size() - api_root.size());

    auto call = [&](const std::string& method, const std::string& path,
                    const std::string& body = std::string()) {
        HttpOptions options;
        options.method = method;
        options.headers.emplace_back("Content-Type", "application/json");
        options.body = body;
        options.timeout = 5;
        return http_request(base + path, options);
    };

    const int port = api_port_of(base);
    check(port > 0, "the blocking stream test knows the API port");

    StreamSocket stream;
    check(stream.open(port), "the blocking stream socket connects");
    check(stream.send_text("GET /api/dns/blocking/stream HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                           "Accept: text/event-stream\r\n\r\n"),
          "the blocking stream request is sent");

    std::string head;
    check(stream.read_until(R"("blocking":"enabled")", &head),
          "the stream opens with the current blocking state");
    check(head.find("HTTP/1.1 200") == 0, "the blocking stream answers 200");
    check(head.find("Content-Type: text/event-stream") != std::string::npos,
          "the blocking stream is served as server-sent events");
    check(head.find("retry: 3000") != std::string::npos,
          "the stream tells EventSource how soon to reconnect");
    check(head.find("data: {") != std::string::npos,
          "the snapshot arrives as a data event");

    // The footer must not have to poll: a change made elsewhere is pushed while
    // this connection stays open, and the request that makes it is answered.
    const auto started = std::chrono::steady_clock::now();
    const auto disabled = call("POST", "/api/dns/blocking", R"json({"blocking":false})json");
    const auto answered_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() -
                                                             started)
            .count();
    check(disabled.status == 200,
          "another request is answered while the blocking stream is open");
    check(answered_ms < 3000, "the open stream does not hold up other requests");
    std::string pushed;
    check(stream.read_until(R"("blocking":"disabled")", &pushed),
          "a blocking change is pushed down the open stream");
    check(pushed.find(R"("timer":null)") != std::string::npos,
          "the pushed snapshot says there is no timer");

    // A timed disable is carried by the same stream, without a reload.
    check(call("POST", "/api/dns/blocking", R"json({"blocking":false,"timer":120})json")
                  .status == 200,
          "a timed disable is accepted while the stream is open");
    std::string timed;
    check(stream.read_until(R"("timer":120)", &timed),
          "the pushed snapshot reports the disable timer");
    check(!state.blocking.load(), "the engine sees the disabled state");

    check(call("POST", "/api/dns/blocking", R"json({"blocking":true})json").status == 200,
          "blocking can be enabled again while the stream is open");
    // Closing the client has to end the handler, or stop() would wait for it.
    stream.close();
    server.stop();

    // The stream carries the blocking state, so a password-protected instance
    // has to refuse it instead of serving that state to a caller without a
    // session. The timeout is two seconds so an expired session can be
    // observed without waiting out the half-hour default.
    check(fsx::write_file(dir + "/zanhole.toml", R"toml([dns]
port = 53
upstreams = [ "127.0.0.1#9" ]
blocking = { active = true }

[webserver]
port = "0"

[webserver.api]
password = "correct horse"

[webserver.session]
timeout = 2
)toml"),
          "test setup: the blocking stream config gains a password");

    FtlConfig locked_config = load_ftl_config();
    locked_config.api_port = 0;
    ApiServer locked(locked_config, engine, state);
    check(locked.start(), "the API server starts with a password configured");
    const std::string locked_base = loopback_api_base(locked.url());
    const int locked_port = api_port_of(locked_base);
    check(locked_port > 0, "the password-protected instance reports its API port");

    auto locked_call = [&](const std::string& method, const std::string& path,
                           const std::string& body = std::string(),
                           const std::string& sid = std::string()) {
        HttpOptions options;
        options.method = method;
        options.headers.emplace_back("Content-Type", "application/json");
        if (!sid.empty()) options.headers.emplace_back("sid", sid);
        options.body = body;
        options.timeout = 5;
        return http_request(locked_base + path, options);
    };
    auto sid_from = [](const std::string& body) {
        const std::string key = R"("sid":")";
        const auto at = body.find(key);
        if (at == std::string::npos) return std::string();
        const auto start = at + key.size();
        const auto end = body.find('\"', start);
        if (end == std::string::npos) return std::string();
        return body.substr(start, end - start);
    };
    // Opens the stream the way footer.js does: a raw request, because an
    // accepted answer keeps the connection open. A refusal instead ends with a
    // JSON body the server closes the connection after.
    auto read_stream = [&](const std::string& sid, std::string* seen) {
        StreamSocket socket;
        if (!socket.open(locked_port)) return false;
        std::string request = "GET /api/dns/blocking/stream HTTP/1.1\r\n"
                              "Host: 127.0.0.1\r\n"
                              "Accept: text/event-stream\r\n";
        if (!sid.empty()) request += "sid: " + sid + "\r\n";
        request += "Connection: close\r\n\r\n";
        if (!socket.send_text(request)) return false;
        if (!socket.read_until("\r\n\r\n", seen)) return false;
        if (seen->rfind("HTTP/1.1 401", 0) == 0)
            socket.read_until(R"("unauthorized")", seen);
        else
            socket.read_until(R"("blocking":)", seen);
        return true;
    };

    std::string anonymous;
    check(read_stream(std::string(), &anonymous) &&
              anonymous.rfind("HTTP/1.1 401", 0) == 0,
          "the blocking stream is refused without a session");
    check(anonymous.find("text/event-stream") == std::string::npos &&
              anonymous.find("retry: 3000") == std::string::npos &&
              anonymous.find("data: {") == std::string::npos,
          "the refusal is not a server-sent event stream");
    check(anonymous.find(R"("key":"unauthorized")") != std::string::npos,
          "the refusal names unauthorized");

    std::string invented;
    check(read_stream("not-a-session", &invented) &&
              invented.rfind("HTTP/1.1 401", 0) == 0 &&
              invented.find("text/event-stream") == std::string::npos,
          "an invented session does not open the blocking stream");

    const auto login =
        locked_call("POST", "/api/auth", R"json({"password":"correct horse"})json");
    check(login.status == 200, "the configured password logs in for the stream");
    const std::string sid = sid_from(login.body);
    check(!sid.empty(), "the login hands out a session for the stream");

    std::string opened;
    check(read_stream(sid, &opened) && opened.rfind("HTTP/1.1 200", 0) == 0,
          "the blocking stream opens with a session");
    check(opened.find("Content-Type: text/event-stream") != std::string::npos,
          "the authenticated stream is served as server-sent events");
    check(opened.find(R"("blocking":"enabled")") != std::string::npos,
          "the authenticated stream sends the blocking state");

    // Reading the stream slid the deadline forward, so wait past one full
    // timeout without activity before expecting the session to be gone.
    std::this_thread::sleep_for(std::chrono::milliseconds(2500));
    std::string expired;
    check(read_stream(sid, &expired) && expired.rfind("HTTP/1.1 401", 0) == 0 &&
              expired.find("text/event-stream") == std::string::npos,
          "an expired session does not open the blocking stream");

    locked.stop();

    unset_env("ZANHOLE_RUN_DIR");
    unset_env("ZANHOLE_CONFIG_DIR");
    unset_env("ZANHOLE_DATA_DIR");
    unset_env("ZANHOLE_LOG_DIR");
    fsx::remove_all(dir);
}

void test_gravity_stream() {
    // The gravity page reads the update as a chunked stream so its log appears
    // while the update runs, and closing the page must stop the updater instead
    // of leaving it going in the background. The real `zanhole -g` downloads
    // blocklists, so ZANHOLE_BIN points at the stand-in built from
    // tests/fake_zanhole.cpp, which prints scripted lines and ends as its mode
    // says.
    std::string dir = fsx::temp_file("zanhole-ftl-gravity-", ".dir");
    fsx::remove_file(dir);
    fsx::mkdir_p(dir, 0755);
    set_env("ZANHOLE_DATA_DIR", dir.c_str());
    set_env("ZANHOLE_CONFIG_DIR", dir.c_str());
    set_env("ZANHOLE_LOG_DIR", (dir + "/logs").c_str());
    set_env("ZANHOLE_RUN_DIR", (dir + "/run").c_str());
    const std::string child_log = dir + "/updater.log";
    set_env("FAKE_GRAVITY_LOG", child_log.c_str());
    check(fsx::is_file(ZANHOLE_FAKE_ZANHOLE_EXE), "test setup: the stand-in updater is built");
    set_env("ZANHOLE_BIN", ZANHOLE_FAKE_ZANHOLE_EXE);
    check(fsx::write_file(dir + "/zanhole.toml", R"toml([dns]
port = 53
upstreams = [ "127.0.0.1#9" ]
blocking = { active = true }

[webserver]
port = "0"
)toml"),
          "test setup: the gravity stream config is written");

    FtlConfig config = load_ftl_config();
    config.api_port = 0;
    BlockingEngine engine;
    FtlState state;
    ApiServer server(config, engine, state);
    check(server.start(), "the API server starts for the gravity stream test");

    const std::string base = loopback_api_base(server.url());
    const int port = api_port_of(base);
    check(port > 0, "the gravity stream test knows the API port");

    auto call = [&base]() {
        HttpOptions options;
        options.method = "POST";
        options.timeout = 30;
        return http_request(base + "/api/action/gravity", options);
    };
    const std::string request = "POST /api/action/gravity HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                                "Content-Length: 0\r\nConnection: close\r\n\r\n";

    // A run that succeeds streams its lines and closes with the terminator the
    // page uses to put its button back.
    set_env("FAKE_GRAVITY_MODE", "ok");
    StreamSocket stream;
    check(stream.open(port), "the gravity stream socket connects");
    check(stream.send_text(request), "the gravity update request is sent");
    std::string wire;
    check(stream.read_until("0\r\n\r\n", &wire),
          "the streamed update ends with the chunked terminator");
    check(wire.find("HTTP/1.1 200") == 0, "the gravity stream answers 200");
    check(wire.find("Transfer-Encoding: chunked") != std::string::npos,
          "the update log is chunked instead of carrying a Content-Length");
    check(wire.find("Neutrino emissions detected") != std::string::npos,
          "the update log lines reach the page");
    check(wire.find("Done.") != std::string::npos,
          "the Done. marker the page waits for is present");

    // The body is really chunk framed: a hex length line, then the text.
    const auto body_at = wire.find("\r\n\r\n");
    check(body_at != std::string::npos, "the gravity response has a header block");
    const std::string body = body_at == std::string::npos ? std::string() : wire.substr(body_at + 4);
    const auto first_line = body.find("\r\n");
    bool hex_size = first_line != std::string::npos && first_line > 0 && first_line <= 8;
    for (std::size_t i = 0; hex_size && i < first_line; ++i) {
        const char c = body[i];
        hex_size = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    }
    check(hex_size, "the first body line is a chunk length");

    // A failing update has to report why instead of looking like a clean run.
    set_env("FAKE_GRAVITY_MODE", "fail");
    const auto failed = call();
    check(failed.status == 200 &&
              failed.body.find("Gravity update failed (exit code 3).") != std::string::npos,
          "a failed update reports its exit code");

    // A long update streams while it runs, a second click is refused, and
    // closing the page stops the updater. The log starts empty so the pid it
    // reports belongs to this run and not to an earlier, already finished one.
    fsx::remove_file(child_log);
    set_env("FAKE_GRAVITY_MODE", "hang");
    StreamSocket slow;
    check(slow.open(port), "the long update socket connects");
    check(slow.send_text(request), "the long update request is sent");
    std::string seen;
    check(slow.read_until("heartbeat", &seen),
          "the log arrives while the update is still running");
    check(seen.find("Downloading blocklist") != std::string::npos,
          "the first log line is delivered before the update ends");

    long long child_pid = 0;
    for (int i = 0; i < 40 && child_pid == 0; ++i) {
        if (const auto log = fsx::read_file(child_log)) {
            const auto at = log->find("pid ");
            std::string digits;
            for (std::size_t j = at == std::string::npos ? log->size() : at + 4;
                 j < log->size() && (*log)[j] >= '0' && (*log)[j] <= '9'; ++j)
                digits += (*log)[j];
            parse_ll(digits, child_pid);
        }
        if (child_pid == 0) std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    check(child_pid > 0, "the stand-in updater reports the pid the server started");

    const auto second = call();
    check(second.status == 200 && second.body.find("already running") != std::string::npos,
          "a second update is refused while one is running");

    slow.drain_for(600);
    slow.close();
    bool stopped = false;
    for (int i = 0; i < 100 && !stopped; ++i) {
        stopped = child_pid > 0 && !zanhole::platform::process_alive(child_pid);
        if (!stopped) std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    check(stopped, "closing the page stops the running gravity update");
    const std::size_t logged = fsx::read_file(child_log).value_or("").size();
    std::this_thread::sleep_for(std::chrono::milliseconds(600));
    check(fsx::read_file(child_log).value_or("").size() == logged,
          "the stopped update writes nothing more");

    // The abandoned run must not latch the running flag, or the button would
    // never work again.
    set_env("FAKE_GRAVITY_MODE", "ok");
    const auto again = call();
    check(again.status == 200 && again.body.find("Done.") != std::string::npos,
          "an update runs again after the abandoned one was stopped");

    server.stop();
    unset_env("ZANHOLE_BIN");
    unset_env("FAKE_GRAVITY_MODE");
    unset_env("FAKE_GRAVITY_LOG");
    unset_env("ZANHOLE_RUN_DIR");
    unset_env("ZANHOLE_CONFIG_DIR");
    unset_env("ZANHOLE_DATA_DIR");
    unset_env("ZANHOLE_LOG_DIR");
    fsx::remove_all(dir);
}

void test_process_alive() {
    // `zanhole status` finds the daemon through its pid file and then asks
    // whether that process is running, so a false answer reports a live service
    // as down. An unelevated shell may not be allowed to open the service at
    // all, which is the normal case for the installed Windows service.
    check(!zanhole::platform::process_alive(0), "pid 0 is not a live process");
    check(!zanhole::platform::process_alive(-5), "a negative pid is not a live process");
#if defined(_WIN32)
    check(zanhole::platform::process_alive(4),
          "a process that cannot be opened still counts as alive");
    check(!zanhole::platform::process_alive(0x7ffffff0),
          "a pid that does not exist is not alive");
#endif
}

void test_ftl_pid_identity() {
    // `zanhole status` finds the daemon through its pid file. A pid recycled for
    // an unrelated program must not pass for the service, so the process name
    // has to be zanhole-FTL, not only a live pid.
    std::string dir = fsx::temp_file("zanhole-ftl-pid-", ".dir");
    fsx::remove_file(dir);
    fsx::mkdir_p(dir, 0755);
    set_env("ZANHOLE_RUN_DIR", dir.c_str());
    const std::string pid_file =
        dir + (zanhole::platform::is_windows() ? "\\" : "/") + "zanhole-FTL.pid";

    check(is_ftl_process_name("zanhole-FTL"), "the daemon's comm name is recognised");
    check(is_ftl_process_name("zanhole-FTL.exe"), "the daemon's Windows image name is recognised");
    check(is_ftl_process_name("C:\\Program Files\\Zan-hole\\zanhole-FTL.exe"),
          "a full image path is recognised by its file name");
    check(is_ftl_process_name("ZANHOLE-FTL.EXE"), "the name comparison ignores case");
    check(!is_ftl_process_name("zanhole.exe"), "the CLI is not the daemon");
    check(!is_ftl_process_name("notepad.exe"), "an unrelated program is not the daemon");
    check(!is_ftl_process_name("zanhole-FTL-wrapper"), "a longer name is not the daemon");
    check(!is_ftl_process_name(""), "an unknown name is not the daemon");

#if defined(_WIN32)
    const long long self = static_cast<long long>(_getpid());
#else
    const long long self = static_cast<long long>(::getpid());
#endif
    check(!zanhole::platform::process_name(self).empty(),
          "the name of this test binary is readable");
    check(fsx::write_file(pid_file, to_str(self) + "\n"),
          "test setup: the pid file names this test binary");
    check(get_ftl_pid() == -1,
          "a pid file naming another live program is not reported as zanhole-FTL");

    check(fsx::write_file(pid_file, "2147483646\n"),
          "test setup: the pid file names a pid that does not exist");
    check(get_ftl_pid() == -1, "a pid file naming a dead process is not zanhole-FTL");

    unset_env("ZANHOLE_RUN_DIR");
    fsx::remove_all(dir);
}

void test_dns_check_endpoints() {
    // The dashboard's adapter panel drives these two routes, so the wiring,
    // the method restriction and the error codes belong in the suite. Nothing
    // here may change this computer's DNS settings: only the read and the
    // rejection paths are exercised, and the one accepted-name check uses an
    // adapter the scan says cannot be corrected from here.
    std::string dir = fsx::temp_file("zanhole-ftl-dns-api-", ".dir");
    fsx::remove_file(dir);
    fsx::mkdir_p(dir, 0755);
    set_env("ZANHOLE_DATA_DIR", dir.c_str());
    set_env("ZANHOLE_CONFIG_DIR", dir.c_str());
    set_env("ZANHOLE_LOG_DIR", (dir + "/logs").c_str());
    set_env("ZANHOLE_RUN_DIR", (dir + "/run").c_str());
    check(fsx::write_file(dir + "/zanhole.toml", R"toml([dns]
port = 53
upstreams = [ "127.0.0.1#9" ]
blocking = { active = false }

[webserver]
port = "0"
)toml"),
          "test setup: the adapter check config is written");

    FtlConfig config = load_ftl_config();
    config.api_port = 0;
    BlockingEngine engine;
    FtlState state;
    ApiServer server(config, engine, state);
    check(server.start(), "the API server starts for the adapter check test");

    std::string base = server.url();
    const std::string wildcard = "0.0.0.0";
    const auto wildcard_at = base.find(wildcard);
    if (wildcard_at != std::string::npos)
        base.replace(wildcard_at, wildcard.size(), "127.0.0.1");
    const std::string api_root = "/api/";
    if (base.size() >= api_root.size() &&
        base.compare(base.size() - api_root.size(), api_root.size(), api_root) == 0)
        base.resize(base.size() - api_root.size());

    auto call = [&](const std::string& method, const std::string& path,
                    const std::string& body = std::string()) {
        HttpOptions options;
        options.method = method;
        options.headers.emplace_back("Content-Type", "application/json");
        options.capture_headers = true;
        options.body = body;
        options.timeout = 5;
        return http_request(base + path, options);
    };
    // The scan names the adapters of this computer, so pick the one to post
    // from its answer instead of hard-coding a name that may not exist here.
    // An entry only needs attention when it carries a problem: a healthy
    // adapter is reported with an empty problem, and the fix route answers
    // that with "nothing to change" rather than with a refused fix.
    auto non_fixable_adapter = [](const std::string& body) {
        const std::string key = R"("name":")";
        auto at = body.find(key);
        while (at != std::string::npos) {
            const std::size_t name_at = at + key.size();
            const std::size_t name_end = body.find('"', name_at);
            if (name_end == std::string::npos) return std::string();
            const std::string name = body.substr(name_at, name_end - name_at);
            const auto next = body.find(key, name_end);
            const std::string entry = body.substr(
                name_end, next == std::string::npos ? std::string::npos : next - name_end);
            const bool has_problem = entry.find(R"("problem":)") != std::string::npos &&
                                     entry.find(R"("problem":"")") == std::string::npos;
            if (has_problem && entry.find(R"("fixable":false)") != std::string::npos) return name;
            at = next;
        }
        return std::string();
    };

    const auto checked = call("GET", "/api/dns/check");
    check(checked.status == 200, "GET /api/dns/check answers with 200");
    check(checked.transport_ok() &&
              checked.header("Content-Type").find("application/json") != std::string::npos,
          "the adapter check is served as JSON");
    check(checked.body.find(R"("adapters":[)") != std::string::npos,
          "the adapter check lists the adapters");
    for (const char* key : {"problems", "fixable", "no_dns", "elevated", "took"}) {
        check(checked.body.find(std::string(R"(")") + key + R"(":)") != std::string::npos,
              std::string("the adapter check reports ") + key);
    }

    const auto missing = call("POST", "/api/dns/fix", R"json({})json");
    check(missing.status == 400,
          "POST /api/dns/fix without an adapter is a 400");
    check(missing.body.find(R"("key":"bad_request")") != std::string::npos,
          "the missing adapter error names bad_request");

    const auto malformed = call("POST", "/api/dns/fix", "{\"adapter\":");
    check(malformed.status == 400, "a malformed fix body is a 400");

    const auto unknown =
        call("POST", "/api/dns/fix", R"json({"adapter":"no such adapter"})json");
    check(unknown.status == 404, "an unknown adapter is a 404");
    check(unknown.body.find(R"("key":"not_found")") != std::string::npos,
          "the unknown adapter error names not_found");

    const std::string keep = non_fixable_adapter(checked.body);
    if (!keep.empty()) {
        const auto refused =
            call("POST", "/api/dns/fix", "{\"adapter\":\"" + keep + "\"}");
        check(refused.status == 409, "an adapter that cannot be fixed is a 409");
        check(refused.body.find(R"("key":"not_fixable")") != std::string::npos,
              "the refused fix names not_fixable");
    }

    // Changing an adapter needs administrator rights. A non-elevated instance
    // refuses the fix with its own answer instead of running netsh into an
    // access-denied failure the page would show as a broken fix.
    auto fixable_adapter = [](const std::string& body) {
        const std::string key = R"("name":")";
        auto at = body.find(key);
        while (at != std::string::npos) {
            const std::size_t name_at = at + key.size();
            const std::size_t name_end = body.find('"', name_at);
            if (name_end == std::string::npos) return std::string();
            const std::string name = body.substr(name_at, name_end - name_at);
            const auto next = body.find(key, name_end);
            const std::string entry = body.substr(
                name_end, next == std::string::npos ? std::string::npos : next - name_end);
            if (entry.find(R"("fixable":true)") != std::string::npos) return name;
            at = next;
        }
        return std::string();
    };
    const bool elevated = checked.body.find(R"("elevated":true)") != std::string::npos;
    const std::string fixable = fixable_adapter(checked.body);
    if (!elevated && !fixable.empty()) {
        const auto refused = call("POST", "/api/dns/fix", "{\"adapter\":\"" + fixable + "\"}");
        check(refused.status == 403, "a fix on a non-elevated Zan-hole is refused");
        check(refused.body.find(R"("key":"not_elevated")") != std::string::npos,
              "the refusal names not_elevated");
    }
    // The same route answers the panel's Fix All button. Nothing here is
    // elevated, so it has to refuse without touching an adapter.
    if (!elevated) {
        const auto fix_all = call("POST", "/api/dns/fix", R"json({"all":true})json");
        check(fix_all.status == 403 || fix_all.status == 409,
              "POST /api/dns/fix with all is refused when nothing can be changed");
        check(fix_all.body.find(R"("key":"not_elevated")") != std::string::npos ||
                  fix_all.body.find(R"("key":"not_fixable")") != std::string::npos,
              "the all-adapters fix explains why it did not run");
    }

    check(call("POST", "/api/dns/check", R"json({})json").status == 404,
          "the adapter check is not routed for POST");
    check(call("GET", "/api/dns/fix").status == 404,
          "the adapter fix is not routed for GET");

    // Both routes sit behind the authentication gate, so with a password set an
    // anonymous caller may neither read the adapter list nor change this
    // computer's DNS settings. Restarting on the same directory with a password
    // is how the dashboard sees a protected instance.
    server.stop();
    check(fsx::write_file(dir + "/zanhole.toml", R"toml([dns]
port = 53
upstreams = [ "127.0.0.1#9" ]
blocking = { active = false }

[webserver]
port = "0"

[webserver.api]
password = "correct horse"
)toml"),
          "test setup: the adapter check config gains a password");

    FtlConfig locked_config = load_ftl_config();
    locked_config.api_port = 0;
    ApiServer locked(locked_config, engine, state);
    check(locked.start(), "the API server starts with a password configured");

    std::string locked_base = locked.url();
    const auto locked_wildcard = locked_base.find(wildcard);
    if (locked_wildcard != std::string::npos)
        locked_base.replace(locked_wildcard, wildcard.size(), "127.0.0.1");
    if (locked_base.size() >= api_root.size() &&
        locked_base.compare(locked_base.size() - api_root.size(), api_root.size(), api_root) ==
            0)
        locked_base.resize(locked_base.size() - api_root.size());

    auto locked_call = [&](const std::string& method, const std::string& path,
                           const std::string& body = std::string(),
                           const std::string& sid = std::string()) {
        HttpOptions options;
        options.method = method;
        options.headers.emplace_back("Content-Type", "application/json");
        options.capture_headers = true;
        if (!sid.empty()) options.headers.emplace_back("sid", sid);
        options.body = body;
        options.timeout = 5;
        return http_request(locked_base + path, options);
    };

    const auto anonymous_check = locked_call("GET", "/api/dns/check");
    check(anonymous_check.status == 401,
          "GET /api/dns/check is refused without a session");
    check(anonymous_check.body.find(R"("key":"unauthorized")") != std::string::npos,
          "the refusal names unauthorized");
    check(locked_call("POST", "/api/dns/fix", R"json({"adapter":"Ethernet"})json").status == 401,
          "POST /api/dns/fix is refused without a session");
    check(locked_call("GET", "/api/dns/check", std::string(), "not-a-session").status == 401,
          "a made-up session does not open the adapter check");

    // The refusal is the gate and not a missing route: a login makes it answer.
    const auto login =
        locked_call("POST", "/api/auth", R"json({"password":"correct horse"})json");
    check(login.status == 200, "the configured password logs in");
    std::string sid;
    const std::string sid_key = R"("sid":")";
    const auto sid_at = login.body.find(sid_key);
    if (sid_at != std::string::npos) {
        const auto sid_start = sid_at + sid_key.size();
        const auto sid_end = login.body.find('"', sid_start);
        if (sid_end != std::string::npos)
            sid = login.body.substr(sid_start, sid_end - sid_start);
    }
    check(!sid.empty(), "the login hands out a session");
    check(locked_call("GET", "/api/dns/check", std::string(), sid).status == 200,
          "the adapter check answers with a session");

    locked.stop();
    unset_env("ZANHOLE_RUN_DIR");
    unset_env("ZANHOLE_CONFIG_DIR");
    unset_env("ZANHOLE_DATA_DIR");
    unset_env("ZANHOLE_LOG_DIR");
    fsx::remove_all(dir);
}

// The line of a gravity schema file that seeds the Default group, if any.
std::string default_group_seed_line(const std::string& sql) {
    for (const auto& line : split(sql, '\n')) {
        if (line.find("INSERT INTO \"group\"") != std::string::npos) return line;
    }
    return {};
}

void test_default_group_description() {
    // The Default group description is shipped text: a fresh install shows
    // whatever gravity.db.sql seeds, and the 11 -> 12 migration sets the same
    // wording on databases created before it. Fail on a silent drift.
    const std::string expected =
        "The default group that is created when installed on this system";
    const std::string old_text = "'The default group'";
    const std::string dir = ZANHOLE_SOURCE_TEMPLATES_DIR;

    auto schema = fsx::read_file(std::string(dir) + "/gravity.db.sql");
    check(schema.has_value(), "the gravity schema template is readable");
    if (schema) {
        const std::string seed = default_group_seed_line(*schema);
        check(!seed.empty(), "the gravity schema seeds the Default group");
        check(seed.find("'Default','" + expected + "'") != std::string::npos,
              "the gravity schema seeds the expected Default group description");
        check(seed.find(old_text) == std::string::npos,
              "the gravity schema does not seed the short Default group description");
    }

    auto migration = fsx::read_file(std::string(dir) + "/migrations/11_to_12.sql");
    check(migration.has_value(), "the 11 -> 12 gravity migration is readable");
    if (migration) {
        check(migration->find("SET description = '" + expected + "'") != std::string::npos,
              "the 11 -> 12 migration updates the Default group description");
        check(migration->find("(0,1,'Default','" + expected + "')") != std::string::npos,
              "the 11 -> 12 migration recreates the Default group with the same description");
        check(migration->find(old_text) == std::string::npos,
              "the 11 -> 12 migration does not set the short Default group description");
    }
}

void test_default_domain_seed() {
    // The services that share this computer's bandwidth are allowed out of the
    // box, so a new install does not have to add them by hand and a blocklist
    // cannot break the apps that rely on them. They are regex allow entries
    // anchored to the domain and its subdomains, so the hosts the apps ask for
    // are allowed with the domain while an unrelated host that merely contains
    // the name is not; removing one afterwards is an ordinary list edit.
    const std::string dir = ZANHOLE_SOURCE_TEMPLATES_DIR;
    const std::vector<std::string> patterns = {"(^|\\.)honeygain\\.com$",
                                               "(^|\\.)earnapp\\.com$",
                                               "(^|\\.)hola\\.org$",
                                               "(^|\\.)bright-sdk\\.com$"};
    const std::vector<std::string> domains = {"honeygain.com", "earnapp.com", "hola.org",
                                              "bright-sdk.com"};
    // The comment the shipped template and the migrations write on these entries.
    const std::string comment = "'Added by default during install'";

    auto schema = fsx::read_file(std::string(dir) + "/gravity.db.sql");
    check(schema.has_value(), "the gravity schema template is readable");
    for (const auto& pattern : patterns) {
        check(schema && schema->find("(2,'" + pattern + "',1," + comment + ")") !=
                            std::string::npos,
              "the gravity schema allows " + pattern + " as a regex by default");
    }
    check(schema && schema->find("'Blocked by default'") == std::string::npos,
          "the gravity schema blocks no vendor service by default");

    auto migration_sql = fsx::read_file(std::string(dir) + "/migrations/21_to_22.sql");
    check(migration_sql.has_value(), "the 21 -> 22 gravity migration is readable");
    for (const auto& domain : domains) {
        check(migration_sql &&
                  migration_sql->find("(0,'" + domain + "',1," + comment + ")") !=
                      std::string::npos,
              "the 21 -> 22 migration allows " + domain + " with the shipped comment");
    }

    // The 23 -> 24 migration carries those entries over to regex allow, so a
    // database that was upgraded keeps allowing the services it was set up for.
    auto regex_migration = fsx::read_file(std::string(dir) + "/migrations/23_to_24.sql");
    check(regex_migration.has_value(), "the 23 -> 24 gravity migration is readable");
    for (const auto& pattern : patterns) {
        check(regex_migration &&
                  regex_migration->find("domain = '" + pattern + "'") != std::string::npos,
              "the 23 -> 24 migration turns " + pattern + " into a regex allow entry");
    }

    // Anchoring is what keeps the filter to the service: unanchored, the pattern
    // would allow any name that merely contains the domain. All four seeds have
    // the same shape, so one of them is run through the engine here: this is the
    // matching a query really gets.
    {
        const std::string& pattern = patterns.front();
        const std::string& domain = domains.front();
        BlockingEngine seeded;
        seeded.add_regex(pattern, false);
        check(seeded.check(domain).blocked, "the shipped pattern matches its own domain");
        check(seeded.check("api." + domain).blocked,
              "the shipped pattern matches a subdomain of the domain");
        check(!seeded.check("evil-" + domain).blocked,
              "the shipped pattern matches no other host ending in the domain");
        check(!seeded.check(domain + ".tracker.net").blocked,
              "the shipped pattern matches no name starting with the domain");
    }

    // The seed has to be valid SQL, not only the right text: build a database
    // from the schema and ask the views the engine reads.
    const std::string path = fsx::temp_file("zanhole-gravity-seed-", ".db");
    std::string error;
    Db fresh(path);
    check(fresh.exec_file(std::string(dir) + "/gravity.db.sql", &error),
          "the gravity schema applies cleanly: " + error);
    check(fresh.integer("SELECT count(*) FROM vw_regex_allowlist") == 4,
          "a new gravity database starts with the four allowed regex filters");
    check(fresh.integer("SELECT count(*) FROM vw_allowlist") == 0,
          "a new gravity database seeds no exact allow entry");
    check(fresh.integer("SELECT count(*) FROM vw_denylist") == 0,
          "a new gravity database blocks nothing by itself");
    check(fresh.integer("SELECT count(*) FROM domainlist_by_group WHERE group_id = 0") == 4,
          "the seeded domains belong to the Default group");

    // An older database is brought up by the 21 -> 22 migration, which adds the
    // same four once and leaves a domain the administrator already listed, with
    // its own comment, exactly as it was.
    check(fresh.exec("DELETE FROM domainlist_by_group; DELETE FROM domainlist; "
                     "INSERT INTO domainlist (type,domain,enabled,comment) "
                     "VALUES (0,'honeygain.com',1,'kept as it is');"
                     "UPDATE \"info\" SET \"value\" = '21' WHERE \"property\" = 'version';",
                     &error),
          "the test database can be put back to version 21: " + error);
    const std::string migration = std::string(dir) + "/migrations/21_to_22.sql";
    check(fresh.exec_file(migration, &error), "the 21 -> 22 migration applies: " + error);
    check(fresh.integer("SELECT count(*) FROM vw_allowlist") == 4,
          "the migration allows the four vendor services on an existing database");
    check(fresh.value("SELECT comment FROM domainlist WHERE domain = 'honeygain.com'") ==
              std::optional<std::string>("kept as it is"),
          "the migration keeps a comment the administrator wrote");
    check(fresh.integer("SELECT count(*) FROM domainlist_by_group WHERE group_id = 0") == 4,
          "the seeded domains of an existing database join the Default group");
    check(fresh.value("SELECT \"value\" FROM \"info\" WHERE \"property\" = 'version'") ==
              std::optional<std::string>("22"),
          "the migration moves the database to version 22");

    // The rest of the chain brings the same database to the shipped schema: the
    // 23 -> 24 migration converts every bare domain entry to the anchored regex
    // in place, including the one the administrator wrote, and keeps its
    // comment. The database was built from the current schema, so only the
    // version is put back to 23 and the 22 -> 23 step (a column the schema
    // already has) is left out.
    check(fresh.exec("UPDATE \"info\" SET \"value\" = '23' WHERE \"property\" = 'version';",
                     &error),
          "the test database can be put to version 23: " + error);
    check(fresh.exec_file(std::string(dir) + "/migrations/23_to_24.sql", &error),
          "the 23 -> 24 migration applies: " + error);
    check(fresh.integer("SELECT count(*) FROM vw_regex_allowlist") == 4,
          "the 23 -> 24 migration turns every entry into a regex allow filter");
    check(fresh.integer("SELECT count(*) FROM vw_allowlist") == 0,
          "no exact allow entry survives the 23 -> 24 migration");
    check(fresh.value("SELECT comment FROM domainlist WHERE domain = '(^|\\.)honeygain\\.com$'") ==
              std::optional<std::string>("kept as it is"),
          "the converted entry keeps the comment the administrator wrote");
    check(fresh.value("SELECT \"value\" FROM \"info\" WHERE \"property\" = 'version'") ==
              std::optional<std::string>("24"),
          "the migration chain moves the database to version 24");

    fsx::remove_file(path);

    // A repair does not migrate the old file in place: gravity builds a new
    // database from the schema and copies the old rows into it, keyed by id. A
    // database of the previous release lists the four services as exact allow
    // entries under the ids the seeds use, so the copy has to leave those rows
    // out; otherwise they overwrite the seeds and the defaults never reach the
    // repaired installation.
    const std::string old_path = fsx::temp_file("zanhole-gravity-old-", ".db");
    const std::string repaired_path = fsx::temp_file("zanhole-gravity-repaired-", ".db");
    Db old_db(old_path);
    Db repaired(repaired_path);
    check(old_db.exec_file(std::string(dir) + "/gravity.db.sql", &error),
          "the old database of the repair test is built: " + error);
    check(old_db.exec(
              "DELETE FROM domainlist_by_group; DELETE FROM domainlist; "
              "INSERT INTO domainlist (id,type,domain,enabled,comment) "
              "VALUES (1,0,'honeygain.com',1,'Added by default during install');"
              "INSERT INTO domainlist (id,type,domain,enabled,comment) "
              "VALUES (2,0,'earnapp.com',1,'Added by default during install');"
              "INSERT INTO domainlist (id,type,domain,enabled,comment) "
              "VALUES (3,0,'bright-sdk.com',1,'Added by default during install');"
              "INSERT INTO domainlist (id,type,domain,enabled,comment) "
              "VALUES (4,0,'hola.org',1,'Added by default during install');"
              "INSERT INTO domainlist (id,type,domain,enabled,comment) "
              "VALUES (5,0,'ok.example',1,'allowed on purpose');"
              "UPDATE \"info\" SET \"value\" = '23' WHERE \"property\" = 'version';",
              &error),
          "the repair test starts from a database of the previous release: " + error);
    check(old_db.integer("SELECT count(*) FROM vw_allowlist") == 5,
          "the old database lists the four services as exact allow entries");

    check(repaired.exec_file(std::string(dir) + "/gravity.db.sql", &error),
          "the repaired database starts from the shipped schema: " + error);
    // The gravity run points the template at the real database before it runs.
    std::string copy_sql = fsx::read_file(std::string(dir) + "/gravity_copy.sql").value_or("");
    copy_sql = replace_all(copy_sql, "/etc/zanhole/gravity.db", old_path);
    check(!copy_sql.empty() && repaired.exec(copy_sql, &error),
          "the gravity copy applies: " + error);
    for (std::size_t i = 0; i < patterns.size(); ++i) {
        check(repaired.integer("SELECT count(*) FROM domainlist WHERE domain = '" + patterns[i] +
                               "'") == 1,
              "a repair leaves one anchored regex allow entry for " + patterns[i]);
        check(repaired.integer("SELECT count(*) FROM domainlist WHERE domain = '" + domains[i] +
                               "'") == 0,
              "a repair drops the exact allow entry for " + domains[i]);
    }
    check(repaired.integer("SELECT count(*) FROM vw_regex_allowlist") == 4,
          "a repaired database allows the four services by regex alone");
    check(repaired.integer("SELECT count(*) FROM vw_allowlist") == 1,
          "a repair keeps the allow entries the administrator wrote");
    check(repaired.integer("SELECT count(*) FROM domainlist WHERE type = 2") == 4,
          "a repair converts nothing else to a regex allow entry");
    check(repaired.integer("SELECT count(*) FROM domainlist_by_group WHERE group_id = 0") == 5,
          "the repaired defaults belong to the Default group beside the kept entry");
    check(repaired.value("SELECT \"value\" FROM \"info\" WHERE \"property\" = 'version'") ==
              std::optional<std::string>("24"),
          "a repaired database is at the shipped schema version");

    fsx::remove_file(old_path);
    fsx::remove_file(repaired_path);
}

void test_domain_metadata_restore() {
    // The Domains page is built from the database on every request. Without
    // that, a restart lost the comment, the groups and the dates of every
    // entry, and a disabled entry - which is not part of the blocking engine -
    // disappeared from the page and could not be enabled again.
    std::string dir = fsx::temp_file("zanhole-domain-metadata-", ".dir");
    fsx::remove_file(dir);
    fsx::mkdir_p(dir, 0755);
    set_env("ZANHOLE_DATA_DIR", dir.c_str());
    set_env("ZANHOLE_CONFIG_DIR", dir.c_str());
    set_env("ZANHOLE_LOG_DIR", (dir + "/logs").c_str());
    set_env("ZANHOLE_RUN_DIR", (dir + "/run").c_str());
    check(fsx::write_file(dir + "/zanhole.toml",
                          "[dns]\nport = 53\nupstreams = [ \"127.0.0.1#9\" ]\n\n"
                          "[webserver]\nport = \"0\"\n"),
          "test setup: the domain metadata config is written");

    std::string error;
    Db gravity(cfg::gravity_db());
    check(gravity.exec_file(std::string(ZANHOLE_SOURCE_TEMPLATES_DIR) + "/gravity.db.sql", &error),
          "test setup: the gravity database is created: " + error);
    check(gravity.exec("INSERT INTO \"group\" (id,enabled,name,description) "
                       "VALUES (1,1,'Kids','second group');"
                       "INSERT INTO domainlist (type,domain,enabled,comment) "
                       "VALUES (1,'ads.example',0,'turned off');"
                       "INSERT INTO domainlist (type,domain,enabled,comment) "
                       "VALUES (0,'ok.example',1,'allowed on purpose');"
                       "DELETE FROM domainlist_by_group WHERE domainlist_id = "
                       "(SELECT id FROM domainlist WHERE domain = 'ok.example');"
                       "INSERT INTO domainlist_by_group (domainlist_id,group_id) "
                       "SELECT id,1 FROM domainlist WHERE domain = 'ok.example';",
                       &error),
          "test setup: a disabled and an allowed domain are stored: " + error);

    FtlConfig config = load_ftl_config();
    config.api_port = 0;
    BlockingEngine engine;
    FtlState state;
    ApiServer server(config, engine, state);
    check(server.start(), "the API server starts for the domain metadata test");

    HttpOptions options;
    options.method = "GET";
    options.timeout = 5;
    const std::string body =
        http_request(loopback_api_base(server.url()) + "/api/domains", options).body;
    check(body.find("\"domain\":\"ads.example\"") != std::string::npos,
          "a domain disabled in the database is listed after a restart");
    check(body.find("\"domain\":\"ads.example\",\"unicode\":\"ads.example\","
                    "\"type\":\"deny\",\"kind\":\"exact\",\"comment\":\"turned off\"") !=
              std::string::npos,
          "the comment stored in the database is shown");
    check(body.find("\"enabled\":false") != std::string::npos,
          "the disabled entry is reported as disabled");
    check(body.find("\"domain\":\"ok.example\"") != std::string::npos &&
              body.find("\"groups\":[1]") != std::string::npos,
          "the group assignment stored in the database is restored");

    server.stop();
    unset_env("ZANHOLE_DATA_DIR");
    unset_env("ZANHOLE_CONFIG_DIR");
    unset_env("ZANHOLE_LOG_DIR");
    unset_env("ZANHOLE_RUN_DIR");
    fsx::remove_all(dir);
}

void test_dns_cli_refusal() {
    // `zanhole dns` has to report a refusal as a failure and name the adapter it
    // refused, so a script can tell "nothing to do" from "could not do". The
    // usage and the unknown adapter read nothing on this computer, so they pass
    // anywhere.
    const Proc usage = run({ZANHOLE_CLI_EXE, "dns", "--help"}, {}, false, 10);
    check(usage.status == 0, "zanhole dns --help exits successfully");
    check(usage.out.find("Usage: zanhole dns") != std::string::npos,
          "zanhole dns --help prints its usage line");

    if (!platform::is_windows()) {
        const Proc elsewhere = run({ZANHOLE_CLI_EXE, "dns", "--fix"}, {}, false, 10);
        check(elsewhere.status == 1, "a fix off Windows fails instead of pretending");
        check(elsewhere.out.find("only implemented") != std::string::npos,
              "a fix off Windows says why it cannot run");
        return;
    }

    // An unknown adapter is its own error, not a missing privilege.
    const std::string missing = "zanhole test adapter that does not exist";
    const Proc unknown = run({ZANHOLE_CLI_EXE, "dns", "--fix", "--adapter", missing}, {}, false, 10);
    check(unknown.status == 1, "fixing an unknown adapter fails");
    check(unknown.out.find("No adapter named") != std::string::npos,
          "an unknown adapter is named as the problem");
    check(unknown.out.find(dnsconf::fix_needs_elevation) == std::string::npos,
          "an unknown adapter is not reported as a missing privilege");

    // On a machine that really has an adapter worth fixing, the refusal has to
    // reach the shell as a failure and quote the sentence the panel shows.
    if (platform::is_admin()) return;
    for (const dnsconf::Issue& issue : dnsconf::scan(dnsconf::adapters(),
                                                     platform::local_addresses())) {
        if (!issue.fixable()) continue;
        const Proc refused =
            run({ZANHOLE_CLI_EXE, "dns", "--fix", "--adapter", issue.adapter}, {}, false, 10);
        check(refused.status == 1, "a fix that needs administrator rights fails");
        check(refused.out.find(dnsconf::fix_needs_elevation) != std::string::npos,
              "the refusal quotes the sentence the web panel shows");
        check(refused.out.find("zanhole dns --fix --adapter") != std::string::npos,
              "the refusal prints the command to re-run as it is");
        break;
    }
}

void test_config_lookup_does_not_recurse() {
    // Regression: `zanhole-FTL --config` used to launch another zanhole-FTL to
    // answer, which launched another, hanging forever and filling the process
    // table. It must answer in-process and exit promptly.
    std::string dir = fsx::temp_file("zanhole-ftl-config-", ".dir");
    fsx::remove_file(dir);
    fsx::mkdir_p(dir, 0755);
    set_env("ZANHOLE_CONFIG_DIR", dir.c_str());

    Proc proc = run({ZANHOLE_FTL_EXE, "--config", "-q", "dns.port"}, {}, false, 10);
    check(!proc.timed_out, "config lookup finishes instead of recursing");
    check(proc.status == 0, "config lookup exits successfully");
    check(trim(proc.out) == "53", "config lookup prints the default DNS port");

    unset_env("ZANHOLE_CONFIG_DIR");
    fsx::remove_all(dir);
}

}  // namespace

void test_dhcp_reservations() {
    DhcpReservation reservation;
    check(parse_dhcp_reservation("00:20:e0:3b:13:af,192.168.0.123,laptop,infinite",
                                 reservation),
          "a static assignment with a name parses");
    check(reservation.hardware == "00:20:e0:3b:13:af" &&
              reservation.address == "192.168.0.123" && reservation.hostname == "laptop",
          "the assignment keeps its address and name");
    check(parse_dhcp_reservation("AA-BB-CC-DD-EE-FF,192.168.0.124", reservation) &&
              reservation.hardware == "aa:bb:cc:dd:ee:ff" && reservation.hostname.empty(),
          "a bare assignment normalises the MAC and allows no name");
    check(!parse_dhcp_reservation("192.168.0.123,laptop", reservation),
          "an assignment without a hardware address is rejected");
    check(!parse_dhcp_reservation("00:20:e0:3b:13:af,laptop", reservation),
          "an assignment without an address is rejected");
}

void test_client_names() {
    // A client does not have to be added under Clients to be named: a Local DNS
    // Record or static DHCP assignment names the address, and an active lease
    // names a machine nobody configured at all.
    LocalHostRecord record;
    check(parse_local_host("192.0.2.20 nas.lan", record),
          "test setup: the record that names a client parses");
    LocalHostRecord static_host;
    check(parse_dhcp_host("aa:bb:cc:dd:ee:ff,192.0.2.21,laptop", static_host),
          "test setup: the static assignment that names a client parses");

    const long long now = 1700000000;
    const std::string lease_file = fsx::temp_file("zanhole-client-names-", ".leases");
    check(fsx::write_file(lease_file,
                          "1800000000 aa:bb:cc:dd:ee:01 192.0.2.22 phone.lan 01:aa\n"
                          "1600000000 aa:bb:cc:dd:ee:02 192.0.2.23 gone.lan 01:bb\n"
                          "1800000000 aa:bb:cc:dd:ee:03 192.0.2.20 lease.lan 01:cc\n"
                          "1800000000 aa:bb:cc:dd:ee:04 192.0.2.24 * 01:dd\n"),
          "test setup: the lease file is written");

    const auto clients = local_clients({record, static_host}, lease_file, now);
    auto identity = [&](const char* address) -> const LocalClientIdentity* {
        const auto found = clients.find(address);
        return found == clients.end() ? nullptr : &found->second;
    };
    const auto nas = identity("192.0.2.20");
    check(clients.size() == 4, "only the addresses Zan-hole knows are reported");
    check(nas != nullptr && nas->name == "nas.lan",
          "a Local DNS Record names its address, not the lease for the same address");
    check(nas != nullptr && nas->hardware == "aa:bb:cc:dd:ee:03",
          "the lease still reports the MAC address behind a named address");
    const auto laptop = identity("192.0.2.21");
    check(laptop != nullptr && laptop->name == "laptop",
          "a static assignment names its address");
    const auto phone = identity("192.0.2.22");
    check(phone != nullptr && phone->name == "phone.lan" &&
              phone->hardware == "aa:bb:cc:dd:ee:01",
          "an active lease names its address and keeps its MAC address");
    check(identity("192.0.2.23") == nullptr, "an expired lease describes nobody");
    const auto unnamed = identity("192.0.2.24");
    check(unnamed != nullptr && unnamed->name.empty() &&
              unnamed->hardware == "aa:bb:cc:dd:ee:04",
          "a client that sent no hostname is still known by its MAC address");

    // A client entry may cover a whole subnet, so an address is tested against
    // the CIDR notation the Clients page accepts.
    check(address_in_subnet("192.0.2.75", "192.0.2.64/26"),
          "an address inside a subnet matches");
    check(!address_in_subnet("192.0.2.140", "192.0.2.64/26"),
          "an address outside a subnet does not match");
    check(address_in_subnet("2001:db8::42", "2001:db8::/32"),
          "an IPv6 address inside a subnet matches");
    check(!address_in_subnet("2001:db9::1", "2001:db8::/32"),
          "an IPv6 address outside a subnet does not match");
    check(!address_in_subnet("192.0.2.1", "192.0.2.1"),
          "an address without a prefix is not a subnet");

    // The interface a query arrived on is looked up from the address it was
    // sent to, so a client entry keyed by an interface can name the client.
    platform::NetworkAdapter lan;
    lan.name = "Ethernet";
    lan.addresses = {"192.168.1.5", "2001:db8::5"};
    platform::NetworkAdapter wireless;
    wireless.name = "Wi-Fi";
    wireless.addresses = {"10.0.0.2"};
    const std::vector<platform::NetworkAdapter> adapters = {lan, wireless};
    check(interface_for_address(adapters, "192.168.1.5") == "Ethernet",
          "the address a query was sent to names its adapter");
    check(interface_for_address(adapters, "2001:db8:0:0::5") == "Ethernet",
          "an IPv6 address is matched by value, not by its spelling");
    check(interface_for_address(adapters, "192.168.1.6").empty(),
          "an address of no adapter names no interface");

    // Pseudo-adapters never receive a query from another device, so they are
    // not worth offering as a client entry.
    platform::NetworkAdapter loopback;
    loopback.name = "Loopback";
    loopback.addresses = {"127.0.0.1", "::1"};
    platform::NetworkAdapter teredo;
    teredo.name = "Teredo";
    teredo.addresses = {"2001:0:2851:782c:1cf6:3ff:fefa:9c45"};
    platform::NetworkAdapter idle;
    idle.name = "Bluetooth";
    check(adapter_is_pseudo(loopback), "a loopback adapter is not a real interface");
    check(adapter_is_pseudo(teredo), "a Teredo tunnel is not a real interface");
    check(adapter_is_pseudo(idle), "an adapter without an address is no interface");
    check(!adapter_is_pseudo(lan), "an adapter with a network address is a real interface");
    // A tunnel adapter also carries the link-local address of its tunnel, which
    // must not make it look like the interface of a real device.
    platform::NetworkAdapter teredo_link_local;
    teredo_link_local.name = "Teredo Tunneling Pseudo-Interface";
    teredo_link_local.addresses = {"2001:0:14c9:cd04:3cf6:4288:c675:7dd9",
                                   "fe80::3cf6:4288:c675:7dd9"};
    check(adapter_is_pseudo(teredo_link_local),
          "a tunnel with a link-local address is not a real interface");
    fsx::remove_file(lease_file);
}

void test_client_names_api() {
    // A name assigned under Clients wins over everything else, and a client
    // that was never added is still named from its Local DNS Record, so both
    // paths are round-tripped through the real HTTP server.
    std::string dir = fsx::temp_file("zanhole-client-names-api-", ".dir");
    fsx::remove_file(dir);
    fsx::mkdir_p(dir, 0755);
    set_env("ZANHOLE_DATA_DIR", dir.c_str());
    set_env("ZANHOLE_CONFIG_DIR", dir.c_str());
    set_env("ZANHOLE_LOG_DIR", (dir + "/logs").c_str());
    set_env("ZANHOLE_RUN_DIR", (dir + "/run").c_str());
    check(fsx::write_file(dir + "/zanhole.toml", R"toml([dns]
port = 53
upstreams = [ "127.0.0.1#9" ]
hosts = [ "192.0.2.61 phone.lan" ]

[webserver]
port = "0"
)toml"),
          "test setup: the client name config is written");

    std::string error;
    Db gravity(cfg::gravity_db());
    check(gravity.exec_file(std::string(ZANHOLE_SOURCE_TEMPLATES_DIR) + "/gravity.db.sql", &error),
          "test setup: the gravity database is created: " + error);
    check(gravity.value("SELECT \"value\" FROM \"info\" WHERE \"property\" = 'version'") ==
              std::optional<std::string>("24"),
          "the gravity schema ships the client name column");

    FtlConfig config = load_ftl_config();
    config.api_port = 0;
    BlockingEngine engine;
    FtlState state;
    ApiServer server(config, engine, state);
    check(server.start(), "the API server starts for the client name test");
    const std::string base = loopback_api_base(server.url());

    auto call = [&](const std::string& method, const std::string& path,
                    const std::string& body = std::string()) {
        HttpOptions options;
        options.method = method;
        options.headers.emplace_back("Content-Type", "application/json");
        options.body = body;
        options.timeout = 5;
        return http_request(base + path, options);
    };
    auto body_of = [&](const std::string& path) { return call("GET", path).body; };

    const auto assigned = call(
        "POST", "/api/clients",
        R"json({"client":"192.0.2.60","name":"nas.lan","comment":"NAS"})json");
    check(assigned.transport_ok() && assigned.status == 200,
          "a client can be added with a name");
    std::string body = body_of("/api/clients");
    check(body.find(R"("client":"192.0.2.60")") != std::string::npos &&
              body.find(R"("name":"nas.lan")") != std::string::npos,
          "the Clients page lists the assigned name");

    check(call("PUT", "/api/clients/192.0.2.60", R"json({"name":"nas2.lan"})json").status == 200,
          "a client name can be changed");
    check(body_of("/api/clients").find(R"("name":"nas2.lan")") != std::string::npos,
          "the changed name replaces the old one");
    check(call("PUT", "/api/clients/192.0.2.60", R"json({"name":"two words"})json").status ==
              400,
          "a name with spaces is refused");
    check(body_of("/api/clients").find(R"("name":"nas2.lan")") != std::string::npos,
          "the refused name leaves the stored one alone");

    // No name given: the client is named from its Local DNS Record.
    check(call("POST", "/api/clients", R"json({"client":"192.0.2.61"})json").status == 200,
          "a client can be added without a name");
    body = body_of("/api/clients");
    check(body.find(R"("client":"192.0.2.61")") != std::string::npos &&
              body.find(R"("name":"phone.lan")") != std::string::npos,
          "a client without a name is named from its Local DNS Record");

    // A client entry may also cover a subnet, a MAC address or a host name, so
    // the query log names those clients as well. The narrowest subnet wins, and
    // an entry for the address itself beats all of them.
    check(call("POST", "/api/clients",
               R"json({"client":"192.0.2.64/26","name":"lab.lan"})json")
                  .status == 200,
          "a subnet can be named");
    check(call("POST", "/api/clients",
               R"json({"client":"192.0.2.64/28","name":"rack.lan"})json")
                  .status == 200,
          "a second, narrower subnet can be named");
    check(call("POST", "/api/clients",
               R"json({"client":"printer.local","name":"printer-office.lan"})json")
                  .status == 200,
          "a host name can be named");
    check(call("POST", "/api/clients",
               R"json({"client":"AA:BB:CC:DD:EE:81","name":"camera.lan"})json")
                  .status == 200,
          "a MAC address can be named");
    check(call("POST", "/api/clients",
               R"json({"client":"192.0.2.140","name":"exact.lan"})json")
                  .status == 200,
          "an address can be named");
    check(call("POST", "/api/clients", R"json({"client":":LAB0","name":"labnet.lan"})json")
                  .status == 200,
          "an interface can be named");
    check(call("POST", "/api/clients",
               R"json({"client":":Ethernet","name":"wired.lan"})json")
                  .status == 200,
          "a second interface can be named");

    const std::string leases = dir + "/dhcp.leases";
    const long long now = fsx::now_epoch();
    check(fsx::write_file(leases,
                          cat(now + 3600, " aa:bb:cc:dd:ee:80 192.0.2.130 printer.local 01:aa\n",
                              now + 3600, " aa:bb:cc:dd:ee:81 192.0.2.131 cam 01:bb\n",
                              now + 3600, " aa:bb:cc:dd:ee:82 192.0.2.132 * 01:cc\n")),
          "test setup: the lease file names two more clients");
    check(call("POST", "/api/clients",
               R"json({"client":"aa:bb:cc:dd:ee:82","name":"sensor.lan"})json")
                  .status == 200,
          "a MAC address of a client without a hostname can be named");

    auto add_query = [&](const char* client, const char* interface_name = "") {
        QueryRecord record;
        record.timestamp = fsx::now_epoch();
        record.domain = "example.com";
        record.client = client;
        record.interface_name = interface_name;
        record.type = "A";
        record.status = "forwarded";
        record.rule = "1.1.1.1";
        append_history_record(state, record);
    };
    for (const char* client : {"192.0.2.70", "192.0.2.100", "192.0.2.130", "192.0.2.131",
                               "192.0.2.132", "192.0.2.140"})
        add_query(client);
    add_query("192.0.2.150", "lab0");
    // A MAC address rule is preferred over the interface the query arrived on.
    add_query("192.0.2.131", "Ethernet");

    body = body_of("/api/queries");
    auto named_client = [&](const char* ip, const char* name) {
        return body.find(cat("\"client\":{\"ip\":\"", ip, "\",\"name\":\"", name, "\"}")) !=
               std::string::npos;
    };
    check(named_client("192.0.2.70", "rack.lan"),
          "the narrowest subnet names a client in the query log");
    check(named_client("192.0.2.100", "lab.lan"),
          "a wider subnet names the clients the narrow one does not cover");
    check(named_client("192.0.2.130", "printer-office.lan"),
          "a host name rule names the client that resolves to it");
    check(named_client("192.0.2.131", "camera.lan"),
          "a MAC address rule names the client with that hardware address");
    check(named_client("192.0.2.132", "sensor.lan"),
          "a MAC address rule names a client that sent no hostname");
    check(named_client("192.0.2.140", "exact.lan"),
          "an entry for the address itself names the client");
    check(named_client("192.0.2.150", "labnet.lan"),
          "an interface rule names the clients whose queries arrived on it");
    check(named_client("192.0.2.131", "camera.lan"),
          "a MAC address rule is preferred over the interface of the query");

    // The Clients page shows where a client's traffic arrives, resolved from
    // the newest query of every address the entry covers. The MAC address entry
    // covers 192.0.2.131, which queried on Ethernet.
    body = body_of("/api/clients");
    check(body.find(R"("interface":"Ethernet")") != std::string::npos,
          "the Clients page shows the interface a client's queries arrive on");
    check(body.find(R"("interface":null)") != std::string::npos,
          "a client that has not queried yet shows no interface");

    server.stop();
    unset_env("ZANHOLE_RUN_DIR");
    unset_env("ZANHOLE_CONFIG_DIR");
    unset_env("ZANHOLE_DATA_DIR");
    unset_env("ZANHOLE_LOG_DIR");
    fsx::remove_all(dir);
}

void test_dhcp_server() {
    std::string dir = fsx::temp_file("zanhole-ftl-dhcp-", ".dir");
    fsx::remove_file(dir);
    fsx::mkdir_p(dir, 0755);
    const std::string lease_file = dir + "/dhcp.leases";

    FtlConfig config;
    config.dhcp_active = true;
    config.dhcp_port = 0;  // a free port, so the test needs no privileges
    config.dhcp_start = "192.168.50.10";
    config.dhcp_end = "192.168.50.12";
    config.dhcp_router = "192.168.50.1";
    config.dhcp_netmask = "255.255.255.0";
    config.dhcp_domain = "lan";
    config.dhcp_lease_time = 3600;
    config.dhcp_lease_file = lease_file;
    config.dhcp_hosts = {"aa:bb:cc:dd:ee:02,192.168.50.50,printer"};
    // The loopback address is listed first here because that is what the host
    // reports; the offer must still name the LAN address, or renewals fail.
    config.local_addresses = {"127.0.0.1", "192.168.50.2"};

    FtlState state;
    DhcpServer server(config, state);
    check(server.start(), "the DHCP server binds its UDP port");
    check(server.port() > 0, "the DHCP server reports the port it bound");

    const auto dhcp_rule = dhcp_firewall_rule_arguments(67);
    auto has_rule = [&dhcp_rule](const std::string& wanted) {
        return std::find(dhcp_rule.begin(), dhcp_rule.end(), wanted) != dhcp_rule.end();
    };
    check(has_rule("name=Zan-hole DHCP") && has_rule("dir=in") &&
              has_rule("action=allow") && has_rule("protocol=UDP") &&
              has_rule("localport=67"),
          "the DHCP server opens inbound UDP on port 67");
    check(has_rule("remoteip=any"),
          "the DHCP rule accepts clients that have no address yet");

    auto ipv4 = [](const std::string& text) {
        in_addr parsed{};
        if (inet_pton(AF_INET, text.c_str(), &parsed) != 1) return std::uint32_t{0};
        return static_cast<std::uint32_t>(ntohl(parsed.s_addr));
    };
    auto text_of = [](std::uint32_t value) {
        in_addr address{};
        address.s_addr = htonl(value);
        char buffer[INET_ADDRSTRLEN] = {0};
        if (!inet_ntop(AF_INET, &address, buffer, sizeof(buffer))) return std::string();
        return std::string(buffer);
    };
    auto value_u32 = [](std::uint32_t value) {
        return std::vector<std::uint8_t>{static_cast<std::uint8_t>(value >> 24),
                                         static_cast<std::uint8_t>(value >> 16),
                                         static_cast<std::uint8_t>(value >> 8),
                                         static_cast<std::uint8_t>(value)};
    };
    auto option = [](const std::vector<std::uint8_t>& packet, std::uint8_t wanted) {
        std::vector<std::uint8_t> value;
        if (packet.size() < 240) return value;
        std::size_t at = 240;
        while (at < packet.size()) {
            const std::uint8_t code = packet[at++];
            if (code == 0) continue;
            if (code == 255 || at >= packet.size()) break;
            const std::size_t length = packet[at++];
            if (at + length > packet.size()) break;
            if (code == wanted) {
                value.assign(packet.begin() + static_cast<long>(at),
                             packet.begin() + static_cast<long>(at + length));
                return value;
            }
            at += length;
        }
        return value;
    };
    auto offered_ip = [](const std::vector<std::uint8_t>& packet) {
        if (packet.size() < 20) return std::uint32_t{0};
        return (static_cast<std::uint32_t>(packet[16]) << 24) |
               (static_cast<std::uint32_t>(packet[17]) << 16) |
               (static_cast<std::uint32_t>(packet[18]) << 8) |
               static_cast<std::uint32_t>(packet[19]);
    };
    auto make_packet = [&](std::uint8_t type, const std::string& mac,
                           const std::string& hostname, std::uint32_t requested,
                           std::uint32_t server_id) {
        std::vector<std::uint8_t> packet(240, 0);
        packet[0] = 1;  // BOOTREQUEST
        packet[1] = 1;  // ethernet
        packet[2] = 6;  // hardware address length
        packet[4] = 0x12;
        packet[5] = 0x34;
        packet[6] = 0x56;
        packet[7] = 0x78;
        std::size_t out = 28;
        for (std::size_t i = 0; i + 1 < mac.size() && out < 44; i += 3) {
            const auto nibble = [](char c) {
                return c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10;
            };
            packet[out++] = static_cast<std::uint8_t>(nibble(mac[i]) * 16 + nibble(mac[i + 1]));
        }
        packet[236] = 0x63;
        packet[237] = 0x82;
        packet[238] = 0x53;
        packet[239] = 0x63;
        auto add = [&packet](std::uint8_t code, const std::vector<std::uint8_t>& data) {
            packet.push_back(code);
            packet.push_back(static_cast<std::uint8_t>(data.size()));
            packet.insert(packet.end(), data.begin(), data.end());
        };
        add(53, {type});
        if (!hostname.empty())
            add(12, std::vector<std::uint8_t>(hostname.begin(), hostname.end()));
        if (requested != 0) add(50, value_u32(requested));
        if (server_id != 0) add(54, value_u32(server_id));
        packet.push_back(255);
        return packet;
    };

    ftlnet::socket_t client = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    sockaddr_in to{};
    to.sin_family = AF_INET;
    to.sin_port = htons(static_cast<unsigned short>(server.port()));
    to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    connect(client, reinterpret_cast<sockaddr*>(&to), sizeof(to));
    ftlnet::set_timeout(client, 1500);
    auto exchange = [&](const std::vector<std::uint8_t>& packet) {
        send(client, reinterpret_cast<const char*>(packet.data()),
             static_cast<int>(packet.size()), 0);
        std::vector<std::uint8_t> reply(576, 0);
        const int received =
            static_cast<int>(recv(client, reinterpret_cast<char*>(reply.data()),
                                  static_cast<int>(reply.size()), 0));
        if (received <= 0) return std::vector<std::uint8_t>{};
        reply.resize(static_cast<std::size_t>(received));
        return reply;
    };

    auto offer = exchange(make_packet(1, "aa:bb:cc:dd:ee:01", "laptop", 0, 0));
    check(!offer.empty(), "the DHCP server answers a DISCOVER");
    check(!offer.empty() && offer[0] == 2, "the answer is a BOOTREPLY");
    check(text_of(offered_ip(offer)) == "192.168.50.10",
          "the first client is offered the start of the pool");
    check(option(offer, 53) == std::vector<std::uint8_t>{2}, "the answer is a DHCPOFFER");
    check(option(offer, 54) == value_u32(ipv4("192.168.50.2")),
          "the offer names this machine as the server");
    check(option(offer, 1) == value_u32(ipv4("255.255.255.0")), "the subnet mask is included");
    check(option(offer, 3) == value_u32(ipv4("192.168.50.1")), "the router is included");
    check(option(offer, 6) == value_u32(ipv4("192.168.50.2")), "the DNS server is included");
    check(option(offer, 15) ==
              std::vector<std::uint8_t>{static_cast<std::uint8_t>('l'),
                                        static_cast<std::uint8_t>('a'),
                                        static_cast<std::uint8_t>('n')},
          "the domain is included");
    check(option(offer, 51) == value_u32(3600), "the lease time is included");

    auto ack = exchange(make_packet(3, "aa:bb:cc:dd:ee:01", "laptop",
                                    ipv4("192.168.50.10"), ipv4("192.168.50.2")));
    check(!ack.empty(), "the DHCP server answers a REQUEST");
    check(option(ack, 53) == std::vector<std::uint8_t>{5}, "the answer is a DHCPACK");
    check(text_of(offered_ip(ack)) == "192.168.50.10", "the ACK confirms the offered address");

    const auto leases = fsx::read_file(lease_file);
    check(leases && leases->find("aa:bb:cc:dd:ee:01") != std::string::npos &&
              leases->find("192.168.50.10") != std::string::npos &&
              leases->find("laptop") != std::string::npos,
          "the lease is written in dnsmasq's format");

    auto fixed = exchange(make_packet(1, "aa:bb:cc:dd:ee:02", "", 0, 0));
    check(!fixed.empty() && text_of(offered_ip(fixed)) == "192.168.50.50",
          "a static assignment receives its reserved address");

    auto foreign_server = exchange(make_packet(3, "aa:bb:cc:dd:ee:01", "laptop",
                                               ipv4("192.168.50.10"),
                                               ipv4("192.168.50.99")));
    check(foreign_server.empty(), "a request that names another server is ignored");

    auto nak = exchange(make_packet(3, "aa:bb:cc:dd:ee:03", "", ipv4("10.0.0.9"),
                                    ipv4("192.168.50.2")));
    check(!nak.empty() && option(nak, 53) == std::vector<std::uint8_t>{6},
          "a request for an address outside the pool is refused");

    ftlnet::close_socket(client);
    server.stop();

    FtlConfig strict = config;
    strict.dhcp_ignore_unknown = true;
    strict.dhcp_lease_file = dir + "/strict.leases";
    DhcpServer strict_server(strict, state);
    check(strict_server.start(), "the DHCP server starts with ignoreUnknownClients");
    ftlnet::socket_t strict_client = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    to.sin_port = htons(static_cast<unsigned short>(strict_server.port()));
    connect(strict_client, reinterpret_cast<sockaddr*>(&to), sizeof(to));
    ftlnet::set_timeout(strict_client, 800);
    std::vector<std::uint8_t> unknown =
        make_packet(1, "aa:bb:cc:dd:ee:99", "", 0, 0);
    send(strict_client, reinterpret_cast<const char*>(unknown.data()),
         static_cast<int>(unknown.size()), 0);
    std::vector<std::uint8_t> ignored(576, 0);
    const int ignored_size = static_cast<int>(recv(
        strict_client, reinterpret_cast<char*>(ignored.data()), static_cast<int>(ignored.size()), 0));
    check(ignored_size <= 0, "an unknown client is ignored in strict mode");
    ftlnet::close_socket(strict_client);
    strict_server.stop();

    fsx::remove_all(dir);
}

void test_totp_codes() {
    // RFC 4226 appendix D: the key is the ASCII text "12345678901234567890".
    const std::string secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    std::vector<std::uint8_t> key;
    check(base32_decode(secret, key), "the RFC 4226 key is valid base32");
    check(key.size() == 20, "base32 decoding yields the 20 key bytes");
    check(std::string(key.begin(), key.end()) == "12345678901234567890",
          "base32 decodes to the RFC key text");

    const std::uint32_t expected[] = {755224, 287082, 359152, 969429, 338314, 254676};
    for (std::uint64_t counter = 0; counter < 6; ++counter)
        check(hotp_code(key, counter) == expected[counter],
              cat("HOTP counter ", to_str(counter), " matches RFC 4226"));

    check(totp_code(secret, 59) == 287082, "TOTP advances once per 30 second step");
    check(totp_matches(secret, 287082, 59), "the current code is accepted");
    check(totp_matches(secret, 287082, 89), "one step of clock drift is tolerated");
    check(!totp_matches(secret, 287082, 200), "a stale code is rejected");
    check(!totp_matches(secret, 12345, 59), "an invented code is rejected");
    check(!totp_matches(secret, 0, 59), "an empty code is rejected");

    check(totp_secret_valid(base32_encode(key.data(), key.size())),
          "an encoded secret is accepted");
    check(!totp_secret_valid("not base32!"), "arbitrary text is not a secret");
    check(!totp_secret_valid(""), "an empty secret is not valid");

    const std::string fresh = new_totp_secret();
    check(fresh.size() == 32 && totp_secret_valid(fresh),
          "a generated secret is 32 base32 characters");
    check(totp_codes(secret, 59).size() == 3, "the window lists the neighbouring codes");
}

void test_query_history_limit() {
    FtlState state;
    set_history_limit(state, 250);
    check(state.history_limit == 250, "the configured history limit is applied");
    set_history_limit(state, 1);
    check(state.history_limit == kMinQueryHistoryLimit,
          "an impossible history limit is clamped");

    set_history_limit(state, 250);
    const long long now = fsx::now_epoch();
    for (int i = 0; i < 255; ++i) {
        QueryRecord record;
        record.timestamp = now;
        record.domain = cat("host", to_str(i), ".lan");
        record.client = "192.0.2.1";
        record.type = "A";
        record.status = "forwarded";
        append_history_record(state, record);
    }
    check(state.history.size() == 250, "the ring keeps the configured number of records");
    check(history_unique_domains(state) == 250,
          "the dropped records leave the unique domain count");
    check(history_unique_clients(state) == 1, "the client count is unaffected by the trimming");

    // Shrinking the limit has to take effect without waiting for new queries.
    set_history_limit(state, 120);
    check(state.history.size() == 120, "lowering the limit trims the ring at once");
    check(history_unique_domains(state) == 120, "the unique count follows the trim");
}

void test_dhcpv6_server() {
    std::string dir = fsx::temp_file("zanhole-ftl-dhcpv6-", ".dir");
    fsx::remove_file(dir);
    fsx::mkdir_p(dir, 0755);

    FtlConfig config;
    config.dhcp_ipv6 = true;
    config.dhcp_ipv6_port = 0;  // a free port, so the test needs no privileges
    config.dhcp_ipv6_start = "fd00:0:0:5::100";
    config.dhcp_ipv6_end = "fd00:0:0:5::1ff";
    config.dhcp_ipv6_lease_file = dir + "/dhcpv6.leases";
    config.dhcp_lease_time = 600;

    FtlState state;
    Dhcpv6Server server(config, state);
    check(server.start(), "the DHCPv6 server binds its UDP port");
    check(server.port() > 0, "the DHCPv6 server reports the port it bound");

    // DUID-LL for a made-up MAC: type 3, hardware type 1, six address bytes.
    const std::string duid("\x00\x03\x00\x01\xaa\xbb\xcc\xdd\xee\xff", 10);
    auto append16 = [](std::string& out, std::uint16_t value) {
        out.push_back(static_cast<char>(value >> 8));
        out.push_back(static_cast<char>(value));
    };
    auto option = [&](std::uint16_t code, const std::string& data) {
        std::string out;
        append16(out, code);
        append16(out, static_cast<std::uint16_t>(data.size()));
        out += data;
        return out;
    };
    auto packet = [&](std::uint8_t type, bool rapid, bool with_ia) {
        std::string out;
        out.push_back(static_cast<char>(type));
        out += "\x12\x34\x56";
        out += option(1, duid);
        if (with_ia) {
            std::string ia("\x00\x00\x00\x07", 4);
            ia += std::string(8, '\0');
            out += option(3, ia);
        }
        if (rapid) out += option(14, std::string());
        return out;
    };
    auto ia_address = [](const std::string& reply) {
        for (std::size_t at = 4; at + 4 <= reply.size();) {
            const auto code = static_cast<std::uint16_t>(
                (static_cast<unsigned char>(reply[at]) << 8) |
                static_cast<unsigned char>(reply[at + 1]));
            const auto length = static_cast<std::uint16_t>(
                (static_cast<unsigned char>(reply[at + 2]) << 8) |
                static_cast<unsigned char>(reply[at + 3]));
            if (at + 4 + length > reply.size()) break;
            if (code == 3) {
                std::size_t sub = at + 4 + 12;
                while (sub + 4 <= at + 4 + length) {
                    const auto sub_code = static_cast<std::uint16_t>(
                        (static_cast<unsigned char>(reply[sub]) << 8) |
                        static_cast<unsigned char>(reply[sub + 1]));
                    const auto sub_length = static_cast<std::uint16_t>(
                        (static_cast<unsigned char>(reply[sub + 2]) << 8) |
                        static_cast<unsigned char>(reply[sub + 3]));
                    if (sub + 4 + sub_length > at + 4 + length) break;
                    if (sub_code == 5 && sub_length >= 16) return reply.substr(sub + 4, 16);
                    sub += 4 + sub_length;
                }
            }
            at += 4 + length;
        }
        return std::string();
    };

    auto advertise = server.process(packet(1, false, true));  // SOLICIT
    check(!advertise.empty() && advertise[0] == 2,
          "a SOLICIT is answered with an ADVERTISE");
    const std::string offered_bytes = ia_address(advertise);
    check(offered_bytes.size() == 16, "the ADVERTISE carries an IAADDR");
    std::string offered = offered_bytes;
    char offered_text[INET6_ADDRSTRLEN] = {0};
    in6_addr offered_raw{};
    std::memcpy(offered_raw.s6_addr, offered_bytes.data(), 16);
    inet_ntop(AF_INET6, &offered_raw, offered_text, sizeof(offered_text));
    offered = offered_text;
    check(offered == "fd00:0:0:5::100", "the first address of the pool is offered");
    check(server.leases().empty(), "an ADVERTISE does not commit a lease");

    auto reply = server.process(packet(3, false, true));  // REQUEST
    check(!reply.empty() && reply[0] == 7, "a REQUEST is answered with a REPLY");
    const auto leases = server.leases();
    check(leases.size() == 1 && leases.front().address == "fd00:0:0:5::100",
          "the REQUEST commits the address to the client's DUID");
    check(leases.size() == 1 && leases.front().iaid == 7, "the IAID is kept with the lease");

    Dhcpv6Server reopened(config, state);
    check(reopened.start(), "a second server can open the same lease file");
    check(reopened.leases().size() == 1, "leases survive a restart");
    reopened.stop();

    auto renew = server.process(packet(5, false, true));  // RENEW
    check(!renew.empty() && renew[0] == 7, "a RENEW is answered with a REPLY");
    auto rebind = server.process(packet(6, false, true));  // REBIND
    check(!rebind.empty() && rebind[0] == 7, "a REBIND is answered with a REPLY");

    auto info = server.process(packet(11, false, false));  // INFORMATION-REQUEST
    check(!info.empty() && info[0] == 7, "an INFORMATION-REQUEST is answered");

    auto release = server.process(packet(8, false, true));  // RELEASE
    check(!release.empty() && release[0] == 7, "a RELEASE is acknowledged");
    check(server.leases().empty(), "a released lease is no longer reported");

    auto rapid = server.process(packet(1, true, true));  // SOLICIT + RAPID_COMMIT
    check(!rapid.empty() && rapid[0] == 7, "rapid commit is honoured with a REPLY");
    const auto rapid_leases = server.leases();
    check(rapid_leases.size() == 1 && rapid_leases.front().address == "fd00:0:0:5::100",
          "rapid commit stores the lease immediately");

    server.stop();
    fsx::remove_all(dir);
}

void test_query_store() {
    std::string dir = fsx::temp_file("zanhole-query-store-", ".dir");
    fsx::remove_file(dir);
    fsx::mkdir_p(dir, 0755);
    const std::string path = dir + "/zanhole-FTL.db";

    QueryStore store;
    check(store.open(path), "the long-term query store opens zanhole-FTL.db");
    check(fsx::exists(path), "the database file is created");

    QueryRecord old_record;
    old_record.timestamp = fsx::now_epoch() - 40 * 86400;
    old_record.domain = "old.example";
    old_record.client = "192.0.2.1";
    old_record.type = "A";
    old_record.status = "forwarded";
    old_record.duration_ms = 12;
    check(store.record(old_record, "1.1.1.1"), "an old query is stored");

    QueryRecord fresh;
    fresh.timestamp = fsx::now_epoch();
    fresh.domain = "fresh.example";
    fresh.client = "192.0.2.2";
    fresh.type = "AAAA";
    fresh.status = "blocked";
    fresh.duration_ms = 3;
    check(store.record(fresh, "blocklist"), "a recent query is stored");
    check(store.count() == 2, "both stored queries are counted");

    const auto rows = store.recent(10);
    check(rows.size() == 2 && rows.front().domain == "fresh.example",
          "the newest stored query comes first");
    check(rows.size() == 2 && rows.back().upstream == "1.1.1.1",
          "the upstream is stored with the query");

    check(store.prune(30) == 1, "pruning removes only queries older than the window");
    check(store.count() == 1, "the recent query survives the prune");

    store.close();
    QueryStore reopened;
    check(reopened.open(path), "the database can be reopened");
    check(reopened.count() == 1, "stored queries survive a reopen");
    reopened.close();
    fsx::remove_all(dir);
}

void test_firewall_interrupt_cleanup() {
#if defined(_WIN32)
    g_firewall_test_rule = "Zan-hole firewall test unit";
    std::vector<std::vector<std::string>> calls;
    const FirewallCommandRunner runner = [&calls](const std::vector<std::string>& args,
                                                  std::string&) {
        calls.push_back(args);
        return true;
    };
    remove_owned_firewall_test_rule(runner);
    check(g_firewall_test_rule.empty(),
          "an interrupted run forgets the rule once it has been removed");
    check(calls.size() == 1, "the interrupt cleanup runs exactly one netsh command");
    check(calls.size() == 1 &&
              std::find(calls[0].begin(), calls[0].end(),
                        "name=Zan-hole firewall test unit") != calls[0].end(),
          "the interrupt cleanup deletes the rule it owns by name");
#else
    std::cout << "skip: the interrupt cleanup path is Windows only\n";
#endif
}

// Returns false when the test was skipped (no elevation, or not Windows).
bool test_firewall_rule_real_netsh() {
#if defined(_WIN32)
    // This one deliberately uses the real netsh command, so it needs an
    // elevated shell. Without it the rule cannot be created and the test would
    // only report an access-denied error.
    if (!platform::is_admin()) {
        std::cout << "skip: firewall rule test needs an elevated shell\n";
        return false;
    }

    // Rules left behind by a forced kill of an earlier run must not accumulate.
    remove_stale_firewall_test_rules();

    const std::string name = "Zan-hole firewall test " + fsx::random_token(6);
    const FirewallRule rule{name, "UDP", 65530, "localsubnet"};
    g_firewall_test_rule = name;
    SetConsoleCtrlHandler(remove_firewall_test_rule_on_interrupt, TRUE);
    struct Cleanup {
        std::string name;
        ~Cleanup() {
            remove_firewall_rule(name);
            g_firewall_test_rule.clear();
            SetConsoleCtrlHandler(remove_firewall_test_rule_on_interrupt, FALSE);
        }
    } cleanup{name};

    std::string error;
    check(ensure_firewall_rule(rule, error),
          "netsh creates a temporary inbound rule: " + error);

    const Proc shown =
        run({"netsh", "advfirewall", "firewall", "show", "rule", "name=" + name});
    check(shown.ok(), "netsh finds the temporary rule");
    check(shown.combined().find("65530") != std::string::npos,
          "the temporary rule carries the configured port");
    check(shown.combined().find("LocalSubnet") != std::string::npos ||
              shown.combined().find("localsubnet") != std::string::npos,
          "the temporary rule keeps the local-subnet scope");

    // Taking it down again must remove it for real, not just leave the host with
    // an extra open port.
    remove_firewall_rule(name);
    const Proc after =
        run({"netsh", "advfirewall", "firewall", "show", "rule", "name=" + name});
    check(!after.ok(), "the removed rule is gone from netsh");

    // Ctrl+C bypasses destructors. Create the rule again and drive the console
    // handler directly to prove that path also removes it.
    std::string interrupt_error;
    check(ensure_firewall_rule(rule, interrupt_error),
          "the temporary rule is recreated for the interrupt check: " + interrupt_error);
    g_firewall_test_rule = name;
    remove_firewall_test_rule_on_interrupt(CTRL_C_EVENT);
    check(g_firewall_test_rule.empty(), "the interrupt handler clears the rule name");
    const Proc interrupted =
        run({"netsh", "advfirewall", "firewall", "show", "rule", "name=" + name});
    check(!interrupted.ok(), "the interrupt handler removes the temporary rule");
    return true;
#else
    std::cout << "skip: the netsh firewall path is Windows only\n";
    return false;
#endif
}

void test_firewall_rule_lifecycle() {
    // The helpers are driven through a fake command runner, so this checks what
    // they do without administrator rights or a change to the host firewall.
    std::vector<std::vector<std::string>> calls;
    bool fail = false;
    const std::string dhcp_shown =
        "Rule Name:                            Zan-hole DHCP\r\n"
        "Enabled:                              Yes\r\n"
        "Profiles:                             Domain,Private,Public\r\n"
        "RemoteIP:                             Any\r\n"
        "Protocol:                             UDP\r\n"
        "LocalPort:                            67\r\n";
    FirewallCommandRunner fake = [&](const std::vector<std::string>& argv, std::string& output) {
        calls.push_back(argv);
        output.clear();
        if (fail) {
            output = "The requested operation requires elevation.";
            return false;
        }
        const bool changing = argv.size() > 3 && (argv[3] == "add" || argv[3] == "delete");
        if (changing) return true;
        const std::string name = argv.back().rfind("name=", 0) == 0 ? argv.back().substr(5) : "";
        if (name == "Zan-hole DHCP") {
            output = dhcp_shown;
            return true;
        }
        return false;  // the fake host has no other Zan-hole rule
    };

    std::string error;
    check(ensure_firewall_rule({"Zan-hole NTP", "UDP", 10123}, error, fake),
          "the helper installs a rule");
    check(calls.size() == 2 && calls[0][3] == "delete" && calls[1][3] == "add",
          "installing a rule replaces an older copy before adding");
    check(calls.size() == 2 &&
              std::find(calls[1].begin(), calls[1].end(), "localport=10123") != calls[1].end() &&
              std::find(calls[1].begin(), calls[1].end(), "remoteip=localsubnet") !=
                  calls[1].end(),
          "the added NTP rule carries its port and subnet scope");

    calls.clear();
    fail = true;
    check(!ensure_firewall_rule({"Zan-hole DHCP", "UDP", 67, "any"}, error, fake),
          "a refused rule is reported as a failure");
    check(error.find("requires elevation") != std::string::npos,
          "the netsh error is passed back to the caller");
    check(calls.size() == 2 && calls[1][3] == "add",
          "a failed install is attempted exactly once");
    check(std::find(calls[1].begin(), calls[1].end(), "remoteip=any") != calls[1].end(),
          "the DHCP rule accepts clients that have no address yet");

    fail = false;
    calls.clear();
    remove_firewall_rule("Zan-hole NTP", fake);
    check(calls.size() == 1 && calls[0][3] == "delete" &&
              calls[0].back() == "name=Zan-hole NTP",
          "removing a rule deletes it by name");

    calls.clear();
    const auto report = zanhole_firewall_report(fake);
    check(report.size() == 6, "the report covers every rule Zan-hole installs");
    auto entry = [&report](const std::string& name) {
        for (const auto& rule : report)
            if (rule.name == name) return rule;
        return FirewallRuleReport{};
    };
    const auto dhcp = entry("Zan-hole DHCP");
    check(dhcp.installed && dhcp.enabled && dhcp.protocol == "UDP" &&
              dhcp.local_port == "67" && dhcp.remote_ip == "Any",
          "an installed rule is reported with the details netsh answered");
    check(!entry("Zan-hole NTP").installed && entry("Zan-hole NTP").local_port.empty(),
          "a rule that is not there is reported as not installed");
}

void test_firewall_stale_test_rule_sweep() {
    std::vector<std::vector<std::string>> calls;
    bool list_fails = false;
    std::string deny_delete;
    const std::string shown =
        "Rule Name:                            Zan-hole firewall test abc123\r\n"
        "Enabled:                              Yes\r\n"
        "Rule Name:                            Zan-hole DNS (UDP)\r\n"
        "Enabled:                              Yes\r\n"
        "Rule Name:                            Zan-hole firewall test abc123\r\n"
        "Enabled:                              Yes\r\n"
        "Rule Name:                            Zan-hole firewall test def456\r\n"
        "Enabled:                              Yes\r\n";
    FirewallCommandRunner fake = [&](const std::vector<std::string>& argv, std::string& output) {
        calls.push_back(argv);
        output.clear();
        if (argv.size() == 6 && argv[3] == "show") {
            if (list_fails) return false;
            output = shown;
            return true;
        }
        return argv.size() == 6 && argv[3] == "delete" &&
               argv.back() != "name=" + deny_delete;
    };

    check(remove_firewall_rules_with_prefix("Zan-hole firewall test ", fake) == 2,
          "the startup sweep removes each stale test rule once");
    check(calls.size() == 3 && calls[0][3] == "show",
          "the startup sweep lists the firewall rules before deleting");
    check(std::all_of(calls.begin() + 1, calls.end(), [](const auto& argv) {
              return argv.back().rfind("name=Zan-hole firewall test ", 0) == 0;
          }),
          "the startup sweep leaves rules without the test prefix alone");
    check(calls.size() == 3 && calls[1].back() == "name=Zan-hole firewall test abc123" &&
              calls[2].back() == "name=Zan-hole firewall test def456",
          "the startup sweep deletes every distinct stale rule by name");

    calls.clear();
    list_fails = true;
    check(remove_firewall_rules_with_prefix("Zan-hole firewall test ", fake) == 0,
          "a failed rule listing removes nothing");
    check(calls.size() == 1, "a failed rule listing is not followed by deletes");

    list_fails = false;
    deny_delete = "Zan-hole firewall test def456";
    const FirewallRuleSweepResult sweep =
        sweep_firewall_rules_with_prefix("Zan-hole firewall test ", fake);
    check(sweep.listed && sweep.removed == 1 && sweep.failed.size() == 1 &&
              sweep.failed[0] == "Zan-hole firewall test def456",
          "the sweep reports rules the firewall refused to delete");
}

void test_ntp_server() {
    FtlConfig config;
    config.ntp_active = true;
    config.ntp_port = 0;  // a free port, so the test needs no privileges
    FtlState state;
    NtpServer ntp(config, state);
    check(ntp.start(), "the NTP server binds its UDP port");
    check(ntp.port() > 0, "the NTP server reports the port it bound");

    ftlnet::socket_t client = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    check(client != ftlnet::kInvalidSocket, "test setup: an NTP client socket is created");
    sockaddr_in to{};
    to.sin_family = AF_INET;
    to.sin_port = htons(static_cast<unsigned short>(ntp.port()));
    to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    check(connect(client, reinterpret_cast<sockaddr*>(&to), sizeof(to)) == 0,
          "test setup: the client socket is connected to the server");
    ftlnet::set_timeout(client, 3000);

    std::uint8_t request[48] = {0};
    request[0] = static_cast<std::uint8_t>((4 << 3) | 3);  // version 4, client mode
    for (int i = 0; i < 8; ++i) request[40 + i] = static_cast<std::uint8_t>(0xA0 + i);
    check(send(client, reinterpret_cast<const char*>(request), sizeof(request), 0) ==
              static_cast<int>(sizeof(request)),
          "test setup: the time request is sent");

    std::uint8_t reply[48] = {0};
    const int received = static_cast<int>(
        recv(client, reinterpret_cast<char*>(reply), sizeof(reply), 0));
    check(received == 48, "the NTP server answers a client request");
    check((reply[0] & 0x07) == 4, "the answer is a server packet");
    check(((reply[0] >> 3) & 0x07) == 4, "the answer keeps the protocol version");
    check(reply[1] == 2, "the answer reports stratum 2");
    check(std::memcmp(reply + 12, "LOCL", 4) == 0, "the reference id marks a local clock");
    check(std::memcmp(request + 40, reply + 24, 8) == 0,
          "the origin timestamp echoes the request");

    std::uint64_t seconds = 0;
    for (int i = 0; i < 4; ++i) seconds = (seconds << 8) | reply[40 + i];
    const long long answer = static_cast<long long>(seconds) - 2208988800LL;
    const long long now = fsx::now_epoch();
    check(answer >= now - 5 && answer <= now + 5,
          "the answer carries the current time");

    ftlnet::close_socket(client);
    ntp.stop();

    FtlConfig disabled;
    disabled.ntp_port = 0;  // keeps the disabled server off the firewall
    NtpServer off(disabled, state);
    check(!off.start(), "the NTP server stays off unless it is enabled");

    const auto rule = ntp_firewall_rule_arguments(123);
    check(rule.size() > 2 && rule[0] == "netsh" && rule[1] == "advfirewall",
          "the time server opens its port with netsh");
    auto has = [&rule](const std::string& wanted) {
        return std::find(rule.begin(), rule.end(), wanted) != rule.end();
    };
    check(has("name=Zan-hole NTP") && has("dir=in") && has("action=allow") &&
              has("protocol=UDP") && has("localport=123") && has("remoteip=localsubnet"),
          "the rule opens inbound UDP on the time server's port");
    const auto custom = ntp_firewall_rule_arguments(10123);
    check(std::find(custom.begin(), custom.end(), "localport=10123") != custom.end(),
          "the rule follows a custom ntp.port");
}

void test_multiple_web_listeners() {
    // webserver.port may name several listeners ("80o,443os"); every one of
    // them has to answer, not just the first.
    ftlnet::socket_t probe = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = 0;
    bind(probe, reinterpret_cast<sockaddr*>(&address), sizeof(address));
    socklen_t length = sizeof(address);
    getsockname(probe, reinterpret_cast<sockaddr*>(&address), &length);
    const int second_port = ntohs(address.sin_port);
    ftlnet::close_socket(probe);

    FtlConfig config;
    config.api_port = 0;
    config.api_ports = {{0, false, false}, {second_port, false, false}};
    BlockingEngine engine;
    FtlState state;
    ApiServer server(config, engine, state);
    check(server.start(), "the web server starts on every configured port");

    std::string base = server.url();
    const std::string wildcard = "0.0.0.0";
    const auto wildcard_at = base.find(wildcard);
    if (wildcard_at != std::string::npos)
        base.replace(wildcard_at, wildcard.size(), "127.0.0.1");
    const std::string api_root = "/api/";
    if (base.size() >= api_root.size() &&
        base.compare(base.size() - api_root.size(), api_root.size(), api_root) == 0)
        base.resize(base.size() - api_root.size());

    // A public endpoint, so the test says nothing about authentication.
    HttpResponse primary = http_request(base + "/api/info/login");
    check(primary.status == 200, "the first configured port answers");
    HttpResponse secondary = http_request(
        cat("http://127.0.0.1:", to_str(second_port), "/api/info/login"));
    check(secondary.status == 200, "the second configured port answers as well");
    server.stop();
}

void test_totp_login() {
    std::string dir = fsx::temp_file("zanhole-ftl-totp-", ".dir");
    fsx::remove_file(dir);
    fsx::mkdir_p(dir, 0755);
    set_env("ZANHOLE_DATA_DIR", dir.c_str());
    set_env("ZANHOLE_CONFIG_DIR", dir.c_str());
    set_env("ZANHOLE_RUN_DIR", (dir + "/run").c_str());
    const std::string secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    check(fsx::write_file(dir + "/zanhole.toml",
                          cat("[dns]\nupstreams = [ \"127.0.0.1#9\" ]\nblocking = { active = false }\n\n",
                              "[webserver]\nport = \"0\"\n\n",
                              "[webserver.api]\npassword = \"correct horse\"\ntotp_secret = \"",
                              secret, "\"\n")),
          "test setup: a 2FA configuration is written");

    FtlConfig config = load_ftl_config();
    config.api_port = 0;
    BlockingEngine engine;
    FtlState state;
    ApiServer server(config, engine, state);
    check(server.start(), "the API server starts with 2FA enabled");

    std::string base = server.url();
    const std::string wildcard = "0.0.0.0";
    const auto wildcard_at = base.find(wildcard);
    if (wildcard_at != std::string::npos)
        base.replace(wildcard_at, wildcard.size(), "127.0.0.1");
    const std::string api_root = "/api/";
    if (base.size() >= api_root.size() &&
        base.compare(base.size() - api_root.size(), api_root.size(), api_root) == 0)
        base.resize(base.size() - api_root.size());

    auto call = [&](const std::string& method, const std::string& path,
                    const std::string& body = std::string(),
                    const std::string& sid = std::string()) {
        HttpOptions options;
        options.method = method;
        options.headers.emplace_back("Content-Type", "application/json");
        if (!sid.empty()) options.headers.emplace_back("sid", sid);
        options.body = body;
        options.timeout = 5;
        return http_request(base + path, options);
    };
    auto sid_from = [](const std::string& body) {
        const std::string key = R"("sid":")";
        const auto at = body.find(key);
        if (at == std::string::npos) return std::string();
        const auto start = at + key.size();
        const auto end = body.find('"', start);
        if (end == std::string::npos) return std::string();
        return body.substr(start, end - start);
    };

    auto probe = call("GET", "/api/auth");
    check(probe.status == 401, "the session endpoint still requires a login");
    check(probe.body.find(R"("totp":true)") != std::string::npos,
          "the login page learns that a second factor is required");

    auto password_only = call("POST", "/api/auth", R"json({"password":"correct horse"})json");
    check(password_only.status == 401, "the password alone is not enough with 2FA on");
    check(password_only.body.find("Invalid 2FA token") != std::string::npos,
          "the rejection names the missing token");

    const long long code = totp_code(secret, fsx::now_epoch());
    auto wrong_code = call("POST", "/api/auth",
                           cat(R"json({"password":"correct horse","totp":)json",
                               to_str(code == 111111 ? 222222 : 111111), "}"));
    check(wrong_code.status == 401, "an incorrect token is rejected");

    auto login = call("POST", "/api/auth",
                      cat(R"json({"password":"correct horse","totp":)json", to_str(code),
                          "}"));
    check(login.status == 200, "the password and the current token are accepted");
    check(login.body.find(R"("valid":true)") != std::string::npos,
          "the login response reports a valid session");
    const std::string sid = sid_from(login.body);
    check(!sid.empty(), "a session id is handed out after the second factor");

    auto info = call("GET", "/api/auth/totp", std::string(), sid);
    check(info.status == 200, "the settings page can read the TOTP state");
    check(info.body.find(secret) != std::string::npos,
          "the enrolled secret is reported back");
    check(info.body.find(to_str(code)) != std::string::npos,
          "the current code is one of the accepted codes");

    // Application passwords: the settings page asks for a fresh proposal, stores
    // its hash, and the plain password then logs in without a TOTP code.
    auto app = call("GET", "/api/auth/app", std::string(), sid);
    check(app.status == 200, "the settings page can request an app password");
    check(app.body.find(R"("hash":"sha256$)") != std::string::npos,
          "the proposal comes with a hash the settings endpoint accepts");
    auto field = [](const std::string& body, const std::string& key) {
        const std::string marker = R"(")" + key + R"(":")";
        const auto at = body.find(marker);
        if (at == std::string::npos) return std::string();
        const auto start = at + marker.size();
        const auto end = body.find('"', start);
        return end == std::string::npos ? std::string() : body.substr(start, end - start);
    };
    const std::string app_hash = field(app.body, "hash");
    const std::string app_password = field(app.body, "password");
    check(app_hash.rfind("sha256$", 0) == 0 && app_password.size() == 32,
          "the proposal holds a PBKDF2 hash and a 32 character password");

    const std::string store_app_body =
        "{\"config\":{\"webserver\":{\"api\":{\"app_pwhash\":\"" + app_hash +
        "\"}}}}";
    auto store_app = call("PATCH", "/api/config", store_app_body, sid);
    check(store_app.status == 200, "the app password hash is stored as a setting");

    auto app_login =
        call("POST", "/api/auth", "{\"password\":\"" + app_password + "\"}");
    check(app_login.status == 200, "the app password signs in without a TOTP code");
    const std::string app_sid = sid_from(app_login.body);
    check(!app_sid.empty(), "the app login hands out a session id");

    auto sessions = call("GET", "/api/auth/sessions", std::string(), app_sid);
    check(sessions.status == 200 && sessions.body.find(R"("app":true)") != std::string::npos,
          "the session list marks app-password logins");

    auto still_needs_totp = call("POST", "/api/auth", R"json({"password":"correct horse"})json");
    check(still_needs_totp.status == 401,
          "the app password does not weaken the normal login's second factor");

    auto wrong_app = call("POST", "/api/auth", R"json({"password":"not the app password"})json");
    check(wrong_app.status == 401, "a wrong app password is rejected");

    // "Enable 2FA" stores a secret through the generic settings endpoint.
    // Storing the app password signed the earlier session out; the app session
    // (marked as such above) carries on for the remaining settings change.
    auto patch = call("PATCH", "/api/config",
                      R"json({"config":{"webserver":{"api":{"totp_secret":""}}}})json",
                      app_sid);
    check(patch.status == 200, "the second factor can be disabled again");
    auto after = call("GET", "/api/auth");
    check(after.body.find(R"("totp":false)") != std::string::npos,
          "a disabled second factor is no longer requested");

    server.stop();
    unset_env("ZANHOLE_RUN_DIR");
    unset_env("ZANHOLE_CONFIG_DIR");
    unset_env("ZANHOLE_DATA_DIR");
    fsx::remove_all(dir);
}

int main(int argc, char** argv) {
    // The real-netsh test can be run on its own, so running it elevated never
    // touches firewall rules that belong to a running service through the other
    // tests' temporary servers.
    if (argc > 1 && std::string(argv[1]) == "firewall-real") {
        if (!test_firewall_rule_real_netsh()) {
            std::cout << "firewall-real test skipped\n";
            // 77 is what CTest's SKIP_RETURN_CODE property treats as skipped
            // rather than passed or failed.
            return 77;
        }
        if (failures == 0) {
            std::cout << "firewall-real test passed\n";
            return 0;
        }
        std::cerr << failures << " test(s) failed\n";
        return 1;
    }

    test_engine();
    test_query_search_reports_blocked_subdomain();
    test_unreadable_gravity_database_is_reported();
    test_gravity_repair_uses_configured_sqlite();
    test_ftl_sqlite_lookup_order();
    test_question_and_response();
    test_web_admin_asset();
    test_network_counter_table();
    test_persistent_query_history();
    test_day_totals();
    test_persistent_counters();
    test_webserver_port_parsing();
    test_tls_certificate_problem();
    test_dns_local_detection();
    test_dns_monitor_compare();
    test_dns_monitor_restore();
    test_dns_config_check();
    test_dns_listen_interface();
    test_query_upstream_filter();
    test_local_host_records();
    test_dhcp_lease_records();
    test_dhcpv6_server();
    test_local_dns_answers();
    test_local_records_api();
    test_settings_api();
    test_hotspot_config_api();
    test_dns_reload_without_restart();
    test_api_requires_password();
    test_login_page_flow();
    test_password_change_invalidates_sessions();
    test_session_expires_after_timeout();
    test_admin_credentials();
    test_dashboard_api();
    test_queries_endpoint();
    test_blocking_stream();
    test_gravity_stream();
    test_dns_issue_text();
    test_process_alive();
    test_ftl_pid_identity();
    test_dns_check_endpoints();
    test_default_group_description();
    test_default_domain_seed();
    test_domain_metadata_restore();
    test_config_lookup_does_not_recurse();
    test_dns_cli_refusal();
    test_dhcp_reservations();
    test_client_names();
    test_client_names_api();
    test_dhcp_server();
    test_totp_codes();
    test_query_history_limit();
    test_ntp_server();
    test_firewall_rule_lifecycle();
    test_firewall_stale_test_rule_sweep();
    test_firewall_interrupt_cleanup();
    test_firewall_rule_real_netsh();
    test_query_store();
    test_multiple_web_listeners();
    test_totp_login();

    if (failures == 0) {
        std::cout << "All FTL tests passed\n";
        return 0;
    }
    std::cerr << failures << " test(s) failed\n";
    return 1;
}
