// Log flushing (replaces advanced/Scripts/zanholeLogFlush.sh).
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/api.hpp"
#include "zanhole/commands.hpp"
#include "zanhole/config.hpp"
#include "zanhole/core.hpp"
#include "zanhole/json.hpp"
#include "zanhole/platform.hpp"

#include <iostream>

namespace zanhole {

namespace {

bool has_word(const std::vector<std::string>& args, std::string_view word) {
    for (const auto& arg : args)
        if (arg == word) return true;
    return false;
}

// Writes a single space into the log file, as the zanhole user when running as
// root, mirroring the shell implementation's `sudo -u zanhole sh -c ...`.
bool truncate_log(const std::string& path) {
    if (platform::is_windows()) {
        return fsx::write_file(path, " ", 0644);
    }
    if (is_root() && has_command("sudo")) {
        Proc tee = run({"sudo", "-u", "zanhole", "tee", path}, " ");
        if (!tee.ok()) return false;
        run({"sudo", "-u", "zanhole", "chmod", "640", path});
        return true;
    }
    if (!fsx::write_file(path, " ", 0640)) return false;
    return fsx::chmod_path(path, 0640);
}

}  // namespace

int cmd_truncate(const std::string& path) { return truncate_log(path) ? 0 : 1; }

int cmd_logflush(const std::vector<std::string>& args) {
    const bool quiet = has_word(args, "quiet");
    const bool once = has_word(args, "once");

    const std::string dns_log = cfg::dnsmasq_log();
    const std::string ftl_log = cfg::ftl_log();
    const std::string web_log = cfg::webserver_log();

    if (once) {
        if (!quiet) std::cout << "  " << col::info() << " Running logrotate ...";
        if (fsx::exists("/usr/sbin/logrotate")) {
            Proc proc = run({"/usr/sbin/logrotate", "--force", "/etc/logrotate.d/zanhole"});
            if (!quiet) std::cout << col::over() << "  " << col::tick() << " Ran logrotate\n";
            return proc.ok() ? 0 : 1;
        }

        // No logrotate (Windows, or a minimal install): rotate natively.
        auto rotate = [](const std::string& path, int keep) {
            if (!fsx::exists(path)) return;
            fsx::remove_file(path + "." + to_str(keep));
            for (int i = keep - 1; i >= 1; --i) {
                std::string from = path + "." + to_str(i);
                if (fsx::exists(from)) fsx::rename_path(from, path + "." + to_str(i + 1));
            }
            fsx::rename_path(path, path + ".1");
            fsx::write_file(path, "", 0644);
        };
        rotate(dns_log, 5);
        rotate(ftl_log, 5);
        rotate(web_log, 3);
        if (!quiet) std::cout << col::over() << "  " << col::tick() << " Rotated logs\n";
        return 0;
    }

    auto flush = [&](const std::string& path) {
        if (!quiet) std::cout << "  " << col::info() << " Flushing " << path << " ...";
        truncate_log(path);
        if (fsx::exists(path + ".1")) truncate_log(path + ".1");
        if (!quiet) std::cout << col::over() << "  " << col::tick() << " Flushed " << path
                              << " ...\n";
    };
    flush(dns_log);
    flush(ftl_log);
    flush(web_log);

    if (!quiet)
        std::cout << "  " << col::info() << " Flushing the queries of the last 24 hours ...";

    FtlApi api;
    if (!api.connect()) return platform::is_windows() ? 0 : 1;
    api.login(false);

    HttpResponse response = api.post("action/flush/logs", "");
    std::string error;
    Json data = Json::parse(response.body, &error);
    const Json& api_error = data["error"];
    if (!api_error.is_null() && api_error.dump() != "null") {
        std::cout << col::over() << "  " << col::cross() << " Failed to flush the queries:\n";
        std::cout << "      " << api_error.dump(2) << "\n";
        api.logout(false);
        return 1;
    }
    if (response.status == 200 && !quiet) {
        std::cout << col::over() << "  " << col::tick()
                  << " Flushed the queries of the last 24 hours\n";
    }

    api.logout(false);
    return 0;
}

}  // namespace zanhole
