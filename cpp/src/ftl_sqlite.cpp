// SQLite shell lookup for the zanhole-FTL binary.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "ftl_sqlite.hpp"

#include "zanhole/config.hpp"
#include "zanhole/core.hpp"
#include "zanhole/platform.hpp"

#include <vector>

namespace zanhole {

std::string find_sqlite3() {
    const std::string override = paths::env_or("ZANHOLE_SQLITE", "");
    if (!override.empty()) return override;

    // Same order as Db::sqlite_binary(): the shell installed beside the
    // binaries comes before anything on PATH, because PATH can hold an
    // unrelated or damaged sqlite3.exe that shadows it. The FTL binary itself
    // is skipped: `zanhole-FTL sqlite3` must not hand the work back to itself.
    const bool windows = platform::is_windows();
    const std::string sep = windows ? "\\" : "/";
    std::vector<std::string> candidates{paths::bin_dir() + sep +
                                        (windows ? "sqlite3.exe" : "sqlite3")};
    if (windows) {
        candidates.push_back(paths::data_dir() + "\\sqlite3.exe");
        candidates.push_back(paths::install_dir() + "\\sqlite3.exe");
    }
    for (const std::string& candidate : candidates) {
        if (fsx::is_file(candidate) && !iequals(candidate, platform::self_exe()))
            return candidate;
    }
    if (auto found = fsx::which("sqlite3")) {
        if (!iequals(found->string(), platform::self_exe())) return found->string();
    }
    return {};
}

}  // namespace zanhole
