// Windows sqlite3 shell installation for the installer and its tests.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/installer.hpp"

#include "zanhole/config.hpp"
#include "zanhole/core.hpp"

namespace zanhole {
namespace install {

namespace {

bool sqlite_shell_runs(const std::string& path) {
    if (!fsx::is_file(path)) return false;
    Proc probe = run({path, "--version"});
    return probe.ok() && !trim(probe.out).empty();
}

}  // namespace

SqliteShellResult install_windows_sqlite_shell() {
    const std::string target = paths::bin_dir() + "\\sqlite3.exe";
    const std::string staging = target + ".new.exe";
    const std::string backup = target + ".old.exe";
    const bool installed_runs = sqlite_shell_runs(target);
    auto cleanup = [&] { fsx::remove_file(staging); };

    auto sqlite = fsx::which("sqlite3");
    if (!sqlite) {
        if (installed_runs) return SqliteShellResult::kept;
        return fsx::is_file(target) ? SqliteShellResult::existing_does_not_run
                                    : SqliteShellResult::not_found;
    }
    if (iequals(sqlite->string(), target)) {
        if (installed_runs) return SqliteShellResult::kept;
        return SqliteShellResult::existing_does_not_run;
    }

    if (!fsx::mkdir_p(paths::bin_dir(), 0755)) return SqliteShellResult::copy_failed;
    cleanup();
    if (!fsx::copy_file(sqlite->string(), staging)) {
        cleanup();
        return SqliteShellResult::copy_failed;
    }
    // Test the copy in the directory where the service will run it. A
    // Chocolatey shim runs in its own directory but fails after copying
    // because it resolves its tools directory relative to itself.
    if (!sqlite_shell_runs(staging)) {
        cleanup();
        return installed_runs ? SqliteShellResult::kept
                              : SqliteShellResult::copy_does_not_run;
    }

    fsx::remove_file(backup);
    const bool had_target = fsx::is_file(target);
    if (had_target && !fsx::rename_path(target, backup)) {
        cleanup();
        return SqliteShellResult::copy_failed;
    }
    if (!fsx::rename_path(staging, target)) {
        if (had_target) fsx::rename_path(backup, target);
        cleanup();
        return SqliteShellResult::copy_failed;
    }
    if (!sqlite_shell_runs(target)) {
        fsx::remove_file(target);
        if (had_target) fsx::rename_path(backup, target);
        return SqliteShellResult::copy_does_not_run;
    }
    if (had_target) fsx::remove_file(backup);
    return SqliteShellResult::installed;
}

}  // namespace install
}  // namespace zanhole
