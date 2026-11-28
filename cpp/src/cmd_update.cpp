// Update Zan-hole subsystems (replaces advanced/Scripts/update.sh).
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/commands.hpp"
#include "zanhole/config.hpp"
#include "zanhole/core.hpp"
#include "zanhole/installer.hpp"

#include <iostream>

namespace zanhole {

namespace {

bool git_update_available(const std::string& directory) {
    if (!run({"git", "-C", directory, "fetch", "--quiet", "origin"}).ok()) {
        std::cout << "\n  " << col::red()
                  << "Error: Unable to update local repository. Contact Zan-hole Support."
                  << col::nc() << "\n";
        return false;
    }

    std::string branch =
        trim(run({"git", "-C", directory, "rev-parse", "--abbrev-ref", "HEAD"}).out);
    std::string local;
    std::string remote;
    if (branch == "master") {
        local = trim(run({"git", "-C", directory, "describe", "--abbrev=0", "--tags", "master"}).out);
        remote = trim(
            run({"git", "-C", directory, "describe", "--abbrev=0", "--tags", "origin/master"}).out);
    } else {
        local = trim(run({"git", "-C", directory, "rev-parse", "@{0}"}).out);
        remote = trim(run({"git", "-C", directory, "rev-parse", "@{upstream}"}).out);
    }

    if (local.empty() || remote.empty()) {
        std::cout << "\n  " << col::red()
                  << "Error: revision could not be obtained, please contact Zan-hole Support"
                  << col::nc() << "\n";
        return false;
    }
    return local != remote;
}

}  // namespace

int cmd_update(const std::vector<std::string>& args) {
    bool check_only = false;
    for (const auto& arg : args)
        if (arg == "--check-only") check_only = true;

    install::detect_package_manager();
    install::build_dependency_package();
    install::install_dependencies();

    const std::string core_dir = paths::repo_dir();
    const std::string web_dir = install::web_interface_dir();

    if (!install::is_repo(core_dir)) {
        std::cout << "\n  " << col::red()
                  << "Error: Core Zan-hole repo is missing from system!" << col::nc() << "\n"
                  << "  Please re-run install script from https://www.chware.org/zhole/";
        return 1;
    }

    std::cout << "  " << col::info() << " Checking for updates...\n";

    bool core_update = git_update_available(core_dir);
    std::cout << "  " << col::info() << " Zan-hole Core:\t"
              << (core_update ? col::yellow() + "update available" + col::nc()
                              : col::green() + "up to date" + col::nc())
              << "\n";

    if (!install::is_repo(web_dir)) {
        std::cout << "\n  " << col::red()
                  << "Error: Web Admin repo is missing from system!" << col::nc() << "\n"
                  << "  Please re-run install script from https://www.chware.org/zhole/";
        return 1;
    }

    bool web_update = git_update_available(web_dir);
    std::cout << "  " << col::info() << " Web Interface:\t"
              << (web_update ? col::yellow() + "update available" + col::nc()
                             : col::green() + "up to date" + col::nc())
              << "\n";

    std::string binary = install::get_binary_name();
    bool ftl_update = false;
    int ftl_status = install::ftl_check_update(binary);
    switch (ftl_status) {
        case 0:
            ftl_update = true;
            std::cout << "  " << col::info() << " FTL:\t\t" << col::yellow()
                      << "update available" << col::nc() << "\n";
            break;
        case 1:
            std::cout << "  " << col::info() << " FTL:\t\t" << col::green() << "up to date"
                      << col::nc() << "\n";
            break;
        case 2:
            std::cout << "  " << col::info() << " FTL:\t\t" << col::red()
                      << "Branch is not available." << col::nc() << "\n"
                      << "\t\t\tUse " << col::green() << "zanhole checkout ftl [branchname]"
                      << col::nc() << " to switch to a valid branch.\n";
            return 1;
        case 3:
            std::cout << "  " << col::info() << " FTL:\t\t" << col::red()
                      << "Something has gone wrong, cannot reach download server" << col::nc()
                      << "\n";
            return 1;
        default:
            std::cout << "  " << col::info() << " FTL:\t\t" << col::red()
                      << "Something has gone wrong, contact support" << col::nc() << "\n";
            return 1;
    }

    std::string ftl_branch = "master";
    if (auto content = fsx::read_file(paths::config_dir() + "/ftlbranch"))
        ftl_branch = trim(*content);
    if (!ftl_branch.empty() && ftl_branch != "master" && ftl_branch != "development") {
        std::cout << "  " << col::info() << " " << col::red() << "Warning:" << col::nc()
                  << " You are using FTL from a custom branch (" << ftl_branch
                  << ") and might be missing future releases.\n";
    }

    if (!core_update && !web_update && !ftl_update) {
        std::cout << "\n  " << col::tick() << " Everything is up to date!\n";
        return 0;
    }
    if (check_only) {
        std::cout << "\n";
        return 0;
    }

    if (core_update) {
        std::cout << "\n  " << col::info()
                  << " Zan-hole core files out of date, updating local repo.\n";
        install::get_git_files(core_dir, "https://github.com/pi-hole/pi-hole.git");
        std::cout << "  " << col::info() << " If you had made any changes in '" << core_dir
                  << "', they have been stashed using 'git stash'\n";
    }

    if (web_update) {
        std::cout << "\n  " << col::info()
                  << " Zan-hole Web Admin files out of date, updating local repo.\n";
        install::get_git_files(web_dir, "https://github.com/pi-hole/web.git");
        std::cout << "  " << col::info() << " If you had made any changes in '" << web_dir
                  << "', they have been stashed using 'git stash'\n";
    }

    if (ftl_update) {
        std::cout << "\n  " << col::info()
                  << " FTL out of date, it will be updated by the installer.\n";
    }

    if (ftl_update || core_update) {
        // An update replaces what the package ships and keeps the user's data.
        // `--repair` is the fresh-install path, so it would delete zanhole.toml,
        // gravity.db and the query history on every update.
        int status = run_inherit({install::self_executable(), "install", "--upgrade",
                                  "--unattended"});
        if (status != 0) {
            std::cout << "\n  " << col::red()
                      << "Unable to complete update, please contact Zan-hole Support" << col::nc()
                      << "\n";
            return 1;
        }
    }

    if (ftl_update || core_update || web_update) {
        cmd_updatecheck({});
        std::cout << "  " << col::info() << " Local version file information updated.\n";
    }

    if (web_update && !ftl_update && !core_update) cmd_version();

    std::cout << "\n";
    return 0;
}

}  // namespace zanhole
