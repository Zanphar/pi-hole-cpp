// Switch Zan-hole subsystems to a different branch (replaces zanholeCheckout.sh).
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/commands.hpp"
#include "zanhole/config.hpp"
#include "zanhole/core.hpp"
#include "zanhole/installer.hpp"
#include "zanhole/net.hpp"

#include <chrono>
#include <iostream>
#include <thread>

namespace zanhole {

namespace {

void checkout_help() {
    std::cout << "Switch Zan-hole subsystems to a different GitHub branch\n"
                 "    Usage: " << col::green() << "zanhole checkout" << col::nc() << " "
              << col::yellow() << "shortcut" << col::nc() << "\n"
                 "        or " << col::green() << "zanhole checkout" << col::nc() << " "
              << col::purple() << "repo" << col::nc() << " " << col::cyan() << "branch"
              << col::nc() << "\n\n"
                 "  Example: " << col::green() << "zanhole checkout" << col::nc() << " "
              << col::yellow() << "master" << col::nc() << "\n"
                 "       or  " << col::green() << "zanhole checkout" << col::nc() << " "
              << col::purple() << "ftl" << col::nc() << " " << col::cyan() << "development"
              << col::nc() << "\n\n"
                 "  Shortcuts:\n"
                 "    " << col::yellow() << "master" << col::nc()
              << "            Update all subsystems to the latest stable release\n"
                 "    " << col::yellow() << "dev" << col::nc()
              << "               Update all subsystems to the latest development release\n\n"
                 "  Individual components:\n"
                 "    " << col::purple() << "core" << col::nc() << " " << col::cyan()
              << "branch" << col::nc() << "       Change the branch of Zan-hole's core subsystem\n"
                 "    " << col::purple() << "web" << col::nc() << " " << col::cyan() << "branch"
              << col::nc() << "        Change the branch of the web interface subsystem\n"
                 "    " << col::purple() << "ftl" << col::nc() << " " << col::cyan() << "branch"
              << col::nc() << "        Change the branch of Zan-hole's FTL subsystem\n";
}

bool warning_prompt() {
    std::cout << "  Please note that changing branches severely alters your Zan-hole subsystems\n"
                 "  Features that work on the master branch, may not on a development branch\n"
              << "  " << col::red()
              << "This feature is NOT supported unless a Zan-hole developer explicitly asks!"
              << col::nc() << "\n"
              << "  Have you read and understood this? [y/N] ";
    std::string response;
    if (!std::getline(std::cin, response)) return false;
    response = trim(response);
    if (!response.empty() && (response[0] == 'y' || response[0] == 'Y')) {
        std::cout << "\n";
        return true;
    }
    std::cout << "\n  " << col::info() << " Branch change has been canceled\n";
    return false;
}

std::vector<std::string> remote_branches(const std::string& directory) {
    std::vector<std::string> branches;
    run({"git", "-C", directory, "fetch", "--quiet", "--all", "--prune"});
    Proc proc = run({"git", "-C", directory, "branch", "-r"});
    for (auto line : split(proc.out, '\n')) {
        line = trim(line);
        if (line.empty() || contains(line, "->")) continue;
        if (starts_with(line, "origin/")) line = line.substr(7);
        branches.push_back(line);
    }
    return branches;
}

bool checkout_pull_branch(const std::string& directory, const std::string& branch) {
    if (!run({"git", "-C", directory, "fetch", "--quiet", "origin", branch}).ok()) return false;
    if (!run({"git", "-C", directory, "checkout", "--quiet", branch}).ok()) return false;
    return run({"git", "-C", directory, "reset", "--hard", "--quiet", "origin/" + branch}).ok();
}

void write_ftl_branch(const std::string& branch) {
    fsx::write_file(paths::config_dir() + "/ftlbranch", branch + "\n", 0644);
}

std::vector<std::string> ftl_branches() {
    std::vector<std::string> branches;
    Proc proc = run({"git", "ls-remote", "https://github.com/pi-hole/ftl"});
    for (const auto& line : split(proc.out, '\n')) {
        auto refs = line.find("refs/heads/");
        if (refs != std::string::npos) branches.push_back(trim(line.substr(refs + 11)));
    }
    return branches;
}

bool list_contains(const std::vector<std::string>& values, const std::string& needle) {
    for (const auto& value : values)
        if (value == needle) return true;
    return false;
}

bool check_ftl_download(const std::string& path) {
    HttpOptions options;
    options.insecure = false;
    options.connect_timeout = 5;
    HttpResponse response = http_request("https://ftl.pi-hole.net/" + path, options);
    return response.transport_ok() && response.status >= 200 && response.status < 300;
}

}  // namespace

int cmd_checkout(const std::vector<std::string>& args) {
    if (!args.empty() && (args[0] == "-h" || args[0] == "--help")) {
        checkout_help();
        return 0;
    }
    if (args.empty()) {
        std::cout << "  " << col::red() << "Invalid option" << col::nc() << "\n"
                  << "  Try 'zanhole checkout --help' for more information.\n";
        return 1;
    }

    if (!warning_prompt()) return 0;

    const std::string option = args[0];
    const std::string branch = args.size() > 1 ? args[1] : "";
    const std::string core_dir = paths::repo_dir();
    const std::string web_dir = install::web_interface_dir();
    const std::string binary = install::get_binary_name();

    if (!install::is_repo(core_dir)) {
        std::cout << "  " << col::red() << "Error: Core Zan-hole repo is missing from system!"
                  << col::nc() << "\n  Please re-run install script from "
                  << "https://www.chware.org/zhole/\n";
        return 1;
    }
    if (!install::is_repo(web_dir)) {
        std::cout << "  " << col::red() << "Error: Web Admin repo is missing from system!"
                  << col::nc() << "\n  Please re-run install script from "
                  << "https://www.chware.org/zhole/\n";
        return 1;
    }

    if (option == "dev" || option == "master") {
        std::cout << "  " << col::info() << " Shortcut \"" << col::yellow() << option
                  << col::nc() << "\" detected - checking out " << option << " branches...\n\n";
        std::cout << "  " << col::info() << " Zan-hole Core\n";
        if (!checkout_pull_branch(core_dir, option)) {
            std::cout << "  " << col::cross() << " Unable to pull Core " << option
                      << " branch\n";
            return 1;
        }
        std::cout << "  " << col::info() << " Web interface\n";
        if (!checkout_pull_branch(web_dir, option)) {
            std::cout << "  " << col::cross() << " Unable to pull Web " << option << " branch\n";
            return 1;
        }
        write_ftl_branch(option);
    } else if (option == "core" || option == "web") {
        const bool is_core = option == "core";
        const std::string directory = is_core ? core_dir : web_dir;
        const std::string name = is_core ? "Core" : "Web Admin";
        std::cout << "  " << col::info() << " Fetching branches from "
                  << (is_core ? "https://github.com/pi-hole/pi-hole.git"
                              : "https://github.com/pi-hole/web.git")
                  << "...";
        std::cout.flush();
        auto branches = remote_branches(directory);
        if (!list_contains(branches, "master")) {
            std::cout << col::over() << "  " << col::cross() << " Unable to fetch branches\n";
            return 1;
        }
        std::cout << col::over() << "  " << col::tick() << " Fetched branches\n";
        std::cout << "  " << col::info() << " " << branches.size() << " branches available for "
                  << name << "\n\n";

        if (!list_contains(branches, branch)) {
            std::cout << "  " << col::info() << " Requested branch \"" << col::cyan() << branch
                      << col::nc() << "\" is not available\n";
            std::cout << "  " << col::info() << " Available branches for " << name << " are:\n";
            for (const auto& entry : branches) std::cout << "      - " << entry << "\n";
            return 1;
        }
        if (!checkout_pull_branch(directory, branch)) {
            std::cout << "  " << col::cross() << " Unable to checkout " << branch << "\n";
            return 1;
        }
        if (!is_core) cmd_updatecheck({});
    } else if (option == "ftl") {
        std::cout << "  " << col::info() << " Checking for availability of branch " << col::cyan()
                  << branch << col::nc() << " on GitHub\n";
        auto branches = ftl_branches();
        if (branches.empty()) {
            std::cout << "  " << col::cross()
                      << " Unable to fetch branches from GitHub. Please check your Internet "
                         "connection and try again later.\n";
            return 1;
        }
        if (!list_contains(branches, branch)) {
            std::cout << "  " << col::cross() << " Requested branch is not available\n\n"
                      << "  " << col::info() << " Available branches are:\n";
            for (const auto& entry : branches) std::cout << "      - " << entry << "\n";
            return 1;
        }
        std::cout << "  " << col::tick() << " Branch " << branch << " exists on GitHub\n";
        std::cout << "  " << col::info() << " Checking for " << col::yellow() << binary
                  << col::nc() << " binary on https://ftl.pi-hole.net\n";

        if (!check_ftl_download(branch + "/" + binary)) {
            std::cout << "  " << col::cross()
                      << " Binary for requested branch is not available, please try again "
                         "later.\n"
                         "      If the issue persists, please contact Zan-hole Support and ask "
                         "them to re-generate the binary.\n";
            return 1;
        }
        std::cout << "  " << col::tick() << " Binary exists\n";

        std::string old_branch = "master";
        if (auto content = fsx::read_file(paths::config_dir() + "/ftlbranch"))
            old_branch = trim(*content);
        write_ftl_branch(branch);
        std::cout << "  " << col::info() << " Switching to branch: " << col::cyan() << branch
                  << col::nc() << " from " << col::cyan() << old_branch << col::nc() << "\n";
        if (!install::ftl_install(binary)) return 1;
        install::restart_service("zanhole-FTL");
        install::enable_service("zanhole-FTL");

        std::cout << "  " << col::info() << " Restarting FTL...";
        std::cout.flush();
        for (int i = 0; i < 120; ++i) {
            if (run({"getent", "hosts", "github.com"}).ok()) break;
            std::cout << ".";
            std::cout.flush();
            std::this_thread::sleep_for(std::chrono::seconds(1));
        }
        std::cout << col::over() << "  " << col::tick() << " Restarted FTL service\n";
        cmd_updatecheck({});
    } else {
        std::cout << "  " << col::cross() << " Requested option \"" << option
                  << "\" is not available\n";
        return 1;
    }

    if (option != "web" && option != "ftl") {
        std::cout << "  " << col::info() << " Running installer to upgrade your installation\n";
        if (run_inherit({install::self_executable(), "install", "--unattended"}) != 0) {
            std::cout << "  " << col::red()
                      << " Error: Unable to complete update, please contact support"
                      << col::nc() << "\n";
            return 1;
        }
    }
    return 0;
}

}  // namespace zanhole
