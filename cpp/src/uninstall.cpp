// Uninstaller (replaces automated install/uninstall.sh).
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/commands.hpp"
#include "zanhole/config.hpp"
#include "zanhole/core.hpp"
#include "zanhole/installer.hpp"
#include "zanhole/platform.hpp"

#include <iostream>

namespace zanhole {

namespace {

bool has_arg(const std::vector<std::string>& args, std::string_view value) {
    for (const auto& arg : args)
        if (arg == value) return true;
    return false;
}

void remove_prefixed_logs(const std::string& path) {
    auto parent = std::filesystem::path(path).parent_path();
    std::string prefix = std::filesystem::path(path).filename().string();
    if (!fsx::is_dir(parent)) return;
    for (const auto& entry : fsx::list_dir(parent)) {
        if (starts_with(entry.filename().string(), prefix)) fsx::remove_file(entry);
    }
}

// The installer opens the DNS and web ports for the local network; take those
// rules back out so an uninstalled Zan-hole leaves the firewall as it was.
void remove_windows_firewall_rules() {
    for (const std::string name : {"Zan-hole DNS (UDP)", "Zan-hole DNS (TCP)",
                                  "Zan-hole Web Interface"}) {
        run({"netsh", "advfirewall", "firewall", "delete", "rule", "name=" + name}, "", true);
    }
}

void remove_windows_service(const std::string& name) {
    if (!has_command("sc")) return;
    Proc query = run({"sc", "query", name});
    if (!query.ok()) return;
    run({"sc", "stop", name});
    run({"sc", "delete", name});
}

}  // namespace

int uninstall_remove(bool farewell, bool remove_self) {
    // The installer calls this to clear the machine before a fresh install, so
    // it neither asks for confirmation nor deletes its own running image.
    const bool assume_yes = !farewell;
    const bool windows = platform::is_windows();

    std::string str = "Root user check";
    if (!is_root()) {
        std::cout << "  " << col::cross() << " " << str << "\n";
        if (windows)
            std::cout << "        Re-run this uninstaller from an elevated (Administrator) "
                         "Command Prompt or PowerShell\n";
        else
            std::cout << "        Script called with non-root privileges\n"
                      << "        The Zan-hole requires elevated privileges to uninstall\n";
        return 1;
    }
    // The installer has already announced this check when it calls us.
    if (farewell) std::cout << "  " << col::tick() << " " << str << "\n";

    const std::string admin_dir = cfg::webroot() + cfg::webhome();
    const std::string ftl_log = cfg::ftl_log();
    const std::string dns_log = cfg::dnsmasq_log();
    const std::string web_log = cfg::webserver_log();
    const std::string ftl_db = cfg::ftl_db();
    const std::string gravity_db = cfg::gravity_db();
    const std::string macvendor = cfg::get("files.macvendor", paths::config_dir() + "/macvendor.db");

    install::detect_package_manager();

    std::cout << "  " << col::info() << " Removing Web Interface...";
    fsx::remove_all(admin_dir);
    std::cout << col::over() << "  " << col::tick() << " Removed Web Interface\n";

    if (windows) {
        for (const std::string base :
             {"Zan-hole Gravity", "Zan-hole Update", "Zan-hole Flush", "Zan-hole Boot Check",
              "Pi-hole Gravity", "Pi-hole Update", "Pi-hole Flush"}) {
            run({"schtasks", "/Delete", "/TN", paths::scheduled_task(base), "/F"});
        }
        std::cout << "  " << col::tick() << " Removed scheduled tasks\n";
        // The rules carry fixed names, so removing them for an installation
        // under a temporary root (a test or a side-by-side copy) would take the
        // real installation's rules with it.
        if (paths::test_root().empty()) remove_windows_firewall_rules();
        remove_windows_service(paths::service_name());
        remove_windows_service(paths::legacy_service_name());
        // The installer registers the bin directory, so take it back out.
        if (install::set_machine_path_entry(paths::bin_dir(), false))
            std::cout << "  " << col::tick() << " Removed " << paths::bin_dir()
                      << " from the system PATH\n";
        // The copy the boot check restored from goes with the installation.
        fsx::remove_all(paths::pkg_dir());
        const std::string ftl_binary = paths::bin_dir() + "\\zanhole-FTL.exe";
        if (!fsx::remove_file(ftl_binary)) platform::schedule_delete(ftl_binary);
        const std::string gui_binary = paths::bin_dir() + "\\zanhole-gui.exe";
        if (!fsx::remove_file(gui_binary)) platform::schedule_delete(gui_binary);
        if (paths::test_root().empty()) {
            fsx::remove_file(platform::program_data() +
                             "\\Microsoft\\Windows\\Start Menu\\Programs\\Zan-hole "
                             "Control Panel.lnk");
            run({"powershell", "-NoProfile", "-NonInteractive", "-Command",
                 "$ErrorActionPreference = 'SilentlyContinue'; "
                 "$desktop = [Environment]::GetFolderPath('CommonDesktopDirectory'); "
                 "$paths = @((Join-Path $desktop 'Zan-hole Control Panel.lnk'), "
                 "(Join-Path $desktop 'Zan-hole Command Prompt.lnk')); "
                 "Remove-Item -LiteralPath $paths -Force -ErrorAction SilentlyContinue"});
        }
    } else {
        if (fsx::exists("/etc/crontab.orig")) {
            fsx::rename_path("/etc/crontab", "/etc/crontab.zanhole");
            fsx::rename_path("/etc/crontab.orig", "/etc/crontab");
            install::restart_service("cron");
            std::cout << "  " << col::tick() << " Restored the default system cron\n";
            std::cout << "  " << col::info()
                      << " A backup of the most recent crontab is saved at /etc/crontab.zanhole\n";
        }
        if (fsx::remove_file("/etc/cron.d/zanhole"))
            std::cout << "  " << col::tick() << " Removed /etc/cron.d/zanhole\n";

        if (fsx::exists("/etc/systemd/resolved.conf.orig") ||
            fsx::exists("/etc/systemd/resolved.conf.d/90-zan-hole-disable-stub-listener.conf")) {
            fsx::copy_file("/etc/systemd/resolved.conf.orig", "/etc/systemd/resolved.conf");
            fsx::remove_file("/etc/systemd/resolved.conf.d/90-zan-hole-disable-stub-listener.conf");
            run({"systemctl", "reload-or-restart", "systemd-resolved"});
        }

        if (fsx::exists("/usr/local/share/man/man8/zanhole.8")) {
            fsx::remove_file("/usr/local/share/man/man8/zanhole.8");
            fsx::remove_file("/usr/local/share/man/man8/zanhole-FTL.8");
            fsx::remove_file("/usr/local/share/man/man5/zanhole-FTL.conf.5");
            if (has_command("mandb")) run({"mandb", "-q"});
            std::cout << "  " << col::tick() << " Removed zanhole man page\n";
        }

        if (has_command("zanhole-FTL")) {
            install::stop_service("zanhole-FTL");
            install::disable_service("zanhole-FTL");

            std::cout << "  " << col::info() << " Removing zanhole-FTL...";
            fsx::remove_file("/etc/systemd/system/zanhole-FTL.service");
            if (fsx::is_dir("/etc/systemd/system/zanhole-FTL.service.d")) {
                bool remove_overrides = assume_yes;
                if (!assume_yes) {
                    std::cout << "  " << col::qst()
                              << " FTL service override directory "
                                 "/etc/systemd/system/zanhole-FTL.service.d detected. Do you wish "
                                 "to remove this from your system? [y/N] ";
                    std::string answer;
                    if (!std::getline(std::cin, answer)) answer.clear();
                    remove_overrides = !answer.empty() &&
                                       (answer[0] == 'y' || answer[0] == 'Y');
                }
                if (remove_overrides)
                    fsx::remove_all("/etc/systemd/system/zanhole-FTL.service.d");
            }
            fsx::remove_file("/etc/init.d/zanhole-FTL");
            fsx::remove_file("/usr/bin/zanhole-FTL");
            std::cout << col::over() << "  " << col::tick() << " Removed zanhole-FTL\n";
            if (has_command("systemctl")) run({"systemctl", "daemon-reload"});
        }

        if (has_command("id")) {
            if (run({"id", "zanhole"}).ok()) {
                if (run({"userdel", "-r", "zanhole"}).ok())
                    std::cout << "  " << col::tick() << " Removed 'zanhole' user\n";
                else
                    std::cout << "  " << col::cross() << " Unable to remove 'zanhole' user\n";
            }
            if (run({"getent", "group", "zanhole"}).ok()) {
                if (run({"groupdel", "zanhole"}).ok())
                    std::cout << "  " << col::tick() << " Removed 'zanhole' group\n";
                else
                    std::cout << "  " << col::cross() << " Unable to remove 'zanhole' group\n";
            }
        }

        std::cout << "  " << col::info() << " Removing Zan-hole meta package...";
        if (!install::package_manager.remove.empty()) {
            auto argv = split_ws(install::package_manager.remove);
            argv.push_back("zanhole-meta");
            run(argv);
        }
        std::cout << col::over() << "  " << col::info() << " Removed Zan-hole meta package\n";

        for (const auto& repo : {paths::repo_dir(), admin_dir})
            run({"git", "config", "--system", "--unset-all", "--fixed-value", "safe.directory",
                 repo});
    }

    fsx::remove_file(ftl_db);
    const std::string query_history =
        paths::data_dir() + (platform::is_windows() ? "\\" : "/") +
        "zanhole-FTL-queries.jsonl";
    fsx::remove_file(query_history);
    fsx::remove_file(query_history + ".tmp");
    fsx::remove_file(gravity_db);
    fsx::remove_file(macvendor);
    fsx::remove_all(paths::config_dir());
    fsx::remove_all(paths::repo_dir());
    fsx::remove_all(paths::install_dir());
    remove_prefixed_logs(ftl_log);
    remove_prefixed_logs(dns_log);
    remove_prefixed_logs(web_log);
    fsx::remove_all(paths::log_dir());
    if (!windows && fsx::is_dir("/var/log")) {
        for (const auto& entry : fsx::list_dir("/var/log")) {
            if (contains(entry.filename().string(), "zanhole")) fsx::remove_all(entry);
        }
    }
    fsx::remove_all(paths::web_root());

    if (remove_self) {
        const std::string binary_path = paths::zanhole_binary();
        if (!fsx::remove_file(binary_path) && windows) {
            if (platform::schedule_delete(binary_path))
                std::cout << "  " << col::info() << " " << binary_path
                          << " is locked while running and will be removed on the next "
                             "reboot\n";
        }
    }
    fsx::remove_file("/etc/bash_completion.d/zanhole");
    fsx::remove_file("/etc/bash_completion.d/zanhole-FTL");
    fsx::remove_file("/etc/sudoers.d/zanhole");
    fsx::remove_file("/etc/logrotate.d/zanhole");
    fsx::remove_file("/var/lib/logrotate/zanhole");

    std::cout << "  " << col::tick() << " Removed config files\n";
    if (!farewell) return 0;

    std::cout << "\n   We're sorry to see you go, but thanks for checking out Zan-hole!\n"
                 "       If you need help, reach out to us on GitHub, Discourse, Reddit or Twitter\n";
    if (windows) {
        std::cout << "       Reinstall at any time by running the installer again from an "
                     "elevated prompt\n\n";
    } else {
        std::cout << "       Reinstall at any time: " << col::bold()
                  << "curl -sSL https://install.zanhole.com | bash" << col::nc() << "\n\n";
    }
    std::cout << "      " << col::red()
              << "Please reset the DNS on your router/clients to restore internet connectivity"
              << col::nc() << "\n";
    if (!windows && !install::package_manager.remove.empty()) {
        std::cout << "      " << col::info()
                  << " Zan-hole's meta package has been removed, use the 'autoremove' function "
                     "from your package manager to remove unused dependencies"
                  << col::nc() << "\n";
    }
    std::cout << "      " << col::green() << "Uninstallation Complete! " << col::nc() << "\n";
    return 0;
}

int uninstall_run(const std::vector<std::string>& args) {
    const bool assume_yes = has_arg(args, "--yes") || has_arg(args, "-y") ||
                            has_arg(args, "--force");

    if (!assume_yes) {
        std::cout << "  " << col::qst() << " Are you sure you would like to remove " << col::bold()
                  << "Zan-hole" << col::nc() << "? [y/N] ";
        std::string answer;
        if (!std::getline(std::cin, answer)) answer.clear();
        answer = trim(answer);
        if (answer.empty() || (answer[0] != 'y' && answer[0] != 'Y')) {
            std::cout << col::over() << "  " << col::green()
                      << "Uninstall has been canceled" << col::nc() << "\n";
            return 0;
        }
    }

    return uninstall_remove(true, true);
}

}  // namespace zanhole
