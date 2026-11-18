// Help output and tricorder upload.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/commands.hpp"
#include "zanhole/core.hpp"

#include <iostream>
#include <sstream>

namespace zanhole {

int cmd_help() {
    std::cout <<
        "Usage: zanhole [options]\n"
        "Example: 'zanhole allow -h'\n"
        "Add '-h' after specific commands for more information on usage\n"
        "\n"
        "Domain Options:\n"
        "  allow, allowlist    Allow domain(s)\n"
        "  deny, denylist      Deny domain(s)\n"
        "  --regex, regex      Regex deny domains(s)\n"
        "  --allow-regex       Regex allow domains(s)\n"
        "  --wild, wildcard    Wildcard deny domain(s)\n"
        "  --allow-wild        Wildcard allow domain(s)\n"
        "                        Add '-h' for more info on allow/deny usage\n"
        "\n"
        "Debugging Options:\n"
        "  -d, debug           Start a debugging session\n"
        "                        Add '-c' or '--check-database' to include a Zan-hole database integrity check\n"
        "                        Add '-a' to automatically upload the log to tricorder.zan-hole.net\n"
        "  -f, flush           Flush the Zan-hole log\n"
        "  -r, repair          Restore a missing binary and rewrite the shortcuts, offline\n"
        "                        (keeps configuration, lists and history; 'install --repair'\n"
        "                        rebuilds everything in place)\n"
        "  -t, tail [arg]      View the live output of the Zan-hole log.\n"
        "                      Add an optional argument to filter the log\n"
        "                      (regular expressions are supported)\n"
        "  api <endpoint>      Query the Zan-hole API at <endpoint>\n"
        "                        Precede <endpoint> with 'verbose' option to show authentication and status messages\n"
        "\n"
        "\n"
        "Options:\n"
        "  setpassword [pwd]   Set the password for the web interface\n"
        "                        Without optional argument, password is read interactively.\n"
        "                        When specifying a password directly, enclose it in single quotes.\n"
        "  -g, updateGravity   Update the list of ad-serving domains\n"
        "  -h, --help, help    Show this help dialog\n"
        "  -l, logging         Specify whether the Zan-hole log should be used\n"
        "                        Add '-h' for more info on logging usage\n"
        "  -q, query           Query the adlists for a specified domain\n"
        "                        Add '-h' for more info on query usage\n"
        "  -up, updateZanhole   Update Zan-hole subsystems\n"
        "                        Add '--check-only' to exit script before update is performed.\n"
        "  -v, version         Show installed versions of Zan-hole, Web Interface & FTL\n"
        "  install             Install Zan-hole (add '--check' to only report whether it\n"
        "                      is already installed, '--repair' to fix it in place)\n"
        "  doctor              Print everything a broken installation can be diagnosed\n"
        "                      from in one pass (the install check, shortcut targets,\n"
        "                      this boot's service events, Defender detections and\n"
        "                      the tail of FTL.log); changes nothing\n"
        "  uninstall           Uninstall Zan-hole from your system\n"
        "  status              Display the running status of Zan-hole subsystems\n"
        "  enable              Enable Zan-hole subsystems\n"
        "                        Add '-h' for more info on enable usage\n"
        "  disable             Disable Zan-hole subsystems\n"
        "                        Add '-h' for more info on disable usage\n"
        "  reloaddns           Update the lists and flush the cache without restarting the DNS server\n"
        "  reloadlists         Update the lists WITHOUT flushing the cache or restarting the DNS server\n"
        "  checkout            Switch Zan-hole subsystems to a different GitHub branch\n"
        "                        Add '-h' for more info on checkout usage\n"
        "  networkflush        Flush information stored in Zan-hole's network tables\n"
        "                        Add '--arp' to additionally flush the ARP table \n"
        "  dns [--fix]         Check the DNS settings of this computer's network adapters\n"
        "                        Add '--fix' to correct the adapters that do not use Zan-hole\n"
        "  dns --set           Point every network adapter at Zan-hole and keep a backup\n"
        "                        resolver behind it (default 1.1.1.1)\n"
        "                        Add '--backup <address>' to choose another backup or\n"
        "                        '--backup none' to configure Zan-hole alone\n";
    return 0;
}

int cmd_tricorder() {
    if (stdin_is_tty()) {
        std::cout << "  " << col::info() << " Please do not call Tricorder directly\n";
        return 1;
    }

    std::ostringstream buffer;
    buffer << std::cin.rdbuf();
    std::string payload = buffer.str();

    Proc proc = run({"curl", "--silent", "--fail", "--show-error", "--upload-file", "-",
                     "https://tricorder.zan-hole.net/upload"},
                    payload);
    std::string token = trim(proc.out);
    if (!starts_with(token, "https://tricorder.zan-hole.net/")) {
        std::cout << col::cross() << " uploading failed, contact Zan-hole support for assistance.\n";
        if (!proc.err.empty())
            std::cout << "  " << col::info() << " Error message: " << col::red()
                      << trim(proc.err) << col::nc() << "\n";
        return 1;
    }
    std::cout << "Upload successful, your token is: " << col::green() << token << col::nc()
              << "\n";
    return 0;
}

}  // namespace zanhole
