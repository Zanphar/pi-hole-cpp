// Query arbitrary FTL API endpoints (replaces apiFunc in api.sh).
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/api.hpp"
#include "zanhole/commands.hpp"
#include "zanhole/core.hpp"

#include <iostream>

namespace zanhole {

int cmd_api(const std::vector<std::string>& args) {
    bool verbose = false;
    std::size_t index = 0;
    if (!args.empty() && args[0] == "verbose") {
        verbose = true;
        index = 1;
    }
    if (index >= args.size()) {
        std::cerr << "Usage: zanhole api [verbose] <endpoint>\n";
        return 1;
    }

    FtlApi api;
    if (!api.connect()) return 1;
    api.login(verbose);

    if (verbose) {
        std::cout << "\nRequesting: " << col::purple() << "GET " << col::cyan() << api.url()
                  << col::yellow() << args[index] << col::nc() << "\n\n";
    }

    HttpResponse response = api.get(args[index]);
    std::string status_colour = response.status == 200 ? col::green() : col::red();
    if (verbose || response.status != 200) {
        std::cout << "Status: " << status_colour << response.status << col::nc() << "\n";
    }

    if (verbose) std::cout << "Data:\n";
    std::string pretty = format_json(response.body, 2);
    std::cout << pretty;
    if (pretty.empty() || pretty.back() != '\n') std::cout << "\n";

    api.logout(verbose);
    return response.status == 200 ? 0 : 1;
}

}  // namespace zanhole
