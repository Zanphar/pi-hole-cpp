// Network table flush (replaces advanced/Scripts/zanholeNetworkFlush.sh).
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/api.hpp"
#include "zanhole/commands.hpp"
#include "zanhole/core.hpp"
#include "zanhole/json.hpp"
#include "zanhole/platform.hpp"

#include <iostream>

namespace zanhole {

namespace {

bool flush_arp() {
    if (platform::is_windows()) {
        Proc proc = run({"netsh", "interface", "ip", "delete", "arpcache"});
        if (!proc.ok()) {
            std::cout << col::over() << "  " << col::cross() << " Failed to flush ARP cache\n";
            std::cout << "  Output: " << proc.combined() << "\n";
            return false;
        }
        return true;
    }
    Proc proc = run({"ip", "-s", "-s", "neigh", "flush", "all"});
    if (!proc.ok()) {
        std::cout << col::over() << "  " << col::cross() << " Failed to flush ARP cache\n";
        std::cout << "  Output: " << proc.combined() << "\n";
        return false;
    }
    return true;
}

}  // namespace

int cmd_networkflush(const std::vector<std::string>& args) {
    bool arp = false;
    for (const auto& arg : args)
        if (arg == "--arp") arp = true;

    std::cout << "  " << col::info() << " Flushing network table ...";

    FtlApi api;
    if (!api.connect()) return 1;
    api.login(false);

    HttpResponse response = api.post("action/flush/network", "");
    std::string error;
    Json data = Json::parse(response.body, &error);
    const Json& api_error = data["error"];
    if (!api_error.is_null() && api_error.dump() != "null") {
        std::cout << col::over() << "  " << col::cross()
                  << " Failed to flush the network table:\n";
        std::cout << "      " << api_error.dump(2) << "\n";
        api.logout(false);
        return 1;
    }
    if (response.status == 200)
        std::cout << col::over() << "  " << col::tick() << " Flushed network table\n";

    api.logout(false);

    if (arp) {
        std::cout << "  " << col::info() << " Flushing ARP cache";
        if (flush_arp())
            std::cout << col::over() << "  " << col::tick() << " Flushed ARP cache\n";
    }
    return 0;
}

}  // namespace zanhole
