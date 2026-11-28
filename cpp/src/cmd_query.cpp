// Query the adlists for a domain (replaces advanced/Scripts/query.sh).
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/api.hpp"
#include "zanhole/commands.hpp"
#include "zanhole/core.hpp"
#include "zanhole/json.hpp"

#include <iostream>
#include <map>

namespace zanhole {

namespace {

std::string search_type(bool partial) { return partial ? "partially" : "exactly"; }

void generate_output(const Json& data, const std::string& domain, bool partial) {
    const Json& search = data["search"];
    const Json& domains = search["domains"];

    struct Group {
        std::string address;
        std::string type;
        std::vector<std::string> domains;
    };
    std::map<std::pair<std::string, std::string>, Group> groups;
    for (std::size_t i = 0; i < search["gravity"].size(); ++i) {
        const Json& entry = search["gravity"][i];
        std::string address = entry["address"].as_string();
        std::string type = entry["type"].as_string();
        auto& group = groups[{address, type}];
        group.address = address;
        group.type = type;
        group.domains.push_back(entry["domain"].as_string());
    }

    const int num_lists = static_cast<int>(domains.size());
    const int num_gravity = static_cast<int>(groups.size());
    const std::string matching = "matching '" + col::blue() + domain + col::nc() + "'.";

    std::cout << "Found " << num_lists << " domains " << search_type(partial) << " " << matching
              << "\n\n";
    if (num_lists > 0) {
        for (std::size_t i = 0; i < domains.size(); ++i) {
            std::cout << "  - " << col::green() << domains[i]["domain"].as_string() << col::nc()
                      << " (type: exact " << domains[i]["type"].as_string() << " domain)\n\n";
        }
    }

    std::cout << "Found " << num_gravity << " lists " << search_type(partial) << " " << matching
              << "\n\n";
    if (num_gravity > 0) {
        for (const auto& [key, group] : groups) {
            const std::string& colour = group.type == "block" ? col::red() : col::green();
            std::cout << "  - " << col::blue() << group.address << col::nc() << " (" << colour
                      << group.type << col::nc() << ")\n\n";
            for (const auto& entry : group.domains)
                std::cout << "    - " << col::green() << entry << col::nc() << "\n";
            std::cout << "\n\n";
        }
    }

    if (num_lists == 0 && num_gravity == 0 && !partial) {
        std::cout << "Hint: Try partial matching with\n";
        std::cout << "  " << col::green() << "zanhole -q --partial " << domain << col::nc()
                  << "\n\n";
    }
}

}  // namespace

int cmd_query(const std::vector<std::string>& args) {
    std::string domain;
    bool partial = false;
    int max_results = 20;

    for (const auto& arg : args) {
        if (arg == "-h" || arg == "--help") {
            std::cout << "Usage: zanhole -q [option] <domain>\n"
                         "Example: 'zanhole -q --partial domain.com'\n"
                         "Query the adlists for a specified domain\n\n"
                         "Options:\n"
                         "  --partial            Search the adlists for partially matching domains\n"
                         "  --all                Return all query matches within the adlists\n"
                         "  -h, --help           Show this help dialog\n";
            return 0;
        }
        if (arg == "--partial")
            partial = true;
        else if (arg == "--all")
            max_results = 10000;
        else
            domain = arg;
    }

    if (domain.empty()) {
        std::cout << "No domain specified\n";
        return 1;
    }

    FtlApi api;
    if (!api.connect()) return 1;
    api.login(false);

    std::string endpoint = cat("search/", domain, "?N=", max_results,
                               "&partial=", partial ? "true" : "false");
    HttpResponse response = api.get(endpoint);
    std::string error;
    Json data = Json::parse(response.body, &error);
    generate_output(data, domain, partial);

    api.logout(false);
    return 0;
}

}  // namespace zanhole
