// Allowlist / denylist / regex management (replaces advanced/Scripts/list.sh).
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/api.hpp"
#include "zanhole/commands.hpp"
#include "zanhole/core.hpp"
#include "zanhole/json.hpp"

#include <iostream>

namespace zanhole {

namespace {

std::string capitalise(std::string value) {
    if (!value.empty()) value[0] = static_cast<char>(std::toupper(static_cast<unsigned char>(value[0])));
    return value;
}

void list_help(const std::string& abbrev, const std::string& type, const std::string& kind) {
    std::cout << "Usage: zanhole " << abbrev << " [options] <domain> <domain2 ...>\n"
              << "Example: 'zanhole " << abbrev << " site.com', or 'zanhole " << abbrev
              << " site1.com site2.com'\n"
              << capitalise(type) << " one or more " << kind << " domains\n\n"
              << "Options:\n"
              << "  remove, delete, -d  Remove domain(s)\n"
              << "  -q, --quiet         Make output less verbose\n"
              << "  -h, --help          Show this help dialog\n"
              << "  -l, --list          Display domains\n"
              << "  --comment \"text\"    Add a comment to the domain. If adding multiple domains the same comment will be used for all\n"
              << "\nWhen the API needs a password, put it in <config>/cli_pw or set ZANHOLE_CLI_PW.\n";
}

bool comment_is_valid(std::string_view comment) {
    for (char c : comment) {
        bool ok = std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '#' ||
                  c == ':' || c == '/' || c == '.' || c == ',' || c == ' ' || c == '-';
        if (!ok) return false;
    }
    return true;
}

int display_list(const std::string& type, const std::string& kind) {
    if (type.empty() || kind.empty()) {
        std::cout << "  " << col::cross()
                  << " Unable to display list. Please specify a list type and kind.\n";
        return 1;
    }

    FtlApi api;
    if (!api.connect()) return 1;
    if (!api.login(false)) return 1;
    HttpResponse response = api.get("domains/" + type + "/" + kind);
    std::string error;
    Json data = Json::parse(response.body, &error);
    const Json& domains = data["domains"];

    if (domains.size() > 0) {
        std::cout << "  " << col::tick() << " Found " << domains.size() << " domain(s) in the "
                  << kind << " " << type << "list:\n";
        for (std::size_t i = 0; i < domains.size(); ++i) {
            const Json& entry = domains[i];
            long long added = entry["date_added"].as_int();
            long long modified = entry["date_modified"].as_int();
            std::cout << "    - " << col::blue() << entry["domain"].dump() << col::nc() << "\n";
            std::cout << "      Comment: " << entry["comment"].dump() << "\n";
            std::cout << "      Groups: " << entry["groups"].dump() << "\n";
            std::cout << "      Added: " << fsx::epoch_human(added) << "\n";
            std::cout << "      Last modified: " << fsx::epoch_human(modified) << "\n";
        }
    } else {
        std::cout << "  " << col::info() << " No domains found in the " << kind << " " << type
                  << "list\n";
    }
    api.logout(false);
    return 0;
}

int add_domains(const std::vector<std::string>& domains, const std::string& type,
                const std::string& kind, const std::string& comment, bool verbose) {
    FtlApi api;
    if (!api.connect()) return 1;
    if (!api.login(false)) return 1;

    Json payload = Json::object();
    Json list = Json::array();
    for (const auto& domain : domains) list.push_back(domain);
    payload.set("domain", list);
    payload.set("comment", comment);

    HttpResponse response = api.post("domains/" + type + "/" + kind, payload.dump());
    std::string error;
    Json data = Json::parse(response.body, &error);

    const Json& success = data["processed"]["success"];
    if (success.size() > 0 && verbose) {
        std::cout << "  " << col::tick() << " Added " << success.size() << " domain(s):\n";
        for (std::size_t i = 0; i < success.size(); ++i)
            std::cout << "    - " << col::blue() << success[i]["item"].as_string() << col::nc()
                      << "\n";
    }

    const Json& errors = data["processed"]["errors"];
    if (errors.size() > 0 && verbose) {
        std::cout << "  " << col::cross() << " Failed to add " << errors.size()
                  << " domain(s):\n";
        for (std::size_t i = 0; i < errors.size(); ++i) {
            std::string item = errors[i]["item"].as_string();
            std::string message = errors[i]["error"].as_string();
            if (message == "UNIQUE constraint failed: domainlist.domain, domainlist.type")
                message = "Domain already in the specified list";
            std::cout << "    - " << col::blue() << item << col::nc() << "\n";
            std::cout << "      " << message << "\n";
        }
    }

    api.logout(false);
    return 0;
}

int remove_domains(const std::vector<std::string>& domains, const std::string& type,
                   const std::string& kind, bool verbose) {
    FtlApi api;
    if (!api.connect()) return 1;
    if (!api.login(false)) return 1;

    Json payload = Json::array();
    for (const auto& domain : domains) {
        Json entry = Json::object();
        entry.set("item", domain);
        entry.set("type", type);
        entry.set("kind", kind);
        payload.push_back(entry);
    }

    HttpResponse response = api.post("domains:batchDelete", payload.dump());
    std::string error;
    Json data = Json::parse(response.body, &error);

    const Json& api_error = data["error"];
    if (!api_error.is_null() && !api_error.dump().empty()) {
        std::cout << "  " << col::cross() << " Failed to remove domain(s):\n";
        std::cout << "      " << api_error.dump() << "\n";
    } else if (verbose && response.status == 204) {
        std::cout << "  " << col::tick() << " Domain(s) removed from the " << kind << " " << type
                  << "list\n";
    } else if (verbose && response.status == 404) {
        std::cout << "  " << col::tick() << " Requested domain(s) not found on " << kind << " "
                  << type << "list\n";
    }

    api.logout(false);
    return 0;
}

}  // namespace

int cmd_allowdeny(const std::vector<std::string>& args) {
    bool add_mode = true;
    bool verbose = true;
    bool wildcard = false;
    std::string type;
    std::string kind;
    std::string abbrev;
    std::string comment;
    std::vector<std::string> domains;

    auto transform = [&](const std::string& domain) {
        if (!wildcard) return domain;
        std::string escaped = replace_all(domain, ".", "\\.");
        return "(\\.|^)" + escaped + "$";
    };

    for (std::size_t i = 0; i < args.size(); ++i) {
        const std::string& arg = args[i];
        if (arg == "allow" || arg == "allowlist") {
            kind = "exact";
            type = "allow";
            abbrev = "allow";
        } else if (arg == "deny" || arg == "denylist") {
            kind = "exact";
            type = "deny";
            abbrev = "deny";
        } else if (arg == "--allow-regex" || arg == "allow-regex") {
            kind = "regex";
            type = "allow";
            abbrev = "--allow-regex";
        } else if (arg == "--allow-wild" || arg == "allow-wild") {
            kind = "regex";
            type = "allow";
            wildcard = true;
            abbrev = "--allow-wild";
        } else if (arg == "--regex" || arg == "regex") {
            kind = "regex";
            type = "deny";
            abbrev = "--regex";
        } else if (arg == "--wild" || arg == "wildcard") {
            kind = "regex";
            type = "deny";
            wildcard = true;
            abbrev = "--wild";
        } else if (arg == "-d" || arg == "remove" || arg == "delete") {
            add_mode = false;
        } else if (arg == "-q" || arg == "--quiet") {
            verbose = false;
        } else if (arg == "-h" || arg == "--help") {
            list_help(abbrev.empty() ? "allow" : abbrev, type.empty() ? "allow" : type,
                      kind.empty() ? "exact" : kind);
            return 0;
        } else if (arg == "-l" || arg == "--list") {
            return display_list(type, kind);
        } else if (arg == "--comment") {
            if (i + 1 < args.size()) {
                comment = args[++i];
                if (!comment_is_valid(comment)) {
                    std::cout << "  " << col::cross()
                              << " Found invalid characters in domain comment!\n";
                    return 1;
                }
            }
        } else {
            domains.push_back(transform(arg));
        }
    }

    if (domains.empty()) {
        list_help(abbrev.empty() ? "allow" : abbrev, type.empty() ? "allow" : type,
                  kind.empty() ? "exact" : kind);
        return 0;
    }

    if (type.empty() || kind.empty()) {
        list_help("allow", "allow", "exact");
        return 0;
    }

    return add_mode ? add_domains(domains, type, kind, comment, verbose)
                    : remove_domains(domains, type, kind, verbose);
}

}  // namespace zanhole
