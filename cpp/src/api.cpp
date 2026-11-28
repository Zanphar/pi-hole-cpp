// Client for the Zan-hole FTL REST API.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/api.hpp"

#include "zanhole/config.hpp"
#include "zanhole/core.hpp"
#include "zanhole/dns.hpp"
#include "zanhole/json.hpp"

#include <iostream>
#include <vector>

namespace zanhole {

namespace {

std::vector<std::string> chaos_api_urls() {
    std::vector<std::string> urls;
    if (has_command("dig")) {
        Proc proc = run({"dig", "+short", "-p", to_str(cfg::dns_port()), "chaos", "txt",
                         "local.api.ftl", "@127.0.0.1"});
        if (proc.ok()) {
            for (auto token : split_ws(proc.out)) {
                if (!token.empty() && token.front() == '"') token.erase(token.begin());
                if (!token.empty() && token.back() == '"') token.pop_back();
                if (!token.empty()) urls.push_back(token);
            }
        }
    }
    if (urls.empty()) {
        // Native DNS fallback (used on Windows, where dig is unavailable).
        for (auto record : dns::txt("local.api.ftl", "127.0.0.1", cfg::dns_port(), 3)) {
            if (!record.empty() && record.front() == '"') record.erase(record.begin());
            if (!record.empty() && record.back() == '"') record.pop_back();
            if (!record.empty()) urls.push_back(record);
        }
    }
    return urls;
}

}  // namespace

std::string format_json(std::string_view body, int indent) {
    std::string error;
    Json parsed = Json::parse(body, &error);
    if (!error.empty()) return std::string(body);
    return parsed.dump(indent);
}

bool FtlApi::connect() {
    std::vector<std::string> urls = chaos_api_urls();
    if (urls.empty()) {
        std::cout << "API not available. Please check connectivity\n";
        return false;
    }

    for (const auto& candidate : urls) {
        HttpOptions options;
        options.connect_timeout = 2;
        HttpResponse response = http_request(candidate + "auth", options);
        if (response.status == 200) {
            url_ = candidate;
            need_auth_ = false;
            return true;
        }
        if (response.status == 401) {
            url_ = candidate;
            need_auth_ = true;
            std::string error;
            Json data = Json::parse(response.body, &error);
            if (error.empty()) need_totp_ = data["session"]["totp"].as_bool(false);
            return true;
        }
    }

    std::cout << "API not available. Please check FTL.log\nExiting.\n";
    return false;
}

std::string FtlApi::auth_body() const {
    Json body = Json::object();
    body.set("password", password_);
    if (!totp_.empty()) {
        long long numeric = 0;
        if (parse_ll(totp_, numeric))
            body.set("totp", Json(numeric));
        else
            body.set("totp", totp_);
    } else {
        body.set("totp", Json());
    }
    return body.dump();
}

bool FtlApi::authenticate(bool verbose) {
    HttpOptions options;
    options.method = "POST";
    options.connect_timeout = 2;
    options.insecure = true;
    options.user_agent = "Zan-hole cli";
    options.headers.emplace_back("Accept", "application/json");
    options.body = auth_body();

    HttpResponse response = http_request(url_ + "auth", options);
    if (response.body.empty() && !response.transport_ok()) {
        std::cout << "No response from FTL server. Please check connectivity\n";
        return false;
    }

    std::string error;
    Json data = Json::parse(response.body, &error);
    valid_ = data["session"]["valid"].as_bool(false);
    sid_ = data["session"]["sid"].as_string("null");
    session_message_ = data["session"]["message"].as_string("null");
    session_error_ = data["error"]["message"].as_string("null");

    if (verbose) {
        std::cout << "API Authentication: " << (valid_ ? col::green() + "Success" + col::nc()
                                                       : col::red() + "Failed" + col::nc())
                  << "\n";
    }
    return valid_;
}

bool FtlApi::login(bool verbose) {
    if (url_.empty() && !connect()) return false;

    if (!need_auth_) {
        if (verbose) std::cout << "API Authentication: Not needed\n";
        return true;
    }

    std::string cli_password_file = paths::config_dir() + "/cli_pw";
    if (fsx::is_readable(cli_password_file)) {
        if (auto content = fsx::read_file(cli_password_file)) password_ = trim(*content);
        if (verbose) std::cout << "API Authentication: Trying to use CLI password\n";
        // The CLI password bypasses 2FA even when it is otherwise required.
        need_totp_ = false;
    } else if (const char* from_env = std::getenv("ZANHOLE_CLI_PW")) {
        // A script can hand the password over without leaving a file behind, and
        // the environment is not part of the process command line.
        password_ = trim(from_env);
        if (verbose) std::cout << "API Authentication: Trying ZANHOLE_CLI_PW\n";
    } else if (verbose) {
        std::cout << "API Authentication: CLI password not available\n";
    }

    if (password_.empty()) {
        // Nobody can answer a prompt without a terminal, so say what is missing
        // rather than waiting for input that will never arrive.
        if (!stdin_is_tty()) {
            std::cout << "API authentication is required and no password is available.\n"
                         "      Create " << cli_password_file
                      << " or set ZANHOLE_CLI_PW.\n";
            return false;
        }
        std::cout << "Please enter your password:\n";
        password_ = read_password("");
    }

    if (need_totp_) {
        if (!stdin_is_tty()) {
            std::cout << "API authentication needs a second factor, which cannot be asked for here.\n"
                         "      Create " << cli_password_file
                      << " (it bypasses the second factor).\n";
            return false;
        }
        std::cout << "Please enter the correct second factor.\n"
                     "(Can be any number if you used the app password)\n";
        std::string line;
        if (!std::getline(std::cin, line)) line.clear();
        totp_ = trim(line);
    }

    authenticate(verbose);

    while (!valid_) {
        if (verbose) {
            if (session_error_ != "null" && !session_error_.empty())
                std::cout << "Error: " << session_error_ << "\n";
            if (session_message_ != "null" && !session_message_.empty())
                std::cout << "Error: " << session_message_ << "\n";
        }
        if (!stdin_is_tty()) {
            std::cout << "API authentication failed and there is no terminal to ask again.\n"
                         "      Check " << cli_password_file << " or ZANHOLE_CLI_PW.\n";
            return false;
        }
        std::cout << (verbose ? "Please enter your Zan-hole password\n"
                              : "Authentication failed. Please enter your Zan-hole password\n");
        password_ = read_password("");
        if (need_totp_) {
            std::cout << "Please enter the correct second factor:\n"
                         "(Can be any number if you used the app password)\n";
            std::string line;
            if (!std::getline(std::cin, line)) line.clear();
            totp_ = trim(line);
        }
        authenticate(verbose);
    }
    return true;
}

void FtlApi::logout(bool verbose) {
    if (valid_ && !sid_.empty() && sid_ != "null") {
        HttpOptions options;
        options.method = "DELETE";
        options.insecure = true;
        options.headers.emplace_back("Accept", "application/json");
        options.headers.emplace_back("sid", sid_);
        HttpResponse response = http_request(url_ + "auth", options);
        if (response.status == 401) {
            std::cout << "Logout attempt without a valid session. Unauthorized!\n";
        } else if (response.status == 204 && verbose) {
            std::cout << "API Logout: " << col::green() << "Success" << col::nc()
                      << " (session deleted)\n";
        }
    } else if (verbose) {
        std::cout << "API Logout: " << col::green() << "Success" << col::nc()
                  << " (no valid session)\n";
    }
    valid_ = false;
    sid_.clear();
}

HttpResponse FtlApi::get(std::string_view endpoint) {
    HttpOptions options;
    options.insecure = true;
    options.headers.emplace_back("Accept", "application/json");
    if (!sid_.empty() && sid_ != "null") options.headers.emplace_back("sid", sid_);
    return http_request(url_ + std::string(endpoint), options);
}

HttpResponse FtlApi::post(std::string_view endpoint, std::string_view body) {
    HttpOptions options;
    options.method = "POST";
    options.insecure = true;
    options.headers.emplace_back("Accept", "application/json");
    if (!sid_.empty() && sid_ != "null") options.headers.emplace_back("sid", sid_);
    options.body = std::string(body);
    return http_request(url_ + std::string(endpoint), options);
}

HttpResponse FtlApi::del(std::string_view endpoint) {
    HttpOptions options;
    options.method = "DELETE";
    options.insecure = true;
    options.headers.emplace_back("Accept", "application/json");
    if (!sid_.empty() && sid_ != "null") options.headers.emplace_back("sid", sid_);
    return http_request(url_ + std::string(endpoint), options);
}

}  // namespace zanhole
