// Client for the Zan-hole FTL REST API (replaces advanced/Scripts/api.sh).
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#pragma once

#include <string>
#include <string_view>

#include "zanhole/net.hpp"

namespace zanhole {

class FtlApi {
  public:
    // Discovers the API URL through the CHAOS TXT record and tests /auth.
    bool connect();
    // Authenticates, prompting for a password / second factor when required.
    bool login(bool verbose = false);
    void logout(bool verbose = false);

    HttpResponse get(std::string_view endpoint);
    HttpResponse post(std::string_view endpoint, std::string_view body);
    HttpResponse del(std::string_view endpoint);

    const std::string& url() const { return url_; }
    bool needs_auth() const { return need_auth_; }

  private:
    bool authenticate(bool verbose);
    std::string auth_body() const;

    std::string url_;
    bool need_auth_ = false;
    bool need_totp_ = false;
    std::string sid_;
    bool valid_ = false;
    std::string session_error_;
    std::string session_message_;
    std::string password_;
    std::string totp_;
};

// Pretty-prints JSON when valid, otherwise returns the input unchanged.
std::string format_json(std::string_view body, int indent = 2);

}  // namespace zanhole
