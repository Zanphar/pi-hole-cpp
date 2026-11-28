// HTTP client used by the Zan-hole CLI (API calls and blocklist downloads).
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#pragma once

#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace zanhole {

struct HttpOptions {
    std::string method = "GET";
    std::vector<std::pair<std::string, std::string>> headers;
    std::string body;
    int connect_timeout = 2;
    int timeout = 0;
    bool insecure = true;
    bool follow = true;
    bool compressed = true;
    bool fail_on_error = false;
    std::string etag_save;
    std::string etag_compare;
    std::string if_modified_since_file;
    std::string resolve;  // "host:port:address"
    std::string user_agent;
    std::string output_file;  // keep the body here instead of in memory
    // Keep the response header lines in HttpResponse::headers. Off by default:
    // most callers (blocklist downloads) only need the body.
    bool capture_headers = false;
};

struct HttpResponse {
    long status = 0;
    std::string body;
    std::vector<std::pair<std::string, std::string>> headers;
    std::string error;
    int exit_code = 0;
    bool timed_out = false;

    bool transport_ok() const { return exit_code == 0 && !timed_out; }
    // First response header with this name (case-insensitive), without its
    // trailing line ending. Empty when the header was not sent.
    std::string header(std::string_view name) const;
};

// True when a failed request is worth repeating: no HTTP response arrived at
// all (DNS, connect or transfer error) or the server reported a temporary
// condition. Client errors such as 403 and 404 are final.
bool retryable_http_failure(const HttpResponse& response);

HttpResponse http_request(const std::string& url, const HttpOptions& options = {});
HttpResponse http_get(const std::string& url,
                      const std::vector<std::pair<std::string, std::string>>& headers = {});
std::string curl_version_string();
bool curl_supports(const std::string& feature);

}  // namespace zanhole
