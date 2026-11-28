// HTTP client used by the Zan-hole CLI.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/net.hpp"

#include "zanhole/core.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>

#if defined(ZANHOLE_HAVE_CURL)
#include <curl/curl.h>
#endif

namespace zanhole {

namespace {

long parse_status(const std::string& text) {
    std::string t = trim(text);
    if (t.empty()) return 0;
    try {
        return std::stol(t);
    } catch (...) {
        return 0;
    }
}

HttpResponse curl_cli(const std::string& url, const HttpOptions& options) {
    HttpResponse response;
    auto curl = fsx::which("curl");
    if (!curl) {
        response.exit_code = 127;
        response.error = "curl not found";
        return response;
    }

    const bool keep_body = !options.output_file.empty();
    std::string body_path =
        keep_body ? options.output_file : fsx::temp_file("zanhole-http-", ".body");
    const std::string header_path =
        options.capture_headers ? fsx::temp_file("zanhole-http-", ".headers") : std::string();

    std::vector<std::string> argv{curl->string(), "--silent", "--show-error", "-o", body_path,
                                  "-w", "%{http_code}"};
    if (!header_path.empty()) argv.push_back("-D"), argv.push_back(header_path);
    if (options.follow) argv.push_back("--location");
    if (options.insecure) argv.push_back("--insecure");
    if (options.compressed) argv.push_back("--compressed");
    if (options.fail_on_error) argv.push_back("--fail");
    if (options.connect_timeout > 0) {
        argv.push_back("--connect-timeout");
        argv.push_back(to_str(options.connect_timeout));
    }
    if (options.timeout > 0) {
        argv.push_back("--max-time");
        argv.push_back(to_str(options.timeout));
    }
    if (options.method != "GET") {
        argv.push_back("-X");
        argv.push_back(options.method);
    }
    const bool has_body_method = options.method == "POST" || options.method == "PUT" ||
                                 options.method == "PATCH";
    if (has_body_method || !options.body.empty()) {
        argv.push_back("--data-raw");
        argv.push_back(options.body);
    }
    for (const auto& header : options.headers)
        argv.push_back("-H"), argv.push_back(cat(header.first, ": ", header.second));
    if (!options.etag_save.empty()) {
        argv.push_back("--etag-save");
        argv.push_back(options.etag_save);
        if (fsx::exists(options.etag_compare.empty() ? options.etag_save : options.etag_compare)) {
            argv.push_back("--etag-compare");
            argv.push_back(options.etag_compare.empty() ? options.etag_save
                                                        : options.etag_compare);
        }
    }
    if (!options.if_modified_since_file.empty())
        argv.push_back("-z"), argv.push_back(options.if_modified_since_file);
    if (!options.resolve.empty())
        argv.push_back("--resolve"), argv.push_back(options.resolve);
    if (!options.user_agent.empty())
        argv.push_back("--user-agent"), argv.push_back(options.user_agent);
    argv.push_back(url);

    Proc proc = run(argv);
    response.exit_code = proc.status;
    response.status = parse_status(proc.out);
    response.error = trim(proc.err);
    if (auto data = fsx::read_file(body_path)) response.body = *data;
    if (!keep_body) fsx::remove_file(body_path);
    if (!header_path.empty()) {
        // --dump-header writes every response block when --location follows
        // redirects; keeping them all lets the caller see the final headers.
        if (auto block = fsx::read_file(header_path)) {
            for (const auto& line : split(*block, '\n')) {
                const auto colon = line.find(':');
                if (colon == std::string::npos) continue;
                response.headers.emplace_back(trim(line.substr(0, colon)),
                                              trim(line.substr(colon + 1)));
            }
        }
        fsx::remove_file(header_path);
    }
    return response;
}

#if defined(ZANHOLE_HAVE_CURL)
struct CurlGlobal {
    CurlGlobal() { curl_global_init(CURL_GLOBAL_DEFAULT); }
    ~CurlGlobal() { curl_global_cleanup(); }
};

void ensure_curl() {
    static CurlGlobal global;
    (void)global;
}

std::size_t write_body(char* ptr, std::size_t size, std::size_t nmemb, void* userdata) {
    auto* body = static_cast<std::string*>(userdata);
    body->append(ptr, size * nmemb);
    return size * nmemb;
}

struct HeaderCapture {
    std::string etag;
    bool etag_seen = false;
    bool collect = false;
    std::vector<std::pair<std::string, std::string>> headers;
};

std::size_t capture_header(char* buffer, std::size_t size, std::size_t nitems, void* userdata) {
    auto* capture = static_cast<HeaderCapture*>(userdata);
    std::string_view line(buffer, size * nitems);
    if (capture->collect) {
        // A status line has no colon and is not a header
        const auto colon = line.find(':');
        if (colon != std::string_view::npos)
            capture->headers.emplace_back(trim(line.substr(0, colon)),
                                          trim(line.substr(colon + 1)));
    }
    std::string lowered = lower(line);
    if (starts_with(lowered, "etag:")) {
        capture->etag = trim(line.substr(5));
        capture->etag_seen = true;
    }
    return size * nitems;
}

HttpResponse curl_native(const std::string& url, const HttpOptions& options) {
    ensure_curl();
    HttpResponse response;
    CURL* curl = curl_easy_init();
    if (!curl) {
        response.exit_code = 2;
        response.error = "curl_easy_init failed";
        return response;
    }

    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, options.follow ? 1L : 0L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, options.insecure ? 0L : 1L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, options.insecure ? 0L : 2L);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, static_cast<long>(options.connect_timeout));
    if (options.timeout > 0) curl_easy_setopt(curl, CURLOPT_TIMEOUT, static_cast<long>(options.timeout));
    curl_easy_setopt(curl, CURLOPT_ACCEPT_ENCODING, options.compressed ? "" : nullptr);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_body);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &response.body);
    curl_easy_setopt(curl, CURLOPT_USERAGENT,
                     options.user_agent.empty() ? "zanhole" : options.user_agent.c_str());

    struct curl_slist* headers = nullptr;
    for (const auto& header : options.headers)
        headers = curl_slist_append(headers, cat(header.first, ": ", header.second).c_str());

    if (!options.etag_compare.empty()) {
        if (auto etag = fsx::read_file(options.etag_compare); etag && !trim(*etag).empty())
            headers = curl_slist_append(headers, cat("If-None-Match: ", trim(*etag)).c_str());
    }
    if (!options.if_modified_since_file.empty()) {
        std::error_code ec;
        auto ftime = std::filesystem::last_write_time(options.if_modified_since_file, ec);
        if (!ec) {
            auto sctp = std::chrono::time_point_cast<std::chrono::system_clock::duration>(
                ftime - std::filesystem::file_time_type::clock::now() +
                std::chrono::system_clock::now());
            auto epoch = std::chrono::system_clock::to_time_t(sctp);
            curl_easy_setopt(curl, CURLOPT_TIMECONDITION, CURL_TIMECOND_IFMODSINCE);
            curl_easy_setopt(curl, CURLOPT_TIMEVALUE, static_cast<long>(epoch));
        }
    }
    if (headers) curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);

    struct curl_slist* resolve = nullptr;
    if (!options.resolve.empty())
        resolve = curl_slist_append(resolve, options.resolve.c_str());
    if (resolve) curl_easy_setopt(curl, CURLOPT_RESOLVE, resolve);

    HeaderCapture capture;
    capture.collect = options.capture_headers;
    curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, capture_header);
    curl_easy_setopt(curl, CURLOPT_HEADERDATA, &capture);

    if (options.method != "GET") {
        if (options.method == "POST" || options.method == "PUT" || options.method == "PATCH") {
            curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, options.method.c_str());
            curl_easy_setopt(curl, CURLOPT_POSTFIELDS, options.body.c_str());
            curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE,
                             static_cast<long>(options.body.size()));
        } else {
            curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, options.method.c_str());
        }
    }

    CURLcode code = curl_easy_perform(curl);
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &response.status);
    if (code != CURLE_OK) {
        response.exit_code = static_cast<int>(code);
        response.error = curl_easy_strerror(code);
        response.timed_out = code == CURLE_OPERATION_TIMEDOUT;
    }

    if (options.capture_headers) response.headers = std::move(capture.headers);
    if (!options.etag_save.empty()) {
        // Match curl --etag-save: create the file even when no ETag was sent.
        fsx::write_file(options.etag_save, capture.etag_seen ? capture.etag : "");
    }
    if (!options.output_file.empty()) {
        fsx::write_file(options.output_file, response.body);
        response.body.clear();
    }

    if (resolve) curl_slist_free_all(resolve);
    if (headers) curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    return response;
}
#endif  // ZANHOLE_HAVE_CURL

}  // namespace

std::string HttpResponse::header(std::string_view name) const {
    for (const auto& [key, value] : headers) {
        if (iequals(key, name)) return value;
    }
    return {};
}

HttpResponse http_request(const std::string& url, const HttpOptions& options) {
#if defined(ZANHOLE_HAVE_CURL)
    return curl_native(url, options);
#else
    return curl_cli(url, options);
#endif
}

bool retryable_http_failure(const HttpResponse& response) {
    // No status means curl never reached the server: a failed lookup, a refused
    // connection, a TLS error or a timeout. Those are commonly transient.
    if (response.status == 0) return true;
    switch (response.status) {
        case 408:  // request timeout
        case 425:  // too early
        case 429:  // too many requests
        case 500:  // internal server error
        case 502:  // bad gateway
        case 503:  // service unavailable
        case 504:  // gateway timeout
        case 521:  // Cloudflare: web server is down
        case 522:  // Cloudflare: connection timed out
        case 524:  // Cloudflare: a timeout occurred
            return true;
        default:
            return false;
    }
}

HttpResponse http_get(const std::string& url,
                      const std::vector<std::pair<std::string, std::string>>& headers) {
    HttpOptions options;
    options.headers = headers;
    return http_request(url, options);
}

std::string curl_version_string() {
    auto curl = fsx::which("curl");
    if (!curl) return "";
    Proc proc = run({curl->string(), "--version"});
    auto words = split_ws(proc.out);
    return words.size() > 1 ? words[1] : "";
}

bool curl_supports(const std::string& feature) {
    auto curl = fsx::which("curl");
    if (!curl) return false;
    Proc proc = run({curl->string(), "--help", "all"});
    return contains(proc.out, feature) || contains(proc.err, feature);
}

}  // namespace zanhole
