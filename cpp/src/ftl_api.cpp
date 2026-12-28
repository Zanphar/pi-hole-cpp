// C++ Zan-hole FTL substitute: minimal REST API compatible with the Zan-hole v6
// endpoints used by the CLI and the web interface.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/ftl.hpp"

#include "ftl_net.hpp"
#if defined(_WIN32)
#include "schannel_tls.hpp"
#endif
#include "zanhole/config.hpp"
#include "zanhole/core.hpp"
#include "zanhole/db.hpp"
#include "zanhole/dns_config.hpp"
#include "zanhole/dns_monitor.hpp"
#include "zanhole/firewall.hpp"
#include "zanhole/gravity.hpp"
#include "zanhole/json.hpp"
#include "zanhole/net_tools.hpp"
#include "zanhole/hash.hpp"
#include "zanhole/platform.hpp"
#include "zanhole/query_store.hpp"
#include "zanhole/totp.hpp"
#include "zanhole/web_admin.hpp"

#if defined(_WIN32)
#include "zanhole/hotspot/config.hpp"
#include <iphlpapi.h>
#include <tlhelp32.h>
#include <wtsapi32.h>
#else
#include <sys/resource.h>
#include <sys/sysinfo.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <iostream>
#include <mutex>
#include <set>
#include <system_error>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#ifndef ZANHOLE_FTL_VERSION
#define ZANHOLE_FTL_VERSION "v6.156.24-cpp"
#endif

namespace zanhole {
namespace {

using ftlnet::close_socket;
using ftlnet::kInvalidSocket;
using ftlnet::socket_t;

struct Request {
    std::string method;
    std::string path;
    std::string query;
    std::vector<std::pair<std::string, std::string>> headers;
    std::string body;
};

struct Response {
    int status = 200;
    std::string body;
    std::string content_type = "application/json";
    std::vector<std::pair<std::string, std::string>> headers;
};

std::string reason_phrase(int status) {
    switch (status) {
        case 200: return "OK";
        case 204: return "No Content";
        case 302: return "Found";
        case 400: return "Bad Request";
        case 401: return "Unauthorized";
        case 403: return "Forbidden";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 413: return "Payload Too Large";
        case 501: return "Not Implemented";
        default: return "Internal Server Error";
    }
}

std::string header_value(const Request& request, std::string_view name) {
    const std::string wanted = lower(name);
    for (const auto& [key, value] : request.headers)
        if (key == wanted) return value;
    return {};
}

std::string cookie_value(const Request& request, std::string_view name) {
    for (const auto& part : split(header_value(request, "cookie"), ';')) {
        const std::string item = trim(part);
        const auto equals = item.find('=');
        if (equals == std::string::npos) continue;
        if (trim(item.substr(0, equals)) == name) return trim(item.substr(equals + 1));
    }
    return {};
}

std::string html_escape(std::string_view text) {
    std::string out;
    out.reserve(text.size());
    for (char c : text) {
        switch (c) {
            case '&': out += "&amp;"; break;
            case '<': out += "&lt;"; break;
            case '>': out += "&gt;"; break;
            case '"': out += "&quot;"; break;
            case '\'': out += "&#39;"; break;
            default: out += c;
        }
    }
    return out;
}

std::string mime_type(std::string_view path) {
    const std::string value = lower(path);
    if (ends_with(value, ".html")) return "text/html; charset=utf-8";
    if (ends_with(value, ".css")) return "text/css; charset=utf-8";
    if (ends_with(value, ".js")) return "application/javascript; charset=utf-8";
    if (ends_with(value, ".json") || ends_with(value, ".webmanifest"))
        return "application/json; charset=utf-8";
    if (ends_with(value, ".svg")) return "image/svg+xml";
    if (ends_with(value, ".png")) return "image/png";
    if (ends_with(value, ".ico")) return "image/x-icon";
    if (ends_with(value, ".woff2")) return "font/woff2";
    if (ends_with(value, ".woff")) return "font/woff";
    if (ends_with(value, ".ttf")) return "font/ttf";
    if (ends_with(value, ".eot")) return "application/vnd.ms-fontobject";
    return "application/octet-stream";
}

// Maps the extensionless Zan-hole URLs (and the legacy .lp URLs used by a few
// links inside the upstream JavaScript) to the generated HTML pages.
std::optional<std::string> admin_page_resource(std::string_view path) {
    std::string value(path);
    if (value == "/admin" || value == "/admin/" || value == "/admin/index.html" ||
        value == "/admin/index.lp") {
        return "index.html";
    }
    if (!starts_with(value, "/admin/")) return std::nullopt;
    std::string name = value.substr(7);
    if (name == "login" || name == "login.html" || name == "login.lp") return "login.html";
    if (ends_with(name, ".lp")) name.resize(name.size() - 3);
    static const std::unordered_map<std::string, std::string> pages = {
        {"index", "index.html"},
        {"queries", "queries.html"},
        {"groups", "groups.html"},
        {"groups/clients", "groups-clients.html"},
        {"groups/domains", "groups-domains.html"},
        {"groups/lists", "groups-lists.html"},
        {"groups-clients", "groups-clients.html"},
        {"groups-domains", "groups-domains.html"},
        {"groups-lists", "groups-lists.html"},
        {"settings", "settings-system.html"},
        {"settings/system", "settings-system.html"},
        {"settings/dns", "settings-dns.html"},
        {"settings/dhcp", "settings-dhcp.html"},
        {"settings/api", "settings-api.html"},
        {"settings/privacy", "settings-privacy.html"},
        {"settings/teleporter", "settings-teleporter.html"},
        {"settings/dnsrecords", "settings-dnsrecords.html"},
        {"settings/all", "settings-all.html"},
        {"hotspot", "hotspot.html"},
        {"gravity", "gravity.html"},
        {"search", "search.html"},
        {"taillog", "taillog.html"},
        {"messages", "messages.html"},
        {"network", "network.html"},
        {"tools", "tools.html"},
        {"admin", "admin.html"},
        {"interfaces", "interfaces.html"},
        {"help", "help.html"},
    };
    const auto found = pages.find(name);
    return found == pages.end() ? std::nullopt : std::optional<std::string>(found->second);
}

int hex_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

std::string percent_decode(std::string_view value) {
    std::string out;
    for (std::size_t i = 0; i < value.size(); ++i) {
        const char c = value[i];
        if (c == '+') {
            out += ' ';
        } else if (c == '%' && i + 2 < value.size()) {
            const int high = hex_value(value[i + 1]);
            const int low = hex_value(value[i + 2]);
            if (high >= 0 && low >= 0) {
                out += static_cast<char>(high * 16 + low);
                i += 2;
            } else {
                out += c;
            }
        } else {
            out += c;
        }
    }
    return out;
}

std::string query_value(const std::string& query, std::string_view key) {
    for (const auto& part : split(query, '&')) {
        auto equals = part.find('=');
        // Browsers percent-encode the brackets of DataTables' search[value],
        // so the name has to be decoded too, not only the value, or that
        // filter never matches and the query page shows unfiltered rows.
        const std::string name =
            percent_decode(equals == std::string::npos ? part : part.substr(0, equals));
        if (name == key)
            return equals == std::string::npos ? std::string() : percent_decode(part.substr(equals + 1));
    }
    return {};
}

// Collapses repeated slashes so "api//stats/summary" matches a route.
std::string normalize_path(std::string_view path) {
    std::string out;
    for (char c : path) {
        if (c == '/' && !out.empty() && out.back() == '/') continue;
        out += c;
    }
    while (out.size() > 1 && out.back() == '/') out.pop_back();
    return out;
}

// One accepted HTTP connection. HTTPS connections decrypt and encrypt through
// Schannel; plain HTTP connections use the socket directly.
struct Connection {
    socket_t socket = kInvalidSocket;
#if defined(_WIN32)
    std::unique_ptr<schannel::Server::Connection> tls;
#endif

    int read(char* data, int length) {
#if defined(_WIN32)
        if (tls) return tls->read(data, length);
#endif
        return recv(socket, data, length, 0);
    }

    bool write(const char* data, std::size_t length) {
#if defined(_WIN32)
        if (tls) return tls->write(data, length);
#endif
        return ftlnet::send_all(socket, data, length);
    }
};

bool read_http_request(Connection& conn, Request& request) {
    std::string data;
    char buffer[2048];
    std::size_t header_end = std::string::npos;
    while (data.size() < 65536) {
        int received = conn.read(buffer, static_cast<int>(sizeof(buffer)));
        if (received <= 0) return false;
        data.append(buffer, static_cast<std::size_t>(received));
        header_end = data.find("\r\n\r\n");
        if (header_end != std::string::npos) break;
    }
    if (header_end == std::string::npos) return false;

    const std::string head = data.substr(0, header_end);
    std::string remainder = data.substr(header_end + 4);
    const auto lines = split(head, '\n');
    if (lines.empty()) return false;
    const auto request_line = split_ws(trim(lines[0]));
    if (request_line.size() < 2) return false;

    request.method = request_line[0];
    const std::string target = request_line[1];
    auto question = target.find('?');
    request.path = question == std::string::npos ? target : target.substr(0, question);
    request.query = question == std::string::npos ? std::string() : target.substr(question + 1);

    for (std::size_t i = 1; i < lines.size(); ++i) {
        const std::string line = rtrim(lines[i]);
        if (line.empty()) continue;
        auto colon = line.find(':');
        if (colon == std::string::npos) continue;
        request.headers.emplace_back(lower(trim(line.substr(0, colon))),
                                     trim(line.substr(colon + 1)));
    }

    long long content_length = 0;
    parse_ll(header_value(request, "content-length"), content_length);
    if (content_length < 0 || content_length > 33554432) return false;
    request.body = remainder;
    while (request.body.size() < static_cast<std::size_t>(content_length)) {
        int received = conn.read(buffer, static_cast<int>(sizeof(buffer)));
        if (received <= 0) break;
        request.body.append(buffer, static_cast<std::size_t>(received));
    }
    if (request.body.size() > static_cast<std::size_t>(content_length))
        request.body.resize(static_cast<std::size_t>(content_length));
    return true;
}

std::string http_wire(const Response& response) {
    std::string wire = cat("HTTP/1.1 ", response.status, " ", reason_phrase(response.status),
                           "\r\n", "Content-Type: ", response.content_type, "\r\n",
                           "Content-Length: ", response.body.size(), "\r\n",
                           "Cache-Control: no-store\r\n",
                           "Access-Control-Allow-Origin: *\r\n",
                           "Access-Control-Allow-Headers: Content-Type, X-FTL-SID, sid, Authorization\r\n",
                           "Access-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE, OPTIONS\r\n");
    for (const auto& [name, value] : response.headers)
        wire += name + ": " + value + "\r\n";
    wire += "Connection: close\r\n\r\n";
    wire += response.body;
    return wire;
}

// Server-sent events for the sidebar status, consumed by footer.js through
// EventSource. Streaming responses are written directly instead of going
// through Response, which always carries a Content-Length.
constexpr std::string_view kStatusStreamPath = "/api/dns/blocking/stream";

bool is_status_stream_request(const Request& request) {
    return upper(request.method) == "GET" &&
           normalize_path(request.path) == kStatusStreamPath;
}

// A gravity update writes its log line by line; the page reads the response as
// a stream, so the update is visible while it runs instead of appearing at the
// end. This uses chunked transfer coding instead of a Content-Length body.
constexpr std::string_view kGravityStreamPath = "/api/action/gravity";

bool is_gravity_stream_request(const Request& request) {
    return upper(request.method) == "POST" &&
           normalize_path(request.path) == kGravityStreamPath;
}

// ping, traceroute and netstat print progressively, so the Tools page reads
// their output as a stream instead of waiting for the command to finish.
constexpr std::string_view kToolsStreamPath = "/api/tools/stream";

bool is_tools_stream_request(const Request& request) {
    return upper(request.method) == "POST" && normalize_path(request.path) == kToolsStreamPath;
}

Json make_error(const std::string& key, const std::string& message) {
    Json root = Json::object();
    Json error = Json::object();
    error.set("key", key);
    error.set("message", message);
    error.set("hint", Json());
    root.set("error", error);
    return root;
}

double elapsed_ms(std::chrono::steady_clock::time_point start) {
    return std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - start)
        .count();
}

// ---------------------------------------------------------------------------
// Host and process metrics reported by /api/info/system and /api/info/ftl
// ---------------------------------------------------------------------------
const std::chrono::steady_clock::time_point kProcessStart = std::chrono::steady_clock::now();

long long process_id_value() {
#if defined(_WIN32)
    return static_cast<long long>(GetCurrentProcessId());
#else
    return static_cast<long long>(getpid());
#endif
}

long long process_uptime_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now() - kProcessStart)
        .count();
}

struct CpuTimes {
    unsigned long long idle = 0;
    unsigned long long total = 0;
    bool valid = false;
};

CpuTimes read_cpu_times() {
    CpuTimes times;
#if defined(_WIN32)
    FILETIME idle_time{};
    FILETIME kernel_time{};
    FILETIME user_time{};
    if (!GetSystemTimes(&idle_time, &kernel_time, &user_time)) return times;
    auto to_u64 = [](const FILETIME& value) {
        return (static_cast<unsigned long long>(value.dwHighDateTime) << 32) |
               value.dwLowDateTime;
    };
    times.idle = to_u64(idle_time);
    times.total = to_u64(kernel_time) + to_u64(user_time);
    times.valid = true;
#else
    auto stat = fsx::read_file("/proc/stat");
    if (!stat) return times;
    auto lines = split(*stat, '\n');
    if (lines.empty()) return times;
    auto fields = split_ws(lines[0]);
    if (fields.size() < 5) return times;
    for (std::size_t i = 1; i < fields.size(); ++i) {
        long long value = 0;
        if (!parse_ll(fields[i], value)) continue;
        times.total += static_cast<unsigned long long>(value);
        if (i == 4 || i == 5) times.idle += static_cast<unsigned long long>(value);
    }
    times.valid = true;
#endif
    return times;
}

// Baseline captured at process start so the very first sample already reports
// an average instead of 0%.
const CpuTimes kInitialCpuTimes = read_cpu_times();

double system_cpu_percent() {
    const CpuTimes current = read_cpu_times();
    if (!current.valid) return 0.0;
    static CpuTimes previous = kInitialCpuTimes;
    static std::mutex mutex;
    std::lock_guard<std::mutex> lock(mutex);
    double percent = 0.0;
    if (previous.valid && current.total > previous.total) {
        const double idle_delta = static_cast<double>(current.idle - previous.idle);
        const double total_delta = static_cast<double>(current.total - previous.total);
        if (total_delta > 0.0) percent = 100.0 * (1.0 - idle_delta / total_delta);
    }
    previous = current;
    if (percent < 0.0) percent = 0.0;
    if (percent > 100.0) percent = 100.0;
    return percent;
}

struct MemoryTotals {
    long long total_kb = 0;
    long long used_kb = 0;
    long long swap_total_kb = 0;
    long long swap_used_kb = 0;
};

MemoryTotals system_memory() {
    MemoryTotals totals;
#if defined(_WIN32)
    MEMORYSTATUSEX status{};
    status.dwLength = sizeof(status);
    if (!GlobalMemoryStatusEx(&status)) return totals;
    totals.total_kb = static_cast<long long>(status.ullTotalPhys / 1024);
    totals.used_kb =
        static_cast<long long>((status.ullTotalPhys - status.ullAvailPhys) / 1024);
    const unsigned long long page_total = status.ullTotalPageFile > status.ullTotalPhys
                                              ? status.ullTotalPageFile - status.ullTotalPhys
                                              : 0;
    const unsigned long long page_avail = status.ullAvailPageFile > status.ullAvailPhys
                                              ? status.ullAvailPageFile - status.ullAvailPhys
                                              : 0;
    totals.swap_total_kb = static_cast<long long>(page_total / 1024);
    totals.swap_used_kb =
        static_cast<long long>((page_total > page_avail ? page_total - page_avail : 0) / 1024);
#else
    struct sysinfo info {};
    if (sysinfo(&info) != 0) return totals;
    const unsigned long long unit = info.mem_unit ? info.mem_unit : 1;
    totals.total_kb = static_cast<long long>(info.totalram * unit / 1024);
    totals.used_kb = totals.total_kb - static_cast<long long>(info.freeram * unit / 1024);
    totals.swap_total_kb = static_cast<long long>(info.totalswap * unit / 1024);
    totals.swap_used_kb =
        static_cast<long long>((info.totalswap - info.freeswap) * unit / 1024);
#endif
    if (totals.used_kb < 0) totals.used_kb = 0;
    if (totals.swap_used_kb < 0) totals.swap_used_kb = 0;
    return totals;
}

int cpu_count() {
#if defined(_WIN32)
    SYSTEM_INFO info{};
    GetSystemInfo(&info);
    return static_cast<int>(info.dwNumberOfProcessors);
#else
    const long count = sysconf(_SC_NPROCESSORS_ONLN);
    return count > 0 ? static_cast<int>(count) : 1;
#endif
}

int process_count() {
#if defined(_WIN32)
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32 entry{};
    entry.dwSize = sizeof(entry);
    int count = 0;
    if (Process32First(snapshot, &entry)) {
        do {
            ++count;
        } while (Process32Next(snapshot, &entry));
    }
    CloseHandle(snapshot);
    return count;
#else
    int count = 0;
    std::error_code error;
    for (auto it = std::filesystem::directory_iterator("/proc", error);
         !error && it != std::filesystem::directory_iterator(); ++it) {
        const std::string name = it->path().filename().string();
        if (!name.empty() &&
            std::all_of(name.begin(), name.end(),
                        [](char c) { return std::isdigit(static_cast<unsigned char>(c)) != 0; }))
            ++count;
    }
    return count;
#endif
}

// CPU percentage and resident memory of this process since the previous call.
void process_usage(double& cpu_percent, long long& memory_kb) {
    cpu_percent = 0.0;
    memory_kb = 0;
    const auto now = std::chrono::steady_clock::now();
    double cpu_seconds = 0.0;
#if defined(_WIN32)
    FILETIME creation{};
    FILETIME exit_time{};
    FILETIME kernel_time{};
    FILETIME user_time{};
    if (GetProcessTimes(GetCurrentProcess(), &creation, &exit_time, &kernel_time, &user_time)) {
        auto to_u64 = [](const FILETIME& value) {
            return (static_cast<unsigned long long>(value.dwHighDateTime) << 32) |
                   value.dwLowDateTime;
        };
        cpu_seconds = static_cast<double>(to_u64(kernel_time) + to_u64(user_time)) / 1e7;
    }
    struct ProcessMemoryCounters {
        DWORD cb;
        DWORD page_fault_count;
        std::size_t peak_working_set_size;
        std::size_t working_set_size;
        std::size_t quota_peak_paged_pool_usage;
        std::size_t quota_paged_pool_usage;
        std::size_t quota_peak_non_paged_pool_usage;
        std::size_t quota_non_paged_pool_usage;
        std::size_t pagefile_usage;
        std::size_t peak_pagefile_usage;
    };
    using GetProcessMemoryInfoFn = BOOL(WINAPI*)(HANDLE, ProcessMemoryCounters*, DWORD);
    GetProcessMemoryInfoFn memory_info = nullptr;
    if (HMODULE kernel = GetModuleHandleW(L"kernel32.dll"))
        memory_info = reinterpret_cast<GetProcessMemoryInfoFn>(
            GetProcAddress(kernel, "K32GetProcessMemoryInfo"));
    if (!memory_info) {
        if (HMODULE psapi = LoadLibraryW(L"psapi.dll"))
            memory_info = reinterpret_cast<GetProcessMemoryInfoFn>(
                GetProcAddress(psapi, "GetProcessMemoryInfo"));
    }
    if (memory_info) {
        ProcessMemoryCounters counters{};
        counters.cb = sizeof(counters);
        if (memory_info(GetCurrentProcess(), &counters, sizeof(counters)))
            memory_kb = static_cast<long long>(counters.working_set_size / 1024);
    }
#else
    struct rusage usage {};
    if (getrusage(RUSAGE_SELF, &usage) == 0) {
        cpu_seconds = static_cast<double>(usage.ru_utime.tv_sec + usage.ru_stime.tv_sec) +
                      static_cast<double>(usage.ru_utime.tv_usec + usage.ru_stime.tv_usec) / 1e6;
    }
    if (auto statm = fsx::read_file("/proc/self/statm")) {
        auto fields = split_ws(*statm);
        long long pages = 0;
        if (fields.size() > 1 && parse_ll(fields[1], pages) && pages > 0) {
            long page_size = sysconf(_SC_PAGESIZE);
            if (page_size <= 0) page_size = 4096;
            memory_kb = pages * page_size / 1024;
        }
    }
#endif
    static std::mutex mutex;
    static std::chrono::steady_clock::time_point previous_time;
    static double previous_cpu = 0.0;
    static bool valid = false;
    std::lock_guard<std::mutex> lock(mutex);
    if (valid) {
        const double wall = std::chrono::duration<double>(now - previous_time).count();
        if (wall > 0.0) cpu_percent = 100.0 * (cpu_seconds - previous_cpu) / wall;
    } else {
        // First sample: report the average since the process started instead of
        // an unhelpful 0%.
        const double lifetime = std::chrono::duration<double>(now - kProcessStart).count();
        if (lifetime > 0.0) cpu_percent = 100.0 * cpu_seconds / lifetime;
    }
    previous_time = now;
    previous_cpu = cpu_seconds;
    valid = true;
    if (cpu_percent < 0.0) cpu_percent = 0.0;
}

// Queries per second over the last minute, as shown in the web interface.
double query_frequency(FtlState& state) {
    const long long cutoff = fsx::now_epoch() - 60;
    long long recent = 0;
    std::lock_guard<std::mutex> lock(state.history_mutex);
    for (auto it = state.history.rbegin(); it != state.history.rend(); ++it) {
        if (it->timestamp < cutoff) break;
        ++recent;
    }
    return static_cast<double>(recent) / 60.0;
}

long long gravity_count(const std::string& sql, long long fallback) {
    const std::string database = cfg::gravity_db();
    if (!Db::sqlite_available() || !fsx::is_file(database)) return fallback;
    Db db(database);
    auto value = db.integer(sql);
    return value ? *value : fallback;
}

int list_type(const std::string& type, const std::string& kind) {
    const std::string type_name = lower(type);
    const bool allow = type_name == "allow" || type_name == "white" || type_name == "whitelist";
    const bool deny = type_name == "deny" || type_name == "black" || type_name == "blacklist";
    if (!allow && !deny) return -1;
    const std::string kind_name = lower(kind);
    if (kind_name == "regex") return allow ? 2 : 3;
    if (kind_name == "exact") return allow ? 0 : 1;
    return -1;
}

std::string list_type_name(int type) { return type == 0 || type == 2 ? "allow" : "deny"; }
std::string list_kind_name(int type) { return type == 2 || type == 3 ? "regex" : "exact"; }

std::string log_file() {
    std::string configured = cfg::dnsmasq_log();
    if (!configured.empty()) return configured;
    return paths::log_dir() + (platform::is_windows() ? "\\zanhole.log" : "/zanhole.log");
}

void persist_add(const std::string& rule, int type) {
    const std::string database = cfg::gravity_db();
    if (!Db::sqlite_available() || !fsx::is_file(database)) return;
    Db db(database);
    const std::string now = to_str(fsx::now_epoch());
    db.exec(cat("INSERT OR IGNORE INTO domainlist "
                "(domain, type, enabled, date_added, date_modified, comment) VALUES (",
                Db::quote(rule), ", ", type, ", 1, ", now, ", ", now, ", NULL);"));
}

void persist_remove(const std::string& rule, int type) {
    const std::string database = cfg::gravity_db();
    if (!Db::sqlite_available() || !fsx::is_file(database)) return;
    Db db(database);
    db.exec(cat("DELETE FROM domainlist WHERE domain = ", Db::quote(rule), " AND type = ", type,
                ";"));
}

void persist_update(const std::string& rule, int old_type, int new_type, bool enabled,
                    const std::string& comment, const std::vector<int>& groups) {
    const std::string database = cfg::gravity_db();
    if (!Db::sqlite_available() || !fsx::is_file(database)) return;
    Db db(database);
    const std::string now = to_str(fsx::now_epoch());
    const std::string comment_sql = trim(comment).empty() ? "NULL" : Db::quote(comment);
    if (old_type != new_type)
        db.exec(cat("DELETE FROM domainlist WHERE domain = ", Db::quote(rule),
                    " AND type = ", old_type, ";"));
    db.exec(cat("INSERT OR IGNORE INTO domainlist "
                "(domain, type, enabled, date_added, date_modified, comment) VALUES (",
                Db::quote(rule), ", ", new_type, ", ", enabled ? 1 : 0, ", ", now, ", ", now,
                ", ", comment_sql, ");"));
    db.exec(cat("UPDATE domainlist SET enabled = ", enabled ? 1 : 0, ", date_modified = ", now,
                ", comment = ", comment_sql, " WHERE domain = ", Db::quote(rule),
                " AND type = ", new_type, ";"));
    // Replace the group assignments so changes made in the web interface
    // survive a reload of the blocking engine.
    db.exec(cat("DELETE FROM domainlist_by_group WHERE domainlist_id IN "
                "(SELECT id FROM domainlist WHERE domain = ",
                Db::quote(rule), " AND type = ", new_type, ");"));
    for (int group : groups) {
        db.exec(cat("INSERT OR IGNORE INTO domainlist_by_group (domainlist_id, group_id) "
                    "SELECT id, ",
                    group, " FROM domainlist WHERE domain = ", Db::quote(rule),
                    " AND type = ", new_type, ";"));
    }
}

std::string configured_password() {
    std::string value = cfg::file_get("webserver.api.password");
    return value == "null" ? std::string() : value;
}

// The username is optional: without one the login page only asks for the
// password. "null" is how zanhole.toml stores an unset string.
std::string configured_username() {
    std::string value = cfg::file_get("webserver.api.username");
    return value == "null" ? std::string() : value;
}

// Base32 secret of the second factor, or empty when 2FA is disabled.
std::string configured_totp_secret() {
    std::string value = trim(cfg::file_get("webserver.api.totp_secret"));
    if (value == "null") value.clear();
    return value;
}

// Stored hash of the application password, or empty when none is configured.
// App passwords let API clients authenticate without a TOTP code; the plain
// password is never kept, only this PBKDF2 hash.
std::string configured_app_pwhash() {
    std::string value = trim(cfg::file_get("webserver.api.app_pwhash"));
    if (value == "null") value.clear();
    return value;
}

bool valid_app_pwhash(const std::string& stored) {
    const auto parts = split(stored, '$');
    if (parts.size() != 4 || parts[0] != "sha256") return false;
    long long iterations = 0;
    if (!parse_ll(parts[1], iterations) || iterations < 1000 || iterations > 10000000)
        return false;
    if (parts[2].size() != 32 || parts[3].size() != 64) return false;
    for (char c : parts[2] + parts[3])
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    return true;
}

// zanhole.toml stores lists as JSON-like TOML arrays. The UI sends a real JSON
// array, so keep a small parser for values read back from the file.
std::vector<std::string> string_list(std::string raw) {
    raw = trim(raw);
    if (raw.size() >= 2 && raw.front() == '[' && raw.back() == ']')
        raw = raw.substr(1, raw.size() - 2);
    std::vector<std::string> values;
    std::string current;
    bool quoted = false;
    bool escaped = false;
    for (char c : raw) {
        if (quoted) {
            if (escaped) {
                current += c;
                escaped = false;
            } else if (c == '\\') {
                escaped = true;
            } else if (c == '"') {
                quoted = false;
            } else {
                current += c;
            }
        } else if (c == '"') {
            quoted = true;
        } else if (c == ',') {
            current = trim(current);
            if (!current.empty()) values.push_back(current);
            current.clear();
        } else {
            current += c;
        }
    }
    current = trim(current);
    if (!current.empty()) values.push_back(current);
    return values;
}

std::string toml_string(std::string_view value) {
    std::string out = "\"";
    for (char c : value) {
        if (c == '\\' || c == '"') out += '\\';
        out += c;
    }
    out += '"';
    return out;
}

std::string dhcp_lease_file();

std::string toml_array(const std::vector<std::string>& values) {
    std::string out = "[ ";
    for (std::size_t i = 0; i < values.size(); ++i) {
        if (i > 0) out += ", ";
        out += toml_string(values[i]);
    }
    out += " ]";
    return out;
}

Json upstream_json() {
    Json values = Json::array();
    std::vector<std::string> upstreams = string_list(cfg::file_get("dns.upstreams"));
    if (upstreams.empty()) upstreams = {"1.1.1.1", "1.0.0.1"};
    for (const auto& upstream : upstreams) values.push_back(upstream);
    return values;
}

Json dns_record_json(const char* key) {
    Json values = Json::array();
    for (const auto& record : string_list(cfg::file_get(key))) values.push_back(record);
    return values;
}

Json monitored_adapters_json() {
    Json values = Json::array();
    for (const auto& adapter : dnsmon::watched_adapters()) values.push_back(adapter);
    return values;
}

bool config_bool(const char* key, bool fallback) {
    const std::string value = trim(cfg::file_get(key));
    if (value.empty() || value == "null") return fallback;
    return iequals(value, "true");
}

std::string config_text(const char* key, const std::string& fallback = {}) {
    const std::string value = cfg::file_get(key);
    if (value.empty() || value == "null") return fallback;
    return value;
}

long long config_int(const char* key, long long fallback) {
    long long value = 0;
    if (parse_ll(trim(cfg::file_get(key)), value)) return value;
    return fallback;
}

// A client name is one short label: no spaces or line breaks, because it is
// shown next to the address in the query log and edited in the Clients table.
std::string client_name_problem(const std::string& name) {
    if (name.size() > 255) return "Client names must be at most 255 characters";
    if (name.find_first_of(" \t\r\n") != std::string::npos)
        return "Client names must not contain spaces or line breaks";
    return {};
}

// One name assigned in the client table. The selector is whatever the entry is
// keyed by: an address, a subnet in CIDR notation, a MAC address or a host name.
struct ClientName {
    std::string selector;
    std::string name;
};

// MAC addresses are written with colons, dashes, dots or nothing at all
// depending on who created the entry, so they are compared as bare hex digits.
// Anything that is not a 48-bit hardware address yields an empty string, which
// is what keeps a host name out of the MAC comparison.
std::string mac_key(const std::string& value) {
    std::string key;
    for (char c : value) {
        const unsigned char byte = static_cast<unsigned char>(c);
        if (std::isxdigit(byte))
            key += static_cast<char>(std::tolower(byte));
        else if (c == ':' || c == '-' || c == '.' || c == ' ')
            continue;
        else
            return {};
    }
    return key.size() == 12 ? key : std::string();
}

// The name for one client address. An assignment in the client table wins over
// the name a record or lease gives the address, with the preference the Clients
// page documents: the address itself, then the narrowest subnet that contains
// it, then a MAC address, then a host name, then the interface the query
// arrived on.
std::string client_name_for(const std::string& address, const std::string& interface_name,
                            const std::vector<ClientName>& assigned,
                            const std::unordered_map<std::string, LocalClientIdentity>& known) {
    const std::string key = lower(trim(address));
    const auto identity = known.find(trim(address));
    std::string subnet_name;
    long long subnet_prefix = -1;
    std::string mac_name;
    std::string host_name;
    std::string interface_match;
    const std::string hardware =
        identity == known.end() ? std::string() : mac_key(identity->second.hardware);
    const std::string known_name =
        identity == known.end() ? std::string() : lower(identity->second.name);
    for (const auto& rule : assigned) {
        const std::string selector = trim(rule.selector);
        if (lower(selector) == key) return rule.name;
        const auto slash = selector.find('/');
        if (slash != std::string::npos) {
            long long prefix = 0;
            if (parse_ll(trim(selector.substr(slash + 1)), prefix) &&
                address_in_subnet(address, selector) && prefix > subnet_prefix) {
                subnet_prefix = prefix;
                subnet_name = rule.name;
            }
            continue;
        }
        // A client entry for a whole interface is written ":eth0" / ":Ethernet".
        if (selector.front() == ':' && selector.size() > 1) {
            if (interface_match.empty() && !interface_name.empty() &&
                iequals(selector.substr(1), interface_name))
                interface_match = rule.name;
            continue;
        }
        if (identity == known.end()) continue;
        const std::string rule_mac = mac_key(selector);
        if (!rule_mac.empty()) {
            if (!hardware.empty() && rule_mac == hardware && mac_name.empty())
                mac_name = rule.name;
            continue;
        }
        if (!known_name.empty() && lower(selector) == known_name && host_name.empty())
            host_name = rule.name;
    }
    if (!subnet_name.empty()) return subnet_name;
    if (!mac_name.empty()) return mac_name;
    if (!host_name.empty()) return host_name;
    if (!interface_match.empty()) return interface_match;
    return identity == known.end() ? std::string() : identity->second.name;
}

// The interface a client entry's queries arrive on. An entry can cover several
// addresses (a subnet, a MAC address or a host name), so the address of its
// newest query decides. `recent` holds one pair per seen address, newest first.
std::string client_entry_interface(
    const std::string& selector,
    const std::vector<std::pair<std::string, std::string>>& recent,
    const std::unordered_map<std::string, LocalClientIdentity>& known) {
    const std::string wanted = trim(selector);
    const std::string rule_mac = mac_key(wanted);
    const bool subnet = wanted.find('/') != std::string::npos;
    for (const auto& [address, interface_name] : recent) {
        if (address == wanted) return interface_name;
        if (subnet) {
            if (address_in_subnet(address, wanted)) return interface_name;
            continue;
        }
        const auto identity = known.find(address);
        if (identity == known.end()) continue;
        if (!rule_mac.empty()) {
            if (mac_key(identity->second.hardware) == rule_mac) return interface_name;
            continue;
        }
        if (iequals(wanted, identity->second.name)) return interface_name;
    }
    return {};
}

// Session lifetime in seconds. Requests slide the deadline forward, so an open
// dashboard (which polls continuously) keeps its session alive. Mirrors
// webserver.session.timeout, falling back to Zan-hole's 30 minute default.
long long session_seconds() {
    const long long configured = config_int("webserver.session.timeout", 1800);
    return configured > 0 ? configured : 1800;
}

// Themes shipped with the embedded web interface. The pages reference the
// default stylesheet directly, so the configured theme is substituted into
// the HTML when it is served and validated when it is changed through the API.
const std::vector<std::pair<std::string, std::string>>& theme_options() {
    static const std::vector<std::pair<std::string, std::string>> options = {
        {"default-auto", "Default (auto)"},     {"default-light", "Default (light)"},
        {"default-dark", "Default (dark)"},     {"default-darker", "Default (darker)"},
        {"high-contrast", "High contrast"},      {"high-contrast-dark", "High contrast (dark)"},
        {"lcars", "LCARS"},
    };
    return options;
}

std::string configured_theme() {
    const std::string configured = trim(cfg::file_get("webserver.interface.theme"));
    for (const auto& option : theme_options()) {
        if (option.first == configured) return configured;
    }
    return "default-auto";
}

// Browsers keep the scripts and styles an open tab has already loaded.  The
// running binary's build stamp is appended to every local asset URL while
// serving HTML so a deploy makes each page load a new, uncached copy.
std::string asset_version() {
    static const std::string version = [] {
        std::error_code error;
        const auto stamp = std::filesystem::last_write_time(platform::self_exe(), error);
        if (error) return std::string("0");
        // File clocks do not share the Unix epoch on every platform, so fold the
        // build stamp into a short decimal token.  Rebuilding the embedded
        // assets relinks the binary and therefore changes the token.
        auto hash = static_cast<unsigned long long>(stamp.time_since_epoch().count());
        hash ^= hash >> 33;
        hash *= 0xff51afd7ed558ccdULL;
        hash ^= hash >> 33;
        return std::to_string(hash % 1000000000000ULL);
    }();
    return version;
}

// Returns an empty string when the webserver.port value names usable
// listeners, each a port number optionally followed by the s (TLS), o
// (optional) or r (redirect) flags and preceded by an optional listen address.
std::string web_ports_problem(const std::string& value) {
    const std::string message =
        "Web server port must be a number optionally followed by 's' for HTTPS"
        ", e.g. 80o,443os";
    if (trim(value).empty()) return message;
    for (const auto& raw : split(value, ',')) {
        std::string entry = trim(raw);
        while (!entry.empty() && std::string("sSoOrR").find(entry.back()) != std::string::npos)
            entry.pop_back();
        std::size_t digits = entry.size();
        while (digits > 0 && std::isdigit(static_cast<unsigned char>(entry[digits - 1])))
            --digits;
        long long number = 0;
        if (digits == entry.size() || !parse_ll(entry.substr(digits), number) || number < 1 ||
            number > 65535)
            return message;
    }
    return {};
}

#if defined(_WIN32)
// Keeps the firewall rule the installer creates in step with the configured
// web server ports, limited to the local network like the rule itself. One
// rule covers every port, so a list of listeners needs a single call.
void update_web_firewall_rule(const std::string& ports) {
    std::string list;
    for (const auto& entry : parse_webserver_ports(ports)) {
        if (!list.empty()) list += ",";
        list += to_str(entry.port);
    }
    if (list.empty()) return;
    run({"netsh", "advfirewall", "firewall", "delete", "rule", "name=Zan-hole Web Interface"},
        "", true);
    run({"netsh", "advfirewall", "firewall", "add", "rule", "name=Zan-hole Web Interface",
         "dir=in", "action=allow", "protocol=TCP", "localport=" + list,
         "remoteip=localsubnet", "profile=any", "enable=yes"},
        "", true);
}
#endif

void version_web_assets(std::string& html) {
    static const std::string suffix = "?v=" + asset_version();
    static const char* const attributes[] = {"href=\"", "src=\""};
    for (const char* attribute : attributes) {
        std::size_t at = 0;
        while ((at = html.find(attribute, at)) != std::string::npos) {
            const std::size_t start = at + std::strlen(attribute);
            const std::size_t end = html.find('"', start);
            if (end == std::string::npos) break;
            const std::string url = html.substr(start, end - start);
            if (url.rfind("/admin/", 0) == 0 && url.find('?') == std::string::npos &&
                (ends_with(url, ".css") || ends_with(url, ".js"))) {
                html.insert(end, suffix);
                at = end + suffix.size();
            } else {
                at = end + 1;
            }
        }
    }
}

// Stylesheets pull in other stylesheets (the auto theme imports the light and
// dark variants), so those relative imports need the same build stamp.
void version_css_imports(std::string& css) {
    static const std::string suffix = "?v=" + asset_version();
    static const std::string marker = "@import \"";
    std::size_t at = 0;
    while ((at = css.find(marker, at)) != std::string::npos) {
        const std::size_t start = at + marker.size();
        const std::size_t end = css.find('"', start);
        if (end == std::string::npos) break;
        const std::string url = css.substr(start, end - start);
        const bool remote = url.find("://") != std::string::npos || url.rfind("//", 0) == 0 ||
                            url.rfind("data:", 0) == 0;
        if (!remote && url.find('?') == std::string::npos && ends_with(url, ".css")) {
            css.insert(end, suffix);
            at = end + suffix.size();
        } else {
            at = end + 1;
        }
    }
}

// The upstream templates get the API and web-root bases from the PHP layer this
// port replaces. Supply them here, otherwise the pages resolve their requests
// against "/admin/undefined/", which leaves lists like the client suggestions
// empty and makes their buttons do nothing. Every HTML route needs this, not
// only the page routes.
void inject_web_datasets(std::string& html) {
    if (html.find("data-apiurl=") != std::string::npos) return;
    const std::size_t body = html.find("<body");
    if (body == std::string::npos) return;
    html.insert(body + 5, " data-apiurl=\"/api\" data-webhome=\"" +
                              html_escape(cfg::webhome()) + "\"");
}

// The embedded pages reference the default stylesheet and body class directly.
// Rewrite both while serving HTML so the configured theme (and boxed layout)
// applies without post-processing the files on disk.
void apply_web_theme(std::string& html, bool tls) {
    if (tls) html = replace_all(html, "data-tls=\"false\"", "data-tls=\"true\"");
    const std::string theme = configured_theme();
    if (theme != "default-auto") {
        for (std::size_t at = html.find("default-auto"); at != std::string::npos;
             at = html.find("default-auto", at + theme.size())) {
            html.replace(at, 12, theme);
        }
    }
    if (cfg::file_get("webserver.interface.boxed") == "true" &&
        html.find("layout-boxed") == std::string::npos) {
        const std::size_t body = html.find("<body class=\"");
        if (body != std::string::npos) html.insert(body + 13, "layout-boxed ");
    }
    // The modern skin loads after the theme so it can restyle the default
    // light/dark palettes.  The dedicated themes (lcars, high contrast) keep
    // their own look and are left untouched.  theme.js runs in the head as
    // well and applies the palette the browser remembered before the first
    // paint, so switching between light and dark does not flash.
    if (theme.rfind("default-", 0) == 0 && html.find("style/modern.css") == std::string::npos) {
        const std::size_t head = html.find("</head>");
        if (head != std::string::npos) {
            html.insert(head,
                        "<link rel=\"stylesheet\" href=\"/admin/style/modern.css\">"
                        "<script src=\"/admin/scripts/js/theme.js\"></script>");
        }
    }
}

// Landing page served on the web root. The upstream project redirects to the
// admin interface here; the port keeps a visible status page so the engine,
// the API location and the licensing are obvious without signing in.
std::string status_page_html(const std::string& host, long long queries_today,
                             long long blocked_today) {
    std::string html = R"HTML(<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Zan-hole FTL (C++ port)</title>
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    min-height: 100vh;
    display: grid;
    place-items: center;
    padding: 2rem 1rem;
    color: #e9edff;
    font-family: "Segoe UI", system-ui, -apple-system, sans-serif;
    background:
      radial-gradient(1100px 520px at 12% -10%, rgba(255, 61, 87, 0.30), transparent 62%),
      radial-gradient(900px 480px at 105% 8%, rgba(64, 140, 255, 0.26), transparent 58%),
      linear-gradient(160deg, #070a16 0%, #0d1226 46%, #05070f 100%);
    background-attachment: fixed;
  }
  body::before {
    content: "";
    position: fixed;
    inset: 0;
    pointer-events: none;
    background-image:
      linear-gradient(rgba(140, 165, 255, 0.06) 1px, transparent 1px),
      linear-gradient(90deg, rgba(140, 165, 255, 0.06) 1px, transparent 1px);
    background-size: 44px 44px;
    mask-image: radial-gradient(circle at 50% 40%, #000 0%, transparent 78%);
  }
  .card {
    position: relative;
    width: min(740px, 94vw);
    padding: 2.7rem 2.5rem 2rem;
    border-radius: 24px;
    background: linear-gradient(180deg, rgba(20, 26, 48, 0.86), rgba(11, 15, 30, 0.92));
    border: 1px solid rgba(130, 160, 255, 0.20);
    box-shadow: 0 34px 90px rgba(0, 0, 0, 0.60), inset 0 1px 0 rgba(255, 255, 255, 0.07);
    backdrop-filter: blur(16px);
    overflow: hidden;
    animation: rise 0.6s ease-out both;
  }
  .card::after {
    content: "";
    position: absolute;
    inset: -40% -10% auto;
    height: 320px;
    background: radial-gradient(closest-side, rgba(255, 74, 97, 0.22), transparent);
    filter: blur(10px);
    pointer-events: none;
  }
  @keyframes rise { from { opacity: 0; transform: translateY(14px); } to { opacity: 1; transform: none; } }
  .brand { display: flex; align-items: center; gap: 0.85rem; }
  .mark {
    display: grid;
    place-items: center;
    width: 46px;
    height: 46px;
    border-radius: 14px;
    font-size: 1.05rem;
    font-weight: 300;
    letter-spacing: 0.02em;
    color: #fff;
    background: linear-gradient(145deg, #ff4a61, #c11234);
    box-shadow: 0 10px 26px rgba(255, 74, 97, 0.35);
  }
  .mark strong { font-weight: 700; }
  .brand-name { font-size: 1.02rem; font-weight: 600; letter-spacing: 0.01em; }
  .brand-name span { color: #93a2cc; font-weight: 400; }
  .pill {
    position: absolute;
    top: 2.6rem;
    right: 2.5rem;
    display: inline-flex;
    align-items: center;
    gap: 0.55rem;
    padding: 0.42rem 0.9rem;
    border-radius: 999px;
    font-size: 0.78rem;
    font-weight: 600;
    letter-spacing: 0.10em;
    text-transform: uppercase;
    color: #6ef2b1;
    background: rgba(32, 200, 128, 0.10);
    border: 1px solid rgba(50, 220, 150, 0.30);
  }
  .dot {
    width: 9px;
    height: 9px;
    border-radius: 50%;
    background: #35e08f;
    box-shadow: 0 0 0 0 rgba(53, 224, 143, 0.65);
    animation: pulse 1.8s ease-out infinite;
  }
  @keyframes pulse {
    0% { box-shadow: 0 0 0 0 rgba(53, 224, 143, 0.60); }
    70% { box-shadow: 0 0 0 12px rgba(53, 224, 143, 0); }
    100% { box-shadow: 0 0 0 0 rgba(53, 224, 143, 0); }
  }
  h1 {
    margin: 1.7rem 0 0.6rem;
    font-size: clamp(1.9rem, 4.2vw, 2.7rem);
    line-height: 1.12;
    letter-spacing: -0.02em;
    background: linear-gradient(92deg, #ffffff 5%, #b8c6ff 55%, #7f9bff 100%);
    -webkit-background-clip: text;
    background-clip: text;
    color: transparent;
  }
  h1 span { font-weight: 400; color: #99a8d6; -webkit-text-fill-color: #99a8d6; }
  .lede { margin: 0; font-size: 1.02rem; line-height: 1.65; color: #c3cdf0; max-width: 58ch; }
  .lede code {
    padding: 0.12rem 0.42rem;
    border-radius: 7px;
    font-size: 0.92em;
    color: #ffd9a8;
    background: rgba(255, 190, 110, 0.10);
    border: 1px solid rgba(255, 190, 110, 0.18);
  }
  .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 0.7rem; margin: 1.7rem 0 0; }
  .stat {
    padding: 0.85rem 1rem;
    border-radius: 14px;
    background: rgba(120, 145, 220, 0.10);
    border: 1px solid rgba(130, 160, 255, 0.18);
  }
  .stat .value { font-size: 1.5rem; font-weight: 700; color: #fff; }
  .stat .label { margin-top: 0.15rem; font-size: 0.78rem; letter-spacing: 0.08em; text-transform: uppercase; color: #93a2cc; }
  .actions { display: flex; flex-wrap: wrap; gap: 0.75rem; margin: 1.9rem 0 0; }
  .btn {
    display: inline-flex;
    align-items: center;
    gap: 0.5rem;
    padding: 0.78rem 1.25rem;
    border-radius: 12px;
    font-size: 0.95rem;
    font-weight: 600;
    text-decoration: none;
    color: #dbe3ff;
    background: rgba(120, 145, 220, 0.12);
    border: 1px solid rgba(130, 160, 255, 0.22);
    transition: transform 0.15s ease, box-shadow 0.15s ease, background 0.15s ease;
  }
  .btn:hover { transform: translateY(-2px); background: rgba(130, 160, 255, 0.20); }
  .btn.primary {
    color: #fff;
    background: linear-gradient(145deg, #ff4a61, #c11234);
    border-color: rgba(255, 110, 130, 0.55);
    box-shadow: 0 12px 30px rgba(193, 18, 52, 0.38);
  }
  .btn.primary:hover { box-shadow: 0 16px 38px rgba(193, 18, 52, 0.48); }
  .host { margin: 1.6rem 0 0; font-size: 0.85rem; color: #8b99c4; }
  .host strong { color: #c8d3f9; font-weight: 600; }
  footer {
    margin-top: 2rem;
    padding-top: 1.3rem;
    border-top: 1px solid rgba(130, 160, 255, 0.14);
    font-size: 0.79rem;
    line-height: 1.75;
    color: #7f8cb4;
  }
  footer p { margin: 0; }
  footer a { color: #9db2ff; text-decoration: none; }
  footer a:hover { text-decoration: underline; }
  .license { margin-top: 0.4rem !important; font-size: 0.74rem; color: #66719a; }
  @media (max-width: 560px) {
    .card { padding: 2rem 1.5rem 1.6rem; }
    .pill { position: static; margin-top: 1.2rem; }
  }
</style>
</head>
<body>
<main class="card">
  <div class="brand">
    <span class="mark">P<strong>h</strong></span>
    <span class="brand-name">Zan-hole FTL <span>- C++ port</span></span>
  </div>
  <div class="pill"><span class="dot"></span> Running</div>
  <h1>Zan-hole FTL <span>(C++ port)</span></h1>
  <p class="lede">
    The DNS filtering engine is running. The REST API is available under <code>/api/</code>.
  </p>
  <div class="stats">
    <div class="stat"><div class="value" id="queries-today">{{QUERIES_TODAY}}</div><div class="label">Queries today</div></div>
    <div class="stat"><div class="value" id="blocked-today">{{BLOCKED_TODAY}}</div><div class="label">Blocked today</div></div>
  </div>
  <div class="actions">
    <a class="btn primary" href="/admin/">Open the admin console</a>
    <a class="btn" href="https://www.chware.org/zhole/" rel="noopener" target="_blank">REST API documentation</a>
  </div>
  <p class="host">Serving on <strong>{{HOST}}</strong><br>FTL <strong id="ftl-version">{{VERSION}}</strong> &middot; Build date <strong id="build-date">{{BUILD_DATE}}</strong></p>
  <footer>
    <p>Based on Pi-hole software: Copyright (C) 2017 Pi-hole, LLC (<a href="https://pi-hole.net" rel="noopener" target="_blank">https://pi-hole.net</a>)</p>
    <p>C++ port: Copyright (c) 2026-2027 Charles McDonald (<a href="https://www.chware.org/" rel="noopener" target="_blank">https://www.chware.org/</a>)</p>
    <p class="license">Licensed under the European Union Public License (EUPL) 1.2 &middot; <a href="https://joinup.ec.europa.eu/collection/eupl/eupl-text-eupl-12" rel="noopener" target="_blank">license text</a></p>
  </footer>
</main>
<script>
  // Keep the counters live instead of reloading the page: poll the public
  // counter endpoint and update the numbers in place. The delay backs off when
  // FTL is restarting so the page never needs a refresh.
  (() => {
    const queries = document.getElementById("queries-today");
    const blocked = document.getElementById("blocked-today");
    const format = value => Number(value).toLocaleString();
    let delay = 2000;
    const update = async () => {
      if (!document.hidden) {
        try {
          const response = await fetch("/api/stats/today", { cache: "no-store" });
          if (!response.ok) throw new Error("HTTP " + response.status);
          const today = await response.json();
          queries.textContent = format(today.queries);
          blocked.textContent = format(today.blocked);
          delay = 2000;
        } catch {
          delay = Math.min(delay * 2, 30000);
        }
      }
      setTimeout(update, delay);
    };
    update();
  })();
</script>
</body>
</html>
)HTML";
    auto replace = [&html](const char* token, const std::string& value) {
        const std::size_t at = html.find(token);
        if (at != std::string::npos) html.replace(at, std::strlen(token), value);
    };
    replace("{{HOST}}", host);
    replace("{{QUERIES_TODAY}}", to_str(queries_today));
    replace("{{BLOCKED_TODAY}}", to_str(blocked_today));
    replace("{{VERSION}}", ZANHOLE_FTL_VERSION);
    // Compile-time stamp of this translation unit, i.e. when the binary was built.
    replace("{{BUILD_DATE}}", __DATE__);
    return html;
}

Json config_snapshot() {
    Json config = Json::object();
    long long dns_port = 53;
    parse_ll(cfg::file_get("dns.port"), dns_port);
    long long block_ttl = 2;
    parse_ll(cfg::file_get("dns.blockTTL"), block_ttl);
    config.set("dns.port", dns_port);
    config.set("dns.upstreams", upstream_json());
    std::string mode = upper(trim(cfg::file_get("dns.blocking.mode")));
    config.set("dns.blocking.mode", mode.empty() ? "NULL" : mode);
    config.set("dns.blockTTL", block_ttl);
    config.set("dns.queryLogging", cfg::file_get("dns.queryLogging") != "false");
    config.set("dns.blocking.active", cfg::file_get("dns.blocking.active") != "false");
    config.set("dns.hosts", dns_record_json("dns.hosts"));
    config.set("dns.cnameRecords", dns_record_json("dns.cnameRecords"));
    return config;
}

Json config_snapshot_nested() {
    long long dns_port = 53;
    parse_ll(cfg::file_get("dns.port"), dns_port);
    long long block_ttl = 2;
    parse_ll(cfg::file_get("dns.blockTTL"), block_ttl);
    std::string mode = upper(trim(cfg::file_get("dns.blocking.mode")));
    if (mode.empty()) mode = "NULL";

    Json dns = Json::object();
    dns.set("port", dns_port);
    dns.set("upstreams", upstream_json());
    dns.set("blockTTL", block_ttl);
    Json blocking = Json::object();
    blocking.set("mode", mode);
    blocking.set("active", cfg::file_get("dns.blocking.active") != "false");
    dns.set("blocking", blocking);
    dns.set("queryLogging", cfg::file_get("dns.queryLogging") != "false");
    dns.set("hosts", dns_record_json("dns.hosts"));
    dns.set("cnameRecords", dns_record_json("dns.cnameRecords"));
    dns.set("domainNeeded", config_bool("dns.domainNeeded", false));
    dns.set("bogusPriv", config_bool("dns.bogusPriv", true));
    dns.set("dnssec", config_bool("dns.dnssec", false));
    dns.set("domain", config_text("dns.domain"));
    dns.set("expandHosts", config_bool("dns.expandHosts", false));
    dns.set("listeningMode", config_text("dns.listeningMode", "LOCAL"));
    dns.set("interface", config_text("dns.interface"));
    dns.set("revServers", dns_record_json("dns.revServers"));
    Json rate_limit = Json::object();
    rate_limit.set("count", config_int("dns.rateLimit.count", 1000));
    rate_limit.set("interval", config_int("dns.rateLimit.interval", 60));
    dns.set("rateLimit", rate_limit);
    Json cache = Json::object();
    cache.set("optimizer", config_int("dns.cache.optimizer", 3600));
    dns.set("cache", cache);
    Json dns_monitor = Json::object();
    dns_monitor.set("enabled", dnsmon::enabled());
    dns_monitor.set("restore", dnsmon::restore_enabled());
    dns_monitor.set("adapters", monitored_adapters_json());
    dns.set("monitor", dns_monitor);

    Json dhcp = Json::object();
    dhcp.set("active", cfg::file_get("dhcp.active") == "true");
    dhcp.set("start", cfg::file_get("dhcp.start"));
    dhcp.set("end", cfg::file_get("dhcp.end"));
    dhcp.set("router", cfg::file_get("dhcp.router"));
    dhcp.set("netmask", cfg::file_get("dhcp.netmask"));
    dhcp.set("domain", cfg::file_get("dhcp.domain"));
    long long lease_time = 86400;
    parse_ll(cfg::file_get("dhcp.leaseTime"), lease_time);
    dhcp.set("leaseTime", lease_time);
    dhcp.set("ipv6", cfg::file_get("dhcp.ipv6") == "true");
    dhcp.set("ipv6Start", cfg::file_get("dhcp.ipv6Start"));
    dhcp.set("ipv6End", cfg::file_get("dhcp.ipv6End"));
    dhcp.set("rapidCommit", cfg::file_get("dhcp.rapidCommit") == "true");
    dhcp.set("multiDNS", cfg::file_get("dhcp.multiDNS") == "true");
    dhcp.set("ignoreUnknownClients", cfg::file_get("dhcp.ignoreUnknownClients") == "true");
    dhcp.set("logging", cfg::file_get("dhcp.logging") == "true");
    dhcp.set("leasefile", dhcp_lease_file());
    dhcp.set("hosts", dns_record_json("dhcp.hosts"));

    Json webserver = Json::object();
    Json web_interface = Json::object();
    web_interface.set("theme", configured_theme());
    web_interface.set("boxed", cfg::file_get("webserver.interface.boxed") == "true");
    webserver.set("interface", web_interface);
    Json web_api = Json::object();
    web_api.set("prettyJSON", config_bool("webserver.api.prettyJSON", false));
    web_api.set("allow_destructive", config_bool("webserver.api.allow_destructive", true));
    web_api.set("excludeDomains", dns_record_json("webserver.api.excludeDomains"));
    web_api.set("username", configured_username());
    web_api.set("excludeClients", dns_record_json("webserver.api.excludeClients"));
    webserver.set("api", web_api);

    Json config = Json::object();
    config.set("dns", dns);
    config.set("webserver", webserver);
    config.set("dhcp", dhcp);
    Json database = Json::object();
    database.set("DBimport", config_bool("database.DBimport", true));
    database.set("maxDBdays", config_int("database.maxDBdays", 91));
    Json network = Json::object();
    network.set("expire", config_int("database.network.expire", 91));
    database.set("network", network);
    config.set("database", database);
    Json misc = Json::object();
    misc.set("privacylevel", config_int("misc.privacylevel", 0));
    config.set("misc", misc);
    return config;
}

void flatten_config(const Json& value, const std::string& prefix,
                    std::vector<std::pair<std::string, Json>>& out) {
    if (!value.is_object()) {
        if (!prefix.empty()) out.emplace_back(prefix, value);
        return;
    }
    for (const auto& [key, child] : value.items()) {
        const std::string path = prefix.empty() ? key : prefix + "." + key;
        if (child.is_object()) flatten_config(child, path, out);
        else out.emplace_back(path, child);
    }
}

std::string tail_text(const std::string& text, int max_lines) {
    if (max_lines < 1) max_lines = 1;
    if (max_lines > 2000) max_lines = 2000;
    auto lines = split(text, '\n');
    if (!lines.empty() && lines.back().empty()) lines.pop_back();
    if (static_cast<int>(lines.size()) > max_lines)
        lines.erase(lines.begin(), lines.end() - max_lines);
    std::string out;
    for (const auto& line : lines) out += line + "\n";
    return out;
}

std::string request_sid(const Request& request) {
    std::string sid = header_value(request, "sid");
    if (sid.empty()) sid = header_value(request, "x-ftl-sid");
    if (sid.empty()) {
        const std::string authorization = header_value(request, "authorization");
        if (starts_with(lower(authorization), "bearer ")) sid = trim(authorization.substr(7));
    }
    if (sid.empty()) sid = cookie_value(request, "sid");
    if (sid.empty()) sid = query_value(request.query, "sid");
    return sid;
}

#if defined(_WIN32)
std::string wide_utf8(const wchar_t* text) {
    if (text == nullptr) return {};
    const int length = WideCharToMultiByte(CP_UTF8, 0, text, -1, nullptr, 0, nullptr, nullptr);
    if (length <= 1) return {};
    std::string out(static_cast<std::size_t>(length - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text, -1, out.data(), length, nullptr, nullptr);
    return out;
}

std::string sockaddr_text(const sockaddr* address) {
    if (address == nullptr) return {};
    char host[INET6_ADDRSTRLEN] = {};
    if (address->sa_family == AF_INET) {
        const auto* ipv4 = reinterpret_cast<const sockaddr_in*>(address);
        if (inet_ntop(AF_INET, &ipv4->sin_addr, host, sizeof(host)) != nullptr) return host;
    } else if (address->sa_family == AF_INET6) {
        const auto* ipv6 = reinterpret_cast<const sockaddr_in6*>(address);
        if (inet_ntop(AF_INET6, &ipv6->sin6_addr, host, sizeof(host)) != nullptr) return host;
    }
    return {};
}

std::string interface_state_name(IF_OPER_STATUS status) {
    switch (status) {
        case IfOperStatusUp: return "up";
        case IfOperStatusDown: return "down";
        case IfOperStatusTesting: return "testing";
        case IfOperStatusDormant: return "dormant";
        case IfOperStatusNotPresent: return "notpresent";
        case IfOperStatusLowerLayerDown: return "lowerlayerdown";
        case IfOperStatusUnknown: return "unknown";
    }
    return "unknown";
}

std::string interface_type_name(DWORD type) {
    switch (type) {
        case 6: return "ethernet";
        case 71: return "wifi";
        case 24: return "loopback";
        case 131: return "tunnel";
        case 23: return "ppp";
        default: return "other";
    }
}

std::string physical_address(const IP_ADAPTER_ADDRESSES* adapter) {
    if (adapter == nullptr || adapter->PhysicalAddressLength == 0) return {};
    static const char hex[] = "0123456789ABCDEF";
    std::string out;
    const ULONG length = std::min<ULONG>(adapter->PhysicalAddressLength, 32);
    for (ULONG i = 0; i < length; ++i) {
        if (i > 0) out += ':';
        out += hex[adapter->PhysicalAddress[i] >> 4];
        out += hex[adapter->PhysicalAddress[i] & 0x0F];
    }
    return out;
}

std::string adapter_name(const IP_ADAPTER_ADDRESSES* adapter) {
    std::string name = wide_utf8(adapter->FriendlyName);
    if (name.empty()) name = wide_utf8(adapter->Description);
    if (name.empty() && adapter->AdapterName != nullptr) name = adapter->AdapterName;
    return name.empty() ? "unknown" : name;
}

std::vector<BYTE> adapter_buffer(IP_ADAPTER_ADDRESSES*& adapters) {
    ULONG size = 32 * 1024;
    ULONG flags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
                  GAA_FLAG_SKIP_DNS_SERVER | GAA_FLAG_INCLUDE_GATEWAYS;
    std::vector<BYTE> buffer(size);
    for (int attempt = 0; attempt < 3; ++attempt) {
        adapters = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data());
        const ULONG result = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, adapters, &size);
        if (result == ERROR_BUFFER_OVERFLOW) {
            buffer.resize(size);
            continue;
        }
        if (result != NO_ERROR) adapters = nullptr;
        return buffer;
    }
    adapters = nullptr;
    return buffer;
}

// Human-readable byte counter: the page prints "<value> <unit>" directly, so
// scale here instead of sending raw byte totals.
Json byte_count(unsigned long long bytes) {
    static const char* const units[] = {"B", "KB", "MB", "GB", "TB"};
    double value = static_cast<double>(bytes);
    int unit = 0;
    while (value >= 1024.0 && unit < 4) {
        value /= 1024.0;
        ++unit;
    }
    if (unit > 0)
        value = static_cast<double>(static_cast<long long>(value * 10.0 + 0.5)) / 10.0;
    Json out = Json::object();
    out.set("value", Json(value));
    out.set("unit", Json(units[unit]));
    return out;
}

// Throughput is the delta of the cumulative counters between API calls. The
// page polls every couple of seconds, so these rates stay current without a
// sampler thread.
struct ThroughputSample {
    std::chrono::steady_clock::time_point when;
    unsigned long long rx = 0;
    unsigned long long tx = 0;
};

std::mutex g_throughput_mutex;
std::unordered_map<long long, ThroughputSample> g_throughput;

Json rate_count(double bytes_per_second) {
    static const char* const units[] = {"B/s", "KB/s", "MB/s", "GB/s", "TB/s"};
    double value = bytes_per_second < 0.0 ? 0.0 : bytes_per_second;
    int unit = 0;
    while (value >= 1024.0 && unit < 4) {
        value /= 1024.0;
        ++unit;
    }
    value = static_cast<double>(static_cast<long long>(value * 10.0 + 0.5)) / 10.0;
    Json out = Json::object();
    out.set("value", Json(value));
    out.set("unit", Json(units[unit]));
    return out;
}

// RX/TX counters for the Statistics section of the interface overview. Error
// rates are computed by the page from these counts and the packet totals.
Json interface_statistics(const IP_ADAPTER_ADDRESSES* adapter) {
    Json stats = Json::object();
    MIB_IF_ROW2 row{};
    row.InterfaceLuid = adapter->Luid;
    row.InterfaceIndex = adapter->IfIndex;
    if (GetIfEntry2(&row) != NO_ERROR) return stats;

    double rx_rate = 0.0;
    double tx_rate = 0.0;
    {
        const auto now = std::chrono::steady_clock::now();
        std::lock_guard<std::mutex> lock(g_throughput_mutex);
        ThroughputSample& sample = g_throughput[adapter->Luid.Value];
        if (sample.when.time_since_epoch().count() != 0) {
            const double seconds = std::chrono::duration<double>(now - sample.when).count();
            // Ignore back-to-back calls: too short an interval makes the
            // extrapolated rate meaningless.
            if (seconds >= 0.5) {
                if (row.InOctets >= sample.rx && row.OutOctets >= sample.tx) {
                    rx_rate = static_cast<double>(row.InOctets - sample.rx) / seconds;
                    tx_rate = static_cast<double>(row.OutOctets - sample.tx) / seconds;
                }
                sample.when = now;
                sample.rx = row.InOctets;
                sample.tx = row.OutOctets;
            }
        } else {
            sample.when = now;
            sample.rx = row.InOctets;
            sample.tx = row.OutOctets;
        }
    }

    stats.set("rx_rate", rate_count(rx_rate));
    stats.set("tx_rate", rate_count(tx_rate));
    stats.set("rx_bytes", byte_count(row.InOctets));
    stats.set("tx_bytes", byte_count(row.OutOctets));
    stats.set("rx_packets",
              Json(static_cast<long long>(row.InUcastPkts + row.InNUcastPkts)));
    stats.set("tx_packets",
              Json(static_cast<long long>(row.OutUcastPkts + row.OutNUcastPkts)));
    stats.set("rx_errors", Json(static_cast<long long>(row.InErrors)));
    stats.set("tx_errors", Json(static_cast<long long>(row.OutErrors)));
    stats.set("rx_dropped", Json(static_cast<long long>(row.InDiscards)));
    stats.set("tx_dropped", Json(static_cast<long long>(row.OutDiscards)));
    return stats;
}

Json network_interfaces_json() {
    Json interfaces = Json::array();
    IP_ADAPTER_ADDRESSES* adapters = nullptr;
    const std::vector<BYTE> buffer = adapter_buffer(adapters);
    (void)buffer;
    for (const IP_ADAPTER_ADDRESSES* adapter = adapters; adapter != nullptr;
         adapter = adapter->Next) {
        Json entry = Json::object();
        entry.set("name", adapter_name(adapter));
        entry.set("index", static_cast<long long>(adapter->IfIndex));
        const bool up = adapter->OperStatus == IfOperStatusUp;
        const bool loopback = adapter->IfType == 24;  // IF_TYPE_SOFTWARE_LOOPBACK
        entry.set("carrier", up);
        // The interface overview page calls state.toUpperCase(), so it must
        // always be present (Linux operstate names are used here).
        entry.set("state", interface_state_name(adapter->OperStatus));
        entry.set("type", interface_type_name(adapter->IfType));
        Json flags = Json::array();
        if (up) flags.push_back("up");
        if (loopback) flags.push_back("loopback");
        else flags.push_back("broadcast");
        if (up) flags.push_back("running");
        if (adapter->IfType == 23 || adapter->IfType == 131)  // PPP, tunnel
            flags.push_back("pointopoint");
        entry.set("flags", flags);
        // Windows reports 0xFFFFFFFF for the loopback adapter; there is no
        // meaningful MTU to show for it.
        if (adapter->Mtu > 0 && adapter->Mtu <= 65535)
            entry.set("mtu", static_cast<long long>(adapter->Mtu));
        if (adapter->TransmitLinkSpeed > 0)
            entry.set("speed", static_cast<long long>(adapter->TransmitLinkSpeed / 1000000));
        const Json stats = interface_statistics(adapter);
        if (!stats.empty()) entry.set("stats", stats);
        const std::string mac = physical_address(adapter);
        if (!mac.empty()) entry.set("address", mac);

        Json addresses = Json::array();
        for (const IP_ADAPTER_UNICAST_ADDRESS* address = adapter->FirstUnicastAddress;
             address != nullptr; address = address->Next) {
            const std::string text = sockaddr_text(address->Address.lpSockaddr);
            if (text.empty()) continue;
            Json item = Json::object();
            item.set("family", address->Address.lpSockaddr->sa_family == AF_INET6 ? "inet6" : "inet");
            item.set("address", text);
            item.set("prefixlen", static_cast<long long>(address->OnLinkPrefixLength));
            addresses.push_back(item);
        }
        if (addresses.size() > 0) entry.set("addresses", addresses);
        interfaces.push_back(entry);
    }
    return interfaces;
}

Json network_gateways_json() {
    Json gateways = Json::array();
    IP_ADAPTER_ADDRESSES* adapters = nullptr;
    const std::vector<BYTE> buffer = adapter_buffer(adapters);
    (void)buffer;
    for (const IP_ADAPTER_ADDRESSES* adapter = adapters; adapter != nullptr;
         adapter = adapter->Next) {
        if (adapter->FirstGatewayAddress == nullptr) continue;
        const std::string name = adapter_name(adapter);
        for (const IP_ADAPTER_GATEWAY_ADDRESS* gateway = adapter->FirstGatewayAddress;
             gateway != nullptr; gateway = gateway->Next) {
            const sockaddr* address = gateway->Address.lpSockaddr;
            if (address == nullptr) continue;
            Json entry = Json::object();
            entry.set("family", address->sa_family == AF_INET6 ? "inet6" : "inet");
            entry.set("interface", name);
            entry.set("gateway", name);
            entry.set("address", sockaddr_text(address));
            Json local = Json::array();
            for (const IP_ADAPTER_UNICAST_ADDRESS* unicast = adapter->FirstUnicastAddress;
                 unicast != nullptr; unicast = unicast->Next) {
                if (unicast->Address.lpSockaddr == nullptr ||
                    unicast->Address.lpSockaddr->sa_family != address->sa_family)
                    continue;
                const std::string text = sockaddr_text(unicast->Address.lpSockaddr);
                if (!text.empty()) local.push_back(text);
            }
            entry.set("local", local);
            gateways.push_back(entry);
        }
    }
    return gateways;
}

std::string ipv4_text(DWORD address) {
    in_addr value{};
    value.s_addr = address;
    char text[INET_ADDRSTRLEN] = {};
    return inet_ntop(AF_INET, &value, text, sizeof(text)) == nullptr ? std::string()
                                                                      : std::string(text);
}

std::string hardware_address_text(const BYTE* address, DWORD length) {
    if (address == nullptr || length == 0) return {};
    static const char hex[] = "0123456789abcdef";
    std::string text;
    const DWORD bytes = std::min<DWORD>(length, MAXLEN_PHYSADDR);
    for (DWORD i = 0; i < bytes; ++i) {
        if (i > 0) text += ':';
        text += hex[address[i] >> 4];
        text += hex[address[i] & 0x0F];
    }
    return text;
}

Json network_devices_json(FtlState& state, long long max_devices, long long max_addresses) {
    struct IpStats {
        long long first = 0;
        long long last = 0;
        long long queries = 0;
    };
    struct Device {
        std::string mac;
        std::string interface_name;
        std::vector<std::string> ips;
    };

    std::unordered_map<std::string, IpStats> history;
    std::unordered_set<std::string> ignored;
    {
        std::lock_guard<std::mutex> lock(state.history_mutex);
        for (const auto& row : state.history) {
            IpStats& stats = history[row.client];
            if (stats.queries == 0 || row.timestamp < stats.first) stats.first = row.timestamp;
            if (row.timestamp > stats.last) stats.last = row.timestamp;
            ++stats.queries;
        }
    }
    {
        std::lock_guard<std::mutex> lock(state.network_mutex);
        ignored = state.ignored_networks;
    }

    std::unordered_map<DWORD, std::string> interface_names;
    {
        IP_ADAPTER_ADDRESSES* adapters = nullptr;
        const std::vector<BYTE> buffer = adapter_buffer(adapters);
        (void)buffer;
        for (const IP_ADAPTER_ADDRESSES* adapter = adapters; adapter != nullptr;
             adapter = adapter->Next) {
            interface_names[adapter->IfIndex] = adapter_name(adapter);
        }
    }

    std::vector<Device> devices;
    std::unordered_map<std::string, std::size_t> by_mac;
    std::unordered_map<std::string, std::size_t> by_ip;
    auto add_ip = [&](const std::string& ip, const std::string& mac,
                      const std::string& interface_name) {
        if (ip.empty()) return;
        auto existing = by_ip.find(ip);
        if (existing != by_ip.end()) {
            Device& device = devices[existing->second];
            if (device.interface_name.empty()) device.interface_name = interface_name;
            return;
        }

        std::size_t index = devices.size();
        auto known_mac = by_mac.find(mac);
        if (!mac.empty() && known_mac != by_mac.end()) {
            index = known_mac->second;
        } else {
            Device device;
            device.mac = mac.empty() ? "ip-" + ip : mac;
            device.interface_name = interface_name;
            devices.push_back(std::move(device));
            by_mac[devices.back().mac] = index;
        }
        devices[index].ips.push_back(ip);
        by_ip[ip] = index;
    };

    // The neighbor table supplies the hardware address and interface for
    // devices that have recently communicated with this machine.
    ULONG size = 0;
    if (GetIpNetTable(nullptr, &size, TRUE) == ERROR_INSUFFICIENT_BUFFER && size > 0) {
        std::vector<BYTE> buffer(size);
        auto* table = reinterpret_cast<PMIB_IPNETTABLE>(buffer.data());
        if (GetIpNetTable(table, &size, TRUE) == NO_ERROR) {
            for (DWORD i = 0; i < table->dwNumEntries; ++i) {
                const MIB_IPNETROW& row = table->table[i];
                if (row.dwType == MIB_IPNET_TYPE_INVALID || row.dwPhysAddrLen == 0)
                    continue;
                const std::uint32_t host = ntohl(row.dwAddr);
                if (host == 0 || host == 0xFFFFFFFF || (host >> 28) >= 0xE) continue;

                const std::string mac = hardware_address_text(row.bPhysAddr, row.dwPhysAddrLen);
                if (mac.empty() || mac == "ff:ff:ff:ff:ff:ff") continue;
                const auto name = interface_names.find(row.dwIndex);
                add_ip(ipv4_text(row.dwAddr), mac,
                       name == interface_names.end() ? std::string() : name->second);
            }
        }
    }

    // Add clients seen in the DNS query history, even when their neighbor
    // entry has already expired. These use the same mock MAC convention as
    // FTL (`ip-<address>`) and are shown as never/previous users as appropriate.
    for (const auto& [ip, stats] : history) {
        (void)stats;
        add_ip(ip, std::string(), std::string());
    }

    std::vector<std::size_t> order(devices.size());
    for (std::size_t i = 0; i < order.size(); ++i) order[i] = i;
    auto device_last_query = [&](std::size_t index) {
        long long last = 0;
        for (const auto& ip : devices[index].ips) {
            const auto found = history.find(ip);
            if (found != history.end()) last = std::max(last, found->second.last);
        }
        return last;
    };
    std::sort(order.begin(), order.end(), [&](std::size_t left, std::size_t right) {
        const long long left_last = device_last_query(left);
        const long long right_last = device_last_query(right);
        if (left_last != right_last) return left_last > right_last;
        return devices[left].ips.front() < devices[right].ips.front();
    });

    if (max_devices <= 0) max_devices = 999;
    if (max_addresses <= 0) max_addresses = 25;
    Json result = Json::array();
    long long id = 1;
    for (std::size_t position = 0;
         position < order.size() && position < static_cast<std::size_t>(max_devices);
         ++position) {
        const Device& device = devices[order[position]];
        if (ignored.count(device.mac)) continue;
        long long first = 0;
        long long last = 0;
        long long queries = 0;
        Json ips = Json::array();
        for (std::size_t i = 0;
             i < device.ips.size() && i < static_cast<std::size_t>(max_addresses); ++i) {
            const std::string& ip = device.ips[i];
            const auto found = history.find(ip);
            const long long ip_first = found == history.end() ? 0 : found->second.first;
            const long long ip_last = found == history.end() ? 0 : found->second.last;
            const long long ip_queries = found == history.end() ? 0 : found->second.queries;
            if (ip_first > 0 && (first == 0 || ip_first < first)) first = ip_first;
            if (ip_last > last) last = ip_last;
            queries += ip_queries;

            Json item = Json::object();
            item.set("ip", ip);
            item.set("name", "");
            item.set("lastQuery", ip_last);
            item.set("numQueries", ip_queries);
            ips.push_back(item);
        }

        Json entry = Json::object();
        entry.set("id", id++);
        entry.set("hwaddr", device.mac);
        entry.set("macVendor", "");
        entry.set("interface", device.interface_name);
        entry.set("firstSeen", first);
        entry.set("lastQuery", last);
        entry.set("numQueries", queries);
        entry.set("ips", ips);
        result.push_back(entry);
    }
    return result;
}
#else
Json network_interfaces_json() { return Json::array(); }
Json network_gateways_json() { return Json::array(); }
Json network_devices_json(FtlState&, long long, long long) { return Json::array(); }
#endif

std::string ignored_network_file() {
    return paths::config_dir() + "/network-ignored.txt";
}

void load_ignored_networks(FtlState& state) {
    auto content = fsx::read_file(ignored_network_file());
    if (!content) return;
    std::lock_guard<std::mutex> lock(state.network_mutex);
    state.ignored_networks.clear();
    for (const auto& line : split(*content, '\n')) {
        const std::string value = trim(line);
        if (!value.empty()) state.ignored_networks.insert(value);
    }
}

void save_ignored_networks(FtlState& state) {
    std::string content;
    {
        std::lock_guard<std::mutex> lock(state.network_mutex);
        for (const auto& mac : state.ignored_networks) content += mac + "\n";
    }
    fsx::mkdir_p(paths::config_dir(), 0755);
    fsx::write_file(ignored_network_file(), content);
}

std::string dhcp_lease_file() {
    const std::string configured = cfg::file_get("dhcp.leasefile");
    if (!configured.empty()) return configured;
    return paths::config_dir() + "/dhcp.leases";
}

Json dhcp_leases_json() {
    Json leases = Json::array();
    auto content = fsx::read_file(dhcp_lease_file());
    if (!content) return leases;
    for (const auto& line : split(*content, '\n')) {
        const auto fields = split_ws(line);
        if (fields.size() < 4) continue;
        long long expires = 0;
        parse_ll(fields[0], expires);
        Json lease = Json::object();
        lease.set("expires", expires);
        lease.set("hwaddr", fields[1]);
        lease.set("ip", fields[2]);
        lease.set("name", fields[3] == "*" ? "" : fields[3]);
        lease.set("clientid", fields.size() > 4 ? fields[4] : "");
        leases.push_back(lease);
    }
    return leases;
}

bool delete_dhcp_lease(const std::string& ip) {
    auto content = fsx::read_file(dhcp_lease_file());
    if (!content) return false;
    std::string kept;
    bool removed = false;
    for (const auto& line : split(*content, '\n')) {
        if (line.empty()) continue;
        const auto fields = split_ws(line);
        if (fields.size() >= 3 && fields[2] == ip) {
            removed = true;
            continue;
        }
        kept += line + "\n";
    }
    if (removed) fsx::write_file(dhcp_lease_file(), kept);
    cfg::request_reload();
    return removed;
}

std::string powershell_quote(std::string value) {
    std::string out;
    for (char c : value) {
        if (c == '\'') out += '\'';
        out += c;
    }
    return out;
}

bool create_teleporter_archive(const std::vector<std::string>& files,
                               const std::string& archive) {
#if defined(_WIN32)
    std::string command = "Compress-Archive -LiteralPath @(";
    for (std::size_t i = 0; i < files.size(); ++i) {
        if (i > 0) command += ",";
        command += "'" + powershell_quote(files[i]) + "'";
    }
    command += ") -DestinationPath '" + powershell_quote(archive) + "' -Force";
    return run({"powershell", "-NoProfile", "-NonInteractive", "-Command", command}, {},
               true)
        .ok();
#else
    std::vector<std::string> argv{"zip", "-j", "-q", archive};
    argv.insert(argv.end(), files.begin(), files.end());
    return run(argv).ok();
#endif
}

bool extract_teleporter_archive(const std::string& archive, const std::string& directory) {
#if defined(_WIN32)
    const std::string command = "Expand-Archive -LiteralPath '" +
                                powershell_quote(archive) + "' -DestinationPath '" +
                                powershell_quote(directory) + "' -Force";
    return run({"powershell", "-NoProfile", "-NonInteractive", "-Command", command}, {},
               true)
        .ok();
#else
    return run({"unzip", "-o", "-q", archive, "-d", directory}).ok();
#endif
}

std::string multipart_file(const Request& request) {
    const std::string content_type = header_value(request, "content-type");
    const std::string lowered = lower(content_type);
    const auto boundary_at = lowered.find("boundary=");
    if (boundary_at == std::string::npos) return {};
    std::string boundary = trim(content_type.substr(boundary_at + 9));
    if (boundary.size() >= 2 && boundary.front() == '"' && boundary.back() == '"')
        boundary = boundary.substr(1, boundary.size() - 2);
    if (boundary.empty()) return {};

    const std::string marker = "--" + boundary;
    std::size_t position = request.body.find(marker);
    while (position != std::string::npos) {
        std::size_t headers_at = position + marker.size();
        if (request.body.compare(headers_at, 2, "--") == 0) break;
        if (request.body.compare(headers_at, 2, "\r\n") == 0) headers_at += 2;
        const std::size_t headers_end = request.body.find("\r\n\r\n", headers_at);
        if (headers_end == std::string::npos) break;
        const std::string headers = request.body.substr(headers_at, headers_end - headers_at);
        const std::size_t next = request.body.find("\r\n" + marker, headers_end + 4);
        if (next == std::string::npos) break;
        if (headers.find("name=\"file\"") != std::string::npos)
            return request.body.substr(headers_end + 4, next - (headers_end + 4));
        position = next + 2;
    }
    return {};
}

// ---------------------------------------------------------------------------
// Windows service control
// ---------------------------------------------------------------------------

// The state of the service this process belongs to, as the dashboard's service
// card reports it.
struct ServiceStatusInfo {
    bool installed = false;
    bool running = false;
    bool pending = false;
    bool current_process = false;
    std::string state = "unsupported";
};

#if defined(_WIN32)

std::wstring widen(const std::string& text) {
    if (text.empty()) return {};
    const int size = MultiByteToWideChar(CP_UTF8, 0, text.data(),
                                        static_cast<int>(text.size()), nullptr, 0);
    if (size <= 0) return {};
    std::wstring result(static_cast<std::size_t>(size), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()),
                        result.data(), size);
    return result;
}

// ---------------------------------------------------------------------------
// Hotspot component
// ---------------------------------------------------------------------------

// hotspot.ini, its DPAPI password and the administrator-only folder belong to
// the panel's config module (hotspot_config.cpp), so the web interface reads
// and writes exactly what the panel does.  What is left here is asking the
// installed component what Windows reports.

std::string hotspot_tool_path() {
    const std::string exe = platform::self_exe();
    const auto slash = exe.find_last_of("\\/");
    if (slash == std::string::npos) return {};
    return exe.substr(0, slash + 1) + "zanhole-hotspot.exe";
}

bool hotspot_tool_installed() {
    const std::wstring exe = widen(hotspot_tool_path());
    return !exe.empty() && GetFileAttributesW(exe.c_str()) != INVALID_FILE_ATTRIBUTES;
}

// Runs the Hotspot component and returns what it printed.  Its output goes to a
// temporary file rather than a pipe, so a chatty component cannot deadlock the
// request that is waiting for it.
std::string run_hotspot_tool(const std::wstring& arguments, DWORD timeout_ms) {
    const std::wstring exe = widen(hotspot_tool_path());
    if (exe.empty() || GetFileAttributesW(exe.c_str()) == INVALID_FILE_ATTRIBUTES) return {};

    wchar_t temp[MAX_PATH]{};
    const DWORD length = GetTempPathW(MAX_PATH, temp);
    if (length == 0 || length >= MAX_PATH) return {};
    const std::wstring path = std::wstring(temp, length) + L"zanhole-hotspot-" +
                              std::to_wstring(GetCurrentProcessId()) + L"-" +
                              std::to_wstring(GetTickCount64()) + L".out";

    SECURITY_ATTRIBUTES attributes{sizeof(attributes), nullptr, TRUE};
    HANDLE capture = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, &attributes,
                                 CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, nullptr);
    if (capture == INVALID_HANDLE_VALUE) return {};
    HANDLE input = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               &attributes, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);

    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    startup.wShowWindow = SW_HIDE;
    startup.hStdInput = input != INVALID_HANDLE_VALUE ? input : GetStdHandle(STD_INPUT_HANDLE);
    startup.hStdOutput = capture;
    startup.hStdError = capture;

    PROCESS_INFORMATION process{};
    std::wstring command = L"\"" + exe + L"\" " + arguments;
    if (CreateProcessW(exe.c_str(), command.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW,
                       nullptr, nullptr, &startup, &process)) {
        if (WaitForSingleObject(process.hProcess, timeout_ms) == WAIT_TIMEOUT) {
            TerminateProcess(process.hProcess, 1);
            WaitForSingleObject(process.hProcess, 3000);
        }
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
    }
    if (input != INVALID_HANDLE_VALUE) CloseHandle(input);
    CloseHandle(capture);

    std::string output;
    HANDLE read = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (read != INVALID_HANDLE_VALUE) {
        char buffer[4096];
        DWORD got = 0;
        while (ReadFile(read, buffer, sizeof(buffer), &got, nullptr) && got > 0) {
            output.append(buffer, got);
        }
        CloseHandle(read);
    }
    DeleteFileW(path.c_str());
    return output;
}

struct HotspotRuntime {
    struct Client {
        std::string mac;
        std::string hosts;
    };
    struct Source {
        std::string id;
        std::string kind;
        bool current = false;
        std::string name;
    };
    struct Adapter {
        std::string id;
        std::string name;
    };
    std::string state = "unknown";
    int clients = 0;
    int max_clients = 0;
    bool no_network = false;
    std::string error;
    std::vector<Client> client_list;
    std::vector<Source> sources;
    std::vector<Adapter> adapters;
    std::string live_ssid;
    std::string live_band;
    std::string live_auth;
    bool auto_off = false;
    std::string capability;
    std::string source;
    std::string source_name;
    std::string adapter;
    std::string adapter_name;
};

HotspotRuntime query_hotspot_runtime() {
    HotspotRuntime runtime;
    const std::string output = run_hotspot_tool(L"--status", 30000);
    if (output.empty()) {
        runtime.error = "The Hotspot component did not answer.";
        return runtime;
    }
    bool answered = false;
    std::size_t position = 0;
    while (position <= output.size()) {
        const std::size_t end = output.find('\n', position);
        std::string line = trim(output.substr(position, end == std::string::npos
                                                            ? std::string::npos
                                                            : end - position));
        position = end == std::string::npos ? output.size() + 1 : end + 1;
        const std::size_t equals = line.find('=');
        if (equals == std::string::npos || equals == 0) continue;
        const std::string key = lower(trim(line.substr(0, equals)));
        const std::string value = trim(line.substr(equals + 1));
        if (key == "state") {
            if (value == "on" || value == "off" || value == "starting" || value == "unknown")
                runtime.state = value;
            answered = true;
        } else if (key == "clients" || key == "maxclients") {
            long long number = 0;
            if (parse_ll(value, number) && number >= 0)
                (key == "clients" ? runtime.clients : runtime.max_clients) =
                    static_cast<int>(number);
        } else if (key == "no_network") {
            runtime.no_network = value == "1" || lower(value) == "true";
        } else if (key == "error") {
            runtime.error = value;
        } else if (key == "live_ssid") {
            runtime.live_ssid = value;
        } else if (key == "live_band") {
            runtime.live_band = value;
        } else if (key == "live_auth") {
            runtime.live_auth = value;
        } else if (key == "auto_off") {
            runtime.auto_off = value == "1" || lower(value) == "true";
        } else if (key == "capability") {
            runtime.capability = value;
        } else if (key == "source") {
            runtime.source = value;
        } else if (key == "source_name") {
            runtime.source_name = value;
        } else if (key == "adapter") {
            runtime.adapter = value;
        } else if (key == "adapter_name") {
            runtime.adapter_name = value;
        } else {
            auto indexed = [](const std::string& name, const std::string& prefix,
                              int& index) {
                if (name.size() <= prefix.size() ||
                    name.compare(0, prefix.size(), prefix) != 0)
                    return false;
                for (std::size_t i = prefix.size(); i < name.size(); ++i) {
                    if (name[i] < '0' || name[i] > '9') return false;
                }
                index = std::atoi(name.c_str() + prefix.size());
                return true;
            };
            int index = 0;
            if (indexed(key, "client", index)) {
                if (static_cast<std::size_t>(index) >= runtime.client_list.size())
                    runtime.client_list.resize(static_cast<std::size_t>(index) + 1);
                HotspotRuntime::Client& client = runtime.client_list[static_cast<std::size_t>(index)];
                const std::size_t bar = value.find('|');
                client.mac = trim(value.substr(0, bar));
                client.hosts = bar == std::string::npos ? std::string() : value.substr(bar + 1);
            } else if (indexed(key, "source", index)) {
                if (static_cast<std::size_t>(index) >= runtime.sources.size())
                    runtime.sources.resize(static_cast<std::size_t>(index) + 1);
                HotspotRuntime::Source& source = runtime.sources[static_cast<std::size_t>(index)];
                std::size_t start = 0;
                std::vector<std::string> parts;
                while (start <= value.size()) {
                    const std::size_t end = value.find('|', start);
                    parts.push_back(value.substr(start, end == std::string::npos
                                                           ? std::string::npos
                                                           : end - start));
                    if (end == std::string::npos) break;
                    start = end + 1;
                }
                if (parts.size() >= 4) {
                    source.id = parts[0];
                    source.kind = parts[1];
                    source.current = parts[2] == "1";
                    source.name = parts[3];
                }
            } else if (indexed(key, "adapter", index)) {
                if (static_cast<std::size_t>(index) >= runtime.adapters.size())
                    runtime.adapters.resize(static_cast<std::size_t>(index) + 1);
                HotspotRuntime::Adapter& adapter = runtime.adapters[static_cast<std::size_t>(index)];
                const std::size_t bar = value.find('|');
                adapter.id = bar == std::string::npos ? value : value.substr(0, bar);
                adapter.name = bar == std::string::npos ? std::string() : value.substr(bar + 1);
            }
        }
    }
    if (!answered && runtime.error.empty())
        runtime.error = "The Hotspot component did not report its state.";
    return runtime;
}

// The hotspot is applied in the session of the user at the console; the service
// itself runs as SYSTEM and cannot reach their mobile hotspot API.
std::string hotspot_console_account() {
    const DWORD session = WTSGetActiveConsoleSessionId();
    if (session == 0xFFFFFFFF) return {};
    LPWSTR name = nullptr;
    DWORD bytes = 0;
    std::string account;
    if (WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, session, WTSUserName, &name,
                                    &bytes) &&
        name != nullptr) {
        account = wide_utf8(name);
        WTSFreeMemory(name);
    }
    return account;
}

bool hotspot_apply_now(std::string& error, std::string& warning) {
    if (!hotspot_tool_installed()) {
        error = "The Hotspot component is not installed.";
        return false;
    }
    const std::string account = hotspot_console_account();
    if (account.empty()) {
        error = "No user is signed in at this computer.";
        return false;
    }
    const std::string output =
        run_hotspot_tool(L"--apply-as \"" + widen(account) + L"\"", 120000);
    if (output.empty()) {
        error = "The Hotspot component did not answer.";
        return false;
    }
    std::size_t position = 0;
    while (position <= output.size()) {
        const std::size_t end = output.find('\n', position);
        std::string line = trim(output.substr(position, end == std::string::npos
                                                            ? std::string::npos
                                                            : end - position));
        position = end == std::string::npos ? output.size() + 1 : end + 1;
        const std::size_t equals = line.find('=');
        if (equals == std::string::npos || equals == 0) continue;
        const std::string key = lower(trim(line.substr(0, equals)));
        if (key == "error") {
            error = trim(line.substr(equals + 1));
            return false;
        }
        if (key == "warning") warning = trim(line.substr(equals + 1));
    }
    return true;
}

bool hotspot_stop_now(std::string& error) {
    if (!hotspot_tool_installed()) {
        error = "The Hotspot component is not installed.";
        return false;
    }
    const std::string account = hotspot_console_account();
    if (account.empty()) {
        error = "No user is signed in at this computer.";
        return false;
    }
    const std::string output =
        run_hotspot_tool(L"--stop-as \"" + widen(account) + L"\"", 120000);
    if (output.empty()) {
        error = "The Hotspot component did not answer.";
        return false;
    }
    std::size_t position = 0;
    while (position <= output.size()) {
        const std::size_t end = output.find('\n', position);
        const std::string line = trim(output.substr(
            position, end == std::string::npos ? std::string::npos : end - position));
        position = end == std::string::npos ? output.size() + 1 : end + 1;
        const std::size_t equals = line.find('=');
        if (equals == std::string::npos || equals == 0) continue;
        if (lower(trim(line.substr(0, equals))) == "error") {
            error = trim(line.substr(equals + 1));
            return false;
        }
    }
    return true;
}

// The names the page shows for the states the service control manager reports.
std::string service_state_text(DWORD state) {
    switch (state) {
        case SERVICE_STOPPED: return "stopped";
        case SERVICE_START_PENDING: return "start_pending";
        case SERVICE_STOP_PENDING: return "stop_pending";
        case SERVICE_RUNNING: return "running";
        case SERVICE_CONTINUE_PENDING: return "continue_pending";
        case SERVICE_PAUSE_PENDING: return "pause_pending";
        case SERVICE_PAUSED: return "paused";
        default: return "unknown";
    }
}

ServiceStatusInfo windows_service_status() {
    ServiceStatusInfo info;
    const std::wstring name = widen(paths::service_name());
    if (name.empty()) return info;
    SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!manager) return info;
    SC_HANDLE service = OpenServiceW(manager, name.c_str(), SERVICE_QUERY_STATUS);
    if (service) {
        info.installed = true;
        SERVICE_STATUS_PROCESS status{};
        DWORD needed = 0;
        if (QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO,
                                 reinterpret_cast<LPBYTE>(&status), sizeof(status), &needed)) {
            info.state = service_state_text(status.dwCurrentState);
            info.running = status.dwCurrentState == SERVICE_RUNNING;
            info.pending = status.dwCurrentState == SERVICE_START_PENDING ||
                           status.dwCurrentState == SERVICE_STOP_PENDING;
            info.current_process = status.dwProcessId == GetCurrentProcessId();
        }
        CloseServiceHandle(service);
    }
    CloseServiceHandle(manager);
    return info;
}

// Starts the service the way the control panel does. The installer registers it
// for automatic start, but a service switched off in Windows settings refuses
// to start, so its start type is put back first.
bool start_windows_service() {
    const std::wstring name = widen(paths::service_name());
    if (name.empty()) return false;
    SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!manager) return false;
    SC_HANDLE service = OpenServiceW(
        manager, name.c_str(), SERVICE_START | SERVICE_QUERY_STATUS | SERVICE_CHANGE_CONFIG);
    bool okay = false;
    if (service) {
        okay = StartServiceW(service, 0, nullptr) != 0;
        if (!okay && GetLastError() == ERROR_SERVICE_DISABLED) {
            if (ChangeServiceConfigW(service, SERVICE_NO_CHANGE, SERVICE_AUTO_START,
                                     SERVICE_NO_CHANGE, nullptr, nullptr, nullptr, nullptr,
                                     nullptr, nullptr, nullptr))
                okay = StartServiceW(service, 0, nullptr) != 0;
        }
        if (!okay && GetLastError() == ERROR_SERVICE_ALREADY_RUNNING) okay = true;
        CloseServiceHandle(service);
    }
    CloseServiceHandle(manager);
    return okay;
}

// Stopping the service ends this very process, so the request that asked for it
// cannot carry it out itself. A detached copy of zanhole-FTL does the work
// instead: it outlives the service, waits for it to stop and, for a restart,
// starts it again.
bool spawn_service_control_helper(const std::string& action) {
    const std::string name = paths::service_name();
    // The name becomes part of a command line, so it must not be able to add
    // arguments of its own.
    if (name.empty() || name.find_first_of("\"\r\n") != std::string::npos) return false;
    const std::wstring executable = widen(platform::self_exe());
    if (executable.empty()) return false;

    std::wstring command = L"\"" + executable + L"\" __service-control ";
    command += widen(action);
    command += L" \"" + widen(name) + L"\"";

    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    if (!CreateProcessW(executable.c_str(), command.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process))
        return false;
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    return true;
}

#else

// Windows only: the dashboard's service card stays hidden elsewhere.
ServiceStatusInfo windows_service_status() { return ServiceStatusInfo{}; }
bool start_windows_service() { return false; }
bool spawn_service_control_helper(const std::string&) { return false; }

#endif

}  // namespace

// Hidden entry point (`zanhole-FTL __service-control <action> <name>`): stops
// the service and, for a restart, waits for it to stop before starting it
// again. It runs as its own process because the service cannot start itself
// once the process that answered the web request has exited.
int run_service_control_helper(const std::string& action, const std::string& name) {
#if defined(_WIN32)
    if (action != "stop" && action != "restart") return 2;
    const std::wstring service_name = widen(name);
    if (service_name.empty()) return 2;

    // Let the HTTP response of the request that started this helper reach the
    // browser before the service goes away.
    Sleep(700);

    SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!manager) return 1;
    SC_HANDLE service = OpenServiceW(
        manager, service_name.c_str(),
        SERVICE_START | SERVICE_STOP | SERVICE_QUERY_STATUS | SERVICE_CHANGE_CONFIG);
    if (!service) {
        CloseServiceHandle(manager);
        return 1;
    }

    SERVICE_STATUS status{};
    bool okay = ControlService(service, SERVICE_CONTROL_STOP, &status) != 0;
    if (!okay && GetLastError() == ERROR_SERVICE_NOT_ACTIVE) okay = true;

    if (okay && action == "restart") {
        // A start is refused while the stop is still pending, so wait for the
        // service to report that it has stopped.
        for (int attempt = 0; attempt < 240; ++attempt) {
            SERVICE_STATUS_PROCESS info{};
            DWORD needed = 0;
            if (!QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO,
                                      reinterpret_cast<LPBYTE>(&info), sizeof(info), &needed))
                break;
            if (info.dwCurrentState == SERVICE_STOPPED) break;
            Sleep(250);
        }
        okay = false;
        for (int attempt = 0; attempt < 40; ++attempt) {
            if (StartServiceW(service, 0, nullptr)) {
                okay = true;
                break;
            }
            if (GetLastError() == ERROR_SERVICE_ALREADY_RUNNING) {
                okay = true;
                break;
            }
            if (GetLastError() == ERROR_SERVICE_DISABLED) {
                ChangeServiceConfigW(service, SERVICE_NO_CHANGE, SERVICE_AUTO_START,
                                     SERVICE_NO_CHANGE, nullptr, nullptr, nullptr, nullptr,
                                     nullptr, nullptr, nullptr);
            }
            Sleep(500);
        }
    }

    CloseServiceHandle(service);
    CloseServiceHandle(manager);
    return okay ? 0 : 1;
#else
    (void)action;
    (void)name;
    return 1;
#endif
}

struct ApiServer::Impl {
    Impl(const FtlConfig& config, BlockingEngine& engine, FtlState& state)
        : config_(config), engine_(engine), state_(state) {
        load_ignored_networks(state_);
    }

    ~Impl() { stop(); }

    // One bound socket. The setting may name several ports ("80o,443os") and
    // each of them decides on its own whether TLS is spoken on it.
    struct Listener {
        socket_t socket = kInvalidSocket;
        int port = 0;
        bool tls = false;
        bool optional = false;
    };

    bool start() {
        if (running_.load()) return true;
        if (!ftlnet::ensure_sockets()) return false;

        std::vector<ApiPort> wanted = config_.api_ports;
        if (wanted.empty())
            wanted.push_back({config_.api_port, config_.api_tls, false});
        else {
            // api_port/api_tls always describe the first listener; callers such
            // as the tests override them (a port of 0 asks for a free one).
            wanted.front().port = config_.api_port;
            wanted.front().tls = config_.api_tls;
        }
        tls_enabled_ = false;
        for (const auto& entry : wanted) tls_enabled_ = tls_enabled_ || entry.tls;
#if defined(_WIN32)
        if (tls_enabled_) {
            // Every name this server answers for belongs in the certificate,
            // otherwise HTTPS reports a name mismatch for the Local DNS Records
            // that point here.
            std::vector<std::string> tls_names;
            for (const auto& record : string_list(cfg::file_get("dns.hosts"))) {
                const auto fields = split_ws(record);
                for (std::size_t at = 1; at < fields.size(); ++at) tls_names.push_back(fields[at]);
            }
            const std::string generated_cert = paths::config_dir() + "/zanhole.pfx";
            const bool have_configured = !config_.tls_cert.empty();
            std::string cert_path = have_configured ? config_.tls_cert : generated_cert;
            std::string error;
            bool loaded =
                tls_.load_or_create(cert_path, platform::hostname(), !have_configured, error,
                                    tls_names);
            if (!loaded && have_configured) {
                // A configured certificate that cannot be used must not take the
                // web interface offline: keep serving with the generated
                // certificate and make the problem obvious in the log.
                std::cerr << "zanhole-FTL: warning: cannot use the configured TLS certificate "
                          << config_.tls_cert << " (" << error
                          << "), falling back to a self-signed certificate\n";
                cert_path = generated_cert;
                error.clear();
                loaded = tls_.load_or_create(cert_path, platform::hostname(), true, error,
                                            tls_names);
            }
            if (!loaded) {
                std::cerr << "zanhole-FTL: cannot enable HTTPS: " << error << "\n";
                return false;
            }
            std::cout << "zanhole-FTL: HTTPS enabled with "
                      << (have_configured && cert_path == config_.tls_cert ? "the configured"
                                                                         : "the generated")
                      << " certificate " << cert_path << "\n";
        }
#else
        if (tls_enabled_) {
            std::cerr << "zanhole-FTL: HTTPS is only supported by the Windows build\n";
            return false;
        }
#endif
        for (std::size_t index = 0; index < wanted.size(); ++index) {
            const ApiPort& entry = wanted[index];
            if (open_listener(entry)) continue;
            if (index > 0) {
                std::cerr << "zanhole-FTL: warning: cannot bind web server port " << entry.port
                          << "\n";
                continue;
            }
            // The first port keeps the interface reachable even when it cannot
            // be bound: fall back to 8080, then to a port the system picks.
            bool opened = false;
            for (int candidate : {8080, 0}) {
                ApiPort fallback = entry;
                fallback.port = candidate;
                if (open_listener(fallback)) {
                    opened = true;
                    break;
                }
            }
            if (!opened) {
                std::cerr << "zanhole-FTL: cannot bind the API port\n";
                return false;
            }
        }

        const Listener& primary = listeners_.front();
        port_ = primary.port;
        const bool primary_tls = primary.tls;
        const std::string scheme = primary_tls ? "https" : "http";
        const int default_port = primary_tls ? 443 : 80;
        url_ = cat(scheme, "://127.0.0.1", port_ == default_port ? "" : cat(":", port_),
                   "/api/");
        state_.api_url = url_;
        running_ = true;
        worker_ = std::thread([this] { accept_loop(); });
        blocking_worker_ = std::thread([this] { blocking_loop(); });
        std::cout << "zanhole-FTL: API server listening on " << url_ << "\n";
        for (const auto& listener : listeners_) {
            if (listener.port == port_) continue;
            std::cout << "zanhole-FTL: web server also listening on "
                      << (listener.tls ? "https" : "http") << " port " << listener.port
                      << "\n";
        }
        return true;
    }

    void stop() {
        if (!running_.exchange(false)) return;
        // Wake streaming connections so they notice the shutdown at once.
        status_cv_.notify_all();
        if (worker_.joinable()) worker_.join();
        if (blocking_worker_.joinable()) blocking_worker_.join();
        // Connection threads are detached; wait for them to finish writing so
        // none of them touch the engine or the state after this returns.
        for (int waited = 0; waited < 200 && connections_.load() > 0; ++waited)
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        state_.api_url.clear();
    }

    const std::string& url() const { return url_; }

    bool open_listener(const ApiPort& entry) {
        socket_t socket_fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (socket_fd == kInvalidSocket) return false;

        int yes = 1;
        setsockopt(socket_fd, SOL_SOCKET, SO_REUSEADDR,
#if defined(_WIN32)
                   reinterpret_cast<const char*>(&yes),
#else
                   &yes,
#endif
                   sizeof(yes));

        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_port = htons(static_cast<unsigned short>(entry.port));
        address.sin_addr.s_addr = htonl(INADDR_ANY);
        if (bind(socket_fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0 ||
            listen(socket_fd, 16) != 0) {
            close_socket(socket_fd);
            return false;
        }
        // A non-blocking listener cannot park the accept loop: select() can
        // report a connection that is reset before accept(), and a blocking
        // accept() would then wait for the follow-up connect forever.
        if (!ftlnet::set_nonblocking(socket_fd)) {
            close_socket(socket_fd);
            return false;
        }
        Listener listener;
        listener.socket = socket_fd;
        listener.port = entry.port;
        listener.tls = entry.tls;
        listener.optional = entry.optional;
        sockaddr_in bound{};
        socklen_t length = sizeof(bound);
        if (getsockname(socket_fd, reinterpret_cast<sockaddr*>(&bound), &length) == 0)
            listener.port = ntohs(bound.sin_port);
        listeners_.push_back(listener);
        return true;
    }

    void accept_loop() {
        int failures = 0;
        while (running_.load()) {
            if (listeners_.empty()) {
                if (!reopen_listeners("listener missing", 0)) break;
            }

            fd_set readable;
            FD_ZERO(&readable);
            socket_t highest = 0;
            for (const auto& listener : listeners_) {
                FD_SET(listener.socket, &readable);
                if (listener.socket > highest) highest = listener.socket;
            }
            timeval timeout{};
            timeout.tv_sec = 0;
            timeout.tv_usec = 200000;
#if defined(_WIN32)
            int ready = select(0, &readable, nullptr, nullptr, &timeout);
#else
            int ready = select(static_cast<int>(highest) + 1, &readable, nullptr, nullptr,
                               &timeout);
#endif
            if (ready < 0) {
                // A listener that keeps failing select() is dead. Rebuilding it
                // keeps the web interface reachable instead of spinning on a
                // socket that can never accept while the service reports
                // RUNNING.
                const int error = ftlnet::last_error();
                if (++failures < 3) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(50));
                    continue;
                }
                failures = 0;
                if (!reopen_listeners("select failed", error)) break;
                continue;
            }
            if (ready == 0) continue;

            std::size_t accepting = listeners_.size();
            for (std::size_t at = 0; at < listeners_.size(); ++at) {
                if (FD_ISSET(listeners_[at].socket, &readable)) {
                    accepting = at;
                    break;
                }
            }
            if (accepting == listeners_.size()) continue;

            socket_t client = accept(listeners_[accepting].socket, nullptr, nullptr);
            if (client == kInvalidSocket) {
                const int error = ftlnet::last_error();
                if (ftlnet::transient_accept_error(error)) continue;
                if (++failures < 3) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(50));
                    continue;
                }
                failures = 0;
                if (!reopen_listeners("accept failed", error)) break;
                continue;
            }
            failures = 0;
            // The listener is non-blocking, and Winsock lets accepted sockets
            // inherit that; each request is instead read with a timeout.
            ftlnet::set_blocking(client);
            if (!running_.load()) {
                close_socket(client);
                break;
            }
            // One thread per connection: a status stream stays open for as long
            // as its tab does and must not block other requests. The port the
            // connection arrived on decides whether it is encrypted.
            const bool use_tls = listeners_[accepting].tls;
            connections_.fetch_add(1);
            try {
                std::thread([this, client, use_tls] { serve_connection(client, use_tls); })
                    .detach();
            } catch (const std::system_error& error) {
                // A worker could not be started (resource pressure): drop this
                // connection without taking the listening socket down.
                std::cerr << "zanhole-FTL: cannot start a web worker: " << error.what()
                          << "\n";
                close_socket(client);
                connections_.fetch_sub(1);
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
            }
        }
        for (auto& listener : listeners_) {
            close_socket(listener.socket);
            listener.socket = kInvalidSocket;
        }
        listeners_.clear();
    }

    // Replaces listeners that have stopped accepting, retrying with a short
    // backoff until every port can be bound again.
    bool reopen_listeners(const char* reason, int error) {
        std::cerr << "zanhole-FTL: web server listener failed (" << reason;
        if (error != 0) std::cerr << ", error " << error;
        std::cerr << "), reopening its ports\n";
        std::vector<ApiPort> wanted;
        for (auto& listener : listeners_) {
            close_socket(listener.socket);
            wanted.push_back({listener.port, listener.tls, listener.optional});
        }
        listeners_.clear();
        for (int attempt = 0; running_.load(); ++attempt) {
            for (const auto& entry : wanted) open_listener(entry);
            if (!listeners_.empty()) {
                std::cerr << "zanhole-FTL: web server listening again\n";
                return true;
            }
            std::this_thread::sleep_for(
                std::chrono::milliseconds(attempt < 10 ? 100 : 1000));
        }
        return false;
    }

    void serve_connection(socket_t client, bool use_tls) {
        ftlnet::set_timeout(client, 15000);
        Connection connection;
        connection.socket = client;
#if defined(_WIN32)
        if (use_tls) {
            // The Schannel credential handle is shared, so handshakes keep a
            // mutex; each connection then owns its own encryption context.
            std::lock_guard<std::mutex> lock(tls_mutex_);
            connection.tls = tls_.accept(client);
            if (!connection.tls) {
                close_socket(client);
                connections_.fetch_sub(1);
                return;
            }
        }
#endif
        Request request;
        if (read_http_request(connection, request)) {
            if (is_status_stream_request(request) && authorized(request)) {
                stream_status(connection);
            } else if (is_gravity_stream_request(request) && authorized(request)) {
                stream_gravity(connection);
            } else if (is_tools_stream_request(request) && authorized(request)) {
                stream_tool(connection, request.body);
            } else {
                // Request handlers keep the old single-threaded guarantees:
                // they still run one at a time, just not while a stream is open.
                Response response;
                {
                    std::lock_guard<std::mutex> lock(dispatch_mutex_);
                    response = dispatch(request);
                }
                refresh_session_cookie(request, response);
                const std::string wire = http_wire(response);
                connection.write(wire.data(), wire.size());
            }
        }
        close_socket(client);
        connections_.fetch_sub(1);
    }

    // Pushes a status snapshot immediately and then once per second so the
    // sidebar's live values keep moving. A blocking change wakes the wait, so
    // it is delivered without waiting for the next tick.
    void stream_status(Connection& connection) {
        static constexpr char kHead[] =
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: text/event-stream\r\n"
            "Cache-Control: no-store\r\n"
            "Connection: keep-alive\r\n"
            "X-Accel-Buffering: no\r\n\r\n";
        if (!connection.write(kHead, sizeof(kHead) - 1)) return;
        static constexpr char kRetry[] = "retry: 3000\n\n";
        if (!connection.write(kRetry, sizeof(kRetry) - 1)) return;

        unsigned long long seen = 0;
        while (running_.load()) {
            const std::string payload =
                "data: " + status_snapshot(std::chrono::steady_clock::now()).dump() + "\n\n";
            if (!connection.write(payload.data(), payload.size())) return;
            std::unique_lock<std::mutex> lock(status_mutex_);
            status_cv_.wait_for(lock, std::chrono::seconds(1), [this, &seen] {
                return !running_.load() || blocking_epoch_ != seen;
            });
            seen = blocking_epoch_;
        }
    }

    // Streams the gravity update log one line at a time. The update runs while
    // the page reads the response, and a disconnect stops the child process.
    void stream_gravity(Connection& connection) {
        static std::atomic<bool> gravity_running{false};
        static constexpr char kHead[] =
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: text/plain; charset=utf-8\r\n"
            "Cache-Control: no-store\r\n"
            "Transfer-Encoding: chunked\r\n"
            "Connection: close\r\n"
            "X-Accel-Buffering: no\r\n\r\n";
        if (!connection.write(kHead, sizeof(kHead) - 1)) return;

        auto send = [&connection](const std::string& text) {
            if (text.empty()) return true;
            static constexpr char kHex[] = "0123456789abcdef";
            std::string chunk;
            std::size_t size = text.size();
            char digits[16];
            int count = 0;
            do {
                digits[count++] = kHex[size & 0xF];
                size >>= 4;
            } while (size != 0);
            while (count > 0) chunk += digits[--count];
            chunk += "\r\n";
            chunk += text;
            chunk += "\r\n";
            return connection.write(chunk.data(), chunk.size());
        };
        auto finish = [&connection]() {
            static constexpr char kEnd[] = "0\r\n\r\n";
            connection.write(kEnd, sizeof(kEnd) - 1);
        };

        if (gravity_running.exchange(true)) {
            send("A gravity update is already running.\n");
            finish();
            return;
        }

        std::string binary = paths::zanhole_binary();
        if (!fsx::is_file(binary)) {
            if (auto found = fsx::which("zanhole")) binary = found->string();
        }
        if (binary.empty() || !fsx::is_file(binary)) {
            gravity_running = false;
            send("Unable to find the zanhole executable.\n");
            finish();
            return;
        }

        // The page looks for "Done." to show its success alert, and treats a
        // bare carriage return as an in-place line overwrite, so run_stream
        // already strips the Windows line endings before each line is sent.
        bool saw_done = false;
        const int status = run_stream({binary, "-g"}, [&](const std::string& line) {
            if (line.find("Done.") != std::string::npos) saw_done = true;
            return send(line);
        });
        gravity_running = false;

        std::string tail;
        if (status == 0) {
            if (!saw_done) tail = "Done.\n";
        } else if (status == 130) {
            tail = "Gravity update stopped.\n";
        } else {
            tail = cat("Gravity update failed (exit code ", status, ").\n");
        }
        if (!tail.empty()) send(tail);
        finish();
    }

    // Runs ping, traceroute or netstat and forwards each line as the command
    // writes it. A failed write means the page went away, which stops the
    // command through run_stream instead of letting it run to its timeout.
    void stream_tool(Connection& connection, const std::string& body) {
        static std::atomic<bool> tool_running{false};
        static constexpr char kHead[] =
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: text/plain; charset=utf-8\r\n"
            "Cache-Control: no-store\r\n"
            "Transfer-Encoding: chunked\r\n"
            "Connection: close\r\n"
            "X-Accel-Buffering: no\r\n\r\n";
        if (!connection.write(kHead, sizeof(kHead) - 1)) return;

        auto send = [&connection](const std::string& text) {
            if (text.empty()) return true;
            static constexpr char kHex[] = "0123456789abcdef";
            std::string chunk;
            std::size_t size = text.size();
            char digits[16];
            int count = 0;
            do {
                digits[count++] = kHex[size & 0xF];
                size >>= 4;
            } while (size != 0);
            while (count > 0) chunk += digits[--count];
            chunk += "\r\n";
            chunk += text;
            chunk += "\r\n";
            return connection.write(chunk.data(), chunk.size());
        };
        auto finish = [&connection]() {
            static constexpr char kEnd[] = "0\r\n\r\n";
            connection.write(kEnd, sizeof(kEnd) - 1);
        };

        const std::string tool = query_value(body, "tool");
        if (!tools::streams(tool)) {
            send("Unknown tool.\n");
            finish();
            return;
        }
        const tools::ToolCommand command = tools::tool_command(tool, query_value(body, "host"));
        if (!command.ok) {
            send(command.error + "\n");
            finish();
            return;
        }
        if (tool_running.exchange(true)) {
            send("Another network tool is still running.\n");
            finish();
            return;
        }

        // A command that goes quiet must not hold the connection forever, so
        // the deadline is checked whenever a line arrives.
        const auto started = std::chrono::steady_clock::now();
        bool stopped_by_time = false;
        const int status = run_stream(command.argv, [&](const std::string& line) {
            const auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
                                     std::chrono::steady_clock::now() - started)
                                     .count();
            if (elapsed >= command.timeout_seconds) {
                stopped_by_time = true;
                return false;
            }
            return send(line);
        });
        tool_running = false;

        if (stopped_by_time) {
            send(cat("Stopped after ", command.timeout_seconds, " seconds.\n"));
        } else if (status == 127) {
            send("The command could not be started.\n");
        }
        finish();
    }

    // Wakes every open status stream after a blocking change.
    void notify_status_change() {
        {
            std::lock_guard<std::mutex> lock(status_mutex_);
            ++blocking_epoch_;
        }
        status_cv_.notify_all();
    }

    bool session_valid(const std::string& sid) {
        if (sid.empty()) return false;
        const auto lifetime = std::chrono::seconds(session_seconds());
        std::lock_guard<std::mutex> lock(session_mutex_);
        auto it = sessions_.find(sid);
        if (it == sessions_.end()) return false;
        const auto now = std::chrono::steady_clock::now();
        if (now >= it->second.expires) {
            sessions_.erase(it);
            return false;
        }
        // Activity postpones the deadline. Without this a session died at a
        // fixed time after login, so "Never log out" still logged the browser
        // out after half an hour even while the dashboard kept polling.
        it->second.expires = now + lifetime;
        return true;
    }

    // Browsers drop the sid cookie once its Max-Age elapses, so refresh it for
    // an active session. Half the lifetime is late enough to avoid a
    // Set-Cookie header on every poll and early enough to never lose it.
    void refresh_session_cookie(const Request& request, Response& response) {
        if (configured_password().empty()) return;
        const std::string sid = request_sid(request);
        if (sid.empty()) return;
        const auto lifetime = std::chrono::seconds(session_seconds());
        const auto now = std::chrono::steady_clock::now();
        std::lock_guard<std::mutex> lock(session_mutex_);
        auto it = sessions_.find(sid);
        if (it == sessions_.end() || now >= it->second.expires) return;
        if (now - it->second.cookie_at < lifetime / 2) return;
        it->second.cookie_at = now;
        response.headers.emplace_back(
            "Set-Cookie", "sid=" + sid + "; Path=/; HttpOnly; SameSite=Lax; Max-Age=" +
                              to_str(lifetime.count()));
    }

    bool authorized(const Request& request) {
        if (configured_password().empty()) return true;
        return session_valid(request_sid(request));
    }

    Response unauthorized() {
        Response response;
        response.status = 401;
        Json root = make_error("unauthorized", "Unauthorized");
        root.set("session", session_json(false, "", "password required"));
        response.body = root.dump();
        return response;
    }

    Json session_json(bool valid, const std::string& sid, const std::string& message) {
        Json session = Json::object();
        session.set("valid", valid);
        // The login page reveals its code field when this is true.
        session.set("totp", !configured_totp_secret().empty());
        session.set("sid", sid.empty() ? Json() : Json(sid));
        session.set("validity", sid.empty() ? -1 : session_seconds());
        session.set("message", message);
        return session;
    }

    struct Session {
        long long id = 0;
        std::chrono::steady_clock::time_point created;
        std::chrono::steady_clock::time_point expires;
        std::chrono::steady_clock::time_point cookie_at;
        // Signed in with the application password (no second factor) or with
        // the CLI password plus, when enabled, a TOTP code.
        bool app = false;
        bool cli = false;
    };

    struct DomainMetadata {
        bool known = false;
        bool enabled = true;
        std::string comment;
        std::vector<int> groups{0};
        long long date_added = 0;
        long long date_modified = 0;
        long long id = 0;
    };

    std::unordered_map<std::string, DomainMetadata> domain_metadata_;
    long long next_domain_id_ = 0;

    std::string domain_key(int type, const std::string& rule) const {
        return to_str(type) + '\x1f' + rule;
    }

    DomainMetadata& metadata_for(int type, const std::string& rule) {
        auto inserted = domain_metadata_.emplace(domain_key(type, rule), DomainMetadata{});
        DomainMetadata& metadata = inserted.first->second;
        if (!metadata.known) {
            metadata.known = true;
            metadata.enabled = true;
            metadata.groups = {0};
            metadata.date_added = fsx::now_epoch();
            metadata.date_modified = metadata.date_added;
            metadata.id = next_domain_id_++;
        }
        return metadata;
    }

    static std::vector<int> group_ids(const Json& body) {
        std::vector<int> groups;
        const Json& value = body["groups"];
        if (value.is_array()) {
            for (std::size_t i = 0; i < value.size(); ++i)
                groups.push_back(static_cast<int>(value[i].as_int(0)));
        }
        if (groups.empty()) groups.push_back(0);
        return groups;
    }

    Json domain_entry(int type, const std::string& rule, const DomainMetadata& metadata) const {
        Json entry = Json::object();
        entry.set("id", metadata.id);
        entry.set("domain", rule);
        entry.set("unicode", rule);
        entry.set("type", list_type_name(type));
        entry.set("kind", list_kind_name(type));
        entry.set("comment", metadata.comment.empty() ? Json() : Json(metadata.comment));
        Json groups = Json::array();
        for (int group : metadata.groups) groups.push_back(group);
        entry.set("groups", groups);
        entry.set("enabled", metadata.enabled);
        entry.set("date_added", metadata.date_added);
        entry.set("date_modified", metadata.date_modified);
        return entry;
    }

    // The web interface expects the domain and regex counts as objects carrying
    // total and enabled values. A plain number made its sidebar badges render
    // "NaN" because footer.js reads database.domains.allowed.enabled.
    Json domain_counts(int type) {
        Json counts = Json::object();
        const long long enabled = static_cast<long long>(engine_.list(type).size());
        long long total = gravity_count(
            cat("SELECT COUNT(*) FROM domainlist WHERE type = ", type, ";").c_str(), enabled);
        if (total < enabled) total = enabled;
        counts.set("total", total);
        counts.set("enabled", enabled);
        return counts;
    }

    // The Domains table is taken from the database, not from what this process
    // happens to remember: without this, a restart lost the comment, the groups
    // and the dates of every entry, and a disabled entry - which is not part of
    // the blocking engine - disappeared from the page and could not be enabled
    // again.
    void refresh_domain_metadata() {
        const std::string database = cfg::gravity_db();
        if (!Db::sqlite_available() || !fsx::is_file(database)) return;
        Db db(database);
        auto rows = db.query(
            "SELECT domainlist.id, domainlist.type, domainlist.domain, domainlist.enabled, "
            "IFNULL(domainlist.comment, ''), domainlist.date_added, domainlist.date_modified, "
            "IFNULL((SELECT group_concat(group_id, ',') FROM domainlist_by_group "
            "WHERE domainlist_id = domainlist.id), '') FROM domainlist;");
        if (!rows) return;
        domain_metadata_.clear();
        next_domain_id_ = 0;
        for (const auto& row : *rows) {
            if (row.size() < 8) continue;
            long long type = -1;
            if (!parse_ll(trim(row[1]), type) || type < 0 || type > 3) continue;
            DomainMetadata& metadata =
                domain_metadata_[domain_key(static_cast<int>(type), row[2])];
            metadata.known = true;
            metadata.enabled = row_int(row, 3) != 0;
            metadata.comment = row_text(row, 4);
            metadata.date_added = row_int(row, 5);
            metadata.date_modified = row_int(row, 6);
            metadata.groups = int_list(row_text(row, 7));
            metadata.id = row_int(row, 0);
            if (metadata.id >= next_domain_id_) next_domain_id_ = metadata.id + 1;
        }
    }

    Json domain_entries(int only_type) {
        refresh_domain_metadata();
        Json domains = Json::array();
        for (int type : {0, 1, 2, 3}) {
            if (only_type >= 0 && type != only_type) continue;
            std::unordered_set<std::string> seen;
            for (const auto& rule : engine_.list(type)) {
                seen.insert(rule);
                domains.push_back(domain_entry(type, rule, metadata_for(type, rule)));
            }

            // Disabled entries are kept out of the DNS engine but must remain
            // visible in the web table so they can be re-enabled.
            using Extra = std::pair<const DomainMetadata*, std::pair<int, std::string>>;
            std::vector<Extra> extras;
            for (const auto& entry : domain_metadata_) {
                const std::string& key = entry.first;
                const std::size_t separator = key.find('\x1f');
                if (separator == std::string::npos) continue;
                long long stored_type = -1;
                if (!parse_ll(key.substr(0, separator), stored_type)) continue;
                if (stored_type < 0 || stored_type > 3) continue;
                if (stored_type != type) continue;
                const std::string rule = key.substr(separator + 1);
                if (seen.count(rule)) continue;
                extras.emplace_back(&entry.second,
                                    std::make_pair(static_cast<int>(stored_type), rule));
            }
            std::sort(extras.begin(), extras.end(), [](const Extra& left, const Extra& right) {
                return left.second.second < right.second.second;
            });
            for (const auto& extra : extras)
                domains.push_back(domain_entry(extra.second.first, extra.second.second,
                                               *extra.first));
        }
        return domains;
    }

    // The web interface expects the status as a string ("enabled" / "disabled").
    void set_blocking(bool enabled, long long timer_seconds) {
        {
            std::lock_guard<std::mutex> lock(blocking_mutex_);
            state_.blocking = enabled;
            cfg::file_set("dns.blocking.active", enabled ? "true" : "false");
            blocking_deadline_ =
                !enabled && timer_seconds > 0 ? fsx::now_epoch() + timer_seconds : 0;
        }
        notify_status_change();
    }

    // Seconds left before a timed disable expires, 0 when blocking is enabled or
    // was disabled without a timer. The web interface displays this so the
    // countdown survives reloads and is the same in every open window.
    long long blocking_remaining_seconds() {
        std::lock_guard<std::mutex> lock(blocking_mutex_);
        if (blocking_deadline_ == 0 || state_.blocking.load()) return 0;
        const long long remaining = blocking_deadline_ - fsx::now_epoch();
        return remaining > 0 ? remaining : 0;
    }

    // Re-enables blocking once a timed disable expires. A single worker owns the
    // deadline: a detached thread per request could re-enable a newer, longer
    // timer early when blocking was disabled again before the first one ended.
    void blocking_loop() {
        while (running_.load()) {
            for (int tick = 0; tick < 5 && running_.load(); ++tick)
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            bool expired = false;
            {
                std::lock_guard<std::mutex> lock(blocking_mutex_);
                if (blocking_deadline_ != 0 && fsx::now_epoch() >= blocking_deadline_) {
                    blocking_deadline_ = 0;
                    state_.blocking = true;
                    cfg::file_set("dns.blocking.active", "true");
                    expired = true;
                }
            }
            if (expired) notify_status_change();
        }
    }

    Response dispatch(const Request& request) {
        const std::string method = upper(request.method);
        const std::string path = normalize_path(request.path);
        const auto start = std::chrono::steady_clock::now();

        if (method == "OPTIONS") {
            Response response;
            response.status = 204;
            return response;
        }

        if (path == "/") {
            const DayTotals today = day_totals(state_);
            Response response;
            response.content_type = "text/html; charset=utf-8";
            response.body = status_page_html(html_escape(platform::hostname()), today.queries,
                                             today.blocked);
            return response;
        }
        if (path == "/favicon.ico") {
            Response response;
            if (auto asset = web_asset("img/favicons/favicon.ico")) {
                response.content_type = "image/x-icon";
                response.body = std::move(*asset);
            } else {
                response.status = 204;
            }
            return response;
        }

        // The upstream AdminLTE interface, its pages and all of its static
        // assets are embedded in the executable.  Assets are public (the login
        // page needs them); pages other than the login page require a session.
        if (auto page = admin_page_resource(path)) {
            const bool login = *page == "login.html";
            if (!login && !authorized(request)) {
                Response redirect;
                redirect.status = 302;
                redirect.headers.emplace_back("Location", "/admin/login");
                return redirect;
            }
            auto content = web_asset(*page);
            Response response;
            if (!content) {
                response.status = 404;
                response.content_type = "text/html; charset=utf-8";
                response.body = "<!doctype html><title>Zan-hole</title><h1>Web interface unavailable</h1>";
                return response;
            }
            const std::string host = html_escape(platform::hostname());
            for (std::size_t at = content->find("{{HOSTNAME}}"); at != std::string::npos;
                 at = content->find("{{HOSTNAME}}", at + host.size())) {
                content->replace(at, 12, host);
            }
            apply_web_theme(*content, tls_enabled_);
            version_web_assets(*content);
            inject_web_datasets(*content);
            response.content_type = "text/html; charset=utf-8";
            response.body = std::move(*content);
            return response;
        }
        if (starts_with(path, "/admin/")) {
            const std::string asset_path = path.substr(7);
            if (asset_path.find("..") == std::string::npos) {
                if (auto asset = web_asset(asset_path)) {
                    if (ends_with(asset_path, ".html")) {
                        apply_web_theme(*asset, tls_enabled_);
                        version_web_assets(*asset);
                        inject_web_datasets(*asset);
                    } else if (ends_with(asset_path, ".css")) {
                        version_css_imports(*asset);
                    }
                    Response response;
                    response.content_type = mime_type(asset_path);
                    response.body = std::move(*asset);
                    return response;
                }
            }
        }

        if (path == "/api/auth") return auth_endpoint(request, method);

        // The login page asks this before any session exists, so it has to
        // stay outside the authentication gate.
        if (path == "/api/info/login") {
            Json root = Json::object();
            root.set("dns", true);
            root.set("https_port", 0);
            root.set("username_required", !configured_username().empty());
            Response response;
            response.body = root.dump();
            return response;
        }

        // The status page on the web root shows today's counters without a
        // session and updates them in place, so it needs this before the gate.
        if (path == "/api/stats/today" && method == "GET") {
            const DayTotals today = day_totals(state_);
            Json root = Json::object();
            root.set("start", today.start);
            root.set("queries", static_cast<long long>(today.queries));
            root.set("blocked", static_cast<long long>(today.blocked));
            root.set("percent_blocked", today.queries > 0
                                             ? today.blocked * 100.0 /
                                                   static_cast<double>(today.queries)
                                             : 0.0);
            Response response;
            response.body = root.dump();
            return response;
        }

        // The control panel draws one bar per hour of the current day, which is
        // the same aggregate-only data as the counters above.
        if (path == "/api/stats/hourly" && method == "GET") return hourly_endpoint();

        if (!authorized(request)) return unauthorized();

        if (path == "/api/diagnostics/firewall" && method == "GET")
            return firewall_diagnostics_endpoint();
        if (path == "/api/diagnostics/hotspot" && method == "GET")
            return hotspot_diagnostics_endpoint();
        if (path == "/api/hotspot/config" && method == "POST")
            return hotspot_config_endpoint(request);
        if (path == "/api/hotspot/control" && method == "POST")
            return hotspot_control_endpoint(request);

        if (path == "/api/database/queries" && method == "GET")
            return database_queries_endpoint(request);

        if (path == "/api/dns/blocking") return blocking_endpoint(request, method);
        if (path == "/api/dns/check" && method == "GET") return dns_check_endpoint();
        if (path == "/api/dns/fix" && method == "POST") return dns_fix_endpoint(request);

        if (path == "/api/queries" && method == "DELETE") {
            Json root = Json::object();
            root.set("cleared", static_cast<long long>(clear_query_history(state_)));
            Response response;
            response.body = root.dump();
            return response;
        }
        if (path == "/api/queries" && method == "GET") return queries_endpoint(request);
        if (path == "/api/queries/suggestions" && method == "GET")
            return query_suggestions_endpoint();
        if (path == "/api/history" && method == "GET") return history_endpoint(request);
        if (path == "/api/config" && (method == "GET" || method == "POST" || method == "PATCH"))
            return config_endpoint(request, method);
        if (path == "/api/logs" && method == "GET") return logs_endpoint(request);
        if (starts_with(path, "/api/logs/") && method == "GET")
            return logs_endpoint(request, path.substr(10));

        if (starts_with(path, "/api/search/")) return search_endpoint(request, path, start);

        if (starts_with(path, "/api/domains/")) return domains_endpoint(request, path, method);

        if (path == "/api/domains:batchDelete" && method == "POST")
            return batch_delete_endpoint(request);

        if (path == "/api/action/flush/logs" && method == "POST") {
            fsx::mkdir_p(paths::log_dir(), 0755);
            fsx::write_file(log_file(), "");
            Response response;
            response.body = "{}";
            return response;
        }

        if ((path == "/api/action/flush/network" || path == "/api/action/flush/arp") &&
            method == "POST") {
#if defined(_WIN32)
            run({"netsh", "interface", "ip", "delete", "arpcache"});
#else
            run({"ip", "-s", "-s", "neigh", "flush", "all"});
#endif
            Response response;
            response.body = "{}";
            return response;
        }
        if (path == "/api/action/restartdns" && method == "POST") {
            fsx::mkdir_p(paths::run_dir(), 0755);
            fsx::write_file(paths::run_dir() + "/reload", "1");
            Response response;
            response.body = "{}";
            return response;
        }

        if (path == "/api/service" && method == "GET") return service_status_endpoint();
        if (starts_with(path, "/api/action/service/") && method == "POST") {
            const std::string action =
                path.substr(std::string_view("/api/action/service/").size());
            if (action != "start" && action != "stop" && action != "restart") {
                Response response;
                response.status = 404;
                response.body = make_error("not_found", "Unknown service action").dump();
                return response;
            }
            return service_action_endpoint(action);
        }

        if (path == "/api/stats/summary") return stats_endpoint(start);
        if (path == "/api/stats/query_types") return query_types_endpoint();
        if (path == "/api/stats/upstreams") return upstreams_endpoint();
        if (path == "/api/stats/top_domains") return top_domains_endpoint(request);
        if (path == "/api/stats/top_clients") return top_clients_endpoint(request);
        if (path == "/api/history/clients") return history_clients_endpoint(request);
        if (path == "/api/domains" && method == "GET") return all_domains_endpoint();
        if (path == "/api/groups" || starts_with(path, "/api/groups/"))
            return groups_endpoint(request, method, path);
        if (path == "/api/groups:batchDelete" && method == "POST")
            return groups_batch_delete_endpoint(request);
        if (path == "/api/clients/_suggestions" && method == "GET")
            return client_suggestions_endpoint();
        if (path == "/api/clients" || starts_with(path, "/api/clients/"))
            return clients_endpoint(request, method, path);
        if (path == "/api/clients:batchDelete" && method == "POST")
            return clients_batch_delete_endpoint(request);
        if (path == "/api/lists:reset" && method == "POST") return lists_reset_endpoint();
        if (path == "/api/lists" || starts_with(path, "/api/lists/"))
            return lists_endpoint(request, method, path);
        if (path == "/api/lists:batchDelete" && method == "POST")
            return lists_batch_delete_endpoint(request);
        if (path == "/api/info/messages/count") {
            Json root = Json::object();
            root.set("count", 0);
            Response response;
            response.body = root.dump();
            return response;
        }
        if (path == "/api/info/messages" && method == "GET") {
            Json root = Json::object();
            root.set("messages", Json::array());
            root.set("took", 0.0);
            Response response;
            response.body = root.dump();
            return response;
        }
        if (starts_with(path, "/api/info/messages/") && method == "DELETE") {
            Response response;
            response.status = 404;
            response.body = make_error("not_found", "Message not found").dump();
            return response;
        }
        if (path == "/api/info/system") return system_endpoint();
        if (path == "/api/info/status" && method == "GET") return status_endpoint(start);
        if (path == "/api/auth/sessions" || path == "/api/auth/session" ||
            starts_with(path, "/api/auth/sessions/") ||
            starts_with(path, "/api/auth/session/")) {
            if (method != "GET" && method != "DELETE") {
                Response response;
                response.status = 405;
                response.body = make_error("method_not_allowed", "Method not allowed").dump();
                return response;
            }
            return auth_sessions_endpoint(request, path, method);
        }
        if (path == "/api/teleporter") return teleporter_endpoint(request, method);
        if (path == "/api/auth/totp") {
            if (method != "GET") {
                Response response;
                response.status = 405;
                response.body = make_error("method_not_allowed", "Method not allowed").dump();
                return response;
            }
            return totp_endpoint();
        }
        // The settings page proposes an application password here and stores
        // the returned hash through PATCH /api/config. Generating a fresh one on
        // each request means it is only ever persisted once the user confirms.
        if (path == "/api/auth/app") {
            Response response;
            if (method != "GET") {
                response.status = 405;
                response.body = make_error("method_not_allowed", "Method not allowed").dump();
                return response;
            }
            const std::string password = random_app_password();
            Json app = Json::object();
            app.set("hash", app_password_hash(password));
            app.set("password", password);
            Json root = Json::object();
            root.set("app", app);
            root.set("took", 0.0);
            response.body = root.dump();
            return response;
        }
        if (path == "/api/network/gateway") {
            Json root = Json::object();
            root.set("gateway", network_gateways_json());
            root.set("interfaces", network_interfaces_json());
            root.set("took", 0.0);
            Response response;
            response.body = root.dump();
            return response;
        }
        if (path == "/api/network/devices") {
            long long max_devices = 999;
            long long max_addresses = 25;
            parse_ll(query_value(request.query, "max_devices"), max_devices);
            parse_ll(query_value(request.query, "max_addresses"), max_addresses);
            Json root = Json::object();
            root.set("devices", network_devices_json(state_, max_devices, max_addresses));
            root.set("took", elapsed_ms(start));
            Response response;
            response.body = root.dump();
            return response;
        }
        if (starts_with(path, "/api/network/devices/")) {
            if (method != "DELETE") {
                Response response;
                response.status = 405;
                response.body = make_error("method_not_allowed", "Method not allowed").dump();
                return response;
            }
            long long id = 0;
            if (!parse_ll(path.substr(std::strlen("/api/network/devices/")), id)) {
                Response response;
                response.status = 400;
                response.body = make_error("bad_request", "Invalid device ID").dump();
                return response;
            }
            Json devices = network_devices_json(state_, 999, 25);
            std::string mac;
            for (std::size_t i = 0; i < devices.size(); ++i) {
                if (devices[i]["id"].as_int() == id) {
                    mac = devices[i]["hwaddr"].as_string();
                    break;
                }
            }
            if (mac.empty()) {
                Response response;
                response.status = 404;
                response.body = make_error("not_found", "Device not found").dump();
                return response;
            }
            {
                std::lock_guard<std::mutex> lock(state_.network_mutex);
                state_.ignored_networks.insert(mac);
            }
            save_ignored_networks(state_);
            Response response;
            response.status = 204;
            return response;
        }
        if (path == "/api/tools/ping" || path == "/api/tools/tracert" ||
            path == "/api/tools/netstat" || path == "/api/tools/whois") {
            if (method != "POST") {
                Response response;
                response.status = 405;
                response.body = make_error("method_not_allowed", "Method not allowed").dump();
                return response;
            }
            const std::string tool = path.substr(std::strlen("/api/tools/"));
            const std::string host = query_value(request.body, "host");
            const tools::ToolResult result = tools::run_tool(tool, host);
            if (!result.ok) {
                Response response;
                response.status = 400;
                response.body = make_error("tool_failed", result.error).dump();
                return response;
            }
            Json root = Json::object();
            root.set("output", result.output);
            root.set("took", elapsed_ms(start));
            Response response;
            response.body = root.dump();
            return response;
        }
        if (path == "/api/network/interfaces") {
            Json root = Json::object();
            root.set("interfaces", network_interfaces_json());
            root.set("took", elapsed_ms(start));
            Response response;
            response.body = root.dump();
            return response;
        }
        if (path == "/api/dhcp/leases" && method == "GET") {
            Json root = Json::object();
            root.set("leases", dhcp_leases_json());
            root.set("took", elapsed_ms(start));
            Response response;
            response.body = root.dump();
            return response;
        }
        if (starts_with(path, "/api/dhcp/leases/") && method == "DELETE") {
            const std::string ip = percent_decode(path.substr(std::strlen("/api/dhcp/leases/")));
            Response response;
            response.status = delete_dhcp_lease(ip) ? 204 : 404;
            if (response.status == 404)
                response.body = make_error("not_found", "Lease not found").dump();
            return response;
        }
        if (path == "/api/config/dns/hosts" || path == "/api/config/dns/cnameRecords" ||
            starts_with(path, "/api/config/dns/hosts/") ||
            starts_with(path, "/api/config/dns/cnameRecords/")) {
            return dns_records_endpoint(request, path, method);
        }
        if (path == "/api/config/dns" || path == "/api/config/dhcp" ||
            path == "/api/config/webserver" || path == "/api/config/database" ||
            path == "/api/config/misc") {
            return detailed_config_endpoint(path);
        }
        if (path == "/api/config/dns/queryLogging") {
            Json root = Json::object();
            Json config = Json::object();
            Json dns = Json::object();
            dns.set("queryLogging", cfg::file_get("dns.queryLogging") != "false");
            config.set("dns", dns);
            root.set("config", config);
            Response response;
            response.body = root.dump();
            return response;
        }
        if (path == "/api/info/ftl") {
            std::unordered_set<std::string> clients;
            {
                std::lock_guard<std::mutex> lock(state_.history_mutex);
                for (const auto& row : state_.history) clients.insert(row.client);
            }
            Json root = Json::object();
            Json ftl = Json::object();
            ftl.set("version", ZANHOLE_FTL_VERSION);
            ftl.set("branch", "cpp");
            ftl.set("hash", "cpp");
            ftl.set("pid", process_id_value());
            ftl.set("uptime", process_uptime_ms());
            ftl.set("privacy_level", config_int("misc.privacylevel", 0));
            ftl.set("allow_destructive", true);
            ftl.set("query_frequency", query_frequency(state_));
            double ftl_cpu = 0.0;
            long long ftl_memory_kb = 0;
            process_usage(ftl_cpu, ftl_memory_kb);
            const MemoryTotals host_memory = system_memory();
            ftl.set("%cpu", ftl_cpu);
            ftl.set("%mem", host_memory.total_kb > 0
                                 ? 100.0 * static_cast<double>(ftl_memory_kb) /
                                       static_cast<double>(host_memory.total_kb)
                                 : 0.0);
            Json database = Json::object();
            database.set("groups", gravity_count("SELECT COUNT(*) FROM \"group\";", 1));
            database.set("clients", gravity_count("SELECT COUNT(*) FROM client;",
                                                  static_cast<long long>(clients.size())));
            database.set("lists", gravity_count("SELECT COUNT(*) FROM adlist;", 0));
            database.set("gravity", static_cast<long long>(engine_.block_count()));
            Json domains = Json::object();
            domains.set("allowed", domain_counts(0));
            domains.set("denied", domain_counts(1));
            database.set("domains", domains);
            Json regex = Json::object();
            regex.set("allowed", domain_counts(2));
            regex.set("denied", domain_counts(3));
            database.set("regex", regex);
            ftl.set("database", database);
            root.set("ftl", ftl);
            root.set("took", 0.0);
            Response response;
            response.body = root.dump();
            return response;
        }
        if (path == "/api/info/version") {
            Json root = Json::object();
            Json version = Json::object();
            auto component = [](const std::string& local_version) {
                Json local = Json::object();
                local.set("version", local_version);
                local.set("branch", "cpp");
                local.set("hash", "cpp");
                Json remote = Json::object();
                remote.set("version", local_version);
                remote.set("hash", "cpp");
                Json out = Json::object();
                out.set("local", local);
                out.set("remote", remote);
                return out;
            };
            version.set("core", component("v6.156.24-cpp"));
            version.set("web", component("v6.0.2"));
            version.set("ftl", component(ZANHOLE_FTL_VERSION));
            Json docker = Json::object();
            docker.set("local", Json());
            docker.set("remote", Json());
            version.set("docker", docker);
            root.set("version", version);
            root.set("took", 0.0);
            Response response;
            response.body = root.dump();
            return response;
        }
        if (path == "/api/info/host") {
            Json root = Json::object();
            Json host = Json::object();
            Json uname = Json::object();
            uname.set("domainname", "(none)");
            uname.set("nodename", platform::hostname());
            uname.set("sysname", platform::is_windows() ? "Windows" : "Linux");
            uname.set("release", "");
            uname.set("version", platform::os_description());
            uname.set("machine", "x86_64");
            host.set("uname", uname);
            host.set("hostname", platform::hostname());
            host.set("localtime", fsx::now_epoch());
            host.set("uptime", platform::uptime_seconds());
            host.set("os", platform::os_description());
            // The dashboard warns when this computer resolves names through a
            // different server: blocklists cannot affect clients that never
            // send their queries to Zan-hole.
            const std::vector<std::string> dns_servers = platform::dns_servers();
            Json servers = Json::array();
            for (const auto& server : dns_servers) servers.push_back(server);
            root.set("dns_servers", servers);
            root.set("dns_uses_zanhole",
                     platform::dns_points_to_local(dns_servers, platform::local_addresses()));
            // Adapter DNS monitoring: the recorded settings and, once the
            // monitoring is enabled, every adapter whose servers changed.
            const dnsmon::Status monitor = dnsmon::status();
            Json monitor_json = Json::object();
            monitor_json.set("enabled", monitor.enabled);
            Json monitored = Json::array();
            for (const auto& adapter : monitor.adapters) {
                Json entry = Json::object();
                entry.set("name", adapter.name);
                Json adapter_servers = Json::array();
                for (const auto& server : adapter.servers) adapter_servers.push_back(server);
                entry.set("dns_servers", adapter_servers);
                monitored.push_back(entry);
            }
            monitor_json.set("adapters", monitored);
            // Every adapter the settings page can offer. The list above follows
            // the configured filter, so it cannot show an adapter that has not
            // been selected yet.
            const std::vector<platform::NetworkAdapterStatus> statuses =
                platform::network_adapter_statuses();
            const std::vector<std::string> watched = dnsmon::watched_adapters();
            Json available = Json::array();
            for (const auto& adapter : statuses) {
                Json entry = Json::object();
                entry.set("name", adapter.name);
                entry.set("connected", adapter.connected);
                Json adapter_servers = Json::array();
                for (const auto& server : adapter.dns_servers)
                    adapter_servers.push_back(server);
                entry.set("dns_servers", adapter_servers);
                available.push_back(entry);
            }
            monitor_json.set("available_adapters", available);
            // Watched adapters that are down right now. A disconnected adapter
            // is ordinary (a cable unplugged, a VPN not in use), so the check
            // only counts as paused when none of the watched adapters is up:
            // while any one of them is connected, its DNS servers are still
            // compared and the silence is not a gap.
            Json offline = Json::array();
            int watched_total = 0;
            int watched_up = 0;
            if (monitor.enabled) {
                for (const auto& adapter : statuses) {
                    if (!watched.empty()) {
                        bool selected = false;
                        for (const auto& name : watched) {
                            if (name == adapter.name) {
                                selected = true;
                                break;
                            }
                        }
                        if (!selected) continue;
                    }
                    ++watched_total;
                    if (adapter.connected) {
                        ++watched_up;
                        continue;
                    }
                    offline.push_back(adapter.name);
                }
            }
            monitor_json.set("disconnected", offline);
            monitor_json.set("paused", monitor.enabled && watched_total > 0 && watched_up == 0);
            Json changes = Json::array();
            for (const auto& change : monitor.changes) {
                Json entry = Json::object();
                entry.set("adapter", change.adapter);
                entry.set("missing", change.missing);
                Json before = Json::array();
                for (const auto& server : change.before) before.push_back(server);
                entry.set("before", before);
                Json after = Json::array();
                for (const auto& server : change.after) after.push_back(server);
                entry.set("after", after);
                changes.push_back(entry);
            }
            monitor_json.set("changes", changes);
            monitor_json.set("changed", !monitor.changes.empty());
            root.set("dns_monitor", monitor_json);
            root.set("host", host);
            Response response;
            response.body = root.dump();
            return response;
        }
        if (path == "/api/info/database") {
            Json root = Json::object();
            Json database = Json::object();
            database.set("gravity", cfg::gravity_db());
            database.set("domains_being_blocked", static_cast<long long>(engine_.block_count()));
            root.set("database", database);
            Response response;
            response.body = root.dump();
            return response;
        }
        if (path == "/api/info/metrics") return metrics_endpoint(start);

        Response response;
        response.status = 404;
        response.body = make_error("not_found", "Not found").dump();
        return response;
    }

    // Whether this computer's own queries reach Zan-hole depends on the DNS
    // servers of every adapter. This is the check `zanhole dns` prints, in a
    // shape the dashboard can render: one entry per adapter, with the problem
    // and whether it can be corrected from here.
    Json dns_check_json() {
        const std::vector<std::string> local = platform::local_addresses();
        // Changing an adapter's DNS servers needs administrator rights, which
        // a page cannot grant. The panel has to know this before it offers a
        // Fix button, instead of reporting the refusal after the click.
        const bool elevated = platform::is_admin();
        const std::vector<dnsconf::Adapter> adapters = dnsconf::adapters();
        const std::vector<dnsconf::Issue> issues = dnsconf::scan(adapters, local);
        const auto issue_for = [&issues](const std::string& name) -> const dnsconf::Issue* {
            for (const auto& issue : issues)
                if (issue.adapter == name) return &issue;
            return nullptr;
        };

        Json list = Json::array();
        long long problems = 0;
        long long fixable = 0;
        long long no_dns = 0;
        for (const auto& adapter : adapters) {
            const dnsconf::Issue* issue = issue_for(adapter.name);
            const dnsconf::Status status =
                issue != nullptr ? issue->status : dnsconf::classify(adapter, local);
            if (issue != nullptr) ++problems;
            if (issue != nullptr && issue->fixable()) ++fixable;
            if (status == dnsconf::Status::no_servers) ++no_dns;

            Json entry = Json::object();
            entry.set("name", adapter.name);
            entry.set("connected", adapter.connected);
            entry.set("status", dnsconf::status_text(status));
            entry.set("problem", issue != nullptr ? issue->problem : std::string());
            entry.set("fixable", issue != nullptr && issue->fixable());
            // Placeholders are not servers, so the page never offers them as
            // the current setting.
            Json servers = Json::array();
            for (const auto& server : adapter.servers()) servers.push_back(server);
            entry.set("servers", servers);
            list.push_back(entry);
        }

        Json root = Json::object();
        root.set("adapters", list);
        root.set("problems", problems);
        root.set("fixable", fixable);
        root.set("no_dns", no_dns);
        root.set("elevated", elevated);
        root.set("took", 0.0);
        return root;
    }

    // Long-term query history kept in zanhole-FTL.db. "available" is false when
    // this system has no SQLite, in which case only the recent ring exists.
    Response database_queries_endpoint(const Request& request) {
        Json root = Json::object();
        Json rows = Json::array();
        long long total = 0;
        if (state_.query_store) {
            total = state_.query_store->count();
            auto query_value = [&request](const std::string& key, long long fallback) {
                for (const auto& part : split(request.query, '&')) {
                    const auto eq = part.find('=');
                    if (eq == std::string::npos || part.substr(0, eq) != key) continue;
                    long long value = 0;
                    if (parse_ll(trim(part.substr(eq + 1)), value) && value > 0) return value;
                }
                return fallback;
            };
            long long limit = query_value("limit", 100);
            if (limit > 10000) limit = 10000;
            for (const auto& row : state_.query_store->recent(static_cast<int>(limit))) {
                Json item = Json::object();
                item.set("id", row.id);
                item.set("timestamp", row.timestamp);
                item.set("type", row.type);
                item.set("status", row.status);
                item.set("domain", row.domain);
                item.set("client", row.client);
                item.set("upstream", row.upstream);
                item.set("reply_time", static_cast<double>(row.duration_ms) / 1000.0);
                rows.push_back(item);
            }
        }
        root.set("available", state_.query_store != nullptr);
        root.set("count", total);
        root.set("queries", rows);
        Response response;
        response.body = root.dump();
        return response;
    }

    // The dashboard's Windows service card.
    Json service_json() {
        const ServiceStatusInfo info = windows_service_status();
        Json root = Json::object();
        root.set("supported", platform::is_windows());
        root.set("name", paths::service_name());
        root.set("installed", info.installed);
        root.set("running", info.running);
        root.set("pending", info.pending);
        // True while this process is the service's process. A foreground
        // zanhole-FTL must not offer to start a second instance behind it.
        root.set("is_service_process", info.current_process);
        root.set("state", info.state);
        return root;
    }

    Response service_status_endpoint() {
        Response response;
        response.body = service_json().dump();
        return response;
    }

    // Start, stop or restart the Windows service that serves this page.
    Response service_action_endpoint(const std::string& action) {
        Response response;
        if (!platform::is_windows()) {
            response.status = 501;
            response.body =
                make_error("not_supported", "The Windows service can only be controlled on Windows")
                    .dump();
            return response;
        }
        const ServiceStatusInfo info = windows_service_status();
        if (!info.installed) {
            response.status = 400;
            response.body = make_error("not_installed",
                                       "No Windows service named " + paths::service_name() +
                                           " is installed")
                                .dump();
            return response;
        }

        // Starting a service that already runs is a no-op, and a restart of a
        // stopped service is a start.
        const bool start = action == "start" || (action == "restart" && !info.running);
        if (start && !info.running) {
            if (!start_windows_service()) {
                response.status = 500;
                response.body = make_error("start_failed",
                                           "Could not start the " + paths::service_name() +
                                               " service")
                                    .dump();
                return response;
            }
        } else if (!start && !spawn_service_control_helper(action)) {
            response.status = 500;
            response.body =
                make_error("helper_failed", "Could not queue the service " + action).dump();
            return response;
        }

        Json root = service_json();
        root.set("action", action);
        // A stop or restart is carried out by the helper after this answer, so
        // the state in it is not final.
        root.set("accepted", true);
        response.body = root.dump();
        return response;
    }

    // Settings -> All settings -> Diagnostics: the inbound rules Zan-hole owns,
    // with the details Windows reports for each of them.
    Response firewall_diagnostics_endpoint() {
        Json root = Json::object();
        root.set("supported", platform::is_windows());
        Json rules = Json::array();
        for (const auto& rule : zanhole_firewall_report()) {
            Json item = Json::object();
            item.set("name", rule.name);
            item.set("installed", rule.installed);
            item.set("enabled", rule.enabled);
            item.set("protocol", rule.protocol);
            item.set("local_port", rule.local_port);
            item.set("remote_ip", rule.remote_ip);
            item.set("profiles", rule.profiles);
            rules.push_back(item);
        }
        root.set("rules", rules);
        Response response;
        response.body = root.dump();
        return response;
    }

    // POST /api/hotspot/config: saves what the Hotspot page shows.  The file
    // format, the password blob and the administrator-only folder belong to
    // the panel's config module; this endpoint only validates the request,
    // refuses a setup without a password, and reports the result.  A blank
    // password keeps the stored one.
    Response hotspot_config_endpoint(const Request& request) {
        Response response;
#if defined(_WIN32)
        std::string parse_error;
        const Json body = Json::parse(request.body, &parse_error);
        if (!parse_error.empty() || !body.is_object()) {
            response.status = 400;
            response.body = make_error("bad_request", "Expected a JSON object").dump();
            return response;
        }

        auto reject = [&](int status, const std::string& key, const std::string& message) {
            response.status = status;
            response.body = make_error(key, message).dump();
            return response;
        };
        auto control_free = [](const std::wstring& text) {
            for (wchar_t ch : text)
                if (ch < 0x20 || ch == 0x7F) return false;
            return true;
        };
        // The adapter GUIDs come from the component's own list.  Accepting a
        // well-formed GUID only keeps arbitrary text out of the engine's
        // profile lookup.
        auto adapter_id = [](const std::string& text, std::wstring& out) {
            if (text.empty()) {
                out.clear();
                return true;
            }
            if (text.size() != 36) return false;
            for (std::size_t i = 0; i < text.size(); ++i) {
                if (i == 8 || i == 13 || i == 18 || i == 23) {
                    if (text[i] != '-') return false;
                    continue;
                }
                const char ch = text[i];
                const bool hex = (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') ||
                                 (ch >= 'A' && ch <= 'F');
                if (!hex) return false;
            }
            out = widen(lower(text));
            return true;
        };

        std::wstring ssid;
        if (body.contains("ssid")) {
            ssid = widen(trim(body["ssid"].as_string()));
            if (ssid.empty() || ssid.size() > 32 || !control_free(ssid))
                return reject(400, "bad_request",
                              "The network name must be between 1 and 32 characters.");
        }

        std::wstring security;
        if (body.contains("security")) {
            const std::string value = lower(trim(body["security"].as_string()));
            if (value != "wpa2" && value != "wpa3" && value != "wpa3transition")
                return reject(400, "bad_request", "Unknown hotspot security type.");
            security = widen(value);
        }

        std::wstring band;
        if (body.contains("band")) {
            const std::string value = lower(trim(body["band"].as_string()));
            if (value != "auto" && value != "2.4" && value != "5" && value != "6")
                return reject(400, "bad_request", "Unknown hotspot band.");
            band = widen(value);
        }

        std::wstring source;
        const bool source_set = body.contains("source");
        if (source_set &&
            !adapter_id(lower(trim(body["source"].as_string())), source))
            return reject(400, "bad_request", "The sharing connection is not valid.");

        std::wstring adapter;
        const bool adapter_set = body.contains("adapter");
        if (adapter_set &&
            !adapter_id(lower(trim(body["adapter"].as_string())), adapter))
            return reject(400, "bad_request", "The broadcast adapter is not valid.");

        std::wstring auto_off;
        if (body.contains("auto_off")) {
            const std::string value = lower(trim(body["auto_off"].as_string()));
            if (value != "keep" && value != "on" && value != "off")
                return reject(400, "bad_request", "Unknown idle turn-off setting.");
            auto_off = widen(value);
        }

        std::wstring performance;
        if (body.contains("performance")) {
            const std::string value = lower(trim(body["performance"].as_string()));
            if (value != "default" && value != "tethering")
                return reject(400, "bad_request", "Unknown tethering priority.");
            performance = widen(value);
        }

        std::wstring password;
        if (body.contains("password")) password = widen(body["password"].as_string());
        if (!password.empty() &&
            (password.size() < 8 || password.size() > 63 || !control_free(password)))
            return reject(400, "bad_request",
                          "The password must be between 8 and 63 characters.");

        const bool creating = !fsx::exists(std::filesystem::path(hotspot::config_path()));
        // load_config() also migrates a plain-text password from an older file;
        // save_config() seals the folder and keeps the stored password when the
        // request leaves it blank.
        hotspot::Config settings = hotspot::load_config();
        if (body.contains("ssid")) settings.ssid = ssid;
        if (body.contains("security")) settings.security = security;
        if (body.contains("band")) settings.band = band;
        if (body.contains("autostart")) settings.autostart = body["autostart"].as_bool();
        if (source_set) settings.source = source;
        if (adapter_set) settings.adapter = adapter;
        if (body.contains("auto_off")) settings.auto_off = auto_off;
        if (body.contains("performance")) settings.performance = performance;

        // Nothing stored and nothing new would leave the hotspot without a
        // password at all.
        if (password.empty() && !hotspot::stored_password_present())
            return reject(409, "password_required",
                          "A password is required to set up the hotspot.");
        if (!password.empty()) settings.passphrase = password;

        std::wstring error;
        if (!hotspot::save_config(settings, error))
            return reject(500, "failed", hotspot::narrow(error));

        const bool apply = body.contains("apply") ? body["apply"].as_bool() : false;
        Json root = Json::object();
        std::string message = "Saved.";
        if (apply) {
            std::string apply_error;
            std::string apply_warning;
            if (hotspot_apply_now(apply_error, apply_warning))
                message = "Applied.";
            else
                root.set("apply_error", apply_error);
            if (!apply_warning.empty()) root.set("apply_warning", apply_warning);
        }
        root.set("message", message);
        root.set("created", creating);
        root.set("password_set", true);
        root.set("apply", apply);
        response.body = root.dump();
        return response;
#else
        response.status = 501;
        response.body = make_error("unsupported",
                                   "The hotspot is part of the Windows build of Zan-hole")
                            .dump();
        return response;
#endif
    }

    // POST /api/hotspot/control: starts, stops or restarts the hotspot with
    // the saved settings.  The service runs as SYSTEM in another session, where
    // the mobile hotspot API is unavailable, so the component's as-user
    // commands perform the work (the same route Apply uses).
    Response hotspot_control_endpoint(const Request& request) {
        Response response;
        std::string parse_error;
        const Json body = Json::parse(request.body, &parse_error);
        if (!parse_error.empty() || !body.is_object()) {
            response.status = 400;
            response.body = make_error("bad_request", "Expected a JSON object").dump();
            return response;
        }
        const std::string action = lower(trim(body["action"].as_string()));
        if (action != "start" && action != "stop" && action != "restart") {
            response.status = 400;
            response.body = make_error("bad_request", "Unknown hotspot action.").dump();
            return response;
        }
#if defined(_WIN32)
        std::string error;
        std::string warning;
        std::string message;
        bool ok = true;
        if (action == "stop") {
            ok = hotspot_stop_now(error);
            message = "Stopped.";
        } else if (action == "start") {
            // Starting an already-running hotspot would reconfigure it.  Leave
            // it alone and say so; Restart is the explicit reconfigure action.
            const HotspotRuntime runtime = query_hotspot_runtime();
            if (runtime.state == "on") {
                // A previous stop may have failed after recording "off".  Start
                // means "keep it running", so restore that intent without
                // reconfiguring the live access point.
                hotspot::set_desired(true);
                message = "Already running.";
            } else {
                ok = hotspot_apply_now(error, warning);
                message = "Started.";
            }
        } else {
            if (!hotspot_stop_now(error)) {
                ok = false;
            } else if (!hotspot_apply_now(error, warning)) {
                ok = false;
            } else {
                message = "Restarted.";
            }
        }
        if (!ok) {
            response.status = 500;
            response.body =
                make_error("failed", error.empty() ? "The hotspot did not answer." : error)
                    .dump();
            return response;
        }
        Json root = Json::object();
        root.set("message", message);
        if (!warning.empty()) root.set("apply_warning", warning);
        response.body = root.dump();
        return response;
#else
        response.status = 501;
        response.body = make_error("unsupported",
                                   "The hotspot is part of the Windows build of Zan-hole")
                            .dump();
        return response;
#endif
    }

    // GET /api/diagnostics/hotspot: the settings the page shows, what the
    // Hotspot component says Windows is doing, and whether a password is set.
    // The password itself is never part of the answer.
    Response hotspot_diagnostics_endpoint() {
        Json root = Json::object();
        root.set("supported", platform::is_windows());
#if defined(_WIN32)
        const hotspot::Config settings = hotspot::load_config();
        const bool stored = hotspot::stored_password_present();
        const bool installed = hotspot_tool_installed();
        root.set("installed", installed);
        root.set("ssid", hotspot::narrow(settings.ssid));
        root.set("security", hotspot::narrow(settings.security));
        root.set("band", hotspot::narrow(settings.band));
        root.set("autostart", settings.autostart);
        root.set("source", hotspot::narrow(settings.source));
        root.set("adapter", hotspot::narrow(settings.adapter));
        root.set("auto_off", hotspot::narrow(settings.auto_off));
        root.set("performance", hotspot::narrow(settings.performance));
        // A missing file falls back to the panel's built-in defaults, so the
        // default password only counts when a blob is actually stored.
        root.set("password_set",
                 stored && !settings.passphrase_unreadable && !settings.passphrase.empty());
        root.set("configured", stored);
        root.set("requested", hotspot::desired_on() ? "on" : "off");
        const HotspotRuntime runtime = installed ? query_hotspot_runtime() : HotspotRuntime{};
        root.set("state", runtime.state);
        root.set("clients", runtime.clients);
        root.set("max_clients", runtime.max_clients);
        root.set("no_network", runtime.no_network);
        root.set("live_ssid", runtime.live_ssid);
        root.set("live_band", runtime.live_band);
        root.set("live_auth", runtime.live_auth);
        root.set("auto_off_active", runtime.auto_off);
        root.set("capability", runtime.capability);
        root.set("source_active", runtime.source);
        root.set("source_name", runtime.source_name);
        root.set("adapter_active", runtime.adapter);
        root.set("adapter_name", runtime.adapter_name);

        Json clients = Json::array();
        for (const auto& client : runtime.client_list) {
            Json item = Json::object();
            item.set("mac", client.mac);
            Json hosts = Json::array();
            std::size_t start = 0;
            while (start <= client.hosts.size()) {
                const std::size_t end = client.hosts.find(';', start);
                const std::string host = trim(client.hosts.substr(
                    start, end == std::string::npos ? std::string::npos : end - start));
                if (!host.empty()) hosts.push_back(host);
                if (end == std::string::npos) break;
                start = end + 1;
            }
            item.set("hosts", hosts);
            clients.push_back(item);
        }
        root.set("client_list", clients);

        Json sources = Json::array();
        for (const auto& source : runtime.sources) {
            Json item = Json::object();
            item.set("id", source.id);
            item.set("kind", source.kind);
            item.set("current", source.current);
            item.set("name", source.name);
            sources.push_back(item);
        }
        root.set("sources", sources);

        Json adapters = Json::array();
        for (const auto& adapter : runtime.adapters) {
            Json item = Json::object();
            item.set("id", adapter.id);
            item.set("name", adapter.name);
            adapters.push_back(item);
        }
        root.set("adapters", adapters);
        if (!runtime.error.empty()) root.set("error", runtime.error);
#else
        root.set("installed", false);
        root.set("ssid", "");
        root.set("security", "wpa2");
        root.set("band", "auto");
        root.set("autostart", false);
        root.set("source", "");
        root.set("adapter", "");
        root.set("auto_off", "keep");
        root.set("performance", "default");
        root.set("password_set", false);
        root.set("configured", false);
        root.set("requested", "off");
        root.set("state", "unknown");
        root.set("clients", 0);
        root.set("max_clients", 0);
        root.set("no_network", false);
        root.set("live_ssid", "");
        root.set("live_band", "");
        root.set("live_auth", "");
        root.set("auto_off_active", false);
        root.set("capability", "");
        root.set("source_active", "");
        root.set("source_name", "");
        root.set("adapter_active", "");
        root.set("adapter_name", "");
        root.set("client_list", Json::array());
        root.set("sources", Json::array());
        root.set("adapters", Json::array());
#endif
        Response response;
        response.body = root.dump();
        return response;
    }

    Response dns_check_endpoint() {
        Response response;
        response.body = dns_check_json().dump();
        return response;
    }

    // Applies the netsh fix for one adapter, or for every adapter that needs
    // one when the request says "all". A requested name is only used to pick
    // an adapter that the scan already found, and every command is built from
    // that adapter, so a request cannot put anything into a command line.
    Response dns_fix_endpoint(const Request& request) {
        Response response;
        std::string parse_error;
        const Json body = Json::parse(request.body, &parse_error);
        const bool all = parse_error.empty() && body["all"].as_bool();
        const std::string wanted =
            parse_error.empty() ? body["adapter"].as_string() : std::string();
        if (!all && wanted.empty()) {
            response.status = 400;
            response.body = make_error("bad_request", "adapter is required").dump();
            return response;
        }

        const std::vector<std::string> local = platform::local_addresses();
        const std::vector<dnsconf::Issue> issues = dnsconf::scan(dnsconf::adapters(), local);
        std::vector<const dnsconf::Issue*> targets;
        if (all) {
            for (const auto& candidate : issues) {
                if (candidate.fixable()) targets.push_back(&candidate);
            }
            if (targets.empty()) {
                response.status = 409;
                response.body =
                    make_error("not_fixable", "No adapter needs a change from here").dump();
                return response;
            }
        } else {
            const dnsconf::Issue* issue = nullptr;
            for (const auto& candidate : issues) {
                if (iequals(candidate.adapter, wanted)) issue = &candidate;
            }
            if (issue == nullptr) {
                response.status = 404;
                response.body = make_error("not_found", "No adapter named \"" + wanted +
                                                           "\" needs a change")
                                    .dump();
                return response;
            }
            if (!issue->fixable()) {
                // Nothing to run: say why instead of pretending to have fixed it.
                response.status = 409;
                response.body = make_error("not_fixable", issue->problem).dump();
                return response;
            }
            targets.push_back(issue);
        }
        // The setting belongs to Windows, so only an elevated Zan-hole can change
        // it. Refuse outright instead of running netsh into an "access denied"
        // the page would report as a failed fix. This comes after the checks
        // above so an unknown or unfixable adapter keeps its own answer.
        if (!platform::is_admin()) {
            response.status = 403;
            response.body = make_error("not_elevated", dnsconf::fix_needs_elevation).dump();
            return response;
        }

        Json applied = Json::array();
        Json fixed = Json::array();
        int failures = 0;
        for (const dnsconf::Issue* issue : targets) {
            fixed.push_back(issue->adapter);
            for (const auto& command : dnsconf::fix_commands(*issue)) {
                const Proc proc = run(command.argv);
                Json entry = Json::object();
                entry.set("adapter", issue->adapter);
                entry.set("command", command.text());
                entry.set("ok", proc.ok());
                if (!proc.ok()) {
                    ++failures;
                    entry.set("error", trim(proc.combined()));
                }
                applied.push_back(entry);
            }
        }
        const bool flushed = dnsconf::flush_cache();

        // Read the settings back rather than trusting netsh to have worked.
        bool resolved = true;
        for (const auto& remaining : dnsconf::scan(dnsconf::adapters(), local)) {
            for (const dnsconf::Issue* issue : targets) {
                if (iequals(remaining.adapter, issue->adapter)) resolved = false;
            }
        }

        Json root = Json::object();
        root.set("all", all);
        // "adapter" names the single adapter of a one-adapter fix; "adapters"
        // always lists everything this request set out to change.
        root.set("adapter", all ? std::string() : targets.front()->adapter);
        root.set("adapters", fixed);
        root.set("applied", applied);
        root.set("failures", failures);
        root.set("flushed", flushed);
        root.set("resolved", resolved);
        root.set("check", dns_check_json());
        root.set("took", 0.0);
        response.body = root.dump();
        return response;
    }

    Response auth_endpoint(const Request& request, const std::string& method) {
        Response response;
        const std::string password_configured = configured_password();
        if (method == "GET") {
            const bool no_password = password_configured.empty();
            const std::string sid = request_sid(request);
            const bool valid = no_password || session_valid(sid);
            response.status = valid ? 200 : 401;
            Json root = Json::object();
            const std::string message =
                no_password ? "no password set"
                            : configured_username().empty() ? "password required"
                                                            : "username and password required";
            root.set("session", session_json(valid, valid ? sid : "", message));
            root.set("took", 0.0);
            response.body = root.dump();
            return response;
        }

        if (method == "POST") {
            std::string username;
            std::string password;
            std::string error;
            Json body = Json::parse(request.body, &error);
            long long totp = 0;
            if (error.empty()) {
                username = body["username"].as_string();
                password = body["password"].as_string();
                totp = body["totp"].as_int(0);
            }
            const std::string username_configured = configured_username();
            // An application password stands in for the password/TOTP pair, so
            // scripts do not have to implement the second factor.
            const std::string app_pwhash = configured_app_pwhash();
            const bool app_login =
                !app_pwhash.empty() && app_password_matches(password, app_pwhash);
            const bool password_login =
                password_configured.empty() ||
                (password == password_configured &&
                 (username_configured.empty() || username == username_configured));
            const bool credentials_valid = app_login || password_login;
            // The code is only checked once the password was right, so a wrong
            // password never reports whether 2FA is enabled or which code was
            // expected.
            const std::string totp_secret = configured_totp_secret();
            const bool second_factor_ok =
                app_login || totp_secret.empty() ||
                (password_login && totp_matches(totp_secret, totp, fsx::now_epoch()));
            const bool valid = credentials_valid && second_factor_ok;
            response.status = valid ? 200 : 401;

            if (credentials_valid && !second_factor_ok) {
                // The login page looks for this exact message to mark the code
                // field and reveal the "lost your authenticator" box.
                Json root = make_error("unauthorized", "Invalid 2FA token");
                root.set("session", session_json(false, "", "TOTP code required"));
                root.set("took", 0.0);
                response.body = root.dump();
                return response;
            }

            const long long lifetime_seconds = session_seconds();
            std::string sid;
            if (valid && !password_configured.empty()) {
                sid = fsx::random_token(32);
                std::lock_guard<std::mutex> lock(session_mutex_);
                const auto now = std::chrono::steady_clock::now();
                Session session;
                session.id = next_session_id_++;
                session.created = now;
                session.expires = now + std::chrono::seconds(lifetime_seconds);
                session.cookie_at = now;
                session.app = app_login;
                session.cli = !app_login;
                sessions_[sid] = session;
            }

            Json root = Json::object();
            if (valid) {
                root.set("session", session_json(true, sid, "password correct"));
            } else {
                root.set("session", session_json(false, "", "password incorrect"));
            }
            root.set("took", 0.0);
            if (valid && !sid.empty()) {
                response.headers.emplace_back(
                    "Set-Cookie",
                    "sid=" + sid + "; Path=/; HttpOnly; SameSite=Lax; Max-Age=" +
                        to_str(lifetime_seconds));
            }
            response.body = root.dump();
            return response;
        }

        if (method == "DELETE") {
            const std::string sid = request_sid(request);
            if (password_configured.empty()) {
                response.status = 204;
                return response;
            }
            if (!session_valid(sid)) {
                response.status = 401;
                response.body = make_error("unauthorized", "Unauthorized").dump();
                return response;
            }
            {
                std::lock_guard<std::mutex> lock(session_mutex_);
                sessions_.erase(sid);
            }
            response.headers.emplace_back("Set-Cookie",
                                          "sid=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0");
            response.status = 204;
            return response;
        }

        response.status = 405;
        response.body = make_error("method_not_allowed", "Method not allowed").dump();
        return response;
    }

    // The settings page calls this while enrolling an authenticator app. A
    // configured secret is returned as it is; otherwise a fresh secret is
    // proposed, and it is only stored once the code the app shows has been
    // checked through PATCH /api/config.
    Response totp_endpoint() {
        const std::string configured = configured_totp_secret();
        const std::string secret = configured.empty() ? new_totp_secret() : configured;
        Json totp = Json::object();
        totp.set("secret", secret);
        totp.set("issuer", "Zan-hole");
        totp.set("account", configured_username().empty() ? "admin" : configured_username());
        totp.set("algorithm", "SHA1");
        totp.set("digits", 6);
        totp.set("period", 30);
        Json codes = Json::array();
        for (const long long code : totp_codes(secret, fsx::now_epoch())) codes.push_back(code);
        totp.set("codes", codes);
        Json root = Json::object();
        root.set("totp", totp);
        root.set("took", 0.0);
        Response response;
        response.body = root.dump();
        return response;
    }

    Response blocking_endpoint(const Request& request, const std::string& method) {
        Response response;
        if (method == "GET") {
            Json root = Json::object();
            root.set("blocking", state_.blocking.load() ? "enabled" : "disabled");
            const long long remaining = blocking_remaining_seconds();
            root.set("timer", remaining > 0 ? Json(remaining) : Json());
            root.set("took", 0.0);
            response.body = root.dump();
            return response;
        }
        if (method == "POST") {
            std::string error;
            Json body = Json::parse(request.body, &error);
            if (!error.empty()) {
                response.status = 400;
                response.body = make_error("bad_request", error).dump();
                return response;
            }
            const bool enabled = body["blocking"].as_bool(true);
            long long timer = body["timer"].as_int(0);
            if (timer < 0) timer = 0;
            set_blocking(enabled, timer);

            Json root = Json::object();
            root.set("blocking", enabled ? "enabled" : "disabled");
            const long long remaining = blocking_remaining_seconds();
            root.set("timer", remaining > 0 ? Json(remaining) : Json());
            root.set("took", 0.0);
            response.body = root.dump();
            return response;
        }
        response.status = 405;
        response.body = make_error("method_not_allowed", "Method not allowed").dump();
        return response;
    }

    Response search_endpoint(const Request& request, const std::string& path,
                             std::chrono::steady_clock::time_point start) {
        const std::string domain =
            percent_decode(path.substr(std::strlen("/api/search/")));
        const bool partial = lower(query_value(request.query, "partial")) == "true";
        long long limit = 20;
        parse_ll(query_value(request.query, "N"), limit);
        if (limit <= 0 || limit > 10000) limit = 20;

        const auto hits = engine_.search(domain, partial, static_cast<std::size_t>(limit));

        Json root = Json::object();
        Json search = Json::object();
        Json domains = Json::array();
        Json gravity = Json::array();
        long long id = 0;
        for (const auto& hit : hits) {
            if (hit.gravity) {
                Json entry = Json::object();
                entry.set("domain", hit.domain);
                entry.set("address", "Gravity");
                entry.set("type", hit.allow ? "allow" : "block");
                entry.set("list", Json());
                gravity.push_back(entry);
                continue;
            }
            Json entry = Json::object();
            entry.set("domain", hit.domain);
            entry.set("type", hit.allow ? "allow" : "deny");
            entry.set("kind", "exact");
            entry.set("comment", Json());
            Json groups = Json::array();
            groups.push_back(0);
            entry.set("groups", groups);
            entry.set("enabled", true);
            entry.set("id", id++);
            entry.set("date_added", fsx::now_epoch());
            entry.set("date_modified", fsx::now_epoch());
            domains.push_back(entry);
        }
        search.set("domains", domains);
        search.set("gravity", gravity);
        Json results = Json::object();
        Json result_domains = Json::object();
        result_domains.set("exact", static_cast<long long>(domains.size()));
        result_domains.set("regex", 0);
        results.set("domains", result_domains);
        Json result_gravity = Json::object();
        result_gravity.set("allow", 0);
        result_gravity.set("block", static_cast<long long>(gravity.size()));
        results.set("gravity", result_gravity);
        results.set("total", static_cast<long long>(domains.size() + gravity.size()));
        search.set("results", results);
        Json parameters = Json::object();
        parameters.set("partial", partial);
        parameters.set("N", limit);
        parameters.set("domain", domain);
        search.set("parameters", parameters);
        root.set("search", search);
        root.set("took", elapsed_ms(start));
        Response response;
        response.body = root.dump();
        return response;
    }

    Response domains_endpoint(const Request& request, const std::string& path,
                              const std::string& method) {
        const std::string rest = path.substr(std::strlen("/api/domains/"));
        auto parts = split(rest, '/');
        if (parts.size() < 2) {
            Response response;
            response.status = 404;
            response.body = make_error("not_found", "Not found").dump();
            return response;
        }
        const int type = list_type(parts[0], parts[1]);
        if (type < 0) {
            Response response;
            response.status = 400;
            response.body = make_error("bad_request", "Unknown list type").dump();
            return response;
        }

        Response response;
        if (method == "GET") {
            Json root = Json::object();
            root.set("domains", domain_entries(type));
            root.set("took", 0.0);
            response.body = root.dump();
            return response;
        }

        if (method == "POST") {
            std::string error;
            Json body = Json::parse(request.body, &error);
            if (!error.empty()) {
                response.status = 400;
                response.body = make_error("bad_request", error).dump();
                return response;
            }
            std::vector<std::string> items;
            const Json& field = body["domain"];
            if (field.is_string()) {
                items.push_back(field.as_string());
            } else if (field.is_array()) {
                for (std::size_t i = 0; i < field.size(); ++i)
                    items.push_back(field[i].as_string());
            }
            if (items.empty()) {
                response.status = 400;
                response.body = make_error("bad_request", "No domains given").dump();
                return response;
            }

            Json success = Json::array();
            Json errors = Json::array();
            for (const auto& item : items) {
                if (!item.empty() && engine_.add(item, type)) {
                    DomainMetadata& metadata = metadata_for(type, item);
                    metadata.comment = body["comment"].as_string();
                    metadata.groups = group_ids(body);
                    metadata.date_modified = fsx::now_epoch();
                    persist_update(item, type, type, true, metadata.comment, metadata.groups);
                    Json entry = Json::object();
                    entry.set("item", item);
                    success.push_back(entry);
                } else {
                    Json entry = Json::object();
                    entry.set("item", item);
                    entry.set("error", "invalid domain");
                    errors.push_back(entry);
                }
            }
            Json processed = Json::object();
            processed.set("success", success);
            processed.set("errors", errors);
            Json root = Json::object();
            root.set("processed", processed);
            root.set("domains", success);
            root.set("took", 0.0);
            response.body = root.dump();
            return response;
        }

        if (method == "PUT" && parts.size() >= 3) {
            std::string error;
            Json body = Json::parse(request.body, &error);
            if (!error.empty()) {
                response.status = 400;
                response.body = make_error("bad_request", error).dump();
                return response;
            }
            const std::string rule =
                percent_decode(rest.substr(parts[0].size() + parts[1].size() + 2));
            if (rule.empty()) {
                response.status = 400;
                response.body = make_error("bad_request", "No domain given").dump();
                return response;
            }

            int old_type = list_type(body["type"].as_string(), body["kind"].as_string());
            if (old_type < 0) old_type = type;
            const bool enabled = body["enabled"].is_bool() ? body["enabled"].as_bool() : true;
            const std::string comment = body["comment"].as_string();

            if (old_type != type) {
                engine_.remove(rule, old_type);
                domain_metadata_.erase(domain_key(old_type, rule));
            }
            if (enabled)
                engine_.add(rule, type);
            else
                engine_.remove(rule, type);

            DomainMetadata& metadata = metadata_for(type, rule);
            metadata.enabled = enabled;
            metadata.comment = comment;
            metadata.groups = group_ids(body);
            metadata.date_modified = fsx::now_epoch();
            persist_update(rule, old_type, type, enabled, comment, metadata.groups);

            Json success = Json::array();
            success.push_back(rule);
            Json errors = Json::array();
            Json processed = Json::object();
            processed.set("success", success);
            processed.set("errors", errors);
            Json domains = Json::array();
            domains.push_back(domain_entry(type, rule, metadata));
            Json root = Json::object();
            root.set("processed", processed);
            root.set("domains", domains);
            root.set("took", 0.0);
            response.body = root.dump();
            return response;
        }

        if (method == "DELETE" && parts.size() >= 3) {
            const std::string rule = percent_decode(rest.substr(parts[0].size() + parts[1].size() + 2));
            const std::string key = domain_key(type, rule);
            const bool known = domain_metadata_.find(key) != domain_metadata_.end();
            const bool removed = engine_.remove(rule, type);
            persist_remove(rule, type);
            domain_metadata_.erase(key);
            response.status = (removed || known) ? 204 : 404;
            return response;
        }

        response.status = 405;
        response.body = make_error("method_not_allowed", "Method not allowed").dump();
        return response;
    }

    Response batch_delete_endpoint(const Request& request) {
        std::string error;
        Json body = Json::parse(request.body, &error);
        Response response;
        if (!error.empty() || !body.is_array()) {
            response.status = 400;
            response.body = make_error("bad_request", "Expected an array of domains").dump();
            return response;
        }

        bool any = false;
        for (std::size_t i = 0; i < body.size(); ++i) {
            const Json& entry = body[i];
            const int type = list_type(entry["type"].as_string(), entry["kind"].as_string());
            const std::string item = entry["item"].as_string();
            if (type < 0 || item.empty()) continue;
            if (engine_.remove(item, type)) any = true;
            persist_remove(item, type);
            const std::string key = domain_key(type, item);
            if (domain_metadata_.erase(key) > 0) any = true;
        }
        response.status = any ? 204 : 404;
        if (!any) response.body = make_error("not_found", "Requested domains not found").dump();
        return response;
    }

    Response queries_endpoint(const Request& request) {
        long long length = 100;
        long long offset = 0;
        parse_ll(query_value(request.query, "length"), length);
        parse_ll(query_value(request.query, "start"), offset);
        if (length == 0) length = 100;
        if (length > 1000) length = 1000;
        if (offset < 0) offset = 0;

        const std::string domain_filter = lower(query_value(request.query, "domain"));
        const std::string client_ip_filter = lower(query_value(request.query, "client_ip"));
        const std::string client_name_filter = lower(query_value(request.query, "client_name"));
        const std::string client_filter = lower(query_value(request.query, "client"));
        const std::string interface_filter = lower(query_value(request.query, "interface"));
        const std::string status_filter = lower(query_value(request.query, "status"));
        const std::string type_filter = lower(query_value(request.query, "type"));
        const std::string upstream_filter = lower(query_value(request.query, "upstream"));
        const std::string search_filter = lower(query_value(request.query, "search[value]"));
        // The date picker sends seconds since 1 January 1970. A zero end means
        // the range is open, which is what a page opened without one asks for.
        long long from = 0;
        long long until = 0;
        parse_ll(query_value(request.query, "from"), from);
        parse_ll(query_value(request.query, "until"), until);
        // A later page is measured from the newest query the reader started
        // with. Queries logged in the meantime are newer than that, and would
        // otherwise push rows onto the next page and show them twice.
        long long cursor = 0;
        parse_ll(query_value(request.query, "cursor"), cursor);

        // Names for the client column: an assignment in the client table for
        // the address, its subnet, its MAC address or its host name, or else the
        // name a record or lease gives the address.
        const auto assigned_names = assigned_client_names();
        const auto known_names = known_clients();

        std::vector<QueryRecord> rows;
        long long matched = 0;
        long long newest = cursor;
        {
            std::lock_guard<std::mutex> lock(state_.history_mutex);
            for (auto it = state_.history.rbegin(); it != state_.history.rend(); ++it) {
                const std::string client_name = client_name_for(
                    it->client, it->interface_name, assigned_names, known_names);
                if (!domain_filter.empty() && !contains(lower(it->domain), domain_filter)) continue;
                if (!client_ip_filter.empty() && !contains(lower(it->client), client_ip_filter))
                    continue;
                if (!client_filter.empty() && !contains(lower(it->client), client_filter)) continue;
                if (!client_name_filter.empty()) {
                    // The filter accepted only addresses before clients had
                    // names, so an address still selects its own queries.
                    if (!contains(lower(client_name), client_name_filter) &&
                        !contains(lower(it->client), client_name_filter))
                        continue;
                }
                // The interface filter matches part of an adapter name, so
                // "eth" selects both eth0 and eth1.
                if (!interface_filter.empty() &&
                    !contains(lower(it->interface_name), interface_filter))
                    continue;
                if (!type_filter.empty() && lower(it->type) != type_filter) continue;
                if (!query_matches_upstream(*it, upstream_filter)) continue;
                if (!status_filter.empty()) {
                    const std::string status = lower(it->status);
                    if (status_filter == "blocked" && status != "blocked") continue;
                    if (status_filter == "allowed" && status == "blocked") continue;
                    if (status_filter == "gravity" && status != "blocked") continue;
                    if (status_filter == "forwarded" && status != "forwarded") continue;
                    if (status_filter == "cache" && status != "cached" && status != "optimized")
                        continue;
                }
                if (!search_filter.empty()) {
                    if (!contains(lower(it->domain), search_filter) &&
                        !contains(lower(it->client), search_filter) &&
                        !contains(lower(client_name), search_filter) &&
                        !contains(lower(it->interface_name), search_filter) &&
                        !contains(lower(it->type), search_filter) &&
                        !contains(lower(it->status), search_filter))
                        continue;
                }
                if (from > 0 && it->timestamp < from) continue;
                if (until > 0 && it->timestamp > until) continue;

                if (cursor > 0 && it->timestamp > cursor) continue;

                ++matched;
                if (matched == 1) newest = it->timestamp;
                if (matched <= offset) continue;
                if (length < 0 || static_cast<long long>(rows.size()) < length) rows.push_back(*it);
            }
        }

        Json entries = Json::array();
        long long id = offset;
        for (const auto& row : rows) {
            const bool blocked = row.status == "blocked";
            Json entry = Json::object();
            entry.set("id", id++);
            entry.set("time", row.timestamp);
            entry.set("type", row.type.empty() ? "A" : row.type);
            entry.set("status", blocked ? "GRAVITY"
                                        : (row.status == "cached"
                                               ? "CACHE"
                                               : (row.status == "optimized"
                                                      ? "CACHE_STALE"
                                                      : (row.status == "failed" ? "UNKNOWN"
                                                                                 : "FORWARDED"))));
            entry.set("domain", row.domain);
            // The interface the query arrived on, when the platform reported one.
            entry.set("interface",
                      row.interface_name.empty() ? Json() : Json(row.interface_name));
            Json client = Json::object();
            client.set("ip", row.client);
            const std::string name =
                client_name_for(row.client, row.interface_name, assigned_names, known_names);
            client.set("name", name.empty() ? Json() : Json(name));
            entry.set("client", client);
            Json reply = Json::object();
            reply.set("type", row.status == "failed" ? "UNKNOWN" : "IP");
            reply.set("time", static_cast<double>(row.duration_ms) / 1000.0);
            entry.set("reply", reply);
            entry.set("dnssec", "UNKNOWN");
            entry.set("list_id", blocked ? Json(0) : Json());
            entry.set("cname", Json());
            entry.set("ttl", 0);
            entry.set("ede", Json());
            entry.set("dbid", false);
            entry.set("upstream", row.rule.empty() ? Json() : Json(row.rule));
            entries.push_back(entry);
        }

        Json root = Json::object();
        root.set("queries", entries);
        long long draw = 1;
        parse_ll(query_value(request.query, "draw"), draw);
        root.set("draw", draw);
        root.set("recordsTotal", matched);
        root.set("recordsFiltered", matched);
        root.set("total", matched);
        // The newest query on this page's list, so the next page asks for the
        // same queries even though more have been logged in the meantime.
        root.set("cursor", newest > 0 ? Json(newest) : Json());
        root.set("took", 0.0);
        Response response;
        response.body = root.dump();
        return response;
    }

    Response query_suggestions_endpoint() {
        std::vector<std::string> domains, clients, types, statuses, upstreams;
        std::vector<std::string> interface_names;
        {
            std::lock_guard<std::mutex> lock(state_.history_mutex);
            for (const auto& row : state_.history) {
                if (std::find(domains.begin(), domains.end(), row.domain) == domains.end())
                    domains.push_back(row.domain);
                if (std::find(clients.begin(), clients.end(), row.client) == clients.end())
                    clients.push_back(row.client);
                if (std::find(types.begin(), types.end(), row.type) == types.end())
                    types.push_back(row.type);
                if (std::find(statuses.begin(), statuses.end(), row.status) == statuses.end())
                    statuses.push_back(row.status);
                if (!row.rule.empty() &&
                    std::find(upstreams.begin(), upstreams.end(), row.rule) == upstreams.end())
                    upstreams.push_back(row.rule);
                if (!row.interface_name.empty() &&
                    std::find(interface_names.begin(), interface_names.end(),
                              row.interface_name) == interface_names.end())
                    interface_names.push_back(row.interface_name);
            }
        }
        auto array = [](const std::vector<std::string>& values) {
            Json out = Json::array();
            for (std::size_t i = 0; i < values.size() && i < 50; ++i) out.push_back(values[i]);
            return out;
        };
        Json suggestions = Json::object();
        suggestions.set("domain", array(domains));
        suggestions.set("client_ip", array(clients));
        // Offer the names Zan-hole knows for the clients it has seen, so the
        // name filter accepts a host name as well as an address.
        std::vector<std::string> named_clients;
        const auto assigned_names = assigned_client_names();
        const auto known_names = known_clients();
        const auto interfaces = client_interfaces();
        for (const auto& client : clients) {
            const auto iface = interfaces.find(client);
            const std::string name = client_name_for(
                client, iface == interfaces.end() ? std::string() : iface->second,
                assigned_names, known_names);
            if (name.empty()) continue;
            if (std::find(named_clients.begin(), named_clients.end(), name) ==
                named_clients.end())
                named_clients.push_back(name);
        }
        suggestions.set("client_name", array(named_clients));
        suggestions.set("interface", array(interface_names));
        suggestions.set("type", array(types));
        suggestions.set("status", array(statuses));
        suggestions.set("upstream", array(upstreams));
        suggestions.set("reply", array({"IP", "UNKNOWN"}));
        suggestions.set("dnssec", array({"SECURE", "INSECURE", "BOGUS", "ABANDONED"}));
        Json root = Json::object();
        root.set("suggestions", suggestions);
        root.set("took", 0.0);
        Response response;
        response.body = root.dump();
        return response;
    }

    Response hourly_endpoint() {
        // One bucket per clock hour of the current day, from midnight to now.
        // Only counts are exposed, so this sits before the session gate next to
        // the day's totals.
        const DayTotals today = day_totals(state_);
        const long long now = fsx::now_epoch();
        long long start = today.start;
        if (start <= 0 || start > now) start = now - (now % 86400);
        long long hours = (now - start + 3599) / 3600;
        if (hours < 1) hours = 1;
        if (hours > 24) hours = 24;

        Json series = Json::array();
        for (long long i = 0; i < hours; ++i) {
            const std::size_t index = static_cast<std::size_t>(i);
            Json bucket = Json::object();
            bucket.set("timestamp", start + i * 3600);
            bucket.set("total", static_cast<long long>(today.hour_queries[index]));
            bucket.set("blocked", static_cast<long long>(today.hour_blocked[index]));
            series.push_back(bucket);
        }
        Json root = Json::object();
        root.set("start", start);
        root.set("bucket_seconds", 3600);
        root.set("history", series);
        Response response;
        response.body = root.dump();
        return response;
    }

    Response history_endpoint(const Request& request) {
        long long hours = 24;
        parse_ll(query_value(request.query, "hours"), hours);
        if (hours < 1) hours = 1;
        if (hours > 168) hours = 168;
        long long buckets = 24;
        parse_ll(query_value(request.query, "buckets"), buckets);
        if (buckets < 2) buckets = 2;
        if (buckets > 96) buckets = 96;

        const long long now = fsx::now_epoch();
        const long long start = now - hours * 3600;
        const long long bucket_seconds = std::max<long long>(1, hours * 3600 / buckets);
        std::vector<unsigned long long> total(static_cast<std::size_t>(buckets), 0);
        std::vector<unsigned long long> blocked(static_cast<std::size_t>(buckets), 0);
        std::vector<unsigned long long> cached(static_cast<std::size_t>(buckets), 0);
        std::vector<unsigned long long> forwarded(static_cast<std::size_t>(buckets), 0);
        {
            std::lock_guard<std::mutex> lock(state_.history_mutex);
            for (const auto& entry : state_.history) {
                if (entry.timestamp < start || entry.timestamp > now) continue;
                long long index = (entry.timestamp - start) / bucket_seconds;
                if (index < 0) index = 0;
                if (index >= buckets) index = buckets - 1;
                ++total[static_cast<std::size_t>(index)];
                if (entry.status == "blocked") ++blocked[static_cast<std::size_t>(index)];
                else if (entry.status == "cached") ++cached[static_cast<std::size_t>(index)];
                else if (entry.status == "forwarded")
                    ++forwarded[static_cast<std::size_t>(index)];
            }
        }

        Json series = Json::array();
        for (long long i = 0; i < buckets; ++i) {
            Json bucket = Json::object();
            bucket.set("timestamp", start + i * bucket_seconds);
            bucket.set("total", static_cast<long long>(total[static_cast<std::size_t>(i)]));
            bucket.set("blocked", static_cast<long long>(blocked[static_cast<std::size_t>(i)]));
            bucket.set("cached", static_cast<long long>(cached[static_cast<std::size_t>(i)]));
            bucket.set("forwarded", static_cast<long long>(forwarded[static_cast<std::size_t>(i)]));
            series.push_back(bucket);
        }
        Json root = Json::object();
        root.set("history", series);
        root.set("from", start);
        root.set("to", now);
        root.set("bucket_seconds", bucket_seconds);
        Response response;
        response.body = root.dump();
        return response;
    }

    Response config_endpoint(const Request& request, const std::string& method) {
        if (method == "GET") {
            Json root = Json::object();
            if (lower(query_value(request.query, "detailed")) == "true") {
                Json config = Json::object();
                config.set("dns", dns_config_detail());
                config.set("webserver", webserver_config_detail());
                config.set("dhcp", dhcp_config_detail());
                config.set("database", database_config_detail());
                config.set("misc", misc_config_detail());
                Json topics = Json::array();
                const std::vector<std::pair<std::string, std::string>> topic_list = {
                    {"dns", "DNS settings"},
                    {"webserver", "Web interface settings"},
                    {"dhcp", "DHCP settings"},
                    {"database", "Database settings"},
                    {"misc", "Miscellaneous settings"},
                };
                for (const auto& [name, description] : topic_list) {
                    Json topic = Json::object();
                    topic.set("name", name);
                    topic.set("description", description);
                    topics.push_back(topic);
                }
                root.set("config", config);
                root.set("topics", topics);
            } else {
                root.set("config", config_snapshot_nested());
            }
            root.set("password_set", !configured_password().empty());
            root.set("took", 0.0);
            Response response;
            response.body = root.dump();
            return response;
        }

        std::string parse_error;
        Json body = Json::parse(request.body, &parse_error);
        if (!parse_error.empty() || !body.is_object()) {
            Response response;
            response.status = 400;
            response.body = make_error("bad_request", "Expected a JSON configuration object").dump();
            return response;
        }
        const Json& values = body.contains("config") ? body["config"] : body;
        if (!values.is_object()) {
            Response response;
            response.status = 400;
            response.body = make_error("bad_request", "config must be an object").dump();
            return response;
        }

        std::vector<std::pair<std::string, Json>> flat;
        flatten_config(values, "", flat);
        bool restart_required = false;
        bool credentials_changed = false;
        std::string error;
        for (const auto& [key, value] : flat) {
            if (key == "dns.port") {
                long long port = value.as_int(-1);
                if (port < 1 || port > 65535) {
                    error = "DNS port must be between 1 and 65535";
                    break;
                }
                if (cfg::file_set(key, to_str(port)) != 0) {
                    error = "could not write DNS port";
                    break;
                }
                restart_required = true;
            } else if (key == "dns.upstreams") {
                std::vector<std::string> upstreams;
                if (value.is_array()) {
                    for (std::size_t i = 0; i < value.size(); ++i) {
                        const std::string item = trim(value[i].as_string());
                        if (!item.empty()) upstreams.push_back(item);
                    }
                } else if (value.is_string()) {
                    std::string raw = value.as_string();
                    raw = replace_all(raw, ",", " ");
                    upstreams = split_ws(raw);
                }
                if (upstreams.empty()) {
                    error = "At least one upstream DNS server is required";
                    break;
                }
                bool invalid = false;
                for (const auto& upstream : upstreams) {
                    if (upstream.find('"') != std::string::npos ||
                        upstream.find('\\') != std::string::npos) {
                        invalid = true;
                        break;
                    }
                }
                if (invalid) {
                    error = "Upstream servers cannot contain quotes or backslashes";
                    break;
                }
                if (cfg::file_set(key, toml_array(upstreams)) != 0) {
                    error = "could not write upstream servers";
                    break;
                }
            } else if (key == "dns.blocking.mode") {
                const std::string mode = upper(trim(value.as_string()));
                static const std::set<std::string> modes = {"NULL", "IP", "NXDOMAIN", "NODATA",
                                                             "IP-NODATA-AAAA"};
                if (!modes.count(mode)) {
                    error = "Unknown blocking mode";
                    break;
                }
                if (cfg::file_set(key, mode) != 0) {
                    error = "could not write blocking mode";
                    break;
                }
            } else if (key == "dns.blockTTL") {
                long long ttl = value.as_int(-1);
                if (ttl < 0 || ttl > 86400) {
                    error = "Blocking TTL must be between 0 and 86400";
                    break;
                }
                if (cfg::file_set(key, to_str(ttl)) != 0) {
                    error = "could not write blocking TTL";
                    break;
                }
            } else if (key == "dns.cache.optimizer") {
                const long long optimizer = value.as_int(-1);
                if (optimizer < 0 || optimizer > 604800) {
                    error = "Cache optimizer must be between 0 and 604800 seconds";
                    break;
                }
                if (cfg::file_set(key, to_str(optimizer)) != 0) {
                    error = "could not write cache optimizer setting";
                    break;
                }
            } else if (key == "dns.queryLogging") {
                const bool enabled = value.is_bool() ? value.as_bool()
                                                     : iequals(value.as_string(), "true");
                if (cfg::file_set(key, enabled ? "true" : "false") != 0) {
                    error = "could not write query logging setting";
                    break;
                }
            } else if (key == "dns.blocking.active") {
                const bool enabled = value.is_bool() ? value.as_bool()
                                                     : iequals(value.as_string(), "true");
                if (cfg::file_set(key, enabled ? "true" : "false") != 0) {
                    error = "could not write blocking setting";
                    break;
                }
                state_.blocking = enabled;
            } else if (key == "dns.hosts" || key == "dns.cnameRecords" ||
                       key == "dhcp.hosts") {
                std::vector<std::string> records;
                if (value.is_array()) {
                    for (std::size_t i = 0; i < value.size(); ++i) {
                        const std::string record = trim(value[i].as_string());
                        if (!record.empty()) records.push_back(record);
                    }
                } else if (value.is_string()) {
                    records = string_list(value.as_string());
                }
                bool invalid = false;
                for (const auto& record : records) {
                    if (record.find('\n') != std::string::npos ||
                        record.find('\r') != std::string::npos)
                        invalid = true;
                }
                if (invalid) {
                    error = "Local records must not contain line breaks";
                    break;
                }
                if (cfg::file_set(key, toml_array(records)) != 0) {
                    error = "could not write local records";
                    break;
                }
                // Static DHCP assignments are read once, when the server starts.
                if (key == "dhcp.hosts") restart_required = true;
            } else if (key == "dns.domainNeeded" || key == "dns.bogusPriv" ||
                       key == "dns.dnssec" || key == "dns.expandHosts" ||
                       key == "dhcp.active" || key == "dhcp.ipv6" ||
                       key == "dhcp.rapidCommit" || key == "dhcp.multiDNS" ||
                       key == "dhcp.ignoreUnknownClients" || key == "dhcp.logging") {
                const bool enabled = value.is_bool() ? value.as_bool()
                                                     : iequals(value.as_string(), "true");
                if (cfg::file_set(key, enabled ? "true" : "false") != 0) {
                    error = "could not write " + key;
                    break;
                }
                if (starts_with(key, "dhcp.")) restart_required = true;
            } else if (key == "dns.domain" || key == "dns.interface") {
                const std::string text = trim(value.as_string());
                if (text.find('\n') != std::string::npos ||
                    text.find('\r') != std::string::npos) {
                    error = "Invalid value for " + key;
                    break;
                }
                if (cfg::file_set(key, text) != 0) {
                    error = "could not write " + key;
                    break;
                }
            } else if (key == "dns.listeningMode") {
                const std::string mode = upper(trim(value.as_string()));
                static const std::set<std::string> modes = {"LOCAL", "ALL", "SINGLE", "BIND"};
                if (!modes.count(mode)) {
                    error = "Unknown listening mode";
                    break;
                }
                if (cfg::file_set(key, mode) != 0) {
                    error = "could not write listening mode";
                    break;
                }
                restart_required = true;
            } else if (key == "dhcp.ipv6Port") {
                const long long port = value.as_int(-1);
                if (port < 0 || port > 65535) {
                    error = "DHCPv6 port must be between 0 and 65535";
                    break;
                }
                if (cfg::file_set(key, to_str(port)) != 0) {
                    error = "could not write the DHCPv6 port";
                    break;
                }
                restart_required = true;
            } else if (key == "dhcp.start" || key == "dhcp.end" || key == "dhcp.router" ||
                       key == "dhcp.netmask" || key == "dhcp.ipv6Start" ||
                       key == "dhcp.ipv6End") {
                const std::string address = trim(value.as_string());
                if (!looks_like_ip(address)) {
                    error = key + " must be an IP address";
                    break;
                }
                if (cfg::file_set(key, address) != 0) {
                    error = "could not write " + key;
                    break;
                }
                restart_required = true;
            } else if (key == "dhcp.domain") {
                const std::string name = trim(value.as_string());
                if (name.find('\n') != std::string::npos ||
                    name.find('\r') != std::string::npos ||
                    name.find(' ') != std::string::npos) {
                    error = "Invalid DHCP domain";
                    break;
                }
                if (cfg::file_set(key, name) != 0) {
                    error = "could not write DHCP domain";
                    break;
                }
                restart_required = true;
            } else if (key == "dhcp.leaseTime") {
                const long long lease = value.as_int(-1);
                if (lease < 60 || lease > 31536000) {
                    error = "DHCP lease time must be between 60 and 31536000 seconds";
                    break;
                }
                if (cfg::file_set(key, to_str(lease)) != 0) {
                    error = "could not write DHCP lease time";
                    break;
                }
                restart_required = true;
            } else if (key == "dhcp.leasefile") {
                const std::string lease_file = trim(value.as_string());
                if (lease_file.empty() || lease_file.find('\n') != std::string::npos) {
                    error = "Invalid DHCP lease file";
                    break;
                }
                if (cfg::file_set(key, lease_file) != 0) {
                    error = "could not write DHCP lease file";
                    break;
                }
                restart_required = true;
            } else if (key == "dns.rateLimit.count" || key == "dns.rateLimit.interval") {
                const long long limit = value.as_int(-1);
                const long long maximum = key == "dns.rateLimit.count" ? 1000000 : 86400;
                if (limit < 0 || limit > maximum) {
                    error = key == "dns.rateLimit.count"
                                ? "Rate limit must be between 0 and 1000000 queries"
                                : "Rate limit interval must be between 0 and 86400 seconds";
                    break;
                }
                if (cfg::file_set(key, to_str(limit)) != 0) {
                    error = "could not write " + key;
                    break;
                }
            } else if (key == "dns.revServers") {
                std::vector<std::string> servers;
                if (value.is_array()) {
                    for (std::size_t i = 0; i < value.size(); ++i) {
                        const std::string server = trim(value[i].as_string());
                        if (!server.empty()) servers.push_back(server);
                    }
                } else if (value.is_string()) {
                    for (const auto& server : split(value.as_string(), '\n'))
                        if (!trim(server).empty()) servers.push_back(trim(server));
                }
                bool invalid = false;
                for (auto& server : servers) {
                    server = trim(server);
                    if (server.empty() || server.find('\n') != std::string::npos ||
                        server.find('\r') != std::string::npos)
                        invalid = true;
                }
                if (invalid) {
                    error = "Conditional forwarding entries must be single lines";
                    break;
                }
                if (cfg::file_set(key, toml_array(servers)) != 0) {
                    error = "could not write conditional forwarding servers";
                    break;
                }
            } else if (key == "dns.monitor.enabled") {
                const bool enabled = value.is_bool() ? value.as_bool()
                                                     : iequals(value.as_string(), "true");
                if (cfg::file_set(key, enabled ? "true" : "false") != 0) {
                    error = "could not write the DNS monitoring setting";
                    break;
                }
                // Enabling (or re-saving) accepts the current DNS servers, so
                // the reference matches what the user just looked at.
                dnsmon::capture();
            } else if (key == "dns.monitor.restore") {
                const bool restoring = value.is_bool() ? value.as_bool()
                                                       : iequals(value.as_string(), "true");
                if (cfg::file_set(key, restoring ? "true" : "false") != 0) {
                    error = "could not write the DNS monitoring setting";
                    break;
                }
            } else if (key == "dns.monitor.adapters") {
                std::vector<std::string> adapters;
                if (value.is_array()) {
                    for (std::size_t i = 0; i < value.size(); ++i) {
                        const std::string adapter = trim(value[i].as_string());
                        if (!adapter.empty()) adapters.push_back(adapter);
                    }
                } else if (value.is_string()) {
                    for (const auto& adapter : split(value.as_string(), '\n'))
                        if (!trim(adapter).empty()) adapters.push_back(trim(adapter));
                }
                std::string invalid;
                for (const auto& adapter : adapters) {
                    if (adapter.find('\n') != std::string::npos ||
                        adapter.find('\r') != std::string::npos ||
                        adapter.find('"') != std::string::npos ||
                        adapter.find('\\') != std::string::npos) {
                        invalid = adapter;
                        break;
                    }
                }
                if (!invalid.empty()) {
                    error = "Adapter names must be single lines without quotes";
                    break;
                }
                if (cfg::file_set(key, toml_array(adapters)) != 0) {
                    error = "could not write the monitored adapters";
                    break;
                }
                dnsmon::capture();
            } else if (key == "database.DBimport" || key == "webserver.api.prettyJSON" ||
                       key == "webserver.api.allow_destructive") {
                const bool enabled = value.is_bool() ? value.as_bool()
                                                     : iequals(value.as_string(), "true");
                if (cfg::file_set(key, enabled ? "true" : "false") != 0) {
                    error = "could not write " + key;
                    break;
                }
            } else if (key == "database.maxDBdays" || key == "database.network.expire") {
                const long long days = value.as_int(-1);
                if (days < 0 || days > 36500) {
                    error = key + " must be between 0 and 36500 days";
                    break;
                }
                if (cfg::file_set(key, to_str(days)) != 0) {
                    error = "could not write " + key;
                    break;
                }
            } else if (key == "misc.privacylevel") {
                const long long level = value.as_int(-1);
                if (level < 0 || level > 3) {
                    error = "Privacy level must be between 0 and 3";
                    break;
                }
                if (cfg::file_set(key, to_str(level)) != 0) {
                    error = "could not write privacy level";
                    break;
                }
            } else if (key == "webserver.api.excludeDomains" ||
                       key == "webserver.api.excludeClients") {
                std::vector<std::string> patterns;
                if (value.is_array()) {
                    for (std::size_t i = 0; i < value.size(); ++i) {
                        const std::string pattern = trim(value[i].as_string());
                        if (!pattern.empty()) patterns.push_back(pattern);
                    }
                } else if (value.is_string()) {
                    for (const auto& pattern : split(value.as_string(), '\n'))
                        if (!trim(pattern).empty()) patterns.push_back(trim(pattern));
                }
                std::string invalid;
                for (const auto& pattern : patterns) {
                    if (pattern.find('\n') != std::string::npos ||
                        pattern.find('\r') != std::string::npos) {
                        invalid = pattern;
                        break;
                    }
                    try {
                        std::regex expression(pattern);
                        (void)expression;
                    } catch (const std::regex_error&) {
                        invalid = pattern;
                        break;
                    }
                }
                if (!invalid.empty()) {
                    error = "Invalid regular expression: " + invalid;
                    break;
                }
                if (cfg::file_set(key, toml_array(patterns)) != 0) {
                    error = "could not write " + key;
                    break;
                }
            } else if (key == "webserver.interface.theme") {
                const std::string theme = trim(value.as_string());
                bool known = false;
                for (const auto& option : theme_options()) {
                    if (option.first == theme) {
                        known = true;
                        break;
                    }
                }
                if (!known) {
                    error = "Unknown theme";
                    break;
                }
                if (cfg::file_set(key, theme) != 0) {
                    error = "could not write theme";
                    break;
                }
            } else if (key == "webserver.interface.boxed") {
                const bool boxed = value.is_bool() ? value.as_bool()
                                                   : iequals(value.as_string(), "true");
                if (cfg::file_set(key, boxed ? "true" : "false") != 0) {
                    error = "could not write boxed layout";
                    break;
                }
            } else if (key == "webserver.port") {
                // One or more listeners: "80o,443os" serves the interface over
                // HTTP and HTTPS at the same time.
                const std::string port = trim(value.as_string());
                const std::string problem = web_ports_problem(port);
                if (!problem.empty()) {
                    error = problem;
                    break;
                }
                if (cfg::file_set(key, port) != 0) {
                    error = "could not write web server port";
                    break;
                }
#if defined(_WIN32)
                // The firewall rule the installer added names the old port; a
                // web interface that moves to another port would otherwise stop
                // being reachable from other devices without any hint why.
                update_web_firewall_rule(port);
#endif
                restart_required = true;
            } else if (key == "webserver.tls.cert") {
                const std::string cert_path = trim(value.as_string());
                const std::string problem = tls_certificate_problem(cert_path);
                if (!problem.empty()) {
                    error = problem;
                    break;
                }
                if (cfg::file_set(key, cert_path) != 0) {
                    error = "could not write the TLS certificate path";
                    break;
                }
                restart_required = true;
            } else if (key == "webserver.api.password") {
                if (!value.is_string() || value.as_string().size() > 256) {
                    error = "Password must be a string of at most 256 characters";
                    break;
                }
                if (cfg::file_set(key, value.as_string()) != 0) {
                    error = "could not write admin password";
                    break;
                }
                credentials_changed = true;
            } else if (key == "webserver.api.app_pwhash") {
                if (!value.is_string()) {
                    error = "Application password hash must be a string";
                    break;
                }
                const std::string stored = trim(value.as_string());
                if (!stored.empty() && !valid_app_pwhash(stored)) {
                    error = "Invalid application password";
                    break;
                }
                if (cfg::file_set(key, stored) != 0) {
                    error = "could not write the application password";
                    break;
                }
                // Replacing or clearing the password signs existing logins out,
                // matching what the settings page tells the user.
                credentials_changed = true;
            } else if (key == "webserver.api.username") {
                if (!value.is_string()) {
                    error = "Username must be a string of at most 64 characters";
                    break;
                }
                const std::string username = trim(value.as_string());
                if (username.size() > 64 || username == "null") {
                    error = "Username must be a string of at most 64 characters";
                    break;
                }
                bool valid_username = true;
                for (char c : username) {
                    const bool allowed = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                                         (c >= '0' && c <= '9') || c == '.' || c == '_' ||
                                         c == '-';
                    if (!allowed) {
                        valid_username = false;
                        break;
                    }
                }
                if (!valid_username) {
                    error = "Username may only contain letters, digits, '.', '_' and '-'";
                    break;
                }
                // Saving the name that is already in use must not sign the
                // caller out, so only a real change revokes the sessions.
                if (username == configured_username()) continue;
                if (cfg::file_set(key, username) != 0) {
                    error = "could not write admin username";
                    break;
                }
                credentials_changed = true;
            } else if (key == "webserver.api.totp_secret") {
                const std::string secret = trim(value.as_string());
                if (!secret.empty() && !totp_secret_valid(secret)) {
                    error = "TOTP secret must be base32 of at least 80 bits";
                    break;
                }
                // Without an admin password there is no login to protect, so a
                // second factor would only look like it was guarding something.
                if (!secret.empty() && configured_password().empty()) {
                    error = "Set an admin password before enabling two-factor authentication";
                    break;
                }
                if (cfg::file_set(key, secret) != 0) {
                    error = "could not write the TOTP secret";
                    break;
                }
                credentials_changed = true;
            } else if (key == "database.maxHistory") {
                const long long limit = value.as_int(-1);
                if (limit < static_cast<long long>(kMinQueryHistoryLimit) ||
                    limit > static_cast<long long>(kMaxQueryHistoryLimit)) {
                    error = "Query history must be between 100 and 1000000 entries";
                    break;
                }
                if (cfg::file_set(key, to_str(limit)) != 0) {
                    error = "could not write the query history size";
                    break;
                }
                set_history_limit(state_, static_cast<std::size_t>(limit));
            }
        }

        if (!error.empty()) {
            Response response;
            response.status = 400;
            response.body = make_error("bad_request", error).dump();
            return response;
        }

        if (credentials_changed) {
            std::lock_guard<std::mutex> lock(session_mutex_);
            sessions_.clear();
            config_.password = configured_password();
        }

        Json root = Json::object();
        root.set("config", config_snapshot_nested());
        root.set("password_set", !configured_password().empty());
        root.set("restart_required", restart_required);
        root.set("reauth", credentials_changed);
        root.set("took", 0.0);
        Response response;
        response.body = root.dump();
        return response;
    }

    Response logs_endpoint(const Request& request, std::string type = {}) {
        if (type.empty()) type = lower(query_value(request.query, "type"));
        std::string path;
        if (type == "zanhole" || type == "dnsmasq") path = cfg::dnsmasq_log();
        else if (type == "ftl") path = cfg::ftl_log();
        else if (type == "webserver" || type == "web") path = cfg::webserver_log();
        else {
            Response response;
            response.status = 400;
            response.body = make_error("bad_request", "Unknown log type").dump();
            return response;
        }

        long long next_id = 0;
        parse_ll(query_value(request.query, "nextID"), next_id);
        long long max_lines = 500;
        parse_ll(query_value(request.query, "lines"), max_lines);
        std::vector<std::string> all_lines;
        if (auto content = fsx::read_file(path)) all_lines = split(*content, '\n');
        if (!all_lines.empty() && all_lines.back().empty()) all_lines.pop_back();
        if (max_lines < 1) max_lines = 1;
        if (all_lines.size() > static_cast<std::size_t>(max_lines))
            all_lines.erase(all_lines.begin(), all_lines.end() - static_cast<long long>(max_lines));

        Json entries = Json::array();
        const long long now = fsx::now_epoch();
        for (std::size_t i = static_cast<std::size_t>(std::max<long long>(next_id, 0));
             i < all_lines.size(); ++i) {
            Json entry = Json::object();
            entry.set("timestamp", now);
            std::string message = all_lines[i];
            std::string priority = "INFO";
            if (type == "ftl") {
                const auto space = message.find(' ');
                if (space != std::string::npos) {
                    const std::string candidate = message.substr(0, space);
                    if (candidate == "INFO" || candidate == "WARNING" || candidate == "ERR" ||
                        candidate == "ERROR" || candidate == "DEBUG" || candidate == "CRIT" ||
                        candidate == "ALERT" || candidate == "EMERG" ||
                        starts_with(candidate, "DEBUG")) {
                        priority = candidate;
                        message = message.substr(space + 1);
                    }
                }
            }
            entry.set("message", message);
            entry.set("prio", priority);
            entries.push_back(entry);
        }
        Json root = Json::object();
        root.set("log", entries);
        root.set("nextID", static_cast<long long>(all_lines.size()));
        root.set("pid", 1);
        root.set("file", path);
        Response response;
        response.body = root.dump();
        return response;
    }

    Response query_types_endpoint() {
        std::unordered_map<std::string, long long> types;
        {
            std::lock_guard<std::mutex> lock(state_.history_mutex);
            for (const auto& row : state_.history)
                ++types[row.type.empty() ? "A" : row.type];
        }
        Json counts = Json::object();
        for (const auto& [name, count] : types) counts.set(name, count);
        Json root = Json::object();
        root.set("types", counts);
        root.set("took", 0.0);
        Response response;
        response.body = root.dump();
        return response;
    }

    Response upstreams_endpoint() {
        std::unordered_map<std::string, long long> counts;
        {
            std::lock_guard<std::mutex> lock(state_.history_mutex);
            for (const auto& row : state_.history)
                if (!row.rule.empty()) ++counts[row.rule];
        }
        Json upstreams = Json::array();
        for (const auto& [rule, count] : counts) {
            Json entry = Json::object();
            entry.set("ip", rule);
            entry.set("name", Json());
            entry.set("port", 0);
            entry.set("count", count);
            upstreams.push_back(entry);
        }
        Json root = Json::object();
        root.set("upstreams", upstreams);
        root.set("took", 0.0);
        Response response;
        response.body = root.dump();
        return response;
    }

    Response top_domains_endpoint(const Request& request) {
        const bool blocked_only = lower(query_value(request.query, "blocked")) == "true";
        std::unordered_map<std::string, long long> counts;
        {
            std::lock_guard<std::mutex> lock(state_.history_mutex);
            for (const auto& row : state_.history) {
                if (blocked_only && row.status != "blocked") continue;
                ++counts[row.domain];
            }
        }
        std::vector<std::pair<std::string, long long>> sorted(counts.begin(), counts.end());
        std::sort(sorted.begin(), sorted.end(), [](const auto& a, const auto& b) {
            return a.second > b.second;
        });
        Json domains = Json::array();
        for (std::size_t i = 0; i < sorted.size() && i < 10; ++i) {
            Json entry = Json::object();
            entry.set("domain", sorted[i].first);
            entry.set("count", sorted[i].second);
            domains.push_back(entry);
        }
        Json root = Json::object();
        root.set("domains", domains);
        root.set("total_queries", static_cast<long long>(state_.queries.load()));
        root.set("blocked_queries", static_cast<long long>(state_.blocked.load()));
        root.set("took", 0.0);
        Response response;
        response.body = root.dump();
        return response;
    }

    Response top_clients_endpoint(const Request& request) {
        const bool blocked_only = lower(query_value(request.query, "blocked")) == "true";
        std::unordered_map<std::string, long long> counts;
        {
            std::lock_guard<std::mutex> lock(state_.history_mutex);
            for (const auto& row : state_.history) {
                if (blocked_only && row.status != "blocked") continue;
                ++counts[row.client];
            }
        }
        std::vector<std::pair<std::string, long long>> sorted(counts.begin(), counts.end());
        std::sort(sorted.begin(), sorted.end(), [](const auto& a, const auto& b) {
            return a.second > b.second;
        });
        Json clients = Json::array();
        const auto assigned_names = assigned_client_names();
        const auto known_names = known_clients();
        const auto interfaces = client_interfaces();
        for (std::size_t i = 0; i < sorted.size() && i < 10; ++i) {
            Json entry = Json::object();
            entry.set("ip", sorted[i].first);
            const auto iface = interfaces.find(sorted[i].first);
            entry.set("name", client_name_for(sorted[i].first,
                                              iface == interfaces.end() ? std::string()
                                                                       : iface->second,
                                              assigned_names, known_names));
            entry.set("count", sorted[i].second);
            clients.push_back(entry);
        }
        Json root = Json::object();
        root.set("clients", clients);
        root.set("total_queries", static_cast<long long>(state_.queries.load()));
        root.set("blocked_queries", static_cast<long long>(state_.blocked.load()));
        root.set("took", 0.0);
        Response response;
        response.body = root.dump();
        return response;
    }

    Response history_clients_endpoint(const Request& request) {
        long long hours = 24;
        parse_ll(query_value(request.query, "hours"), hours);
        if (hours < 1) hours = 24;
        const long long now = fsx::now_epoch();
        const long long start = now - hours * 3600;
        const long long bucket_seconds = std::max<long long>(1, hours * 3600 / 24);
        std::unordered_map<std::string, long long> clients;
        std::unordered_map<long long, std::unordered_map<std::string, long long>> buckets;
        {
            std::lock_guard<std::mutex> lock(state_.history_mutex);
            for (const auto& row : state_.history) {
                if (row.timestamp < start || row.timestamp > now) continue;
                clients[row.client];
                long long index = (row.timestamp - start) / bucket_seconds;
                if (index < 0) index = 0;
                if (index >= 24) index = 23;
                ++buckets[index][row.client];
            }
        }
        Json client_map = Json::object();
        const auto assigned_names = assigned_client_names();
        const auto known_names = known_clients();
        const auto interfaces = client_interfaces();
        for (const auto& [ip, _] : clients) {
            Json entry = Json::object();
            const auto iface = interfaces.find(ip);
            const std::string name = client_name_for(
                ip, iface == interfaces.end() ? std::string() : iface->second,
                assigned_names, known_names);
            entry.set("name", name.empty() ? Json() : Json(name));
            client_map.set(ip, entry);
        }
        Json history = Json::array();
        for (long long i = 0; i < 24; ++i) {
            Json slot = Json::object();
            slot.set("timestamp", start + i * bucket_seconds);
            Json data = Json::object();
            const auto found = buckets.find(i);
            if (found != buckets.end())
                for (const auto& [ip, count] : found->second) data.set(ip, count);
            slot.set("data", data);
            history.push_back(slot);
        }
        Json root = Json::object();
        root.set("clients", client_map);
        root.set("history", history);
        root.set("took", 0.0);
        Response response;
        response.body = root.dump();
        return response;
    }

    Response all_domains_endpoint() {
        Json root = Json::object();
        root.set("domains", domain_entries(-1));
        root.set("took", 0.0);
        Response response;
        response.body = root.dump();
        return response;
    }

    // ------------------------------------------------------------------
    // Group, client and list management (gravity.db)
    // ------------------------------------------------------------------
    static long long row_int(const Db::Row& row, std::size_t index) {
        if (index >= row.size()) return 0;
        long long value = 0;
        parse_ll(trim(row[index]), value);
        return value;
    }

    static std::string row_text(const Db::Row& row, std::size_t index) {
        return index < row.size() ? row[index] : std::string();
    }

    static std::vector<int> int_list(const std::string& raw) {
        std::vector<int> values;
        for (const auto& part : split(raw, ',')) {
            long long value = -1;
            if (parse_ll(trim(part), value) && value >= 0)
                values.push_back(static_cast<int>(value));
        }
        if (values.empty()) values.push_back(0);
        return values;
    }

    static std::vector<std::string> body_items(const Json& body, std::string_view key) {
        std::vector<std::string> items;
        const Json& field = body[key];
        if (field.is_string()) {
            const std::string value = trim(field.as_string());
            if (!value.empty()) items.push_back(value);
        } else if (field.is_array()) {
            for (std::size_t i = 0; i < field.size(); ++i) {
                const std::string value = trim(field[i].as_string());
                if (!value.empty()) items.push_back(value);
            }
        }
        return items;
    }

    static int adlist_type_value(const std::string& name, int fallback = 0) {
        const std::string value = lower(trim(name));
        if (value == "allow" || value == "1") return 1;
        if (value == "block" || value == "0") return 0;
        return fallback;
    }

    static std::string adlist_type_name(int type) { return type == 1 ? "allow" : "block"; }

    static Response error_response(int status, const std::string& key,
                                   const std::string& message) {
        Response response;
        response.status = status;
        response.body = make_error(key, message).dump();
        return response;
    }

    std::optional<Db::Rows> gravity_rows(const std::string& sql) {
        const std::string database = cfg::gravity_db();
        if (!Db::sqlite_available() || !fsx::is_file(database)) return std::nullopt;
        Db db(database);
        return db.query(sql);
    }

    Response processed_result(const std::vector<std::string>& success,
                              const std::vector<std::pair<std::string, std::string>>& errors) {
        Json success_array = Json::array();
        for (const auto& item : success) {
            Json entry = Json::object();
            entry.set("item", item);
            success_array.push_back(entry);
        }
        Json error_array = Json::array();
        for (const auto& [item, message] : errors) {
            Json entry = Json::object();
            entry.set("item", item);
            entry.set("error", message);
            error_array.push_back(entry);
        }
        Json processed = Json::object();
        processed.set("success", success_array);
        processed.set("errors", error_array);
        Json root = Json::object();
        root.set("processed", processed);
        root.set("took", 0.0);
        Response response;
        response.body = root.dump();
        return response;
    }

    Json default_group_json() {
        Json group = Json::object();
        group.set("id", 0);
        group.set("name", "Default");
        group.set("enabled", true);
        group.set("comment", Json());
        group.set("date_added", 0);
        group.set("date_modified", 0);
        return group;
    }

    Response groups_endpoint(const Request& request, const std::string& method,
                             const std::string& path) {
        if (method == "GET" && path == "/api/groups") {
            Json groups = Json::array();
            if (auto rows = gravity_rows(
                    "SELECT id, enabled, name, date_added, date_modified, "
                    "IFNULL(description, '') FROM \"group\" ORDER BY id;")) {
                for (const auto& row : *rows) {
                    Json group = Json::object();
                    group.set("id", row_int(row, 0));
                    group.set("enabled", row_int(row, 1) != 0);
                    group.set("name", row_text(row, 2));
                    group.set("date_added", row_int(row, 3));
                    group.set("date_modified", row_int(row, 4));
                    const std::string comment = row_text(row, 5);
                    group.set("comment", comment.empty() ? Json() : Json(comment));
                    groups.push_back(group);
                }
            }
            if (groups.empty()) groups.push_back(default_group_json());
            Json root = Json::object();
            root.set("groups", groups);
            root.set("took", 0.0);
            Response response;
            response.body = root.dump();
            return response;
        }

        const std::string database = cfg::gravity_db();
        const bool available = Db::sqlite_available() && fsx::is_file(database);

        if (method == "POST" && path == "/api/groups") {
            std::string parse_error;
            Json body = Json::parse(request.body, &parse_error);
            if (!parse_error.empty() || !body.is_object())
                return error_response(400, "bad_request", "Expected a JSON object");
            const auto names = body_items(body, "name");
            if (names.empty())
                return error_response(400, "bad_request", "No group names given");
            if (!available)
                return error_response(500, "database_error", "gravity database unavailable");
            const bool enabled = body["enabled"].is_bool() ? body["enabled"].as_bool() : true;
            const std::string comment = trim(body["comment"].as_string());
            const std::string comment_sql = comment.empty() ? "NULL" : Db::quote(comment);
            Db db(database);
            std::vector<std::string> success;
            std::vector<std::pair<std::string, std::string>> errors;
            for (const auto& name : names) {
                if (name.size() > 255 || name.find('\n') != std::string::npos ||
                    name.find('\r') != std::string::npos) {
                    errors.emplace_back(name, "invalid group name");
                    continue;
                }
                auto rows = db.query(cat("SELECT id FROM \"group\" WHERE name = ",
                                         Db::quote(name), " LIMIT 1;"));
                if (!rows) {
                    errors.emplace_back(name, "database error");
                    continue;
                }
                if (!rows->empty()) {
                    errors.emplace_back(name, "group already exists");
                    continue;
                }
                const long long now = fsx::now_epoch();
                if (!db.exec(cat("INSERT INTO \"group\" "
                                 "(enabled, name, date_added, date_modified, description) "
                                 "VALUES (",
                                 enabled ? 1 : 0, ", ", Db::quote(name), ", ", now, ", ",
                                 now, ", ", comment_sql, ");"))) {
                    errors.emplace_back(name, "could not create group");
                    continue;
                }
                success.push_back(name);
            }
            return processed_result(success, errors);
        }

        if (method == "PUT" && starts_with(path, "/api/groups/")) {
            const std::string old_name = percent_decode(path.substr(std::strlen("/api/groups/")));
            std::string parse_error;
            Json body = Json::parse(request.body, &parse_error);
            if (!parse_error.empty() || !body.is_object())
                return error_response(400, "bad_request", "Expected a JSON object");
            if (old_name.empty() || !available)
                return error_response(404, "not_found", "Group not found");
            Db db(database);
            auto rows = db.query(cat("SELECT id, enabled, IFNULL(description, '') FROM \"group\" "
                                     "WHERE name = ",
                                     Db::quote(old_name), " LIMIT 1;"));
            if (!rows || rows->empty())
                return error_response(404, "not_found", "Group not found");
            const long long id = row_int((*rows)[0], 0);
            const bool old_enabled = row_int((*rows)[0], 1) != 0;
            const std::string old_comment = row_text((*rows)[0], 2);
            std::string name = body["name"].is_string() ? trim(body["name"].as_string())
                                                         : old_name;
            if (name.empty())
                return error_response(400, "bad_request", "Group name must not be empty");
            if (name.find('\n') != std::string::npos || name.find('\r') != std::string::npos)
                return error_response(400, "bad_request", "Invalid group name");
            if (name != old_name) {
                auto duplicate = db.query(cat("SELECT id FROM \"group\" WHERE name = ",
                                              Db::quote(name), " LIMIT 1;"));
                if (duplicate && !duplicate->empty())
                    return error_response(400, "bad_request", "Group already exists");
            }
            const bool enabled =
                body["enabled"].is_bool() ? body["enabled"].as_bool() : old_enabled;
            const std::string comment =
                body.contains("comment") ? trim(body["comment"].as_string()) : old_comment;
            const std::string comment_sql = comment.empty() ? "NULL" : Db::quote(comment);
            if (!db.exec(cat("UPDATE \"group\" SET name = ", Db::quote(name),
                             ", enabled = ", enabled ? 1 : 0, ", description = ",
                             comment_sql, " WHERE id = ", id, ";")))
                return error_response(500, "database_error", "Could not update group");
            return processed_result({name}, {});
        }

        if (method == "DELETE" && starts_with(path, "/api/groups/")) {
            const std::string name = percent_decode(path.substr(std::strlen("/api/groups/")));
            std::string reason;
            if (!available) return error_response(404, "not_found", "Group not found");
            Db db(database);
            if (!delete_group(db, name, reason)) {
                const int status = reason == "group not found" ? 404 : 400;
                return error_response(status, status == 404 ? "not_found" : "bad_request",
                                      reason);
            }
            Response response;
            response.status = 204;
            return response;
        }

        return error_response(405, "method_not_allowed", "Method not allowed");
    }

    bool delete_group(Db& db, const std::string& name, std::string& error) {
        if (name.empty()) {
            error = "group not found";
            return false;
        }
        auto rows = db.query(cat("SELECT id FROM \"group\" WHERE name = ", Db::quote(name),
                                 " LIMIT 1;"));
        if (!rows) {
            error = "database error";
            return false;
        }
        if (rows->empty()) {
            error = "group not found";
            return false;
        }
        const long long id = row_int((*rows)[0], 0);
        if (id == 0) {
            error = "the default group cannot be deleted";
            return false;
        }
        db.exec(cat("DELETE FROM client_by_group WHERE group_id = ", id, ";"));
        db.exec(cat("DELETE FROM adlist_by_group WHERE group_id = ", id, ";"));
        db.exec(cat("DELETE FROM domainlist_by_group WHERE group_id = ", id, ";"));
        if (!db.exec(cat("DELETE FROM \"group\" WHERE id = ", id, ";"))) {
            error = "could not delete group";
            return false;
        }
        return true;
    }

    Response groups_batch_delete_endpoint(const Request& request) {
        std::string parse_error;
        Json body = Json::parse(request.body, &parse_error);
        if (!parse_error.empty() || !body.is_array())
            return error_response(400, "bad_request", "Expected an array of groups");
        const std::string database = cfg::gravity_db();
        if (!Db::sqlite_available() || !fsx::is_file(database))
            return error_response(500, "database_error", "gravity database unavailable");
        Db db(database);
        std::vector<std::string> success;
        std::vector<std::pair<std::string, std::string>> errors;
        for (std::size_t i = 0; i < body.size(); ++i) {
            const std::string name = trim(body[i]["item"].as_string());
            if (name.empty()) continue;
            std::string reason;
            if (delete_group(db, name, reason))
                success.push_back(name);
            else
                errors.emplace_back(name, reason);
        }
        if (success.empty()) {
            if (!errors.empty())
                return error_response(404, "not_found", errors.front().second);
            return error_response(404, "not_found", "Requested groups not found");
        }
        Response response;
        response.status = 204;
        return response;
    }

    bool replace_client_groups(Db& db, long long id, const std::vector<int>& groups) {
        std::string sql = cat("DELETE FROM client_by_group WHERE client_id = ", id, ";");
        for (int group : groups)
            sql += cat("INSERT OR IGNORE INTO client_by_group (client_id, group_id) VALUES (",
                       id, ", ", group, ");");
        return db.exec(sql);
    }

    bool replace_adlist_groups(Db& db, long long id, const std::vector<int>& groups) {
        std::string sql = cat("DELETE FROM adlist_by_group WHERE adlist_id = ", id, ";");
        for (int group : groups)
            sql += cat("INSERT OR IGNORE INTO adlist_by_group (adlist_id, group_id) VALUES (",
                       id, ", ", group, ");");
        return db.exec(sql);
    }

    // Domain names for client addresses. A name assigned in the client table
    // wins; otherwise the name comes from the Local DNS Record, static DHCP
    // assignment or active lease that points a name at the address. That way a
    // client carries a name whether or not it was added under Clients.
    // Names assigned in the client table, one rule per named client.
    std::vector<ClientName> assigned_client_names() {
        std::vector<ClientName> rules;
        // A database from before clients could be named has no such column; the
        // query fails and the discovered names are used on their own.
        if (auto rows = gravity_rows(
                "SELECT ip, name FROM client WHERE name IS NOT NULL AND name <> '';")) {
            for (const auto& row : *rows) {
                const std::string selector = trim(row_text(row, 0));
                const std::string name = trim(row_text(row, 1));
                if (selector.empty() || name.empty()) continue;
                rules.push_back({selector, name});
            }
        }
        return rules;
    }

    // Addresses Zan-hole can name by itself, with the name and MAC a record or
    // lease reports for each.
    std::unordered_map<std::string, LocalClientIdentity> known_clients() {
        std::vector<LocalHostRecord> hosts;
        for (const auto& record : string_list(cfg::file_get("dns.hosts"))) {
            LocalHostRecord host;
            if (parse_local_host(record, host)) hosts.push_back(std::move(host));
        }
        for (const auto& record : string_list(cfg::file_get("dhcp.hosts"))) {
            LocalHostRecord host;
            if (parse_dhcp_host(record, host)) hosts.push_back(std::move(host));
        }
        return local_clients(hosts, dhcp_lease_file(), fsx::now_epoch());
    }

    // Seen client addresses with the interface of their newest query, newest
    // first, so an entry covering several addresses resolves to the interface
    // of the most recent one.
    std::vector<std::pair<std::string, std::string>> recent_client_interfaces() {
        std::vector<std::pair<std::string, std::string>> recent;
        std::unordered_set<std::string> seen;
        std::lock_guard<std::mutex> lock(state_.history_mutex);
        for (auto it = state_.history.rbegin(); it != state_.history.rend(); ++it) {
            if (it->interface_name.empty()) continue;
            if (!seen.insert(it->client).second) continue;
            recent.emplace_back(it->client, it->interface_name);
        }
        return recent;
    }

    // The interface each client's queries arrived on, taken from the newest
    // query. A client can move between interfaces, so the latest one decides.
    std::unordered_map<std::string, std::string> client_interfaces() {
        std::unordered_map<std::string, std::string> interfaces;
        std::lock_guard<std::mutex> lock(state_.history_mutex);
        for (auto it = state_.history.rbegin(); it != state_.history.rend(); ++it) {
            if (it->interface_name.empty() || interfaces.count(it->client)) continue;
            interfaces[it->client] = it->interface_name;
        }
        return interfaces;
    }

    Response clients_endpoint(const Request& request, const std::string& method,
                              const std::string& path) {
        if (method == "GET" && path == "/api/clients") {
            Json clients = Json::array();
            const auto known = known_clients();
            const auto recent = recent_client_interfaces();
            auto rows = gravity_rows(
                "SELECT client.id, client.ip, client.date_added, client.date_modified, "
                "IFNULL(client.comment, ''), IFNULL(client.name, ''), "
                "IFNULL((SELECT group_concat(group_id, ',') FROM client_by_group "
                "WHERE client_id = client.id), '') "
                "FROM client ORDER BY client.ip;");
            // A database that has not been through the 22 -> 23 migration has
            // no name column yet. The page keeps listing the clients and falls
            // back to the names of their records until gravity upgrades it.
            const std::size_t group_column = rows ? 6 : 5;
            if (!rows) {
                rows = gravity_rows(
                    "SELECT client.id, client.ip, client.date_added, client.date_modified, "
                    "IFNULL(client.comment, ''), "
                    "IFNULL((SELECT group_concat(group_id, ',') FROM client_by_group "
                    "WHERE client_id = client.id), '') "
                    "FROM client ORDER BY client.ip;");
            }
            if (rows) {
                for (const auto& row : *rows) {
                    Json client = Json::object();
                    client.set("id", row_int(row, 0));
                    const std::string address = row_text(row, 1);
                    client.set("client", address);
                    std::string name = group_column == 6 ? trim(row_text(row, 5)) : std::string();
                    if (name.empty()) {
                        const auto identity = known.find(address);
                        if (identity != known.end()) name = identity->second.name;
                    }
                    client.set("name", name.empty() ? Json() : Json(name));
                    const std::string comment = row_text(row, 4);
                    client.set("comment", comment.empty() ? Json() : Json(comment));
                    Json groups = Json::array();
                    for (int group : int_list(row_text(row, group_column))) groups.push_back(group);
                    client.set("groups", groups);
                    client.set("date_added", row_int(row, 2));
                    client.set("date_modified", row_int(row, 3));
                    // Where the client's queries arrive, when it has queried.
                    const std::string interface_name = client_entry_interface(address, recent, known);
                    client.set("interface",
                               interface_name.empty() ? Json() : Json(interface_name));
                    clients.push_back(client);
                }
            }
            Json root = Json::object();
            root.set("clients", clients);
            root.set("took", 0.0);
            Response response;
            response.body = root.dump();
            return response;
        }

        const std::string database = cfg::gravity_db();
        const bool available = Db::sqlite_available() && fsx::is_file(database);

        if (method == "POST" && path == "/api/clients") {
            std::string parse_error;
            Json body = Json::parse(request.body, &parse_error);
            if (!parse_error.empty() || !body.is_object())
                return error_response(400, "bad_request", "Expected a JSON object");
            const auto items = body_items(body, "client");
            if (items.empty())
                return error_response(400, "bad_request", "No clients given");
            if (!available)
                return error_response(500, "database_error", "gravity database unavailable");
            const std::string comment = trim(body["comment"].as_string());
            const std::string comment_sql = comment.empty() ? "NULL" : Db::quote(comment);
            const std::string name = trim(body["name"].as_string());
            const std::string name_error = client_name_problem(name);
            if (!name_error.empty()) return error_response(400, "bad_request", name_error);
            const std::string name_sql = name.empty() ? "NULL" : Db::quote(name);
            const std::vector<int> groups = group_ids(body);
            Db db(database);
            std::vector<std::string> success;
            std::vector<std::pair<std::string, std::string>> errors;
            for (const auto& item : items) {
                if (item.size() > 255 || item.find('\n') != std::string::npos ||
                    item.find('\r') != std::string::npos) {
                    errors.emplace_back(item, "invalid client");
                    continue;
                }
                auto existing = db.query(cat("SELECT id FROM client WHERE ip = ",
                                             Db::quote(item), " LIMIT 1;"));
                if (!existing) {
                    errors.emplace_back(item, "database error");
                    continue;
                }
                if (!existing->empty()) {
                    errors.emplace_back(item, "client already exists");
                    continue;
                }
                const long long now = fsx::now_epoch();
                if (!db.exec(cat("INSERT INTO client (ip, date_added, date_modified, comment, "
                                 "name) VALUES (",
                                 Db::quote(item), ", ", now, ", ", now, ", ", comment_sql,
                                 ", ", name_sql, ");"))) {
                    errors.emplace_back(item, "could not create client");
                    continue;
                }
                auto inserted = db.query(cat("SELECT id FROM client WHERE ip = ",
                                             Db::quote(item), " LIMIT 1;"));
                if (!inserted || inserted->empty()) {
                    errors.emplace_back(item, "could not create client");
                    continue;
                }
                const long long id = row_int((*inserted)[0], 0);
                replace_client_groups(db, id, groups);
                success.push_back(item);
            }
            return processed_result(success, errors);
        }

        if (method == "PUT" && starts_with(path, "/api/clients/")) {
            const std::string item = percent_decode(path.substr(std::strlen("/api/clients/")));
            std::string parse_error;
            Json body = Json::parse(request.body, &parse_error);
            if (!parse_error.empty() || !body.is_object())
                return error_response(400, "bad_request", "Expected a JSON object");
            if (item.empty() || !available)
                return error_response(404, "not_found", "Client not found");
            Db db(database);
            auto rows = db.query(
                cat("SELECT id, IFNULL(comment, ''), IFNULL(name, '') FROM client WHERE ip = ",
                    Db::quote(item), " LIMIT 1;"));
            if (!rows || rows->empty())
                return error_response(404, "not_found", "Client not found");
            const long long id = row_int((*rows)[0], 0);
            const std::string comment = body.contains("comment")
                                            ? trim(body["comment"].as_string())
                                            : row_text((*rows)[0], 1);
            const std::string comment_sql = comment.empty() ? "NULL" : Db::quote(comment);
            const std::string name = body.contains("name")
                                         ? trim(body["name"].as_string())
                                         : row_text((*rows)[0], 2);
            const std::string name_error = client_name_problem(name);
            if (!name_error.empty()) return error_response(400, "bad_request", name_error);
            const std::string name_sql = name.empty() ? "NULL" : Db::quote(name);
            const long long now = fsx::now_epoch();
            if (!db.exec(cat("UPDATE client SET comment = ", comment_sql, ", name = ", name_sql,
                             ", date_modified = ", now, " WHERE id = ", id, ";")))
                return error_response(500, "database_error", "Could not update client");
            if (body.contains("groups")) replace_client_groups(db, id, group_ids(body));
            return processed_result({item}, {});
        }

        if (method == "DELETE" && starts_with(path, "/api/clients/")) {
            const std::string item = percent_decode(path.substr(std::strlen("/api/clients/")));
            if (item.empty() || !available)
                return error_response(404, "not_found", "Client not found");
            Db db(database);
            auto rows = db.query(cat("SELECT id FROM client WHERE ip = ", Db::quote(item),
                                     " LIMIT 1;"));
            if (!rows || rows->empty())
                return error_response(404, "not_found", "Client not found");
            const long long id = row_int((*rows)[0], 0);
            db.exec(cat("DELETE FROM client_by_group WHERE client_id = ", id, ";"));
            if (!db.exec(cat("DELETE FROM client WHERE id = ", id, ";")))
                return error_response(500, "database_error", "Could not delete client");
            Response response;
            response.status = 204;
            return response;
        }

        return error_response(405, "method_not_allowed", "Method not allowed");
    }

    Response clients_batch_delete_endpoint(const Request& request) {
        std::string parse_error;
        Json body = Json::parse(request.body, &parse_error);
        if (!parse_error.empty() || !body.is_array())
            return error_response(400, "bad_request", "Expected an array of clients");
        const std::string database = cfg::gravity_db();
        if (!Db::sqlite_available() || !fsx::is_file(database))
            return error_response(500, "database_error", "gravity database unavailable");
        Db db(database);
        bool any = false;
        for (std::size_t i = 0; i < body.size(); ++i) {
            const std::string item = trim(body[i]["item"].as_string());
            if (item.empty()) continue;
            auto rows = db.query(cat("SELECT id FROM client WHERE ip = ", Db::quote(item),
                                     " LIMIT 1;"));
            if (!rows || rows->empty()) continue;
            const long long id = row_int((*rows)[0], 0);
            db.exec(cat("DELETE FROM client_by_group WHERE client_id = ", id, ";"));
            if (db.exec(cat("DELETE FROM client WHERE id = ", id, ";"))) any = true;
        }
        if (!any) return error_response(404, "not_found", "Requested clients not found");
        Response response;
        response.status = 204;
        return response;
    }

    Response client_suggestions_endpoint() {
        // Offer every device the network table knows about, not just the ones
        // that sent a query: a device that does not use Zan-hole for DNS (or
        // has not queried yet) is still connected and still needs a group, so
        // the neighbor table is the source and the query history is folded in
        // by network_devices_json. This is the same list the Network page shows.
        const Json devices = network_devices_json(state_, 999, 25);
        // The host name Zan-hole knows for an address - from a DHCP lease, a
        // static DHCP assignment or a Local DNS Record - is offered next to the
        // address so a machine can be recognised before it is added.
        const auto known = known_clients();
        auto known_name = [&](const std::string& address) {
            const auto identity = known.find(address);
            if (identity == known.end() || identity->second.name.empty()) return Json();
            return Json(identity->second.name);
        };

        // Known clients are devices, not this machine or the network path to
        // them. Offering loopback, the machine's own adapter addresses or a
        // gateway makes it easy to assign a name to the wrong address.
        std::unordered_set<std::string> local_addresses;
        for (const auto& adapter : platform::network_adapters()) {
            for (const auto& address : adapter.addresses) {
                const std::string key = lower(trim(address));
                if (!key.empty()) local_addresses.insert(key);
            }
        }
        const Json gateways = network_gateways_json();
        for (std::size_t i = 0; i < gateways.size(); ++i) {
            const std::string key = lower(trim(gateways[i]["address"].as_string()));
            if (!key.empty()) local_addresses.insert(key);
        }
        auto is_client_address = [&](const std::string& address) {
            const std::string key = lower(trim(address));
            if (key.empty() || local_addresses.count(key) != 0) return false;
            return key.rfind("127.", 0) != 0 && key != "::1" && key != "0.0.0.0" &&
                   key != "::";
        };

        Json clients = Json::array();
        std::unordered_set<std::string> seen;
        for (std::size_t i = 0; i < devices.size(); ++i) {
            const Json& ips = devices[i]["ips"];
            if (!ips.is_array()) continue;
            for (std::size_t j = 0; j < ips.size(); ++j) {
                const std::string ip = ips[j]["ip"].as_string();
                if (!is_client_address(ip) || !seen.insert(ip).second) continue;
                Json client = Json::object();
                // Client rules are matched against the address a query comes
                // from, so each address is offered on its own and uses the mock
                // MAC convention the web UI shows as the address itself.
                // Offering the hardware address instead would be prettier but
                // the engine has no way to resolve it back to a query.
                client.set("hwaddr", cat("IP-", ip));
                client.set("names", known_name(ip));
                client.set("macVendor", Json());
                client.set("addresses", ip);
                client.set("lastQuery", ips[j]["lastQuery"].as_int());
                clients.push_back(client);
            }
        }
        // A machine can be connected without reaching the network table: the
        // lease this server handed it, a static DHCP assignment or a Local DNS
        // Record names its address even when the neighbor entry has expired and
        // it has not queried yet. Those addresses are offered as well; the
        // sorted order keeps the list stable between requests.
        std::vector<std::string> known_addresses;
        for (const auto& entry : known) {
            if (!is_client_address(entry.first) || seen.count(entry.first) != 0) continue;
            known_addresses.push_back(entry.first);
        }
        std::sort(known_addresses.begin(), known_addresses.end());
        for (const auto& address : known_addresses) {
            if (!seen.insert(address).second) continue;
            Json client = Json::object();
            client.set("hwaddr", cat("IP-", address));
            client.set("names", known_name(address));
            client.set("macVendor", Json());
            client.set("addresses", address);
            client.set("lastQuery", 0);
            clients.push_back(client);
        }

        // An entry can also be keyed by the interface its queries arrive on,
        // written with a leading colon so it is not mistaken for an address or
        // a hardware address. The adapters of this machine come first, then the
        // interfaces the query log still remembers.
        std::unordered_set<std::string> seen_interfaces;
        std::unordered_set<std::string> pseudo_interfaces;
        std::vector<std::string> interfaces;
        auto offer_interface = [&](const std::string& name) {
            const std::string clean = trim(name);
            if (clean.empty() || !seen_interfaces.insert(lower(clean)).second) return;
            if (pseudo_interfaces.count(lower(clean)) != 0) return;
            interfaces.push_back(clean);
        };
        for (const auto& adapter : platform::network_adapters()) {
            // Pseudo-adapters are remembered by name so that the same interface
            // is left out when it only shows up in the query log.
            if (adapter_is_pseudo(adapter)) {
                pseudo_interfaces.insert(lower(trim(adapter.name)));
                continue;
            }
            offer_interface(adapter.name);
        }
        for (const auto& seen_client : recent_client_interfaces())
            offer_interface(seen_client.second);
        for (const auto& name : interfaces) {
            Json client = Json::object();
            client.set("hwaddr", ":" + name);
            client.set("names", Json());
            client.set("macVendor", Json());
            client.set("addresses", Json());
            client.set("lastQuery", 0);
            clients.push_back(client);
        }

        Json root = Json::object();
        root.set("clients", clients);
        root.set("took", 0.0);
        Response response;
        response.body = root.dump();
        return response;
    }

    Response lists_endpoint(const Request& request, const std::string& method,
                            const std::string& path) {
        if (method == "GET" && path == "/api/lists") {
            Json lists = Json::array();
            if (auto rows = gravity_rows(
                    "SELECT id, address, enabled, date_added, date_modified, "
                    "IFNULL(comment, ''), IFNULL(date_updated, 0), number, invalid_domains, "
                    "status, abp_entries, type, IFNULL((SELECT group_concat(group_id, ',')"
                    " FROM adlist_by_group WHERE adlist_id = adlist.id), '') "
                    "FROM adlist ORDER BY id;")) {
                for (const auto& row : *rows) {
                    const int type = static_cast<int>(row_int(row, 11));
                    Json list = Json::object();
                    list.set("id", row_int(row, 0));
                    list.set("address", row_text(row, 1));
                    list.set("enabled", row_int(row, 2) != 0);
                    list.set("date_added", row_int(row, 3));
                    list.set("date_modified", row_int(row, 4));
                    const std::string comment = row_text(row, 5);
                    list.set("comment", comment.empty() ? Json() : Json(comment));
                    list.set("date_updated", row_int(row, 6));
                    list.set("number", row_int(row, 7));
                    list.set("invalid_domains", row_int(row, 8));
                    list.set("status", row_int(row, 9));
                    list.set("abp_entries", row_int(row, 10));
                    list.set("type", adlist_type_name(type));
                    Json groups = Json::array();
                    for (int group : int_list(row_text(row, 12))) groups.push_back(group);
                    list.set("groups", groups);
                    lists.push_back(list);
                }
            }
            Json root = Json::object();
            root.set("lists", lists);
            root.set("took", 0.0);
            Response response;
            response.body = root.dump();
            return response;
        }

        const std::string database = cfg::gravity_db();
        const bool available = Db::sqlite_available() && fsx::is_file(database);

        if (method == "POST" && path == "/api/lists") {
            std::string parse_error;
            Json body = Json::parse(request.body, &parse_error);
            if (!parse_error.empty() || !body.is_object())
                return error_response(400, "bad_request", "Expected a JSON object");
            const auto items = body_items(body, "address");
            if (items.empty())
                return error_response(400, "bad_request", "No list addresses given");
            if (!available)
                return error_response(500, "database_error", "gravity database unavailable");
            const int type = adlist_type_value(body["type"].as_string(), 0);
            const bool enabled = body["enabled"].is_bool() ? body["enabled"].as_bool() : true;
            const std::string comment = trim(body["comment"].as_string());
            const std::string comment_sql = comment.empty() ? "NULL" : Db::quote(comment);
            const std::vector<int> groups = group_ids(body);
            Db db(database);
            std::vector<std::string> success;
            std::vector<std::pair<std::string, std::string>> errors;
            for (const auto& item : items) {
                if (item.size() > 2047 || item.find('\n') != std::string::npos ||
                    item.find('\r') != std::string::npos) {
                    errors.emplace_back(item, "invalid list address");
                    continue;
                }
                auto existing = db.query(cat("SELECT id FROM adlist WHERE address = ",
                                             Db::quote(item), " AND type = ", type,
                                             " LIMIT 1;"));
                if (!existing) {
                    errors.emplace_back(item, "database error");
                    continue;
                }
                if (!existing->empty()) {
                    errors.emplace_back(item, "list already exists");
                    continue;
                }
                const long long now = fsx::now_epoch();
                if (!db.exec(cat("INSERT INTO adlist "
                                 "(address, enabled, date_added, date_modified, comment, type) "
                                 "VALUES (",
                                 Db::quote(item), ", ", enabled ? 1 : 0, ", ", now, ", ",
                                 now, ", ", comment_sql, ", ", type, ");"))) {
                    errors.emplace_back(item, "could not create list");
                    continue;
                }
                auto inserted = db.query(cat("SELECT id FROM adlist WHERE address = ",
                                             Db::quote(item), " AND type = ", type,
                                             " LIMIT 1;"));
                if (!inserted || inserted->empty()) {
                    errors.emplace_back(item, "could not create list");
                    continue;
                }
                replace_adlist_groups(db, row_int((*inserted)[0], 0), groups);
                success.push_back(item);
            }
            return processed_result(success, errors);
        }

        if ((method == "PUT" || method == "DELETE") && starts_with(path, "/api/lists/")) {
            const std::string item = percent_decode(path.substr(std::strlen("/api/lists/")));
            if (item.empty() || !available)
                return error_response(404, "not_found", "List not found");
            std::string parse_error;
            Json body = Json::parse(request.body, &parse_error);
            if (method == "PUT" && (!parse_error.empty() || !body.is_object()))
                return error_response(400, "bad_request", "Expected a JSON object");
            const int old_type = adlist_type_value(query_value(request.query, "type"),
                                                   adlist_type_value(body["type"].as_string(), 0));
            Db db(database);
            auto rows = db.query(cat("SELECT id, enabled, IFNULL(comment, '') FROM adlist "
                                     "WHERE address = ", Db::quote(item), " AND type = ",
                                     old_type, " LIMIT 1;"));
            if (!rows || rows->empty())
                return error_response(404, "not_found", "List not found");
            const long long id = row_int((*rows)[0], 0);

            if (method == "DELETE") {
                db.exec(cat("DELETE FROM adlist_by_group WHERE adlist_id = ", id, ";"));
                if (!db.exec(cat("DELETE FROM adlist WHERE id = ", id, ";")))
                    return error_response(500, "database_error", "Could not delete list");
                Response response;
                response.status = 204;
                return response;
            }

            const int type = adlist_type_value(body["type"].as_string(), old_type);
            const bool enabled = body["enabled"].is_bool() ? body["enabled"].as_bool()
                                                           : row_int((*rows)[0], 1) != 0;
            const std::string comment = body.contains("comment")
                                            ? trim(body["comment"].as_string())
                                            : row_text((*rows)[0], 2);
            const std::string comment_sql = comment.empty() ? "NULL" : Db::quote(comment);
            const long long now = fsx::now_epoch();
            if (type != old_type) {
                auto duplicate = db.query(cat("SELECT id FROM adlist WHERE address = ",
                                              Db::quote(item), " AND type = ", type,
                                              " LIMIT 1;"));
                if (duplicate && !duplicate->empty())
                    return error_response(400, "bad_request", "List already exists");
            }
            if (!db.exec(cat("UPDATE adlist SET enabled = ", enabled ? 1 : 0, ", comment = ",
                             comment_sql, ", type = ", type, ", date_modified = ", now,
                             " WHERE id = ", id, ";")))
                return error_response(500, "database_error", "Could not update list");
            if (body.contains("groups")) replace_adlist_groups(db, id, group_ids(body));
            return processed_result({item}, {});
        }

        return error_response(405, "method_not_allowed", "Method not allowed");
    }

    Response lists_batch_delete_endpoint(const Request& request) {
        std::string parse_error;
        Json body = Json::parse(request.body, &parse_error);
        if (!parse_error.empty() || !body.is_array())
            return error_response(400, "bad_request", "Expected an array of lists");
        const std::string database = cfg::gravity_db();
        if (!Db::sqlite_available() || !fsx::is_file(database))
            return error_response(500, "database_error", "gravity database unavailable");
        Db db(database);
        bool any = false;
        for (std::size_t i = 0; i < body.size(); ++i) {
            const std::string item = trim(body[i]["item"].as_string());
            if (item.empty()) continue;
            const int type = adlist_type_value(body[i]["type"].as_string(), 0);
            auto rows = db.query(cat("SELECT id FROM adlist WHERE address = ", Db::quote(item),
                                     " AND type = ", type, " LIMIT 1;"));
            if (!rows || rows->empty()) continue;
            const long long id = row_int((*rows)[0], 0);
            db.exec(cat("DELETE FROM adlist_by_group WHERE adlist_id = ", id, ";"));
            if (db.exec(cat("DELETE FROM adlist WHERE id = ", id, ";"))) any = true;
        }
        if (!any) return error_response(404, "not_found", "Requested lists not found");
        Response response;
        response.status = 204;
        return response;
    }

    // Restores the subscription set the installer ships: a single enabled
    // blocklist in the Default group. The compiled gravity tables are cleared
    // with the lists so no domains from removed subscriptions keep being
    // blocked; the blocking data is rebuilt by the next gravity run.
    Response lists_reset_endpoint() {
        const std::string kDefaultBlocklist = kDefaultBlocklistAddress;
        const std::string database = cfg::gravity_db();
        if (!Db::sqlite_available() || !fsx::is_file(database))
            return error_response(500, "database_error", "gravity database unavailable");

        Db db(database);
        long long removed = 0;
        if (auto rows = db.query("SELECT COUNT(*) FROM adlist;"))
            removed = row_int((*rows)[0], 0);

        if (!db.exec("DELETE FROM gravity;") || !db.exec("DELETE FROM antigravity;") ||
            !db.exec("DELETE FROM adlist_by_group;") || !db.exec("DELETE FROM adlist;"))
            return error_response(500, "database_error", "Could not reset the subscribed lists");

        const long long now = fsx::now_epoch();
        Json addresses = Json::array();
        for (const char* address : kDefaultBlocklistAddresses) {
            if (!db.exec(cat("INSERT INTO adlist "
                             "(address, enabled, date_added, date_modified, comment, type) "
                             "VALUES (",
                             Db::quote(address), ", 1, ", now, ", ", now,
                             ", 'Default blocklist', 0);")))
                return error_response(500, "database_error", "Could not add the default list");

            if (auto inserted = db.query(cat("SELECT id FROM adlist WHERE address = ",
                                             Db::quote(address), " LIMIT 1;"))) {
                if (!inserted->empty())
                    replace_adlist_groups(db, row_int((*inserted)[0], 0), {0});
            }
            addresses.push_back(std::string(address));
        }

        Json root = Json::object();
        root.set("reset", true);
        root.set("removed", removed);
        root.set("address", kDefaultBlocklist);
        root.set("addresses", addresses);
        Response response;
        response.body = root.dump();
        return response;
    }

    // Host metrics shared by /api/info/system and the live status snapshot.
    Json system_json() {
        const MemoryTotals totals = system_memory();
        const int cores = cpu_count();
        const double cpu_percent = system_cpu_percent();
        Json memory = Json::object();
        Json ram = Json::object();
        ram.set("total", totals.total_kb);
        ram.set("used", totals.used_kb);
        ram.set("%used", totals.total_kb > 0
                              ? 100.0 * static_cast<double>(totals.used_kb) /
                                    static_cast<double>(totals.total_kb)
                              : 0.0);
        Json swap = Json::object();
        swap.set("total", totals.swap_total_kb);
        swap.set("used", totals.swap_used_kb);
        swap.set("%used", totals.swap_total_kb > 0
                               ? 100.0 * static_cast<double>(totals.swap_used_kb) /
                                     static_cast<double>(totals.swap_total_kb)
                               : 0.0);
        memory.set("ram", ram);
        memory.set("swap", swap);
        Json cpu = Json::object();
        Json percent = Json::array();
        percent.push_back(cpu_percent);
        percent.push_back(cpu_percent);
        percent.push_back(cpu_percent);
        // Windows has no load average; report the equivalent runnable load so
        // the three values stay consistent with the reported percentage.
        const double load_value =
            static_cast<double>(cores) * cpu_percent / 100.0;
        Json raw = Json::array();
        raw.push_back(load_value);
        raw.push_back(load_value);
        raw.push_back(load_value);
        Json load = Json::object();
        load.set("percent", percent);
        load.set("raw", raw);
        cpu.set("load", load);
        cpu.set("nprocs", cores);
        // footer.js formats system.cpu["%cpu"] and the two FTL figures with
        // toFixed(); leaving them out threw a TypeError and left the sidebar
        // sysinfo block half-updated.
        cpu.set("%cpu", cpu_percent);
        double ftl_cpu_percent = 0.0;
        long long ftl_memory_kb = 0;
        process_usage(ftl_cpu_percent, ftl_memory_kb);
        Json ftl = Json::object();
        ftl.set("%cpu", ftl_cpu_percent);
        ftl.set("%mem", totals.total_kb > 0
                            ? 100.0 * static_cast<double>(ftl_memory_kb) /
                                  static_cast<double>(totals.total_kb)
                            : 0.0);
        ftl.set("mem", ftl_memory_kb);
        Json system = Json::object();
        system.set("memory", memory);
        system.set("cpu", cpu);
        system.set("ftl", ftl);
        system.set("uptime", platform::uptime_seconds());
        system.set("procs", process_count());
        return system;
    }

    Response system_endpoint() {
        Json root = Json::object();
        root.set("system", system_json());
        root.set("took", 0.0);
        Response response;
        response.body = root.dump();
        return response;
    }

    // Compact snapshot backing the always-visible status block in the sidebar.
    // It is pushed once per second over the status stream and is also served on
    // /api/info/status for clients that ask for it directly.
    Json status_snapshot(std::chrono::steady_clock::time_point start) {
        Json root = Json::object();
        root.set("blocking", state_.blocking.load() ? "enabled" : "disabled");
        const long long remaining = blocking_remaining_seconds();
        root.set("timer", remaining > 0 ? Json(remaining) : Json());
        Json queries = Json::object();
        queries.set("frequency", query_frequency(state_));
        root.set("queries", queries);
        root.set("system", system_json());
        root.set("took", elapsed_ms(start));
        return root;
    }

    Response status_endpoint(std::chrono::steady_clock::time_point start) {
        Response response;
        response.body = status_snapshot(start).dump();
        return response;
    }

    Json config_leaf(std::string_view description, Json value, std::string_view type = "string",
                     bool restart = false) {
        Json leaf = Json::object();
        leaf.set("description", std::string(description));
        leaf.set("value", value);
        leaf.set("type", std::string(type));
        Json flags = Json::object();
        flags.set("restart_dnsmasq", restart);
        flags.set("env_var", false);
        leaf.set("flags", flags);
        return leaf;
    }

    Json config_enum_leaf(std::string_view description, const std::string& value,
                          const std::vector<std::pair<std::string, std::string>>& allowed) {
        Json leaf = config_leaf(description, value, "enum (string)");
        Json options = Json::array();
        for (const auto& item : allowed) {
            Json option = Json::object();
            option.set("item", item.first);
            option.set("description", item.second);
            options.push_back(option);
        }
        leaf.set("allowed", options);
        return leaf;
    }

    Json dns_config_detail() {
        Json dns = Json::object();
        long long port = 53;
        parse_ll(cfg::file_get("dns.port"), port);
        long long ttl = 2;
        parse_ll(cfg::file_get("dns.blockTTL"), ttl);
        std::string mode = upper(trim(cfg::file_get("dns.blocking.mode")));
        if (mode.empty()) mode = "NULL";
        dns.set("port", config_leaf("DNS port", port, "integer", true));
        dns.set("upstreams", config_leaf("Upstream DNS servers", upstream_json(), "string array", true));
        dns.set("blockTTL", config_leaf("Blocking TTL", ttl, "integer"));
        Json blocking = Json::object();
        blocking.set("mode", config_leaf("Blocking mode", mode, "string"));
        blocking.set("active", config_leaf("Blocking enabled", state_.blocking.load(), "boolean"));
        dns.set("blocking", blocking);
        dns.set("queryLogging", config_leaf("Log DNS queries",
                                             config_bool("dns.queryLogging", true), "boolean"));
        dns.set("domainNeeded", config_leaf("Never forward non-FQDN",
                                             config_bool("dns.domainNeeded", false), "boolean"));
        dns.set("bogusPriv", config_leaf("Never forward private reverse lookups",
                                          config_bool("dns.bogusPriv", true), "boolean"));
        dns.set("dnssec", config_leaf("Use DNSSEC", config_bool("dns.dnssec", false),
                                       "boolean"));
        dns.set("domain", config_leaf("Local domain", config_text("dns.domain"), "string"));
        dns.set("expandHosts", config_leaf("Expand hostnames",
                                            config_bool("dns.expandHosts", false), "boolean"));
        std::string listening = upper(trim(config_text("dns.listeningMode", "LOCAL")));
        if (listening.empty() || listening == "NULL") listening = "LOCAL";
        dns.set("listeningMode",
                config_enum_leaf("Listening mode", listening,
                                 {{"LOCAL", "Allow only local requests"},
                                  {"ALL", "Permit all origins"},
                                  {"SINGLE", "Respond only on one interface"},
                                  {"BIND", "Bind only to the interface"}}));
        dns.set("interface", config_leaf("Interface", config_text("dns.interface"), "string"));
        Json rate_limit = Json::object();
        rate_limit.set("count", config_leaf("Rate limit (queries)",
                                            config_int("dns.rateLimit.count", 1000),
                                            "integer"));
        rate_limit.set("interval", config_leaf("Rate limit interval (seconds)",
                                               config_int("dns.rateLimit.interval", 60),
                                               "integer"));
        dns.set("rateLimit", rate_limit);
        dns.set("revServers", config_leaf("Conditional forwarding",
                                           dns_record_json("dns.revServers"), "string array"));
        Json cache = Json::object();
        cache.set("optimizer",
                  config_leaf("Cache optimizer (seconds)",
                              config_int("dns.cache.optimizer", 3600), "integer", true));
        dns.set("cache", cache);
        Json monitor = Json::object();
        monitor.set("enabled", config_leaf("Watch the DNS servers of the adapters",
                                           dnsmon::enabled(), "boolean"));
        monitor.set("adapters", config_leaf("Adapters to watch (empty = all)",
                                            monitored_adapters_json(), "string array"));
        dns.set("monitor", monitor);
        dns.set("hosts", config_leaf("Local DNS records", dns_record_json("dns.hosts"),
                                      "string array"));
        dns.set("cnameRecords", config_leaf("Local CNAME records",
                                             dns_record_json("dns.cnameRecords"),
                                             "string array"));
        return dns;
    }

    Json webserver_config_detail() {
        Json webserver = Json::object();
        const std::string port = cfg::file_get("webserver.port");
        webserver.set("port", config_leaf("Web server port", port.empty() ? "80" : port,
                                          "string", true));
        Json tls = Json::object();
        tls.set("cert", config_leaf("TLS certificate (PFX)",
                                    cfg::file_get("webserver.tls.cert"), "string", true));
        webserver.set("tls", tls);
        Json web_interface = Json::object();
        web_interface.set("theme", config_enum_leaf("Theme", configured_theme(), theme_options()));
        web_interface.set("boxed", config_leaf("Use the boxed layout",
                                               cfg::file_get("webserver.interface.boxed") ==
                                                   "true",
                                               "boolean"));
        webserver.set("interface", web_interface);
        Json api = Json::object();
        api.set("password", config_leaf("Admin password", "", "string"));
        api.set("app_pwhash",
                config_leaf("Application password hash", configured_app_pwhash(), "string"));
        api.set("totp_secret", config_leaf("TOTP secret", configured_totp_secret(), "string"));
        api.set("prettyJSON", config_leaf("Prettify API output for human-readability",
                                           config_bool("webserver.api.prettyJSON", false),
                                           "boolean"));
        api.set("allow_destructive",
                config_leaf("Permit destructive actions via API",
                            config_bool("webserver.api.allow_destructive", true), "boolean"));
        api.set("excludeDomains",
                config_leaf("Excluded domains (regex)",
                            dns_record_json("webserver.api.excludeDomains"), "string array"));
        api.set("excludeClients",
                config_leaf("Excluded clients (regex)",
                            dns_record_json("webserver.api.excludeClients"), "string array"));
        webserver.set("api", api);
        return webserver;
    }

    Json dhcp_config_detail() {
        Json dhcp = Json::object();
        dhcp.set("active", config_leaf("DHCP server enabled",
                                        cfg::file_get("dhcp.active") == "true", "boolean",
                                        true));
        dhcp.set("start", config_leaf("DHCP range start", cfg::file_get("dhcp.start"), "string",
                                       true));
        dhcp.set("end", config_leaf("DHCP range end", cfg::file_get("dhcp.end"), "string", true));
        dhcp.set("router", config_leaf("DHCP router", cfg::file_get("dhcp.router"), "string",
                                       true));
        dhcp.set("netmask", config_leaf("DHCP netmask", cfg::file_get("dhcp.netmask"), "string",
                                        true));
        dhcp.set("domain", config_leaf("DHCP domain", cfg::file_get("dhcp.domain"), "string",
                                       true));
        long long lease_time = 86400;
        parse_ll(cfg::file_get("dhcp.leaseTime"), lease_time);
        dhcp.set("leaseTime", config_leaf("DHCP lease time", lease_time, "integer", true));
        dhcp.set("ipv6", config_leaf("DHCP IPv6 support",
                                      cfg::file_get("dhcp.ipv6") == "true", "boolean", true));
        dhcp.set("ipv6Port", config_leaf("DHCPv6 port", config_int("dhcp.ipv6Port", 547),
                                         "integer", true));
        dhcp.set("ipv6Start", config_leaf("DHCPv6 range start", cfg::file_get("dhcp.ipv6Start"),
                                          "string", true));
        dhcp.set("ipv6End", config_leaf("DHCPv6 range end", cfg::file_get("dhcp.ipv6End"),
                                        "string", true));
        dhcp.set("rapidCommit", config_leaf("DHCP rapid commit",
                                            cfg::file_get("dhcp.rapidCommit") == "true",
                                            "boolean", true));
        dhcp.set("multiDNS", config_leaf("DHCP multi-DNS",
                                         cfg::file_get("dhcp.multiDNS") == "true", "boolean",
                                         true));
        dhcp.set("ignoreUnknownClients",
                 config_leaf("Ignore unknown DHCP clients",
                             cfg::file_get("dhcp.ignoreUnknownClients") == "true", "boolean",
                             true));
        dhcp.set("logging", config_leaf("DHCP logging",
                                        cfg::file_get("dhcp.logging") == "true", "boolean",
                                        true));
        dhcp.set("leasefile", config_leaf("DHCP lease file", dhcp_lease_file(), "string", true));
        dhcp.set("hosts", config_leaf("Static DHCP leases", dns_record_json("dhcp.hosts"),
                                     "string array", true));
        return dhcp;
    }

    Json database_config_detail() {
        Json database = Json::object();
        database.set("DBimport", config_leaf("Load queries from the database on start",
                                             config_bool("database.DBimport", true),
                                             "boolean"));
        database.set("maxDBdays", config_leaf("Maximum database age (days)",
                                              config_int("database.maxDBdays", 91),
                                              "integer"));
        database.set("maxHistory",
                     config_leaf("Query history size",
                                 config_int("database.maxHistory",
                                            static_cast<int>(kQueryHistoryLimit)),
                                 "integer"));
        Json network = Json::object();
        network.set("expire", config_leaf("Network address expiry (days)",
                                          config_int("database.network.expire", 91),
                                          "integer"));
        database.set("network", network);
        return database;
    }

    Json misc_config_detail() {
        Json misc = Json::object();
        long long privacy = config_int("misc.privacylevel", 0);
        if (privacy < 0 || privacy > 3) privacy = 0;
        misc.set("privacylevel", config_leaf("Privacy level", privacy, "integer"));
        return misc;
    }

    Response dns_records_endpoint(const Request& request, const std::string& path,
                                  const std::string& method) {
        const bool cname = path.find("/cnameRecords") != std::string::npos;
        const std::string base = cname ? "/api/config/dns/cnameRecords"
                                       : "/api/config/dns/hosts";
        const std::string key = cname ? "dns.cnameRecords" : "dns.hosts";
        std::string record;
        if (path.size() > base.size()) {
            if (path[base.size()] != '/') {
                Response response;
                response.status = 404;
                response.body = "{\"error\":\"record not found\"}";
                return response;
            }
            record = trim(percent_decode(path.substr(base.size() + 1)));
        }

        if (method == "GET" && record.empty()) {
            if (lower(query_value(request.query, "detailed")) == "true")
                return detailed_config_endpoint(base);
            Json dns = Json::object();
            dns.set(cname ? "cnameRecords" : "hosts", dns_record_json(key.c_str()));
            Json config = Json::object();
            config.set("dns", dns);
            Json root = Json::object();
            root.set("config", config);
            Response response;
            response.body = root.dump();
            return response;
        }

        if (method == "PUT" || method == "POST") {
            std::string error;
            if (record.empty() || record.find('\n') != std::string::npos ||
                record.find('\r') != std::string::npos) {
                error = "Record must not be empty";
            } else if (cname) {
                auto fields = split(record, ',');
                if (fields.size() < 2 || trim(fields[0]).empty() || trim(fields[1]).empty())
                    error = "CNAME records must be alias,target[,ttl]";
            } else {
                LocalHostRecord host;
                if (!parse_local_host(record, host))
                    error = "Local DNS records need an IPv4 or IPv6 address followed by a name";
            }
            if (!error.empty()) {
                Response response;
                response.status = 400;
                response.body = cat("{\"error\":\"", error, "\"}");
                return response;
            }

            auto records = string_list(cfg::file_get(key));
            if (std::find(records.begin(), records.end(), record) == records.end())
                records.push_back(record);
            if (cfg::file_set(key, toml_array(records)) != 0) {
                Response response;
                response.status = 500;
                response.body = "{\"error\":\"could not save DNS record\"}";
                return response;
            }
            Response response;
            response.status = 201;
            response.body = "{}";
            return response;
        }

        if (method == "DELETE" && !record.empty()) {
            auto records = string_list(cfg::file_get(key));
            auto it = std::find(records.begin(), records.end(), record);
            if (it == records.end()) {
                Response response;
                response.status = 404;
                response.body = "{\"error\":\"record not found\"}";
                return response;
            }
            records.erase(it);
            if (cfg::file_set(key, toml_array(records)) != 0) {
                Response response;
                response.status = 500;
                response.body = "{\"error\":\"could not save DNS record\"}";
                return response;
            }
            Response response;
            response.status = 204;
            return response;
        }

        Response response;
        response.status = 405;
        response.body = "{\"error\":\"method not allowed\"}";
        return response;
    }

    Response auth_sessions_endpoint(const Request& request, const std::string& path,
                                    const std::string& method) {
        Response response;
        const std::string current_sid = request_sid(request);
        if (method == "GET") {
            const auto now_steady = std::chrono::steady_clock::now();
            const auto now_system = std::chrono::system_clock::now();
            const long long now_epoch = std::chrono::duration_cast<std::chrono::seconds>(
                                            now_system.time_since_epoch())
                                            .count();
            Json sessions = Json::array();
            {
                std::lock_guard<std::mutex> lock(session_mutex_);
                for (const auto& [sid, session] : sessions_) {
                    if (now_steady >= session.expires) continue;
                    const long long remaining = std::chrono::duration_cast<std::chrono::seconds>(
                                                    session.expires - now_steady)
                                                    .count();
                    const long long age = std::chrono::duration_cast<std::chrono::seconds>(
                                              now_steady - session.created)
                                              .count();
                    Json entry = Json::object();
                    entry.set("id", session.id);
                    entry.set("valid", true);
                    entry.set("app", session.app);
                    entry.set("cli", session.cli);
                    entry.set("login_at", now_epoch - age);
                    entry.set("valid_until", now_epoch + remaining);
                    entry.set("remote_addr", "127.0.0.1");
                    entry.set("user_agent", "");
                    entry.set("x_forwarded_for", Json());
                    entry.set("current_session", sid == current_sid);
                    Json tls = Json::object();
                    tls.set("login", false);
                    tls.set("mixed", false);
                    entry.set("tls", tls);
                    sessions.push_back(entry);
                }
            }
            Json root = Json::object();
            root.set("sessions", sessions);
            root.set("took", 0.0);
            response.body = root.dump();
            return response;
        }

        const std::string prefix = starts_with(path, "/api/auth/session/")
                                       ? "/api/auth/session/"
                                       : "/api/auth/sessions/";
        long long id = 0;
        if (!starts_with(path, prefix) || !parse_ll(path.substr(prefix.size()), id)) {
            response.status = 400;
            response.body = make_error("bad_request", "Invalid session ID").dump();
            return response;
        }
        std::string removed_sid;
        {
            std::lock_guard<std::mutex> lock(session_mutex_);
            for (auto it = sessions_.begin(); it != sessions_.end(); ++it) {
                if (it->second.id != id) continue;
                removed_sid = it->first;
                sessions_.erase(it);
                break;
            }
        }
        if (removed_sid.empty()) {
            response.status = 404;
            response.body = make_error("not_found", "Session not found").dump();
            return response;
        }
        if (removed_sid == current_sid)
            response.headers.emplace_back("Set-Cookie",
                                          "sid=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0");
        response.status = 204;
        return response;
    }

    Response teleporter_endpoint(const Request& request, const std::string& method) {
        Response response;
        if (method == "GET") {
            std::vector<std::string> files;
            for (const std::string& path :
                 {paths::config_file(), cfg::gravity_db(), dhcp_lease_file()}) {
                if (fsx::is_file(path)) files.push_back(path);
            }
            if (files.empty()) {
                response.status = 404;
                response.body = "{\"error\":\"no configuration files available\"}";
                return response;
            }
            const std::string archive = fsx::temp_file("zanhole-teleporter-", ".zip");
            if (!create_teleporter_archive(files, archive)) {
                fsx::remove_file(archive);
                response.status = 500;
                response.body = "{\"error\":\"could not create teleporter archive\"}";
                return response;
            }
            auto data = fsx::read_file(archive);
            fsx::remove_file(archive);
            if (!data) {
                response.status = 500;
                response.body = "{\"error\":\"could not read teleporter archive\"}";
                return response;
            }
            response.content_type = "application/zip";
            response.headers.emplace_back(
                "Content-Disposition",
                "attachment; filename=\"zan-hole_teleporter_" +
                    fsx::format_now("%Y-%m-%d") + ".zip\"");
            response.body = std::move(*data);
            return response;
        }

        if (method != "POST") {
            response.status = 405;
            response.body = make_error("method_not_allowed", "Method not allowed").dump();
            return response;
        }
        const std::string archive_data = multipart_file(request);
        if (archive_data.empty()) {
            response.status = 400;
            response.body = "{\"error\":{\"message\":\"No Teleporter archive uploaded\","
                            "\"hint\":null}}";
            return response;
        }

        const std::string archive = fsx::temp_file("zanhole-teleporter-upload-", ".zip");
        fsx::write_file(archive, archive_data);
        std::string extract = fsx::temp_file("zanhole-teleporter-extract-", "");
        if (!extract.empty()) {
            fsx::remove_file(extract);
            fsx::mkdir_p(extract, 0755);
        }
        if (extract.empty() || !extract_teleporter_archive(archive, extract)) {
            fsx::remove_file(archive);
            if (!extract.empty()) fsx::remove_all(extract);
            response.status = 400;
            response.body = "{\"error\":{\"message\":\"Could not extract Teleporter "
                            "archive\",\"hint\":null}}";
            return response;
        }

        Json imported = Json::array();
        std::error_code error;
        for (auto it = std::filesystem::recursive_directory_iterator(extract, error);
             !error && it != std::filesystem::recursive_directory_iterator(); ++it) {
            if (!it->is_regular_file()) continue;
            const std::string name = it->path().filename().string();
            if (name != "pihole.toml" && name != "zanhole.toml" && name != "gravity.db" &&
                name != "dhcp.leases")
                continue;
            fsx::mkdir_p(paths::config_dir(), 0755);
            const std::string target =
                (name == "pihole.toml" || name == "zanhole.toml")
                    ? paths::config_file()
                    : paths::config_dir() + "/" + name;
            if (fsx::copy_file(it->path(), target)) {
                imported.push_back(name);
            }
        }
        fsx::remove_file(archive);
        fsx::remove_all(extract);

        if (imported.size() == 0) {
            response.status = 400;
            response.body = "{\"error\":{\"message\":\"Archive contains no supported "
                            "configuration files\",\"hint\":null}}";
            return response;
        }
        fsx::mkdir_p(paths::run_dir(), 0755);
        fsx::write_file(paths::run_dir() + "/reload", "1");
        Json root = Json::object();
        root.set("files", imported);
        response.body = root.dump();
        return response;
    }

    Response detailed_config_endpoint(const std::string& path) {
        Json config = Json::object();
        if (path.find("/dns") != std::string::npos) config.set("dns", dns_config_detail());
        else if (path.find("/webserver") != std::string::npos)
            config.set("webserver", webserver_config_detail());
        else if (path.find("/database") != std::string::npos)
            config.set("database", database_config_detail());
        else if (path.find("/misc") != std::string::npos)
            config.set("misc", misc_config_detail());
        else config.set("dhcp", dhcp_config_detail());
        Json root = Json::object();
        root.set("config", config);
        if (path.find("/dns") != std::string::npos) {
            Json servers = Json::array();
            for (const auto& [name, v4, v6] : std::vector<std::tuple<std::string, std::string, std::string>>{
                     {"Google", "8.8.8.8", "2001:4860:4860::8888"},
                     {"Cloudflare", "1.1.1.1", "2606:4700:4700::1111"},
                     {"Quad9", "9.9.9.9", "2620:fe::fe"},
                     {"OpenDNS", "208.67.222.222", "2620:119:35::35"}}) {
                Json server = Json::object();
                server.set("name", name);
                Json addresses4 = Json::array();
                addresses4.push_back(v4);
                Json addresses6 = Json::array();
                addresses6.push_back(v6);
                server.set("v4", addresses4);
                server.set("v6", addresses6);
                servers.push_back(server);
            }
            root.set("dns_servers", servers);
        }
        root.set("took", 0.0);
        Response response;
        response.body = root.dump();
        return response;
    }

    // Live DNS cache and reply counters, matching the structure used by the
    // Settings -> System page of the web interface.
    Response metrics_endpoint(std::chrono::steady_clock::time_point start) {
        Json cache = Json::object();
        cache.set("size", static_cast<long long>(kDnsCacheLimit));
        cache.set("inserted", static_cast<long long>(state_.cache_inserted.load()));
        cache.set("evicted", static_cast<long long>(state_.cache_evicted.load()));
        cache.set("immortal", 0LL);
        Json content = Json::array();
        long long stale_entries = 0;
        {
            std::lock_guard<std::mutex> lock(state_.cache_stats_mutex);
            for (const auto& item : state_.cache_content) {
                const CacheTypeStats& stats = item.second;
                stale_entries += stats.stale;
                if (stats.valid == 0 && stats.stale == 0) continue;
                Json entry = Json::object();
                entry.set("type", stats.rrtype);
                entry.set("name", stats.name.empty() ? cat("TYPE", stats.rrtype) : stats.name);
                Json count = Json::object();
                count.set("valid", stats.valid);
                count.set("stale", stats.stale);
                entry.set("count", count);
                content.push_back(entry);
            }
        }
        cache.set("expired", stale_entries);
        cache.set("content", content);

        const long long local = static_cast<long long>(state_.local_replies.load());
        const long long forwarded = static_cast<long long>(state_.forwarded.load());
        const long long optimized = static_cast<long long>(state_.cache_optimized.load());
        const long long unanswered = static_cast<long long>(state_.unanswered.load());
        const long long auth = 0;
        Json replies = Json::object();
        replies.set("local", local);
        replies.set("forwarded", forwarded);
        replies.set("optimized", optimized);
        replies.set("unanswered", unanswered);
        replies.set("auth", auth);
        replies.set("sum", local + forwarded + optimized + unanswered + auth);

        Json dns = Json::object();
        dns.set("cache", cache);
        dns.set("replies", replies);

        Json dhcp = Json::object();
        for (const char* key : {"ack", "decline", "discover", "inform", "nak", "offer",
                                "release", "request", "noanswer", "bootp", "pxe"})
            dhcp.set(key, 0LL);
        Json leases = Json::object();
        for (const char* key : {"allocated_4", "pruned_4", "allocated_6", "pruned_6"})
            leases.set(key, 0LL);
        dhcp.set("leases", leases);

        Json metrics = Json::object();
        metrics.set("dns", dns);
        metrics.set("dhcp", dhcp);

        Json root = Json::object();
        root.set("metrics", metrics);
        root.set("took", elapsed_ms(start));
        Response response;
        response.body = root.dump();
        return response;
    }

    Response stats_endpoint(std::chrono::steady_clock::time_point start) {
        // The dashboard polls this endpoint, so the unique counts come from the
        // refcounts kept alongside the history instead of a full scan.
        const std::size_t unique_domains = history_unique_domains(state_);
        const std::size_t unique_clients = history_unique_clients(state_);

        // The dashboard reports the lifetime totals: clearing the query log
        // empties the history (and unique domains/clients), but must not reset
        // the counters shown on the summary tiles.
        const double total = static_cast<double>(state_.lifetime_queries.load());
        const double blocked = static_cast<double>(state_.lifetime_blocked.load());
        Json root = Json::object();
        Json queries = Json::object();
        queries.set("total", static_cast<long long>(total));
        queries.set("blocked", static_cast<long long>(blocked));
        queries.set("percent_blocked", total > 0 ? blocked * 100.0 / total : 0.0);
        queries.set("unique_domains", static_cast<long long>(unique_domains));
        queries.set("forwarded", static_cast<long long>(state_.lifetime_forwarded.load()));
        queries.set("cached", static_cast<long long>(state_.lifetime_cached.load()));
        queries.set("frequency", query_frequency(state_));
        queries.set("status", "enabled");
        root.set("queries", queries);
        // The counters behind the root status page, exposed so other pages can
        // show today's activity without scraping that page.
        const DayTotals today = day_totals(state_);
        Json today_json = Json::object();
        today_json.set("start", today.start);
        today_json.set("queries", static_cast<long long>(today.queries));
        today_json.set("blocked", static_cast<long long>(today.blocked));
        today_json.set("percent_blocked", today.queries > 0
                                               ? today.blocked * 100.0 /
                                                     static_cast<double>(today.queries)
                                               : 0.0);
        root.set("today", today_json);
        Json gravity = Json::object();
        gravity.set("domains_being_blocked", static_cast<long long>(engine_.block_count()));
        gravity.set("last_update", fsx::is_file(cfg::gravity_db()) ? fsx::now_epoch() : 0);
        gravity.set("last_update_text", fsx::file_mtime_human(cfg::gravity_db()));
        root.set("gravity", gravity);
        Json client_info = Json::object();
        client_info.set("active", static_cast<long long>(unique_clients));
        client_info.set("total", static_cast<long long>(unique_clients));
        root.set("clients", client_info);
        root.set("took", elapsed_ms(start));
        Response response;
        response.body = root.dump();
        return response;
    }

    FtlConfig config_;
    BlockingEngine& engine_;
    FtlState& state_;
    std::vector<Listener> listeners_;
    bool tls_enabled_ = false;
#if defined(_WIN32)
    schannel::Server tls_;
#endif
    std::thread worker_;
    std::thread blocking_worker_;
    std::mutex blocking_mutex_;
    long long blocking_deadline_ = 0;
    std::atomic<bool> running_{false};
    // Handlers stay serialized (the API was written for one connection at a
    // time) while streams and their sockets run on their own threads.
    std::mutex dispatch_mutex_;
    std::mutex tls_mutex_;
    std::atomic<int> connections_{0};
    std::mutex status_mutex_;
    std::condition_variable status_cv_;
    unsigned long long blocking_epoch_ = 0;  // guarded by status_mutex_
    int port_ = 0;
    std::string url_;
    std::mutex session_mutex_;
    std::unordered_map<std::string, Session> sessions_;
    long long next_session_id_ = 1;
};

ApiServer::ApiServer(const FtlConfig& config, BlockingEngine& engine, FtlState& state)
    : impl_(std::make_unique<Impl>(config, engine, state)) {}

ApiServer::~ApiServer() = default;

bool ApiServer::start() { return impl_->start(); }
void ApiServer::stop() { impl_->stop(); }
const std::string& ApiServer::url() const { return impl_->url(); }

bool query_matches_upstream(const QueryRecord& record, const std::string& filter) {
    if (filter.empty()) return true;
    const std::string wanted = lower(filter);
    // "blocklist" and "cache" name a query state rather than a resolver, and
    // matching them against the stored rule made the dashboard's "List blocked
    // queries" link show an empty table.
    if (wanted == "blocklist") return lower(record.status) == "blocked";
    if (wanted == "cache") {
        const std::string status = lower(record.status);
        return status == "cached" || status == "optimized";
    }
    return contains(lower(record.rule), wanted);
}

}  // namespace zanhole
