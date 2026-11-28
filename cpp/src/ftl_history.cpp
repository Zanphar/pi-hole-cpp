// C++ Zan-hole FTL substitute: persistent query history.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/ftl.hpp"

#include "zanhole/config.hpp"
#include "zanhole/core.hpp"
#include "zanhole/json.hpp"
#include "zanhole/platform.hpp"

#include <cstdint>
#include <deque>
#include <mutex>
#include <string>
#include <ctime>

namespace zanhole {
namespace {

constexpr std::uintmax_t kCompactBytes = 1024 * 1024;
// A file write per query would be far too expensive, so the counters sidecar
// is refreshed at most this often while queries keep arriving.
constexpr std::time_t kCounterSaveInterval = 60;
std::time_t g_last_counter_save = 0;

std::string path_join(const std::string& directory, const char* name) {
    return directory + (platform::is_windows() ? "\\" : "/") + name;
}

long long local_day_start() {
    const std::time_t now = std::time(nullptr);
    std::tm tm{};
#if defined(_WIN32)
    localtime_s(&tm, &now);
#else
    localtime_r(&now, &tm);
#endif
    tm.tm_hour = 0;
    tm.tm_min = 0;
    tm.tm_sec = 0;
    tm.tm_isdst = -1;
    return static_cast<long long>(std::mktime(&tm));
}

// Returns true when the counters were rolled over to a new day.
bool roll_day_locked(FtlState& state) {
    const long long start = local_day_start();
    if (state.day.start == start) return false;
    state.day.start = start;
    state.day.queries = 0;
    state.day.blocked = 0;
    state.day.hour_queries.fill(0);
    state.day.hour_blocked.fill(0);
    return true;
}

// Index of the clock hour a timestamp falls in, for the per-hour counters.
std::size_t hour_slot(long long timestamp, long long day_start) {
    long long hour = (timestamp - day_start) / 3600;
    if (hour < 0) hour = 0;
    if (hour > 23) hour = 23;
    return static_cast<std::size_t>(hour);
}

Json history_json(const QueryRecord& record) {
    Json entry = Json::object();
    entry.set("timestamp", record.timestamp);
    entry.set("domain", record.domain);
    entry.set("client", record.client);
    // Omitted rather than written empty, so a history file from before queries
    // carried an interface stays the same size.
    if (!record.interface_name.empty()) entry.set("iface", record.interface_name);
    entry.set("type", record.type);
    entry.set("status", record.status);
    entry.set("rule", record.rule);
    entry.set("duration_ms", record.duration_ms);
    return entry;
}

std::string history_line(const QueryRecord& record) {
    return history_json(record).dump() + "\n";
}

bool parse_history_line(const std::string& line, QueryRecord& record) {
    std::string error;
    Json entry = Json::parse(line, &error);
    if (!entry.is_object()) return false;

    record.timestamp = entry["timestamp"].as_int(0);
    record.domain = entry["domain"].as_string();
    record.client = entry["client"].as_string();
    record.interface_name = entry["iface"].as_string();
    record.type = entry["type"].as_string();
    record.status = entry["status"].as_string();
    record.rule = entry["rule"].as_string();
    record.duration_ms = entry["duration_ms"].as_int(0);
    if (record.status.empty()) record.status = "answered";
    return record.timestamp > 0 && !record.domain.empty();
}

void count_add(std::unordered_map<std::string, std::size_t>& counts,
               const std::string& value) {
    ++counts[value];
}

void count_remove(std::unordered_map<std::string, std::size_t>& counts,
                  const std::string& value) {
    auto it = counts.find(value);
    if (it == counts.end()) return;
    if (--it->second == 0) counts.erase(it);
}

std::string counters_path() {
    return path_join(paths::data_dir(), "zanhole-FTL-counters.json");
}

Json counters_json(FtlState& state) {
    Json root = Json::object();
    root.set("day_start", state.day.start);
    root.set("day_queries", static_cast<long long>(state.day.queries));
    root.set("day_blocked", static_cast<long long>(state.day.blocked));
    Json hours = Json::array();
    for (std::size_t index = 0; index < state.day.hour_queries.size(); ++index) {
        Json hour = Json::object();
        hour.set("total", static_cast<long long>(state.day.hour_queries[index]));
        hour.set("blocked", static_cast<long long>(state.day.hour_blocked[index]));
        hours.push_back(hour);
    }
    root.set("day_hours", hours);
    Json lifetime = Json::object();
    lifetime.set("queries", static_cast<long long>(state.lifetime_queries.load()));
    lifetime.set("blocked", static_cast<long long>(state.lifetime_blocked.load()));
    lifetime.set("cached", static_cast<long long>(state.lifetime_cached.load()));
    lifetime.set("forwarded", static_cast<long long>(state.lifetime_forwarded.load()));
    lifetime.set("local_replies",
                 static_cast<long long>(state.lifetime_local_replies.load()));
    lifetime.set("unanswered", static_cast<long long>(state.lifetime_unanswered.load()));
    root.set("lifetime", lifetime);
    return root;
}

// Caller must hold state.day_mutex.
void write_counters_locked(FtlState& state) {
    fsx::mkdir_p(paths::data_dir(), 0755);
    // Atomic and flushed, so losing power while it is written keeps the
    // previous counters instead of truncating them.
    fsx::write_file_atomic(counters_path(), counters_json(state).dump(), 0600);
}

void write_history_file(const std::deque<QueryRecord>& rows) {
    const std::string path = query_history_file();
    if (rows.empty()) {
        fsx::remove_file(path);
        return;
    }

    std::string data;
    for (const auto& row : rows) data += history_line(row);
    fsx::write_file_atomic(path, data, 0600);
}

}  // namespace

std::string query_history_file() {
    return path_join(paths::data_dir(), "zanhole-FTL-queries.jsonl");
}

std::string query_counters_file() {
    return counters_path();
}

void load_query_counters(FtlState& state) {
    const auto content = fsx::read_file(query_counters_file());
    if (!content) return;

    std::string error;
    Json root = Json::parse(*content, &error);
    if (!root.is_object()) return;

    const long long today = local_day_start();
    std::lock_guard<std::mutex> lock(state.day_mutex);
    roll_day_locked(state);
    if (root["day_start"].as_int(0) == today) {
        // These include queries the history ring has already dropped, so they
        // win over whatever was rebuilt from the remaining records
        const auto day_queries = static_cast<unsigned long long>(root["day_queries"].as_int(0));
        const auto day_blocked = static_cast<unsigned long long>(root["day_blocked"].as_int(0));
        if (day_queries > state.day.queries) state.day.queries = day_queries;
        if (day_blocked > state.day.blocked) state.day.blocked = day_blocked;

        // The per-hour figures cover queries the ring has already dropped, so
        // they win over what was rebuilt from the remaining records.
        const Json hours = root["day_hours"];
        if (hours.is_array()) {
            for (std::size_t index = 0;
                 index < hours.size() && index < state.day.hour_queries.size(); ++index) {
                const auto total =
                    static_cast<unsigned long long>(hours[index]["total"].as_int(0));
                const auto blocked =
                    static_cast<unsigned long long>(hours[index]["blocked"].as_int(0));
                if (total > state.day.hour_queries[index]) state.day.hour_queries[index] = total;
                if (blocked > state.day.hour_blocked[index])
                    state.day.hour_blocked[index] = blocked;
            }
        }
    }

    if (root["lifetime"].is_object()) {
        const Json lifetime = root["lifetime"];
        const auto keep_larger = [](std::atomic<unsigned long long>& counter,
                                    long long saved) {
            if (saved <= 0) return;
            const auto value = static_cast<unsigned long long>(saved);
            if (value > counter.load(std::memory_order_relaxed))
                counter.store(value, std::memory_order_relaxed);
        };
        keep_larger(state.lifetime_queries, lifetime["queries"].as_int(0));
        keep_larger(state.lifetime_blocked, lifetime["blocked"].as_int(0));
        keep_larger(state.lifetime_cached, lifetime["cached"].as_int(0));
        keep_larger(state.lifetime_forwarded, lifetime["forwarded"].as_int(0));
        keep_larger(state.lifetime_local_replies, lifetime["local_replies"].as_int(0));
        keep_larger(state.lifetime_unanswered, lifetime["unanswered"].as_int(0));
    }
}

void save_query_counters(FtlState& state) {
    std::lock_guard<std::mutex> lock(state.day_mutex);
    write_counters_locked(state);
    g_last_counter_save = std::time(nullptr);
}

void load_query_history(FtlState& state) {
    std::lock_guard<std::mutex> file_lock(state.history_file_mutex);
    fsx::mkdir_p(paths::data_dir(), 0755);

    const auto content = fsx::read_file(query_history_file());
    if (!content) {
        load_query_counters(state);
        return;
    }

    std::deque<QueryRecord> rows;
    std::size_t lines = 0;
    std::size_t invalid = 0;
    for (const auto& raw : split(*content, '\n')) {
        const std::string line = trim(raw);
        if (line.empty()) continue;
        ++lines;
        QueryRecord record;
        if (!parse_history_line(line, record)) {
            ++invalid;
            continue;
        }
        rows.push_back(std::move(record));
    }

    const bool rewrite = lines > state.history_limit || invalid > 0;
    while (rows.size() > state.history_limit) rows.pop_front();

    unsigned long long total = 0;
    unsigned long long blocked = 0;
    unsigned long long cached = 0;
    unsigned long long forwarded = 0;
    unsigned long long local_replies = 0;
    unsigned long long unanswered = 0;
    for (const auto& row : rows) {
        ++total;
        if (row.status == "blocked") ++blocked;
        else if (row.status == "cached") ++cached;
        else if (row.status == "forwarded") ++forwarded;
        else if (row.status == "failed") ++unanswered;
        if (row.status == "answered" || row.status == "blocked" || row.status == "cached")
            ++local_replies;
    }

    {
        std::lock_guard<std::mutex> lock(state.history_mutex);
        state.history = std::move(rows);
        state.history_domains.clear();
        state.history_clients.clear();
        for (const auto& row : state.history) {
            count_add(state.history_domains, row.domain);
            count_add(state.history_clients, row.client);
        }
        state.queries.store(total, std::memory_order_relaxed);
        state.blocked.store(blocked, std::memory_order_relaxed);
        state.cached.store(cached, std::memory_order_relaxed);
        state.forwarded.store(forwarded, std::memory_order_relaxed);
        state.local_replies.store(local_replies, std::memory_order_relaxed);
        state.unanswered.store(unanswered, std::memory_order_relaxed);
        // Seed the lifetime dashboard totals so a restart does not zero them;
        // they are only ever incremented afterwards.
        state.lifetime_queries.store(total, std::memory_order_relaxed);
        state.lifetime_blocked.store(blocked, std::memory_order_relaxed);
        state.lifetime_cached.store(cached, std::memory_order_relaxed);
        state.lifetime_forwarded.store(forwarded, std::memory_order_relaxed);
        state.lifetime_local_replies.store(local_replies, std::memory_order_relaxed);
        state.lifetime_unanswered.store(unanswered, std::memory_order_relaxed);
        if (rewrite) write_history_file(state.history);
    }

    // Restore today's tiles from the reloaded history so a restart keeps them,
    // while the counters keep counting on their own from here on.
    const long long today = local_day_start();
    {
        std::lock_guard<std::mutex> history_lock(state.history_mutex);
        std::lock_guard<std::mutex> day_lock(state.day_mutex);
        state.day = DayTotals{};
        state.day.start = today;
        for (const auto& row : state.history) {
            if (row.timestamp < today) continue;
            ++state.day.queries;
            ++state.day.hour_queries[hour_slot(row.timestamp, today)];
            if (row.status == "blocked") {
                ++state.day.blocked;
                ++state.day.hour_blocked[hour_slot(row.timestamp, today)];
            }
        }
    }

    // Restore what the ring cannot rebuild: queries it dropped since the last
    // restart and the lifetime totals behind the dashboard.
    load_query_counters(state);
}

void count_day_query(FtlState& state, bool blocked) {
    std::lock_guard<std::mutex> lock(state.day_mutex);
    const bool rolled = roll_day_locked(state);
    ++state.day.queries;
    if (blocked) ++state.day.blocked;

    const std::time_t now = std::time(nullptr);
    const std::size_t slot = hour_slot(static_cast<long long>(now), state.day.start);
    ++state.day.hour_queries[slot];
    if (blocked) ++state.day.hour_blocked[slot];

    // Persist on the day rollover and then at most once a minute; writing the
    // sidecar for every query would dominate the cost of answering it.
    if (rolled || now - g_last_counter_save >= kCounterSaveInterval) {
        write_counters_locked(state);
        g_last_counter_save = now;
    }
}

DayTotals day_totals(FtlState& state) {
    std::lock_guard<std::mutex> lock(state.day_mutex);
    roll_day_locked(state);
    return state.day;
}

std::size_t clear_query_history(FtlState& state) {
    std::lock_guard<std::mutex> file_lock(state.history_file_mutex);
    std::size_t cleared = 0;
    {
        std::lock_guard<std::mutex> lock(state.history_mutex);
        cleared = state.history.size();
        state.history.clear();
        state.history_domains.clear();
        state.history_clients.clear();
        // These counters describe this history, so they follow it instead of
        // reporting queries the web interface can no longer show. The lifetime
        // totals behind the dashboard are deliberately left untouched.
        state.queries.store(0, std::memory_order_relaxed);
        state.blocked.store(0, std::memory_order_relaxed);
        state.cached.store(0, std::memory_order_relaxed);
        state.forwarded.store(0, std::memory_order_relaxed);
        state.local_replies.store(0, std::memory_order_relaxed);
        state.unanswered.store(0, std::memory_order_relaxed);
    }
    fsx::remove_file(query_history_file());
    return cleared;
}

void append_history_record(FtlState& state, const QueryRecord& record) {
    std::lock_guard<std::mutex> lock(state.history_mutex);
    state.history.push_back(record);
    count_add(state.history_domains, record.domain);
    count_add(state.history_clients, record.client);
    while (state.history.size() > state.history_limit) {
        const QueryRecord& oldest = state.history.front();
        count_remove(state.history_domains, oldest.domain);
        count_remove(state.history_clients, oldest.client);
        state.history.pop_front();
    }
}

void set_history_limit(FtlState& state, std::size_t limit) {
    if (limit < kMinQueryHistoryLimit) limit = kMinQueryHistoryLimit;
    if (limit > kMaxQueryHistoryLimit) limit = kMaxQueryHistoryLimit;
    std::lock_guard<std::mutex> lock(state.history_mutex);
    state.history_limit = limit;
    while (state.history.size() > state.history_limit) {
        const QueryRecord& oldest = state.history.front();
        count_remove(state.history_domains, oldest.domain);
        count_remove(state.history_clients, oldest.client);
        state.history.pop_front();
    }
}

std::size_t configured_history_limit() {
    long long value = 0;
    if (!parse_ll(trim(cfg::file_get("database.maxHistory")), value))
        return kQueryHistoryLimit;
    if (value < static_cast<long long>(kMinQueryHistoryLimit))
        value = static_cast<long long>(kMinQueryHistoryLimit);
    if (value > static_cast<long long>(kMaxQueryHistoryLimit))
        value = static_cast<long long>(kMaxQueryHistoryLimit);
    return static_cast<std::size_t>(value);
}

std::size_t history_unique_domains(FtlState& state) {
    std::lock_guard<std::mutex> lock(state.history_mutex);
    return state.history_domains.size();
}

std::size_t history_unique_clients(FtlState& state) {
    std::lock_guard<std::mutex> lock(state.history_mutex);
    return state.history_clients.size();
}

void append_query_history(FtlState& state, const QueryRecord& record) {
    std::lock_guard<std::mutex> file_lock(state.history_file_mutex);
    fsx::mkdir_p(paths::data_dir(), 0755);
    const std::string path = query_history_file();
    const bool created = !fsx::exists(path);
    if (!fsx::append_file(path, history_line(record))) return;
    if (created) fsx::chmod_path(path, 0600);
    if (fsx::file_size(path) <= kCompactBytes) return;

    std::deque<QueryRecord> rows;
    {
        std::lock_guard<std::mutex> lock(state.history_mutex);
        rows = state.history;
    }
    while (rows.size() > state.history_limit) rows.pop_front();
    write_history_file(rows);
}

}  // namespace zanhole
