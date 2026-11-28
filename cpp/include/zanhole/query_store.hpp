// Long-term query storage backed by SQLite (zanhole-FTL.db).
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE
//
// The recent query ring in FtlState is capped by database.maxHistory and is
// mirrored to JSONL. This store keeps every query in a real database so the
// long-term pages can look further back, bounded by database.maxDBdays.
// SQLite itself is loaded at runtime: Windows ships winsqlite3.dll, and POSIX
// systems use their libsqlite3. Without it the daemon keeps running and only
// this store is disabled.

#pragma once

#include <memory>
#include <string>
#include <vector>

namespace zanhole {

struct QueryRecord;

// One row of query_storage.
struct StoredQuery {
    long long id = 0;
    long long timestamp = 0;
    std::string type;
    std::string status;
    std::string domain;
    std::string client;
    std::string upstream;
    long long duration_ms = 0;
};

class QueryStore {
  public:
    QueryStore();
    ~QueryStore();

    QueryStore(const QueryStore&) = delete;
    QueryStore& operator=(const QueryStore&) = delete;

    // Creates the file, its schema and the timestamp index. False when SQLite is
    // missing or the file cannot be written; error() then says why.
    bool open(const std::string& path);
    void close();
    bool is_open() const;

    // Inserts one query. False only when SQLite refuses the row.
    bool record(const QueryRecord& record, const std::string& upstream);

    // Deletes rows older than `days`. A value of 0 or less keeps everything.
    // Returns the number of rows removed.
    long long prune(int days);

    long long count();
    std::vector<StoredQuery> recent(int limit);

    std::string error() const;

  private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace zanhole
