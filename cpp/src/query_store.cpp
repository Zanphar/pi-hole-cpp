// Long-term query storage backed by SQLite (zanhole-FTL.db).
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/query_store.hpp"

#include "zanhole/core.hpp"
#include "zanhole/ftl.hpp"

#include <mutex>

#if defined(_WIN32)
#include <windows.h>
#else
#include <dlfcn.h>
#endif

namespace zanhole {
namespace {

constexpr int kSqliteOk = 0;
constexpr int kSqliteRow = 100;
constexpr int kSqliteDone = 101;

// The handful of SQLite entry points this store uses. The function signatures
// match sqlite3.h; the library is loaded at runtime so the build needs no
// SQLite headers or import library.
struct SqliteApi {
    using Open = int (*)(const char*, void**);
    using Close = int (*)(void*);
    using Exec = int (*)(void*, const char*, int (*)(void*, int, char**, char**), void*, char**);
    using Prepare = int (*)(void*, const char*, int, void**, const char**);
    using Step = int (*)(void*);
    using Finalize = int (*)(void*);
    using BindInt64 = int (*)(void*, int, long long);
    using BindText = int (*)(void*, int, const char*, int, void (*)(void*));
    using ColumnInt64 = long long (*)(void*, int);
    using ColumnText = const unsigned char* (*)(void*, int);
    using Changes = int (*)(void*);
    using Errmsg = const char* (*)(void*);

    Open open = nullptr;
    Close close = nullptr;
    Exec exec = nullptr;
    Prepare prepare = nullptr;
    Step step = nullptr;
    Finalize finalize = nullptr;
    BindInt64 bind_int64 = nullptr;
    BindText bind_text = nullptr;
    ColumnInt64 column_int64 = nullptr;
    ColumnText column_text = nullptr;
    Changes changes = nullptr;
    Errmsg errmsg = nullptr;
};

// SQLITE_TRANSIENT: SQLite copies the text, so callers need not keep it alive.
void (*const kTransient)(void*) = reinterpret_cast<void (*)(void*)>(-1);

void* load_library() {
#if defined(_WIN32)
    // winsqlite3.dll ships with Windows 10 and later.
    if (void* handle = LoadLibraryA("winsqlite3.dll")) return handle;
    return LoadLibraryA("sqlite3.dll");
#else
    for (const char* name : {"libsqlite3.so.0", "libsqlite3.so", "libsqlite3.dylib"}) {
        if (void* handle = dlopen(name, RTLD_NOW | RTLD_LOCAL)) return handle;
    }
    return nullptr;
#endif
}

void unload_library(void* handle) {
#if defined(_WIN32)
    if (handle) FreeLibrary(static_cast<HMODULE>(handle));
#else
    if (handle) dlclose(handle);
#endif
}

template <typename T>
T symbol(void* handle, const char* name) {
#if defined(_WIN32)
    return reinterpret_cast<T>(GetProcAddress(static_cast<HMODULE>(handle), name));
#else
    return reinterpret_cast<T>(dlsym(handle, name));
#endif
}

bool load_api(void* handle, SqliteApi& api) {
    if (!handle) return false;
    api.open = symbol<SqliteApi::Open>(handle, "sqlite3_open");
    api.close = symbol<SqliteApi::Close>(handle, "sqlite3_close");
    api.exec = symbol<SqliteApi::Exec>(handle, "sqlite3_exec");
    api.prepare = symbol<SqliteApi::Prepare>(handle, "sqlite3_prepare_v2");
    api.step = symbol<SqliteApi::Step>(handle, "sqlite3_step");
    api.finalize = symbol<SqliteApi::Finalize>(handle, "sqlite3_finalize");
    api.bind_int64 = symbol<SqliteApi::BindInt64>(handle, "sqlite3_bind_int64");
    api.bind_text = symbol<SqliteApi::BindText>(handle, "sqlite3_bind_text");
    api.column_int64 = symbol<SqliteApi::ColumnInt64>(handle, "sqlite3_column_int64");
    api.column_text = symbol<SqliteApi::ColumnText>(handle, "sqlite3_column_text");
    api.changes = symbol<SqliteApi::Changes>(handle, "sqlite3_changes");
    api.errmsg = symbol<SqliteApi::Errmsg>(handle, "sqlite3_errmsg");
    return api.open && api.close && api.exec && api.prepare && api.step && api.finalize &&
           api.bind_int64 && api.bind_text && api.column_int64 && api.column_text &&
           api.changes && api.errmsg;
}

}  // namespace

struct QueryStore::Impl {
    std::mutex mutex;
    void* library = nullptr;
    void* db = nullptr;
    SqliteApi api;
    std::string error;

    ~Impl() { close(); }

    void set_error(const char* fallback) {
        const char* message = db && api.errmsg ? api.errmsg(db) : nullptr;
        error = message && *message ? message : fallback;
    }

    bool exec(const char* sql) {
        char* message = nullptr;
        if (api.exec(db, sql, nullptr, nullptr, &message) == kSqliteOk) return true;
        error = message ? message : "SQLite statement failed";
        if (message) {
            // Free through the matching allocator, which matters on Windows.
            using Free = void (*)(void*);
            if (Free release = symbol<Free>(library, "sqlite3_free")) release(message);
        }
        return false;
    }

    void close() {
        if (db && api.close) {
            api.close(db);
            db = nullptr;
        }
        if (library) {
            unload_library(library);
            library = nullptr;
        }
    }

    bool prepare(const char* sql, void*& statement) {
        statement = nullptr;
        if (api.prepare(db, sql, -1, &statement, nullptr) == kSqliteOk) return true;
        set_error("could not prepare the query_storage statement");
        return false;
    }

    std::string column_text(void* statement, int column) {
        const unsigned char* text = api.column_text(statement, column);
        return text ? reinterpret_cast<const char*>(text) : std::string();
    }
};

QueryStore::QueryStore() : impl_(std::make_unique<Impl>()) {}

QueryStore::~QueryStore() = default;

bool QueryStore::open(const std::string& path) {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->close();
    impl_->error.clear();
    impl_->library = load_library();
    if (!impl_->library) {
        impl_->error = "SQLite is not available on this system";
        return false;
    }
    if (!load_api(impl_->library, impl_->api)) {
        impl_->error = "the SQLite library is missing symbols";
        impl_->close();
        return false;
    }
    if (impl_->api.open(path.c_str(), &impl_->db) != kSqliteOk || !impl_->db) {
        impl_->set_error("could not open zanhole-FTL.db");
        impl_->close();
        return false;
    }
    // WAL keeps readers from blocking the writer; NORMAL is durable enough for
    // query history and much faster than a fsync per insert.
    if (!impl_->exec("PRAGMA journal_mode=WAL;") || !impl_->exec("PRAGMA synchronous=NORMAL;") ||
        !impl_->exec("CREATE TABLE IF NOT EXISTS query_storage ("
                     "id INTEGER PRIMARY KEY AUTOINCREMENT,"
                     "timestamp INTEGER NOT NULL,"
                     "type TEXT NOT NULL,"
                     "status TEXT NOT NULL,"
                     "domain TEXT NOT NULL,"
                     "client TEXT NOT NULL,"
                     "upstream TEXT,"
                     "reply_time REAL NOT NULL DEFAULT 0,"
                     "dnssec TEXT)") ||
        !impl_->exec("CREATE INDEX IF NOT EXISTS idx_query_storage_timestamp "
                     "ON query_storage(timestamp)") ||
        !impl_->exec("CREATE INDEX IF NOT EXISTS idx_query_storage_domain "
                     "ON query_storage(domain)")) {
        impl_->close();
        return false;
    }
    return true;
}

void QueryStore::close() {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->close();
}

bool QueryStore::is_open() const { return impl_->db != nullptr; }

bool QueryStore::record(const QueryRecord& record, const std::string& upstream) {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!impl_->db) return false;
    void* statement = nullptr;
    if (!impl_->prepare("INSERT INTO query_storage "
                        "(timestamp, type, status, domain, client, upstream, reply_time) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?)",
                        statement))
        return false;
    const auto bind = [&](int column, const std::string& value) {
        return impl_->api.bind_text(statement, column, value.c_str(),
                                    static_cast<int>(value.size()), kTransient) == kSqliteOk;
    };
    bool okay = impl_->api.bind_int64(statement, 1, record.timestamp) == kSqliteOk &&
                bind(2, record.type) && bind(3, record.status) && bind(4, record.domain) &&
                bind(5, record.client) && bind(6, upstream) &&
                impl_->api.bind_int64(statement, 7, record.duration_ms) == kSqliteOk;
    if (okay) okay = impl_->api.step(statement) == kSqliteDone;
    if (!okay) impl_->set_error("could not write the query history");
    impl_->api.finalize(statement);
    return okay;
}

long long QueryStore::prune(int days) {
    if (days <= 0) return 0;
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!impl_->db) return 0;
    void* statement = nullptr;
    if (!impl_->prepare("DELETE FROM query_storage WHERE timestamp < ?", statement)) return 0;
    const long long cutoff = fsx::now_epoch() - static_cast<long long>(days) * 86400;
    bool okay = impl_->api.bind_int64(statement, 1, cutoff) == kSqliteOk &&
                impl_->api.step(statement) == kSqliteDone;
    if (!okay) impl_->set_error("could not prune the query history");
    impl_->api.finalize(statement);
    return okay ? impl_->api.changes(impl_->db) : 0;
}

long long QueryStore::count() {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!impl_->db) return 0;
    void* statement = nullptr;
    if (!impl_->prepare("SELECT COUNT(*) FROM query_storage", statement)) return 0;
    long long total = 0;
    if (impl_->api.step(statement) == kSqliteRow)
        total = impl_->api.column_int64(statement, 0);
    impl_->api.finalize(statement);
    return total;
}

std::vector<StoredQuery> QueryStore::recent(int limit) {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    std::vector<StoredQuery> rows;
    if (!impl_->db || limit <= 0) return rows;
    void* statement = nullptr;
    if (!impl_->prepare("SELECT id, timestamp, type, status, domain, client, upstream, "
                        "reply_time FROM query_storage ORDER BY id DESC LIMIT ?",
                        statement))
        return rows;
    if (impl_->api.bind_int64(statement, 1, limit) != kSqliteOk) {
        impl_->api.finalize(statement);
        return rows;
    }
    while (impl_->api.step(statement) == kSqliteRow) {
        StoredQuery row;
        row.id = impl_->api.column_int64(statement, 0);
        row.timestamp = impl_->api.column_int64(statement, 1);
        row.type = impl_->column_text(statement, 2);
        row.status = impl_->column_text(statement, 3);
        row.domain = impl_->column_text(statement, 4);
        row.client = impl_->column_text(statement, 5);
        row.upstream = impl_->column_text(statement, 6);
        row.duration_ms = impl_->api.column_int64(statement, 7);
        rows.push_back(std::move(row));
    }
    impl_->api.finalize(statement);
    return rows;
}

std::string QueryStore::error() const {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    return impl_->error;
}

}  // namespace zanhole
