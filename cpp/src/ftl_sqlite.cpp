// SQLite shell lookup for the zanhole-FTL binary.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "ftl_sqlite.hpp"

#include "zanhole/db.hpp"

namespace zanhole {

std::string find_sqlite3() {
    // Use the shared lookup order, but never return the FTL wrapper: this
    // command runs inside the FTL binary and would recurse into itself.
    return resolve_sqlite3(false);
}

}  // namespace zanhole
