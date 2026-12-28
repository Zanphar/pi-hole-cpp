// SQLite shell lookup for the zanhole-FTL binary.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#pragma once

#include <string>

namespace zanhole {

// The sqlite3 shell `zanhole-FTL sqlite3` runs, using the shared lookup order
// in resolve_sqlite3(): ZANHOLE_SQLITE, else the sqlite3 installed beside the
// binaries, else a sqlite3 from PATH. The FTL wrapper and the FTL binary itself
// are never returned, because either would recurse into this command. Empty
// when none is found.
std::string find_sqlite3();

}  // namespace zanhole
