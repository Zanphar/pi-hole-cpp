// SQLite shell lookup for the zanhole-FTL binary.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#pragma once

#include <string>

namespace zanhole {

// The sqlite3 shell `zanhole-FTL sqlite3` runs: ZANHOLE_SQLITE, else the
// sqlite3 installed beside the binaries, else a sqlite3 from PATH. The FTL
// binary itself is never returned, because it would recurse into this command.
// Empty when none is found.
std::string find_sqlite3();

}  // namespace zanhole
