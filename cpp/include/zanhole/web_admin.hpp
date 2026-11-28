// Embedded Zan-hole v6 web interface assets.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#pragma once

#include <optional>
#include <string>
#include <string_view>

namespace zanhole {

// Returns an embedded file from cpp/web/admin, or nullopt when it does not
// exist. Paths use forward slashes, for example "style/zan-hole.css".
std::optional<std::string> web_asset(std::string_view path);

// Returns the upstream dashboard page. Kept as a stable helper for tests and
// for callers that only need the default admin document.
const char* web_admin_html();

}  // namespace zanhole
