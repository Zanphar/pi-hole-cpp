// Windows folder protection shared by the Hotspot panel and the web service.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#pragma once

#if defined(_WIN32)

#include <string>

namespace zanhole {

// Restricts a folder to SYSTEM and the Administrators group and removes
// inheritance, so a secret written inside it is only readable by them.  When
// include_process_user is true the account running the process is allowed as
// well; the installed service runs as SYSTEM, so this does not widen the
// production ACL, but it keeps a temporary (test) folder manageable.
bool restrict_folder_to_administrators(const std::wstring& path, bool include_process_user);

}  // namespace zanhole

#endif
