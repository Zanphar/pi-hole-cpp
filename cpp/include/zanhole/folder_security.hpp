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

// The same protection for a single file, used for the generated engine script:
// sealing its folder does not remove a weaker DACL the file already carries.
bool restrict_file_to_administrators(const std::wstring& path, bool include_process_user);

// Checks the DACL without changing it.  A process without WRITE_DAC cannot
// reseal the folder, but it can still read and run a script whose DACL already
// names only SYSTEM, Administrators and (when requested) the process account.
bool is_restricted_to_administrators(const std::wstring& path, bool include_process_user);

}  // namespace zanhole

#endif
