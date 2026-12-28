// Fake sqlite3 shell for the Windows installer copy test.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include <iostream>

#if defined(_WIN32)
#include <windows.h>

#include <filesystem>
#endif

int main() {
#if defined(ZANHOLE_FAKE_CHOCO_SHIM)
    // A Chocolatey shim resolves its real tool relative to its own path:
    // ..\lib\SQLite\tools\sqlite3.exe. The test copies this binary to a new
    // directory, where that relative file does not exist.
    char path[MAX_PATH] = {};
    const DWORD length = GetModuleFileNameA(nullptr, path, MAX_PATH);
    if (length == 0 || length >= MAX_PATH) return 1;
    const std::filesystem::path self(path);
    const std::filesystem::path tool =
        self.parent_path().parent_path() / "lib" / "SQLite" / "tools" / "sqlite3.exe";
    std::error_code ec;
    if (!std::filesystem::is_regular_file(tool, ec)) return 1;
    std::cout << "3.55.0-choco-shim\n";
#else
    std::cout << "3.55.0-working\n";
#endif
    return 0;
}
