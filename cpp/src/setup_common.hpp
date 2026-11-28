// Shared plumbing for the Windows installer stubs.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE
//
// Zan-hole Setup and the separate Control Panel Setup are both self-extracting
// executables: a ZIP payload followed by a 16-byte trailer holding the payload's
// offset and length.  They also share elevation, console and message-box
// helpers, so the protocol and the Win32 calls live here instead of being copied
// into every stub.  Link user32, shell32 and advapi32.

#pragma once

#include <windows.h>
#include <shellapi.h>

#include "resource.h"

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace setup_common {

constexpr std::uint64_t kTrailerSize = 16;

inline void set_console_icon() {
    HWND console = GetConsoleWindow();
    if (!console) return;
    HINSTANCE instance = GetModuleHandleW(nullptr);
    HICON large_icon = static_cast<HICON>(LoadImageW(
        instance, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON,
        GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON),
        LR_DEFAULTCOLOR | LR_SHARED));
    HICON small_icon = static_cast<HICON>(LoadImageW(
        instance, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON,
        GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON),
        LR_DEFAULTCOLOR | LR_SHARED));
    if (large_icon)
        SendMessageW(console, WM_SETICON, ICON_BIG, reinterpret_cast<LPARAM>(large_icon));
    if (small_icon)
        SendMessageW(console, WM_SETICON, ICON_SMALL, reinterpret_cast<LPARAM>(small_icon));
}

inline std::wstring module_path() {
    std::vector<wchar_t> buffer(MAX_PATH);
    for (;;) {
        const DWORD length =
            GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
        if (length == 0) return {};
        if (length < buffer.size()) return std::wstring(buffer.data(), length);
        buffer.resize(buffer.size() * 2);
    }
}

inline bool is_admin() {
    BOOL admin = FALSE;
    PSID administrators = nullptr;
    SID_IDENTIFIER_AUTHORITY authority = SECURITY_NT_AUTHORITY;
    if (AllocateAndInitializeSid(&authority, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                 DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &administrators)) {
        CheckTokenMembership(nullptr, administrators, &admin);
        FreeSid(administrators);
    }
    return admin != FALSE;
}

inline bool relaunch_elevated(const std::wstring& executable) {
    SHELLEXECUTEINFOW info{};
    info.cbSize = sizeof(info);
    info.fMask = SEE_MASK_NOCLOSEPROCESS;
    info.lpVerb = L"runas";
    info.lpFile = executable.c_str();
    info.nShow = SW_SHOWNORMAL;
    if (!ShellExecuteExW(&info)) return false;
    if (info.hProcess) CloseHandle(info.hProcess);
    return true;
}

inline bool quiet_mode() {
    wchar_t value[8]{};
    const DWORD length = GetEnvironmentVariableW(L"ZANHOLE_SETUP_QUIET", value, 8);
    return length > 0 && value[0] == L'1';
}

inline void show_message(const std::wstring& text, UINT flags) {
    if (quiet_mode()) return;
    MessageBoxW(nullptr, text.c_str(), L"Zan-hole Setup", flags);
}

inline bool run_process(const std::wstring& command, const std::wstring& directory,
                        DWORD& exit_code) {
    std::vector<wchar_t> line(command.begin(), command.end());
    line.push_back(L'\0');
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    if (!CreateProcessW(nullptr, line.data(), nullptr, nullptr, TRUE, 0, nullptr,
                        directory.empty() ? nullptr : directory.c_str(), &startup, &process))
        return false;
    WaitForSingleObject(process.hProcess, INFINITE);
    exit_code = 1;
    GetExitCodeProcess(process.hProcess, &exit_code);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    return true;
}

inline std::wstring quote_powershell(const std::wstring& value) {
    std::wstring out;
    for (wchar_t c : value) {
        if (c == L'\'') out += L"''";
        else out += c;
    }
    return out;
}

inline std::uint64_t read_u64(const unsigned char* data) {
    std::uint64_t value = 0;
    for (int i = 0; i < 8; ++i) value |= static_cast<std::uint64_t>(data[i]) << (8 * i);
    return value;
}

inline bool extract_payload(const std::filesystem::path& executable,
                            const std::filesystem::path& archive) {
    std::ifstream input(executable, std::ios::binary);
    if (!input) return false;
    input.seekg(0, std::ios::end);
    const std::streamoff file_size = static_cast<std::streamoff>(input.tellg());
    if (file_size < static_cast<std::streamoff>(kTrailerSize)) return false;

    unsigned char trailer[kTrailerSize]{};
    input.seekg(static_cast<std::streamoff>(file_size) -
                 static_cast<std::streamoff>(kTrailerSize));
    input.read(reinterpret_cast<char*>(trailer), sizeof(trailer));
    if (!input) return false;

    const std::uint64_t offset = read_u64(trailer);
    const std::uint64_t length = read_u64(trailer + 8);
    const std::uint64_t trailer_start =
        static_cast<std::uint64_t>(file_size) - kTrailerSize;
    if (offset == 0 || length == 0 || offset > trailer_start ||
        length > trailer_start - offset)
        return false;

    input.seekg(static_cast<std::streamoff>(offset));
    std::ofstream output(archive, std::ios::binary | std::ios::trunc);
    if (!input || !output) return false;

    std::vector<char> buffer(64 * 1024);
    std::uint64_t remaining = length;
    while (remaining > 0) {
        const std::size_t chunk = static_cast<std::size_t>(
            std::min<std::uint64_t>(remaining, static_cast<std::uint64_t>(buffer.size())));
        input.read(buffer.data(), static_cast<std::streamsize>(chunk));
        if (static_cast<std::size_t>(input.gcount()) != chunk) return false;
        output.write(buffer.data(), static_cast<std::streamsize>(chunk));
        if (!output) return false;
        remaining -= chunk;
    }
    return true;
}

inline bool expand_payload(const std::filesystem::path& archive,
                           const std::filesystem::path& destination) {
    const std::wstring command =
        L"powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \""
        L"$ErrorActionPreference='Stop'; Expand-Archive -LiteralPath '" +
        quote_powershell(archive.wstring()) + L"' -DestinationPath '" +
        quote_powershell(destination.wstring()) + L"' -Force\"";
    DWORD exit_code = 1;
    return run_process(command, std::wstring(), exit_code) && exit_code == 0;
}

inline bool make_temp_directory(std::filesystem::path& directory) {
    wchar_t temp_path[MAX_PATH]{};
    const DWORD length = GetTempPathW(MAX_PATH, temp_path);
    if (length == 0 || length >= MAX_PATH) return false;
    wchar_t temp_file[MAX_PATH]{};
    if (GetTempFileNameW(temp_path, L"phi", 0, temp_file) == 0) return false;
    DeleteFileW(temp_file);
    directory = std::filesystem::path(temp_file);
    std::error_code error;
    std::filesystem::create_directories(directory, error);
    return !error;
}

}  // namespace setup_common
