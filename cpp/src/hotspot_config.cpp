// Configuration, paths and the activity log.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/hotspot/config.hpp"

#include "zanhole/folder_security.hpp"

#include <wincrypt.h>

#include <string>

namespace hotspot {
namespace {

// The hotspot is a feature of Zan-hole, so its settings sit under the product's
// data directory.  The folder is still made on its own, because the panel can
// run before the rest of the product is installed.
constexpr wchar_t kDataRoot[] = L"Zan-hole";
constexpr wchar_t kDataFolder[] = L"Hotspot";
constexpr wchar_t kConfigName[] = L"hotspot.ini";
constexpr wchar_t kLogName[] = L"hotspot.log";
constexpr wchar_t kDesiredName[] = L"desired.state";
constexpr wchar_t kScriptName[] = L"hotspot-engine.ps1";
constexpr wchar_t kPassphraseKey[] = L"passphrase_dpapi";

std::string read_bytes(const std::wstring& path) {
    std::string data;
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return data;
    char buffer[4096];
    DWORD read = 0;
    while (ReadFile(file, buffer, sizeof(buffer), &read, nullptr) && read > 0) {
        data.append(buffer, read);
    }
    CloseHandle(file);
    return data;
}

bool write_bytes(const std::wstring& path, const std::string& data) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    const bool ok = WriteFile(file, data.data(), static_cast<DWORD>(data.size()), &written,
                              nullptr) != FALSE &&
                    written == data.size();
    CloseHandle(file);
    return ok;
}

constexpr char kBase64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

// The DPAPI blob is binary and the settings file is text, so it is stored as
// base64.
std::string base64_encode(const std::string& bytes) {
    std::string out;
    out.reserve((bytes.size() + 2) / 3 * 4);
    std::size_t index = 0;
    while (index + 2 < bytes.size()) {
        const unsigned value = (static_cast<unsigned char>(bytes[index]) << 16) |
                               (static_cast<unsigned char>(bytes[index + 1]) << 8) |
                               static_cast<unsigned char>(bytes[index + 2]);
        out.push_back(kBase64[(value >> 18) & 63]);
        out.push_back(kBase64[(value >> 12) & 63]);
        out.push_back(kBase64[(value >> 6) & 63]);
        out.push_back(kBase64[value & 63]);
        index += 3;
    }
    const std::size_t left = bytes.size() - index;
    if (left == 1) {
        const unsigned value = static_cast<unsigned char>(bytes[index]) << 16;
        out.push_back(kBase64[(value >> 18) & 63]);
        out.push_back(kBase64[(value >> 12) & 63]);
        out += "==";
    } else if (left == 2) {
        const unsigned value = (static_cast<unsigned char>(bytes[index]) << 16) |
                               (static_cast<unsigned char>(bytes[index + 1]) << 8);
        out.push_back(kBase64[(value >> 18) & 63]);
        out.push_back(kBase64[(value >> 12) & 63]);
        out.push_back(kBase64[(value >> 6) & 63]);
        out.push_back('=');
    }
    return out;
}

bool base64_decode(const std::string& text, std::string& bytes) {
    auto value = [](char ch) {
        if (ch >= 'A' && ch <= 'Z') return static_cast<int>(ch) - 'A';
        if (ch >= 'a' && ch <= 'z') return static_cast<int>(ch) - 'a' + 26;
        if (ch >= '0' && ch <= '9') return static_cast<int>(ch) - '0' + 52;
        if (ch == '+') return 62;
        if (ch == '/') return 63;
        return -1;
    };
    bytes.clear();
    unsigned buffer = 0;
    int bits = 0;
    for (char ch : text) {
        if (ch == '=' || ch == '\r' || ch == '\n' || ch == ' ') continue;
        const int digit = value(ch);
        if (digit < 0) return false;
        buffer = (buffer << 6) | static_cast<unsigned>(digit);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            bytes.push_back(static_cast<char>((buffer >> bits) & 0xFF));
        }
    }
    return true;
}

// DPAPI, machine scope: the settings file belongs to the machine rather than to
// one profile, and it is already readable by administrators only.
bool protect_secret(const std::wstring& plain, std::string& blob, std::wstring& error) {
    DATA_BLOB input{};
    input.pbData = reinterpret_cast<BYTE*>(const_cast<wchar_t*>(plain.data()));
    input.cbData = static_cast<DWORD>(plain.size() * sizeof(wchar_t));
    DATA_BLOB output{};
    if (!CryptProtectData(&input, L"Zan-hole Hotspot", nullptr, nullptr, nullptr,
                          CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN, &output)) {
        error = L"Windows could not encrypt the password: " + error_text(GetLastError());
        return false;
    }
    blob.assign(reinterpret_cast<const char*>(output.pbData), output.cbData);
    LocalFree(output.pbData);
    return true;
}

bool unprotect_secret(const std::string& blob, std::wstring& plain, std::wstring& error) {
    if (blob.empty()) return false;
    DATA_BLOB input{};
    input.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(blob.data()));
    input.cbData = static_cast<DWORD>(blob.size());
    DATA_BLOB output{};
    if (!CryptUnprotectData(&input, nullptr, nullptr, nullptr, nullptr,
                            CRYPTPROTECT_UI_FORBIDDEN, &output)) {
        error = L"Windows could not decrypt the saved password: " + error_text(GetLastError());
        return false;
    }
    plain.assign(reinterpret_cast<const wchar_t*>(output.pbData),
                 output.cbData / sizeof(wchar_t));
    SecureZeroMemory(output.pbData, output.cbData);
    LocalFree(output.pbData);
    return true;
}

// The stored blob as it appears in the file, so a save that could not read the
// password (another account or machine) does not throw the original away.
std::wstring stored_passphrase_text() {
    std::string bytes = read_bytes(config_path());
    if (bytes.size() >= 3 && static_cast<unsigned char>(bytes[0]) == 0xEF &&
        static_cast<unsigned char>(bytes[1]) == 0xBB &&
        static_cast<unsigned char>(bytes[2]) == 0xBF) {
        bytes.erase(0, 3);
    }
    const std::wstring text = widen(bytes);
    std::size_t position = 0;
    while (position <= text.size()) {
        std::size_t end = text.find(L'\n', position);
        std::wstring line = text.substr(position, end == std::wstring::npos ? std::wstring::npos
                                                                           : end - position);
        position = end == std::wstring::npos ? text.size() + 1 : end + 1;
        line = trim(line);
        const std::size_t equals = line.find(L'=');
        if (equals == std::wstring::npos) continue;
        if (iequals(trim(line.substr(0, equals)), kPassphraseKey)) {
            return trim(line.substr(equals + 1));
        }
    }
    return {};
}

}  // namespace

namespace {

std::wstring data_root() {
    wchar_t buffer[MAX_PATH]{};
    DWORD length = GetEnvironmentVariableW(L"ProgramData", buffer, MAX_PATH);
    std::wstring base;
    if (length > 0 && length < MAX_PATH) {
        base.assign(buffer, length);
    } else {
        base = L"C:\\ProgramData";
    }
    if (!base.empty() && base.back() == L'\\') base.pop_back();
    return base + L"\\" + kDataRoot;
}

bool make_folder(const std::wstring& path, std::wstring& error) {
    if (GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES) return true;
    if (!CreateDirectoryW(path.c_str(), nullptr) && GetLastError() != ERROR_ALREADY_EXISTS) {
        error = L"Could not create " + path + L": " + error_text(GetLastError());
        return false;
    }
    return true;
}

}  // namespace

std::wstring data_dir() { return data_root() + L"\\" + kDataFolder; }

bool ensure_data_dir(std::wstring& error) {
    const std::wstring dir = data_dir();
    const bool existed = GetFileAttributesW(dir.c_str()) != INVALID_FILE_ATTRIBUTES;

    const std::wstring root = data_root();
    if (!make_folder(root, error)) return false;
    if (!make_folder(dir, error)) return false;
    // The folder holds the Wi-Fi password, so it is sealed on creation even
    // though the parent may allow more than administrators.
    if (!existed && !zanhole::restrict_folder_to_administrators(dir, false)) {
        log_line(L"config: could not restrict " + dir + L" to administrators");
    }
    return true;
}

std::wstring config_path() { return data_dir() + L"\\" + kConfigName; }
std::wstring log_path() { return data_dir() + L"\\" + kLogName; }
std::wstring desired_path() { return data_dir() + L"\\" + kDesiredName; }
std::wstring script_path() { return data_dir() + L"\\" + kScriptName; }

Config load_config() {
    Config config;
    std::string bytes = read_bytes(config_path());
    if (bytes.empty()) return config;
    if (bytes.size() >= 3 && static_cast<unsigned char>(bytes[0]) == 0xEF &&
        static_cast<unsigned char>(bytes[1]) == 0xBB &&
        static_cast<unsigned char>(bytes[2]) == 0xBF) {
        bytes.erase(0, 3);
    }
    std::wstring stored;
    std::wstring legacy;
    const std::wstring text = widen(bytes);
    std::size_t position = 0;
    while (position <= text.size()) {
        std::size_t end = text.find(L'\n', position);
        std::wstring line = text.substr(position, end == std::wstring::npos ? std::wstring::npos
                                                                           : end - position);
        position = end == std::wstring::npos ? text.size() + 1 : end + 1;
        line = trim(line);
        if (line.empty() || line[0] == L'[' || line[0] == L';' || line[0] == L'#') continue;
        const std::size_t equals = line.find(L'=');
        if (equals == std::wstring::npos || equals == 0) continue;
        const std::wstring key = trim(line.substr(0, equals));
        const std::wstring value = trim(line.substr(equals + 1));
        if (iequals(key, L"ssid")) {
            if (!value.empty()) config.ssid = value;
        } else if (iequals(key, kPassphraseKey)) {
            stored = value;
        } else if (iequals(key, L"passphrase")) {
            legacy = value;  // plain text from an older version, migrated below
        } else if (iequals(key, L"security")) {
            if (iequals(value, L"wpa3") || iequals(value, L"wpa3transition") ||
                iequals(value, L"wpa2")) {
                config.security = value;
            }
        } else if (iequals(key, L"band")) {
            if (iequals(value, L"auto") || value == L"2.4" || value == L"5" || value == L"6") {
                config.band = value;
            }
        } else if (iequals(key, L"autostart")) {
            config.autostart = value == L"1" || iequals(value, L"true");
        } else if (iequals(key, L"source")) {
            config.source = value;
        } else if (iequals(key, L"adapter")) {
            config.adapter = value;
        } else if (iequals(key, L"auto_off")) {
            if (iequals(value, L"keep") || iequals(value, L"on") || iequals(value, L"off")) {
                config.auto_off = value;
            }
        } else if (iequals(key, L"performance")) {
            if (iequals(value, L"default") || iequals(value, L"tethering")) {
                config.performance = value;
            }
        }
    }

    if (!stored.empty()) {
        std::string blob;
        std::wstring error;
        if (base64_decode(narrow(stored), blob) && unprotect_secret(blob, config.passphrase, error)) {
            return config;
        }
        // Encrypted for another account or machine: keep the password field
        // empty and say so, instead of silently applying a default.
        config.passphrase.clear();
        config.passphrase_unreadable = true;
        return config;
    }

    if (!legacy.empty()) {
        config.passphrase = legacy;
        // Rewrite immediately so the plain-text copy does not survive a load.
        std::wstring error;
        save_config(config, error);
    }
    return config;
}

bool save_config(const Config& config, std::wstring& error) {
    if (!ensure_data_dir(error)) return false;

    // The folder holds the Wi-Fi password, so every save seals it again instead
    // of trusting the list it had when it was created: an older install may
    // never have set one, and an administrator may have widened it since.  The
    // file is written after this, so the new copy inherits the restricted list
    // rather than the one that was there before.
    const std::wstring dir = data_dir();
    if (!zanhole::restrict_folder_to_administrators(dir, true)) {
        error = L"Could not restrict " + dir + L" to administrators";
        return false;
    }

    std::wstring stored;
    if (!config.passphrase.empty()) {
        std::string blob;
        if (!protect_secret(config.passphrase, blob, error)) return false;
        stored = widen(base64_encode(blob));
    } else {
        // Nothing readable here: keep the stored secret rather than replacing it
        // with an empty one.
        stored = stored_passphrase_text();
        if (stored.empty()) {
            error = L"there is no password to save";
            return false;
        }
    }

    std::wstring text;
    text += L"; Zan-hole Hotspot settings.  Kept out of the registry on purpose so a\r\n";
    text += L"; copy of this file is a complete backup of the hotspot.\r\n";
    text += L"[hotspot]\r\n";
    text += L"ssid=" + config.ssid + L"\r\n";
    text += std::wstring(kPassphraseKey) + L"=" + stored + L"\r\n";
    text += L"security=" + config.security + L"\r\n";
    text += L"band=" + config.band + L"\r\n";
    text += L"autostart=" + std::wstring(config.autostart ? L"1" : L"0") + L"\r\n";
    if (!config.source.empty()) text += L"source=" + config.source + L"\r\n";
    if (!config.adapter.empty()) text += L"adapter=" + config.adapter + L"\r\n";
    text += L"auto_off=" + config.auto_off + L"\r\n";
    text += L"performance=" + config.performance + L"\r\n";

    std::string bytes("\xEF\xBB\xBF", 3);  // BOM so Windows PowerShell reads UTF-8 correctly
    bytes += narrow(text);

    const std::wstring temporary = config_path() + L".tmp";
    if (!write_bytes(temporary, bytes)) {
        error = L"Could not write " + temporary + L": " + error_text(GetLastError());
        return false;
    }
    if (!MoveFileExW(temporary.c_str(), config_path().c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        error = L"Could not replace " + config_path() + L": " + error_text(GetLastError());
        DeleteFileW(temporary.c_str());
        return false;
    }
    return true;
}

bool stored_password_present() { return !stored_passphrase_text().empty(); }

void set_desired(bool on) {
    std::wstring error;
    ensure_data_dir(error);
    write_bytes(desired_path(), on ? "on\r\n" : "off\r\n");
}

bool desired_on() {
    const std::string text = read_bytes(desired_path());
    return iequals(trim(widen(text)), L"on");
}

void log_line(const std::wstring& text) {
    std::wstring error;
    ensure_data_dir(error);

    WIN32_FILE_ATTRIBUTE_DATA attributes{};
    if (GetFileAttributesExW(log_path().c_str(), GetFileExInfoStandard, &attributes)) {
        const ULONGLONG size = (static_cast<ULONGLONG>(attributes.nFileSizeHigh) << 32) |
                               attributes.nFileSizeLow;
        if (size > 512 * 1024) DeleteFileW(log_path().c_str());
    }

    const std::string line = narrow(L"[" + now_stamp() + L"] " + text + L"\r\n");
    HANDLE file = CreateFileW(log_path().c_str(), FILE_APPEND_DATA, FILE_SHARE_READ, nullptr,
                              OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return;
    DWORD written = 0;
    WriteFile(file, line.data(), static_cast<DWORD>(line.size()), &written, nullptr);
    CloseHandle(file);
}

}  // namespace hotspot
