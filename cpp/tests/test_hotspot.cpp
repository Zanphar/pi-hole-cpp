// Regression test for the Hotspot panel's save path.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/hotspot/config.hpp"

#include <windows.h>

#include <aclapi.h>

#include <iostream>
#include <string>
#include <vector>

namespace {

int failures = 0;

void check(bool condition, const std::string& what) {
    if (!condition) {
        std::cerr << "FAIL: " << what << "\n";
        ++failures;
    }
}

std::string narrow_ascii(const std::wstring& text) {
    std::string out;
    out.reserve(text.size());
    for (wchar_t ch : text) out.push_back(ch < 128 ? static_cast<char>(ch) : '?');
    return out;
}

// The accounts the Hotspot folder is allowed to name: SYSTEM, the local
// Administrators group, and the account running the test (save_config allows it
// so a temporary folder stays manageable).
struct Sids {
    PSID system = nullptr;
    PSID admins = nullptr;
    PSID user = nullptr;
    std::vector<unsigned char> token_buffer;

    Sids() {
        SID_IDENTIFIER_AUTHORITY authority = SECURITY_NT_AUTHORITY;
        if (!AllocateAndInitializeSid(&authority, 1, SECURITY_LOCAL_SYSTEM_RID, 0, 0, 0, 0, 0, 0,
                                      0, &system)) {
            system = nullptr;
            return;
        }
        if (!AllocateAndInitializeSid(&authority, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                      DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &admins)) {
            return;
        }
        HANDLE token = nullptr;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return;
        DWORD size = 0;
        GetTokenInformation(token, TokenUser, nullptr, 0, &size);
        if (size > 0) {
            token_buffer.resize(size);
            if (GetTokenInformation(token, TokenUser, token_buffer.data(), size, &size)) {
                user = reinterpret_cast<TOKEN_USER*>(token_buffer.data())->User.Sid;
            }
        }
        CloseHandle(token);
    }

    ~Sids() {
        if (admins) FreeSid(admins);
        if (system) FreeSid(system);
    }

    Sids(const Sids&) = delete;
    Sids& operator=(const Sids&) = delete;

    bool complete() const { return system && admins && user; }
};

struct AclSummary {
    bool dacl_valid = false;
    bool protected_dacl = false;
    bool allowed_only = false;
    bool has_system = false;
    bool has_admins = false;
};

// Reads the DACL of a file or folder.  "allowed_only" is true when there is at
// least one allow entry and every allow entry names one of the Sids above.  An
// inherited list is not marked SE_DACL_PROTECTED, so files are judged by their
// entries alone.
AclSummary summarize(const std::wstring& path, const Sids& sids) {
    AclSummary summary;
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (GetNamedSecurityInfoW(const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
                              DACL_SECURITY_INFORMATION, nullptr, nullptr, &dacl, nullptr,
                              &descriptor) != ERROR_SUCCESS) {
        return summary;
    }

    SECURITY_DESCRIPTOR_CONTROL control = 0;
    DWORD revision = 0;
    if (GetSecurityDescriptorControl(descriptor, &control, &revision)) {
        summary.protected_dacl = (control & SE_DACL_PROTECTED) != 0;
    }

    ACL_SIZE_INFORMATION size{};
    if (dacl && GetAclInformation(dacl, &size, sizeof(size), AclSizeInformation)) {
        summary.dacl_valid = true;
        summary.allowed_only = size.AceCount > 0;
        for (DWORD index = 0; index < size.AceCount; ++index) {
            void* raw = nullptr;
            if (!GetAce(dacl, index, &raw)) {
                summary.allowed_only = false;
                break;
            }
            const auto* header = static_cast<const ACE_HEADER*>(raw);
            // A deny entry only takes access away, so it hands nothing to
            // another account.
            if (header->AceType == ACCESS_DENIED_ACE_TYPE) continue;
            if (header->AceType != ACCESS_ALLOWED_ACE_TYPE) {
                summary.allowed_only = false;
                break;
            }
            const PSID sid =
                reinterpret_cast<PSID>(&static_cast<ACCESS_ALLOWED_ACE*>(raw)->SidStart);
            const bool system = EqualSid(sid, sids.system) != FALSE;
            const bool admins = EqualSid(sid, sids.admins) != FALSE;
            const bool user = EqualSid(sid, sids.user) != FALSE;
            summary.has_system = summary.has_system || system;
            summary.has_admins = summary.has_admins || admins;
            if (!system && !admins && !user) summary.allowed_only = false;
        }
    }

    LocalFree(descriptor);
    return summary;
}

bool restricted_to_administrators(const AclSummary& summary) {
    return summary.dacl_valid && summary.allowed_only && summary.has_system && summary.has_admins;
}

// Simulates a folder an administrator widened: an explicit Everyone entry and
// no inherited list, which is exactly the state save_config must replace.
bool widen_to_everyone(const std::wstring& path) {
    SID_IDENTIFIER_AUTHORITY authority = SECURITY_WORLD_SID_AUTHORITY;
    PSID everyone = nullptr;
    if (!AllocateAndInitializeSid(&authority, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0,
                                  &everyone)) {
        return false;
    }
    EXPLICIT_ACCESSW entry{};
    entry.grfAccessPermissions = GENERIC_ALL;
    entry.grfAccessMode = SET_ACCESS;
    entry.grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
    entry.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    entry.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
    entry.Trustee.ptstrName = reinterpret_cast<LPWSTR>(everyone);

    PACL acl = nullptr;
    bool ok = false;
    if (SetEntriesInAclW(1, &entry, nullptr, &acl) == ERROR_SUCCESS) {
        ok = SetNamedSecurityInfoW(const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
                                   DACL_SECURITY_INFORMATION |
                                       UNPROTECTED_DACL_SECURITY_INFORMATION,
                                   nullptr, nullptr, acl, nullptr) == ERROR_SUCCESS;
        LocalFree(acl);
    }
    FreeSid(everyone);
    return ok;
}

std::wstring temporary_root() {
    wchar_t temp[MAX_PATH]{};
    const DWORD length = GetTempPathW(MAX_PATH, temp);
    std::wstring base = length > 0 && length < MAX_PATH ? std::wstring(temp, length) : L".";
    if (!base.empty() && base.back() == L'\\') base.pop_back();
    return base + L"\\zanhole-hotspot-test-" + std::to_wstring(GetCurrentProcessId());
}

void remove_folder(const std::wstring& path) {
    WIN32_FIND_DATAW found{};
    HANDLE search = FindFirstFileW((path + L"\\*").c_str(), &found);
    if (search != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(found.cFileName, L".") == 0 || wcscmp(found.cFileName, L"..") == 0) {
                continue;
            }
            DeleteFileW((path + L"\\" + found.cFileName).c_str());
        } while (FindNextFileW(search, &found));
        FindClose(search);
    }
    RemoveDirectoryW(path.c_str());
}

// The panel's save path used to seal the settings folder only when it had just
// created it, so a folder that already existed kept whatever list it had --
// including one an administrator had widened.  save_config must replace the
// list on every save, and the settings file it writes must end up with only
// those entries.
void test_panel_save_protects_existing_folder() {
    const std::wstring root = temporary_root();
    remove_folder(root);  // leftovers from an interrupted run
    check(CreateDirectoryW(root.c_str(), nullptr) != FALSE, "create the temporary root");

    const Sids sids;
    check(sids.complete(), "look up SYSTEM, Administrators and the current account");

    wchar_t previous[MAX_PATH]{};
    const DWORD previous_length = GetEnvironmentVariableW(L"ProgramData", previous, MAX_PATH);
    const std::wstring previous_value =
        previous_length > 0 && previous_length < MAX_PATH ? std::wstring(previous, previous_length)
                                                         : std::wstring();
    check(SetEnvironmentVariableW(L"ProgramData", root.c_str()) != FALSE,
          "point ProgramData at the temporary root");

    const std::wstring dir = hotspot::data_dir();
    check(dir == root + L"\\Zan-hole\\Hotspot", "data_dir follows ProgramData");

    // An existing settings folder is never sealed by ensure_data_dir(), so only
    // save_config() can protect it.
    check(CreateDirectoryW((root + L"\\Zan-hole").c_str(), nullptr) != FALSE,
          "create the Hotspot parent");
    check(CreateDirectoryW(dir.c_str(), nullptr) != FALSE, "create an existing Hotspot folder");
    check(widen_to_everyone(dir), "widen the existing folder to Everyone");
    const AclSummary before = summarize(dir, sids);
    check(before.dacl_valid, "the existing folder has a readable DACL");
    check(!before.allowed_only, "the existing folder starts out unprotected");

    const std::wstring config_path = hotspot::config_path();
    check(config_path == dir + L"\\hotspot.ini", "config_path");
    DeleteFileW(config_path.c_str());

    hotspot::Config config;
    config.ssid = L"Zan-hole Regression";
    config.passphrase = L"correct horse battery staple";

    std::wstring error;
    check(hotspot::save_config(config, error),
          "save_config into an unprotected folder: " + narrow_ascii(error));

    const AclSummary folder = summarize(dir, sids);
    check(restricted_to_administrators(folder),
          "save_config replaces the existing folder's list with administrators only");
    check(folder.protected_dacl, "the saved folder no longer inherits a wider list");

    const AclSummary file = summarize(config_path, sids);
    check(restricted_to_administrators(file),
          "hotspot.ini inherits the administrator-only list");

    const hotspot::Config loaded = hotspot::load_config();
    check(loaded.ssid == config.ssid, "the saved SSID is readable");
    check(loaded.passphrase == config.passphrase, "the saved password decrypts for the panel");

    // The advanced choices are part of the same settings file and must survive
    // a save and load, including the Chinese-locale-independent token spelling.
    hotspot::Config options = config;
    options.source = L"80d6e870-eaf8-49aa-8c5b-037a703375e8";
    options.adapter = L"66de96f7-5edc-44d3-ba2d-5880aca30df9";
    options.auto_off = L"on";
    options.performance = L"tethering";
    error.clear();
    check(hotspot::save_config(options, error),
          "the advanced hotspot choices are saved: " + narrow_ascii(error));
    const hotspot::Config advanced = hotspot::load_config();
    check(advanced.source == options.source, "the saved share source is readable");
    check(advanced.adapter == options.adapter, "the saved broadcast adapter is readable");
    check(advanced.auto_off == L"on", "the saved idle turn-off choice is readable");
    check(advanced.performance == L"tethering", "the saved tethering priority is readable");

    // Every save, not only the first one, must seal the folder.
    hotspot::Config changed = config;
    changed.ssid = L"Zan-hole Regression Two";
    error.clear();
    check(hotspot::save_config(changed, error),
          "a later save succeeds: " + narrow_ascii(error));
    check(restricted_to_administrators(summarize(dir, sids)),
          "a later save keeps the folder administrator-only");
    check(restricted_to_administrators(summarize(config_path, sids)),
          "a later save keeps hotspot.ini administrator-only");
    check(hotspot::load_config().ssid == changed.ssid, "the later save is visible");

    DeleteFileW(config_path.c_str());
    DeleteFileW((config_path + L".tmp").c_str());
    DeleteFileW(hotspot::log_path().c_str());
    remove_folder(dir);
    remove_folder(root + L"\\Zan-hole");
    remove_folder(root);

    SetEnvironmentVariableW(L"ProgramData",
                            previous_value.empty() ? nullptr : previous_value.c_str());
}

}  // namespace

int main() {
    test_panel_save_protects_existing_folder();

    if (failures == 0) {
        std::cout << "All hotspot tests passed\n";
        return 0;
    }
    std::cerr << failures << " test(s) failed\n";
    return 1;
}
