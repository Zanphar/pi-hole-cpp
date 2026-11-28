// Windows folder protection shared by the Hotspot panel and the web service.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/folder_security.hpp"

#if defined(_WIN32)

#include <windows.h>

#include <aclapi.h>

#include <vector>

namespace zanhole {
namespace {

EXPLICIT_ACCESSW allow_all(PSID sid, TRUSTEE_TYPE type) {
    EXPLICIT_ACCESSW entry{};
    entry.grfAccessPermissions = GENERIC_ALL;
    entry.grfAccessMode = SET_ACCESS;
    entry.grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
    entry.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    entry.Trustee.TrusteeType = type;
    entry.Trustee.ptstrName = reinterpret_cast<LPWSTR>(sid);
    return entry;
}

}  // namespace

bool restrict_folder_to_administrators(const std::wstring& path, bool include_process_user) {
    SID_IDENTIFIER_AUTHORITY authority = SECURITY_NT_AUTHORITY;
    PSID system_sid = nullptr;
    PSID admins_sid = nullptr;
    if (!AllocateAndInitializeSid(&authority, 1, SECURITY_LOCAL_SYSTEM_RID, 0, 0, 0, 0, 0, 0,
                                  0, &system_sid))
        return false;
    if (!AllocateAndInitializeSid(&authority, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                  DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &admins_sid)) {
        FreeSid(system_sid);
        return false;
    }

    std::vector<EXPLICIT_ACCESSW> entries;
    entries.push_back(allow_all(system_sid, TRUSTEE_IS_USER));
    entries.push_back(allow_all(admins_sid, TRUSTEE_IS_GROUP));

    // A second buffer keeps the token-owned SID valid until SetEntriesInAclW
    // has copied the ACL.
    std::vector<unsigned char> user_buffer;
    if (include_process_user) {
        bool covered = false;
        HANDLE token = nullptr;
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
            DWORD size = 0;
            GetTokenInformation(token, TokenUser, nullptr, 0, &size);
            if (size > 0) {
                user_buffer.resize(size);
                if (GetTokenInformation(token, TokenUser, user_buffer.data(), size, &size)) {
                    PSID user_sid = reinterpret_cast<TOKEN_USER*>(user_buffer.data())->User.Sid;
                    if (!EqualSid(user_sid, system_sid) && !EqualSid(user_sid, admins_sid))
                        entries.push_back(allow_all(user_sid, TRUSTEE_IS_USER));
                    covered = true;
                }
            }
            CloseHandle(token);
        }
        if (!covered) {
            FreeSid(system_sid);
            FreeSid(admins_sid);
            return false;
        }
    }

    PACL acl = nullptr;
    bool ok = false;
    if (SetEntriesInAclW(static_cast<ULONG>(entries.size()), entries.data(), nullptr, &acl) ==
        ERROR_SUCCESS) {
        ok = SetNamedSecurityInfoW(
                 const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
                 DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, nullptr,
                 nullptr, acl, nullptr) == ERROR_SUCCESS;
        LocalFree(acl);
    }
    FreeSid(system_sid);
    FreeSid(admins_sid);
    return ok;
}

}  // namespace zanhole

#endif
