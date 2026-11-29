// The logon task that brings the hotspot back after a reboot.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#pragma once

#include "zanhole/hotspot/common.hpp"

namespace hotspot {
namespace startup {

// The name of the task that actually starts the hotspot at sign-in.
inline constexpr wchar_t kTaskName[] = L"Zan-hole Hotspot";

// True when the task is registered (whatever its trigger details).
bool installed(const std::wstring& name = kTaskName);

// The task definition registered by install(): a logon trigger for the current
// user that runs "<exe> --watch" with the highest available rights, so the
// hotspot comes back after a reboot without anyone clicking anything and
// without a UAC prompt.  Exposed so the definition can be checked on its own.
// account overrides the user, because a service that saves settings for the web
// interface runs as SYSTEM and must still register the task for the person who
// signs in at the console.
std::wstring task_xml(const std::wstring& exe_path, const std::wstring& account = {});

// Writes the definition and registers it under name.
bool install(const std::wstring& exe_path, std::wstring& error,
             const std::wstring& name = kTaskName, const std::wstring& account = {});

bool remove(std::wstring& error, const std::wstring& name = kTaskName);

// Applies the saved settings once as account with the highest available
// rights, by registering a one-shot task that runs "<exe> --apply --report
// <file>" and waiting for that file.  The service runs as SYSTEM in another
// session, where the mobile hotspot API is not available, so this is how the
// web interface applies a change without a reboot.  The report holds the same
// lines the command prints (or error=...).
bool apply_as(const std::wstring& exe_path, const std::wstring& account,
              std::wstring& report, std::wstring& error);

// The same one-shot run for "<exe> --stop --report <file>".  Stopping from the
// service would use SYSTEM's session, where the mobile hotspot API is not
// available, so the web interface asks the signed-in user's session instead.
bool stop_as(const std::wstring& exe_path, const std::wstring& account,
             std::wstring& report, std::wstring& error);

// Registers the task under a name of its own, reads the action back with
// schtasks /Query /XML, checks the command, arguments and run level, then
// removes it.  Leaves the user's task alone.  Needs administrator rights;
// returns false and fills report when anything does not match.
bool verify(const std::wstring& exe_path, std::wstring& report);

// The executable the registered task actually runs, or empty when the task does
// not exist or cannot be read.  Used to notice a task left pointing at a copy
// of the program that has been moved.
std::wstring registered_command(const std::wstring& name = kTaskName);

// schtasks answers in UTF-16, but a redirected pipe may hold UTF-8 or OEM text.
std::wstring decode_task_output(const std::string& bytes);

}  // namespace startup
}  // namespace hotspot
