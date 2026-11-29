// Shared types and small helpers for Zan-hole Hotspot.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#pragma once

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WINVER
#define WINVER 0x0A00
#endif

#include <windows.h>

#include <map>
#include <string>
#include <vector>

namespace hotspot {

// UTF-8 <-> UTF-16, used for process output and the configuration file.
std::wstring widen(const std::string& utf8);
// netsh and schtasks print in the OEM code page, not UTF-8.
std::wstring widen_oem(const std::string& bytes);
std::string narrow(const std::wstring& text);

std::wstring trim(const std::wstring& text);
bool iequals(const std::wstring& a, const std::wstring& b);
bool starts_with(const std::wstring& text, const std::wstring& prefix);

std::wstring error_text(DWORD code);
std::wstring now_stamp();

// One line to the console, for the command line entry points.
void write_stdout(const std::wstring& line);

// The full path of this executable.
std::wstring module_path();

// True when the process holds an elevated token.
bool is_elevated();

// One child process, with stdout and stderr captured into a single buffer.
struct RunResult {
    DWORD exit_code = static_cast<DWORD>(-1);
    DWORD launch_error = 0;
    bool timed_out = false;
    std::string output;
};

// `input`, when given, is written to the child's standard input (UTF-8) and the
// pipe is closed, so a secret never has to appear in the command line.
RunResult run_capture(const std::wstring& command_line, DWORD timeout_ms,
                      const std::string& input = {});

// The hotspot settings the user chose.  Values are stored as the short tokens
// the engine script understands, so the configuration file stays readable.
struct Config {
    std::wstring ssid = L"Hotspot";
    std::wstring passphrase = L"Zan-holeWiFi";
    // Set when the stored password is encrypted for another account or machine.
    bool passphrase_unreadable = false;
    std::wstring security = L"wpa2";  // wpa2 | wpa3transition | wpa3
    std::wstring band = L"auto";      // auto | 2.4 | 5 | 6
    bool autostart = false;
    // The adapter whose internet connection is shared.  Empty means the
    // connection Windows currently uses by default.
    std::wstring source;
    // The Wi-Fi adapter that broadcasts.  Empty means Windows chooses it.
    std::wstring adapter;
    // Windows turns the hotspot off five minutes after the last device leaves
    // when this is "on".  "keep" leaves the Windows setting alone.
    std::wstring auto_off = L"keep";  // keep | on | off
    // "tethering" asks Windows to prioritise the hotspot for this run only.
    std::wstring performance = L"default";  // default | tethering
};

enum class State {
    Unknown,
    Off,
    On,
    Transitioning,
};

struct TetheringClient {
    std::wstring mac;
    std::vector<std::wstring> hosts;
};

struct Status {
    State state = State::Unknown;
    int clients = 0;
    int max_clients = 0;
    std::wstring ssid;
    bool ssid_match = true;
    bool no_network = false;
    std::wstring error;
    // Details the tethering API exposes but the Windows Settings page only
    // summarises: the connected devices and the configuration Windows is
    // actually broadcasting.
    std::vector<TetheringClient> client_list;
    std::wstring live_ssid;
    std::wstring live_band;
    std::wstring live_auth;
    // True when Windows will turn the hotspot off after five minutes without
    // a device.
    bool auto_off = false;
    std::wstring capability;
    // The sharing connection and broadcast adapter actually in use.
    std::wstring source;
    std::wstring source_name;
    std::wstring adapter;
    std::wstring adapter_name;
};

// Which bands and security kinds this adapter and Windows build accept.  A
// value is only false when the platform said so; an unknown capability stays
// selectable.
struct Caps {
    bool known = false;
    bool band_24 = true;
    bool band_5 = true;
    bool band_6 = true;
    bool auth_wpa2 = true;
    bool auth_wpa3 = true;
    bool auth_wpa3transition = true;
};

// Human-readable labels used by the UI and the command line.
std::wstring band_label(const std::wstring& band);
std::wstring security_label(const std::wstring& security);

}  // namespace hotspot
