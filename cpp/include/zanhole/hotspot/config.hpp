// Configuration, paths and the activity log.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#pragma once

#include "zanhole/hotspot/common.hpp"

namespace hotspot {

// %ProgramData%\Zan-hole\Hotspot, created on first use and restricted to
// administrators and SYSTEM because it holds the hotspot passphrase.
std::wstring data_dir();
bool ensure_data_dir(std::wstring& error);

std::wstring config_path();
std::wstring log_path();
std::wstring desired_path();
std::wstring script_path();

Config load_config();
bool save_config(const Config& config, std::wstring& error);

// True when hotspot.ini holds a DPAPI-encrypted password, whether or not this
// account can decrypt it.  A save with a blank password keeps that value.
bool stored_password_present();

// What the user wants right now: "on" after Apply/Save, "off" after Stop.  The
// watchdog honours it instead of fighting a deliberate stop.
void set_desired(bool on);
bool desired_on();

void log_line(const std::wstring& text);

}  // namespace hotspot
