// Headless watchdog started at sign-in.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#pragma once

#include <string>

namespace hotspot {

// Applies the saved configuration, then keeps the hotspot alive and re-applies
// it when Windows or the adapter drops it.  Returns when the user pressed Stop
// (the desired state is "off") or when autostart was turned off.
int run_watch();

// One-shot helpers used by the command line: apply the saved configuration, or
// print the current state.  When report is given, run_apply fills it with the
// same lines it would print, so a sign-in task with no console can leave its
// result for the web interface.
int run_apply(std::wstring* report = nullptr);
int run_stop(std::wstring* report = nullptr);
int run_status_line();

// One-shot listings for the command line.  They print one choice per line and
// leave everything running as it was.
int run_sources();
int run_adapters();
int run_clients();
int run_current();
int run_capability();

}  // namespace hotspot
