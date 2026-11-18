// Mirroring the daemon's own messages into FTL.log.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#pragma once

#include <string>

namespace zanhole {
namespace ftllog {

// Everything written to std::cout and std::cerr from here on is also appended to
// `path` (the configured files.log.ftl), and still reaches the console when there
// is one.
//
// A Windows service's stdout is discarded by the SCM: without this, a start that
// fails at boot leaves a bare "the service failed to start" event and no reason
// anywhere on the machine. The file is appended to across restarts and started
// over once it is large, so an always-running service cannot fill the disk.
//
// Writes are serialised, because the DNS, DHCP and web threads all log. Returns
// false when the file cannot be opened; logging then stays on the console only.
bool attach(const std::string& path);

// Stops mirroring and restores the original buffers. Safe to call when nothing
// is attached.
void detach();

}  // namespace ftllog
}  // namespace zanhole
