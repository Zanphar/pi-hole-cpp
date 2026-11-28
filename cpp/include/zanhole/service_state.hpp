// Parsing for the per-init service probes (the probe itself lives in
// installer.hpp). Free of command execution so the answers can be unit tested
// on any machine.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#pragma once

#include <string>
#include <vector>

namespace zanhole {
namespace install {

// Whether a POSIX service starts with the system. Each init system records that
// differently: `systemctl is-enabled` on systemd, a runlevel entry from
// `rc-update show` on OpenRC, a start link in /etc/rc*.d on SysV. `unknown`
// means the machine could not be asked, which the installer reports as neither
// enabled nor disabled.
enum class ServiceEnabled { yes, no, unknown };

// `rc-update show` prints one line per service and runlevel, for example
// "            zanhole-FTL | default". True when the service appears in the
// first column of any line.
bool openrc_enabled_from_listing(const std::string& listing, const std::string& service);

// One entry per runlevel directory that exists, holding the file names in it.
// Empty when the machine has no /etc/rc*.d directory at all, which is the
// answer this probe cannot give (`unknown`). A runlevel directory that exists
// but holds no start link for the service is a definite `no`.
ServiceEnabled sysv_enabled_from_dirs(const std::vector<std::vector<std::string>>& dirs,
                                      const std::string& service);

}  // namespace install
}  // namespace zanhole
