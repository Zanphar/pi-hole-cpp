// The Windows service registration that has to survive a reboot.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#pragma once

#include <string>

namespace zanhole {
namespace winsvc {

// Applies the registration a Windows installation needs to keep answering after
// the machine restarts: automatic start, the driver dependencies the DNS port
// needs, the recovery actions that bring a failed start back, and the
// failure-actions flag without which the SCM never runs them. It acts only on a
// process that dies without reporting SERVICE_STOPPED, while this service always
// reports it -- with a service-specific error code when it could not serve -- so
// without the flag a failed start is a clean stop the SCM never retries.
//
// An existing service is reconfigured in place; a missing one is left alone.
// A no-op on every other platform.
void configure(const std::string& service);

}  // namespace winsvc
}  // namespace zanhole
