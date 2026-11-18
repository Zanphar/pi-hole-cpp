// The Windows service registration that has to survive a reboot.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/windows_service.hpp"

#include "zanhole/core.hpp"

namespace zanhole {
namespace winsvc {

namespace {

#if defined(_WIN32)
// Asked through sc rather than the registry so a service that was never
// installed is reported as such instead of being created by the write below.
bool service_exists(const std::string& service) {
    return has_command("sc") && run({"sc", "query", service}).ok();
}
#endif

}  // namespace

void configure(const std::string& service) {
#if defined(_WIN32)
    if (service.empty() || !service_exists(service)) return;
    run({"sc", "config", service, "start=", "auto"}, "", true);
    // Windows leaves a service that failed to start stopped unless it is given
    // failure actions. Every adapter may point at this service for DNS, so a
    // failed start would otherwise take name resolution, and with it the
    // internet, down until somebody starts it by hand.
    run({"sc", "failure", service, "reset=", "86400",
         "actions=", "restart/5000/restart/15000/restart/60000"},
        "", true);
    // Failure actions are queued only for a process that terminates without
    // reporting SERVICE_STOPPED. zanhole-FTL always reports it, and reports
    // ERROR_SERVICE_SPECIFIC_ERROR when it could not serve, so this flag is what
    // turns a failed start into a retry instead of a permanent stop.
    run({"sc", "failureflag", service, "1"}, "", true);
    // Port 53 can only be bound once the network stack exists; without this the
    // service can start before it, fail to bind and stop again.
    run({"sc", "config", service, "depend=", "Tcpip/Afd"}, "", true);
#else
    (void)service;
#endif
}

}  // namespace winsvc
}  // namespace zanhole
