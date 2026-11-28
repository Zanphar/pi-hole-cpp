// Minimal DNS client used when dig/getent are unavailable (notably Windows).
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#pragma once

#include <string>
#include <vector>

namespace zanhole {
namespace dns {

// Queries TXT records. class_id 1 = IN, 3 = CHAOS (used for local.api.ftl).
std::vector<std::string> txt(const std::string& name, const std::string& server, int port,
                             int class_id = 3);

// Queries A records and returns dotted IPv4 addresses.
std::vector<std::string> a(const std::string& name, const std::string& server, int port = 53);

// Returns the first IPv4 address, or an empty string.
std::string first_a(const std::string& name, const std::string& server = "1.1.1.1",
                    int port = 53);

// Resolves using the system resolver configuration when no server is known.
std::string system_first_a(const std::string& name);

// True when Zan-hole itself answers on server:port: a NOERROR reply carrying
// the local.api.ftl CHAOS TXT record, which only Zan-hole serves. Any other
// resolver that took the port fails this even when it answers DNS, which is the
// difference between "a server is listening" and "the service works". Retries
// for wait_ms.
bool responds(const std::string& server, int port, int wait_ms);

}  // namespace dns
}  // namespace zanhole
