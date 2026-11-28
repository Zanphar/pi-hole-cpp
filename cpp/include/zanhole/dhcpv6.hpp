// DHCPv6 server: stateful address assignment over UDP 547.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE
//
// A DHCPv6 server only tells clients where to find it when the router's Router
// Advertisements set the managed (M) or other (O) flag; Zan-hole does not send
// Router Advertisements itself. The pool below is therefore explicit: the
// address range has to be configured, and lease names are not merged into the
// local DNS answers (DHCPv6 has no AAAA record to publish).

#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace zanhole {

struct FtlConfig;
struct FtlState;

struct Dhcpv6Lease {
    std::string duid;       // hex
    long long iaid = 0;
    std::string address;    // textual IPv6 address
    std::string hostname;
    long long expires = 0;  // epoch seconds
};

class Dhcpv6Server {
  public:
    Dhcpv6Server(const FtlConfig& config, FtlState& state);
    ~Dhcpv6Server();

    // False when dhcp.ipv6 is off, the range is unusable or the socket cannot be
    // bound. The daemon keeps running in every one of those cases.
    bool start();
    void stop();

    // The bound port; dhcp.ipv6Port = 0 asks the system for a free one (tests).
    std::uint16_t port() const;

    // Current leases, newest first. Safe to call while the server runs.
    std::vector<Dhcpv6Lease> leases() const;

    // Processes one client datagram and returns the reply that would be sent,
    // or an empty string when the message needs no answer. The receive loop uses
    // this too, which lets tests cover the protocol without a network.
    std::string process(const std::string& request);

    std::string error() const;

  private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace zanhole
