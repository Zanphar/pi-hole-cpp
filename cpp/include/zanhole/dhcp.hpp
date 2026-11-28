// DHCPv4 server: hands out addresses from a configured pool, honours the static
// assignments in dhcp.hosts and keeps dhcp.leases in dnsmasq's format so the DNS
// side can answer the names it leases.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#pragma once

#include <memory>
#include <string>
#include <vector>

namespace zanhole {

struct FtlConfig;
struct FtlState;

// The netsh arguments that open the DHCP port. Windows only in effect; exposed
// so the test can check the rule without changing the machine's firewall.
std::vector<std::string> dhcp_firewall_rule_arguments(int port);

// Adds (replacing any previous) the "Zan-hole DHCP" inbound UDP rule. It
// accepts every remote address because DHCP clients send from 0.0.0.0 before
// they have one. Best effort: false and a filled error when netsh refuses.
bool ensure_dhcp_firewall_rule(int port, std::string& error);

// Removes the rule so a disabled DHCP server leaves no open port behind.
void remove_dhcp_firewall_rule();

class DhcpServer {
  public:
    DhcpServer(const FtlConfig& config, FtlState& state);
    ~DhcpServer();

    // Binds the configured UDP port and starts answering. Returns false when
    // dhcp.active is off, when the range or the addresses are unusable, or when
    // the socket cannot be bound. The daemon keeps running without it.
    bool start();
    void stop();

    // The bound port; dhcp.port = 0 asks the system for a free one (tests).
    int port() const;

  private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace zanhole
