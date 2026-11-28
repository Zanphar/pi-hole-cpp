// SNTP server: lets the devices on the LAN synchronise their clocks with this
// machine instead of an internet time source.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#pragma once

#include <memory>
#include <string>
#include <vector>

namespace zanhole {

struct FtlConfig;
struct FtlState;

// The netsh arguments that open the time server's port for the local subnet.
// Windows only in effect; exposed so the test can check the rule without
// changing the machine's firewall.
std::vector<std::string> ntp_firewall_rule_arguments(int port);

// Adds (replacing any previous) the "Zan-hole NTP" inbound UDP rule. Best
// effort: returns false and fills error when netsh refuses, and the daemon
// keeps serving either way.
bool ensure_ntp_firewall_rule(int port, std::string& error);

// Removes the rule so a time server that has been turned off no longer leaves
// an open port behind.
void remove_ntp_firewall_rule();

class NtpServer {
  public:
    NtpServer(const FtlConfig& config, FtlState& state);
    ~NtpServer();

    // Binds the configured UDP port and starts answering requests. Returns
    // false when ntp.ipv4.active is off, when the socket cannot be bound (the
    // Windows Time service already owning port 123 is the usual reason) or when
    // the worker cannot start. The daemon keeps running without it.
    bool start();
    void stop();

    // The bound port. Useful when ntp.port is 0, which asks for a free port.
    int port() const;

  private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace zanhole
