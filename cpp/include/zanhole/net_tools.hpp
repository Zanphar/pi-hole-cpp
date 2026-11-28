// Network tools shown on the admin Tools page (ping, traceroute, netstat, whois).
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#pragma once

#include <string>
#include <string_view>
#include <vector>

namespace zanhole {
namespace tools {

// True when `host` can be handed to a command line: only characters a hostname
// or address may contain, and never a leading dash that could be read as an
// option. Commands are started without a shell, so this only has to reject
// nonsense and option injection.
bool valid_host(std::string_view host);

struct ToolResult {
    bool ok = false;
    std::string output;
    std::string error;
};

// The command that implements a tool, without running it. `ok` is false when
// the tool is unknown, the host is unusable, or the program is not installed,
// and `error` then says why.
struct ToolCommand {
    bool ok = false;
    std::vector<std::string> argv;
    std::string error;
    int timeout_seconds = 20;
};

// ping, traceroute and netstat print while they run, so the API streams their
// output. Whois is a request/response lookup and is not streamed.
bool streams(const std::string& tool);

ToolCommand tool_command(const std::string& tool, const std::string& host);

// Runs one of "ping", "tracert", "netstat" or "whois" to completion. `host` is
// ignored by netstat. On a failure that produced no output at all `ok` stays
// false and `error` says why.
ToolResult run_tool(const std::string& tool, const std::string& host);

}  // namespace tools
}  // namespace zanhole
