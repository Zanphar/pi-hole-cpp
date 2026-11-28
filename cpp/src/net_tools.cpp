// Network tools used by the admin Tools page: ping, traceroute, netstat and
// whois. Commands are started without a shell, and the only user input is a
// host name that is validated first.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/net_tools.hpp"

#include "zanhole/core.hpp"
#include "ftl_net.hpp"
#include "zanhole/platform.hpp"

#include <cstring>
#include <optional>
#include <vector>

namespace zanhole {
namespace tools {
namespace {

// A runaway tool should not fill the response with megabytes of text.
constexpr std::size_t kMaxOutput = 200 * 1024;
constexpr std::size_t kMaxWhois = 64 * 1024;

std::string capped(std::string text) {
    if (text.size() <= kMaxOutput) return text;
    text.resize(kMaxOutput);
    return text + "\n[output truncated]\n";
}

ToolResult run_command(const std::vector<std::string>& argv, int timeout_seconds) {
    ToolResult result;
    Proc proc = run(argv, {}, true, timeout_seconds);
    result.output = capped(proc.out);
    if (proc.status == 127 && result.output.empty()) {
        result.error = "The command could not be started.";
        return result;
    }
    if (proc.timed_out && result.output.empty()) {
        result.error = "The command did not finish in time.";
        return result;
    }
    // A non-zero exit status is normal (an unreachable host, a closed port) and
    // its output is exactly what the user wants to read.
    result.ok = !result.output.empty();
    if (!result.ok) result.error = "The command produced no output.";
    return result;
}

// Opens a TCP connection to `host:service`, giving up after `timeout_ms`. The
// connect is non-blocking so a black-holed address cannot stall the API thread.
std::optional<ftlnet::socket_t> open_tcp(const std::string& host, const std::string& service,
                                         int timeout_ms) {
    if (!ftlnet::ensure_sockets()) return std::nullopt;

    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* addresses = nullptr;
    if (getaddrinfo(host.c_str(), service.c_str(), &hints, &addresses) != 0) return std::nullopt;

    ftlnet::socket_t connected = ftlnet::kInvalidSocket;
    for (addrinfo* entry = addresses; entry != nullptr && connected == ftlnet::kInvalidSocket;
         entry = entry->ai_next) {
        ftlnet::socket_t fd = socket(entry->ai_family, entry->ai_socktype, entry->ai_protocol);
        if (fd == ftlnet::kInvalidSocket) continue;
        if (!ftlnet::set_nonblocking(fd)) {
            ftlnet::close_socket(fd);
            continue;
        }

        bool ready = connect(fd, entry->ai_addr, static_cast<int>(entry->ai_addrlen)) == 0;
        if (!ready) {
            fd_set writable;
            FD_ZERO(&writable);
            FD_SET(fd, &writable);
            timeval wait{};
            wait.tv_sec = timeout_ms / 1000;
            wait.tv_usec = (timeout_ms % 1000) * 1000;
            if (select(static_cast<int>(fd) + 1, nullptr, &writable, nullptr, &wait) > 0) {
                int error = 0;
                socklen_t length = sizeof(error);
                getsockopt(fd, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&error), &length);
                ready = error == 0;
            }
        }

        if (ready && ftlnet::set_blocking(fd))
            connected = fd;
        else
            ftlnet::close_socket(fd);
    }
    freeaddrinfo(addresses);
    if (connected == ftlnet::kInvalidSocket) return std::nullopt;
    return connected;
}

std::string whois_server(std::string_view response) {
    std::string refer;
    for (const auto& raw : split(response, '\n')) {
        const std::string line = lower(trim(raw));
        if (starts_with(line, "whois:")) refer = trim(line.substr(6));
        if (starts_with(line, "refer:")) {
            refer = trim(line.substr(6));
            break;
        }
    }
    return refer;
}

std::optional<std::string> whois_query(const std::string& server, const std::string& query,
                                       int timeout_ms) {
    auto fd = open_tcp(server, "43", timeout_ms);
    if (!fd) return std::nullopt;

    const std::string request = query + "\r\n";
    std::string response;
    if (ftlnet::send_all(*fd, request.data(), request.size())) {
        ftlnet::set_timeout(*fd, timeout_ms);
        char buffer[4096];
        while (response.size() < kMaxWhois) {
            const int chunk = static_cast<int>(recv(*fd, buffer, sizeof(buffer), 0));
            if (chunk <= 0) break;
            response.append(buffer, static_cast<std::size_t>(chunk));
        }
    }
    ftlnet::close_socket(*fd);
    if (response.empty()) return std::nullopt;
    return response;
}

ToolResult whois_lookup(const std::string& host) {
    ToolResult result;
    auto first = whois_query("whois.iana.org", host, 8000);
    if (!first) {
        result.error = "Could not reach whois.iana.org on port 43.";
        return result;
    }

    // iana only refers to the registry that holds the record, so follow that
    // once. A referral that fails still leaves the iana answer to show.
    const std::string refer = whois_server(*first);
    if (!refer.empty() && valid_host(refer) && refer != "whois.iana.org") {
        if (auto second = whois_query(refer, host, 8000)) {
            result.output = "whois server: " + refer + "\n\n" + *second;
            result.ok = true;
            return result;
        }
    }

    result.output = *first;
    result.ok = true;
    return result;
}

}  // namespace

bool valid_host(std::string_view host) {
    if (host.empty() || host.size() > 253) return false;
    if (host.front() == '-' || host.front() == '.') return false;
    for (const char c : host) {
        const bool allowed = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                             (c >= '0' && c <= '9') || c == '.' || c == '-' || c == ':' ||
                             c == '_' || c == '%' || c == '/';
        if (!allowed) return false;
    }
    return true;
}

bool streams(const std::string& tool) {
    return tool == "ping" || tool == "tracert" || tool == "netstat";
}

ToolCommand tool_command(const std::string& tool, const std::string& host) {
    ToolCommand command;
    const bool windows = platform::is_windows();

    if (tool == "netstat") {
        command.timeout_seconds = 20;
        if (windows) {
            command.argv = {"netstat", "-ano"};
        } else if (has_command("ss")) {
            command.argv = {"ss", "-tulpn"};
        } else if (has_command("netstat")) {
            command.argv = {"netstat", "-tulpn"};
        } else {
            command.error = "Neither ss nor netstat is installed.";
            return command;
        }
        command.ok = true;
        return command;
    }

    if (tool != "ping" && tool != "tracert") {
        command.error = "Unknown tool.";
        return command;
    }

    if (!valid_host(host)) {
        command.error = "Enter a hostname or IP address.";
        return command;
    }

    if (tool == "ping") {
        if (!has_command("ping")) {
            command.error = "ping is not installed.";
            return command;
        }
        command.timeout_seconds = 30;
        command.argv = windows ? std::vector<std::string>{"ping", "-n", "4", "-w", "2000", host}
                               : std::vector<std::string>{"ping", "-c", "4", "-W", "2", host};
        command.ok = true;
        return command;
    }

    command.timeout_seconds = 90;
    if (windows) {
        command.argv = {"tracert", "-d", "-h", "20", "-w", "1000", host};
        command.ok = true;
        return command;
    }
    if (has_command("traceroute")) {
        command.argv = {"traceroute", "-n", "-m", "20", "-w", "2", host};
        command.ok = true;
        return command;
    }
    if (has_command("tracepath")) {
        command.argv = {"tracepath", "-n", host};
        command.ok = true;
        return command;
    }
    command.error = "Neither traceroute nor tracepath is installed.";
    return command;
}

ToolResult run_tool(const std::string& tool, const std::string& host) {
    if (tool == "whois") {
        ToolResult result;
        if (!valid_host(host)) {
            result.error = "Enter a hostname or IP address.";
            return result;
        }
        return whois_lookup(host);
    }

    const ToolCommand command = tool_command(tool, host);
    if (!command.ok) {
        ToolResult result;
        result.error = command.error;
        return result;
    }
    return run_command(command.argv, command.timeout_seconds);
}

}  // namespace tools
}  // namespace zanhole
