// Minimal DNS client used when dig/getent are unavailable (notably Windows).
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/dns.hpp"

#include "zanhole/core.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <random>
#include <thread>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#endif

namespace zanhole {
namespace dns {

namespace {

#if defined(_WIN32)
using Socket = SOCKET;
constexpr Socket kInvalidSocket = INVALID_SOCKET;

struct WsaInit {
    WsaInit() {
        WSADATA data{};
        WSAStartup(MAKEWORD(2, 2), &data);
    }
    ~WsaInit() { WSACleanup(); }
};

void ensure_winsock() {
    static WsaInit init;
    (void)init;
}
#else
using Socket = int;
constexpr Socket kInvalidSocket = -1;
void ensure_winsock() {}
#endif

void close_socket(Socket socket) {
#if defined(_WIN32)
    closesocket(socket);
#else
    ::close(socket);
#endif
}

std::uint16_t read_u16(const unsigned char* p) {
    return static_cast<std::uint16_t>((p[0] << 8) | p[1]);
}

std::uint32_t read_u32(const unsigned char* p) {
    return (static_cast<std::uint32_t>(p[0]) << 24) |
           (static_cast<std::uint32_t>(p[1]) << 16) |
           (static_cast<std::uint32_t>(p[2]) << 8) | static_cast<std::uint32_t>(p[3]);
}

// Reads a (possibly compressed) DNS name starting at offset. Returns the name
// and advances offset past the name in the original position.
bool read_name(const std::vector<unsigned char>& packet, std::size_t& offset, std::string& out) {
    std::size_t position = offset;
    bool jumped = false;
    std::size_t jumps = 0;
    out.clear();

    while (position < packet.size()) {
        unsigned char length = packet[position];
        if ((length & 0xC0) == 0xC0) {
            if (position + 1 >= packet.size()) return false;
            std::size_t target = ((length & 0x3F) << 8) | packet[position + 1];
            if (!jumped) offset = position + 2;
            jumped = true;
            if (++jumps > 32 || target >= packet.size()) return false;
            position = target;
            continue;
        }
        if (length == 0) {
            ++position;
            if (!jumped) offset = position;
            return true;
        }
        if (position + 1 + length > packet.size()) return false;
        if (!out.empty()) out += '.';
        out.append(reinterpret_cast<const char*>(&packet[position + 1]), length);
        position += 1 + length;
    }
    return false;
}

std::vector<unsigned char> build_query(std::uint16_t id, const std::string& name,
                                       std::uint16_t type, std::uint16_t class_id) {
    std::vector<unsigned char> packet;
    packet.reserve(64 + name.size());

    packet.push_back(static_cast<unsigned char>(id >> 8));
    packet.push_back(static_cast<unsigned char>(id & 0xFF));
    packet.push_back(0x01);  // flags: recursion desired
    packet.push_back(0x00);
    packet.push_back(0x00);
    packet.push_back(0x01);  // QDCOUNT
    packet.push_back(0x00);
    packet.push_back(0x00);  // ANCOUNT
    packet.push_back(0x00);
    packet.push_back(0x00);  // NSCOUNT
    packet.push_back(0x00);
    packet.push_back(0x00);  // ARCOUNT

    for (const auto& label : split(name, '.')) {
        if (label.empty()) continue;
        packet.push_back(static_cast<unsigned char>(label.size()));
        packet.insert(packet.end(), label.begin(), label.end());
    }
    packet.push_back(0);
    packet.push_back(static_cast<unsigned char>(type >> 8));
    packet.push_back(static_cast<unsigned char>(type & 0xFF));
    packet.push_back(static_cast<unsigned char>(class_id >> 8));
    packet.push_back(static_cast<unsigned char>(class_id & 0xFF));
    return packet;
}

struct Answer {
    std::string name;
    std::uint16_t type = 0;
    std::uint16_t class_id = 0;
    std::vector<unsigned char> data;
};

struct Response {
    bool valid = false;
    bool truncated = false;
    int rcode = -1;
    std::vector<Answer> answers;
};

Response exchange(const std::string& name, std::uint16_t type, const std::string& server,
                  int port, std::uint16_t class_id, int timeout_ms = 2000, int attempts = 3) {
    Response response;
    ensure_winsock();

    Socket socket = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (socket == kInvalidSocket) return response;

#if defined(_WIN32)
    DWORD timeout = static_cast<DWORD>(timeout_ms);
    setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout),
               sizeof(timeout));
#else
    struct timeval timeout {};
    timeout.tv_sec = timeout_ms / 1000;
    timeout.tv_usec = (timeout_ms % 1000) * 1000;
    setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
#endif

    std::random_device rd;
    std::uint16_t id = static_cast<std::uint16_t>(rd());
    std::vector<unsigned char> query = build_query(id, name, type, class_id);

    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(static_cast<unsigned short>(port));
    if (inet_pton(AF_INET, server.c_str(), &address.sin_addr) != 1) {
        // Allow IPv6 literals such as ::1.
        sockaddr_in6 address6{};
        address6.sin6_family = AF_INET6;
        address6.sin6_port = htons(static_cast<unsigned short>(port));
        if (inet_pton(AF_INET6, server.c_str(), &address6.sin6_addr) != 1) {
            close_socket(socket);
            return response;
        }
        ::sendto(socket, reinterpret_cast<const char*>(query.data()),
                 static_cast<int>(query.size()), 0, reinterpret_cast<sockaddr*>(&address6),
                 sizeof(address6));
    } else {
        ::sendto(socket, reinterpret_cast<const char*>(query.data()),
                 static_cast<int>(query.size()), 0, reinterpret_cast<sockaddr*>(&address),
                 sizeof(address));
    }

    std::array<unsigned char, 4096> buffer{};
    for (int attempt = 0; attempt < attempts; ++attempt) {
        int received = ::recv(socket, reinterpret_cast<char*>(buffer.data()),
                              static_cast<int>(buffer.size()), 0);
        if (received < 12) continue;
        std::vector<unsigned char> packet(buffer.begin(), buffer.begin() + received);
        if (read_u16(&packet[0]) != id) continue;

        response.truncated = (packet[2] & 0x02) != 0;
        response.rcode = packet[3] & 0x0F;
        std::uint16_t qdcount = read_u16(&packet[4]);
        std::uint16_t ancount = read_u16(&packet[6]);
        std::size_t offset = 12;
        for (std::uint16_t i = 0; i < qdcount; ++i) {
            std::string ignored;
            if (!read_name(packet, offset, ignored)) break;
            offset += 4;
        }
        for (std::uint16_t i = 0; i < ancount && offset < packet.size(); ++i) {
            Answer answer;
            if (!read_name(packet, offset, answer.name)) break;
            if (offset + 10 > packet.size()) break;
            answer.type = read_u16(&packet[offset]);
            answer.class_id = read_u16(&packet[offset + 2]);
            std::uint32_t ttl = read_u32(&packet[offset + 4]);
            (void)ttl;
            std::uint16_t length = read_u16(&packet[offset + 8]);
            offset += 10;
            if (offset + length > packet.size()) break;
            answer.data.assign(packet.begin() + offset, packet.begin() + offset + length);
            offset += length;
            response.answers.push_back(std::move(answer));
        }
        response.valid = true;
        break;
    }

    close_socket(socket);
    return response;
}

std::vector<std::string> text_values(const Response& response) {
    std::vector<std::string> values;
    for (const auto& answer : response.answers) {
        if (answer.type != 16) continue;
        std::string record;
        std::size_t index = 0;
        while (index < answer.data.size()) {
            unsigned char length = answer.data[index++];
            if (index + length > answer.data.size()) break;
            record.append(reinterpret_cast<const char*>(&answer.data[index]), length);
            index += length;
        }
        if (!record.empty()) values.push_back(record);
    }
    return values;
}

// Zan-hole's own answer: NOERROR with the local.api.ftl CHAOS TXT record, which
// no other resolver serves. A plain reply is not enough, because a resolver
// that took the port while Zan-hole failed to bind answers queries too.
bool carries_zanhole_record(const Response& response) {
    return response.valid && response.rcode == 0 && !text_values(response).empty();
}

std::string resolve_with_config(const std::string& name) {
#if defined(_WIN32)
    (void)name;
    return "";
#else
    // Parses /etc/resolv.conf for the first nameserver.
    std::ifstream file("/etc/resolv.conf");
    std::string line;
    while (std::getline(file, line)) {
        line = trim(line);
        if (!starts_with(line, "nameserver")) continue;
        auto fields = split_ws(line);
        if (fields.size() >= 2) {
            auto addresses = a(name, fields[1], 53);
            if (!addresses.empty()) return addresses.front();
        }
    }
    return "";
#endif
}

}  // namespace

std::vector<std::string> txt(const std::string& name, const std::string& server, int port,
                             int class_id) {
    Response response = exchange(name, 16, server, port, static_cast<std::uint16_t>(class_id));
    if (!response.valid) return {};
    return text_values(response);
}

std::vector<std::string> a(const std::string& name, const std::string& server, int port) {
    Response response = exchange(name, 1, server, port, 1);
    std::vector<std::string> addresses;
    std::string cname;
    for (const auto& answer : response.answers) {
        if (answer.type == 5) {
            std::size_t offset = 0;
            std::string target;
            if (read_name(answer.data, offset, target)) cname = target;
        }
        if (answer.type != 1 || answer.data.size() != 4) continue;
        char text[INET_ADDRSTRLEN] = {0};
        if (inet_ntop(AF_INET, answer.data.data(), text, sizeof(text)))
            addresses.emplace_back(text);
    }
    if (addresses.empty() && !cname.empty() && !iequals(cname, name)) {
        // Follow a single CNAME chain.
        Response second = exchange(cname, 1, server, port, 1);
        for (const auto& answer : second.answers) {
            if (answer.type != 1 || answer.data.size() != 4) continue;
            char text[INET_ADDRSTRLEN] = {0};
            if (inet_ntop(AF_INET, answer.data.data(), text, sizeof(text)))
                addresses.emplace_back(text);
        }
    }
    return addresses;
}

std::string first_a(const std::string& name, const std::string& server, int port) {
    auto addresses = a(name, server, port);
    return addresses.empty() ? std::string() : addresses.front();
}

std::string system_first_a(const std::string& name) {
    std::string resolved = resolve_with_config(name);
    if (!resolved.empty()) return resolved;
    return first_a(name, "1.1.1.1", 53);
}

bool responds(const std::string& server, int port, int wait_ms) {
    // local.api.ftl is answered by Zan-hole itself, so neither the blocklists
    // nor the upstream servers decide whether this call succeeds. The answer
    // must be that record: any resolver can reply to a query, and one that took
    // the port while Zan-hole failed to bind would otherwise look healthy. A
    // service that is still starting refuses the connection at once, so the
    // wait is a deadline rather than a number of attempts: the caller asked for
    // that much time to become ready, not for a burst of retries.
    using Clock = std::chrono::steady_clock;
    const auto deadline = Clock::now() + std::chrono::milliseconds(std::max(0, wait_ms));
    for (;;) {
        if (carries_zanhole_record(exchange("local.api.ftl", 16, server, port, 3, 400, 1)))
            return true;
        if (Clock::now() + std::chrono::milliseconds(250) >= deadline) return false;
        std::this_thread::sleep_for(std::chrono::milliseconds(250));
    }
}

}  // namespace dns
}  // namespace zanhole
