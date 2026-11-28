// SNTP server implementation (RFC 4330 subset: unicast client requests).
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/ntp.hpp"

#include "ftl_net.hpp"
#include "zanhole/core.hpp"
#include "zanhole/firewall.hpp"
#include "zanhole/ftl.hpp"

#include <atomic>
#include <chrono>
#include <cstring>
#include <iostream>
#include <thread>

namespace zanhole {
namespace {

// NTP counts seconds from 1900, Unix from 1970.
constexpr std::uint64_t kNtpEpochOffset = 2208988800ULL;
constexpr std::size_t kNtpPacketSize = 48;

void write_u32(std::uint8_t* out, std::uint32_t value) {
    for (int i = 0; i < 4; ++i) out[i] = static_cast<std::uint8_t>(value >> (24 - i * 8));
}

void write_u64(std::uint8_t* out, std::uint64_t value) {
    for (int i = 0; i < 8; ++i) out[i] = static_cast<std::uint8_t>(value >> (56 - i * 8));
}

// 64-bit NTP timestamp: 32 bits of seconds, 32 bits of fraction.
std::uint64_t ntp_timestamp(std::chrono::system_clock::time_point when) {
    const auto since_epoch = when.time_since_epoch();
    const auto seconds = std::chrono::duration_cast<std::chrono::seconds>(since_epoch);
    const auto remainder =
        std::chrono::duration_cast<std::chrono::nanoseconds>(since_epoch - seconds).count();
    // A clock set before 1900 cannot be expressed; report "no time" instead of
    // wrapping into a far-future era.
    if (seconds.count() + static_cast<long long>(kNtpEpochOffset) < 0) return 0;
    const std::uint64_t whole = static_cast<std::uint64_t>(seconds.count()) + kNtpEpochOffset;
    const std::uint64_t fraction = static_cast<std::uint64_t>(
        (static_cast<double>(remainder) / 1e9) * 4294967296.0);
    return (whole << 32) | (fraction & 0xFFFFFFFFULL);
}

constexpr char kNtpRuleName[] = "Zan-hole NTP";

}  // namespace

std::vector<std::string> ntp_firewall_rule_arguments(int port) {
    return firewall_rule_arguments({kNtpRuleName, "UDP", port});
}

bool ensure_ntp_firewall_rule(int port, std::string& error) {
    if (port <= 0) {
        error.clear();
        return true;
    }
    return ensure_firewall_rule({kNtpRuleName, "UDP", port}, error);
}

void remove_ntp_firewall_rule() { remove_firewall_rule(kNtpRuleName); }

struct NtpServer::Impl {
    Impl(const FtlConfig& config, FtlState& state) : config_(config), state_(state) {}

    ~Impl() { stop(); }

    bool start() {
        if (!config_.ntp_active) {
            // Turning the server off has to close the port again; a stale rule
            // would keep advertising a service that is not running.
            if (config_.ntp_port != 0) remove_ntp_firewall_rule();
            return false;
        }
        if (running_.load()) return true;
        if (!ftlnet::ensure_sockets()) return false;

        ftlnet::socket_t socket_fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (socket_fd == ftlnet::kInvalidSocket) {
            std::cerr << "zanhole-FTL: cannot create the NTP socket\n";
            return false;
        }

        int yes = 1;
        setsockopt(socket_fd, SOL_SOCKET, SO_REUSEADDR,
#if defined(_WIN32)
                   reinterpret_cast<const char*>(&yes),
#else
                   &yes,
#endif
                   sizeof(yes));

        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_port = htons(static_cast<unsigned short>(config_.ntp_port));
        address.sin_addr.s_addr = htonl(INADDR_ANY);
        if (bind(socket_fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
            std::cerr << "zanhole-FTL: cannot bind the NTP port " << config_.ntp_port
                      << " (another time service may be running)\n";
            ftlnet::close_socket(socket_fd);
            return false;
        }

        sockaddr_in bound{};
        socklen_t length = sizeof(bound);
        port_ = config_.ntp_port;
        if (getsockname(socket_fd, reinterpret_cast<sockaddr*>(&bound), &length) == 0)
            port_ = ntohs(bound.sin_port);

        // A read timeout lets the worker notice a shutdown without a wakeup
        // packet, and an idle server costs nothing.
        ftlnet::set_timeout(socket_fd, 200);
        socket_ = socket_fd;

        // Other devices can only use the server if the port is open for the
        // LAN. A port of 0 is a test/free port and never gets a rule.
        if (config_.ntp_port != 0) {
            std::string firewall_error;
            if (ensure_ntp_firewall_rule(port_, firewall_error))
                rule_installed_ = true;
            else
                std::cerr << "zanhole-FTL: warning: could not open UDP " << port_
                          << " for the time server (" << firewall_error << ")\n";
        }

        running_ = true;
        worker_ = std::thread([this] { loop(); });
        std::cout << "zanhole-FTL: NTP server listening on UDP port " << port_ << "\n";
        return true;
    }

    void stop() {
        if (running_.exchange(false) && worker_.joinable()) worker_.join();
        if (socket_ != ftlnet::kInvalidSocket) {
            ftlnet::close_socket(socket_);
            socket_ = ftlnet::kInvalidSocket;
        }
        port_ = 0;
        // A stopped server must not keep its port open; start() puts the rule
        // back when time serving is enabled again.
        if (rule_installed_) {
            remove_ntp_firewall_rule();
            rule_installed_ = false;
        }
    }

    int port() const { return port_; }

    void loop() {
        std::uint8_t packet[512];
        while (running_.load()) {
            sockaddr_storage peer{};
            socklen_t peer_length = sizeof(peer);
#if defined(_WIN32)
            const int received =
                recvfrom(socket_, reinterpret_cast<char*>(packet), sizeof(packet), 0,
                         reinterpret_cast<sockaddr*>(&peer), &peer_length);
#else
            const int received =
                static_cast<int>(recvfrom(socket_, packet, sizeof(packet), 0,
                                          reinterpret_cast<sockaddr*>(&peer), &peer_length));
#endif
            if (received < static_cast<int>(kNtpPacketSize)) continue;

            const int version = (packet[0] >> 3) & 0x07;
            const int mode = packet[0] & 0x07;
            // 3 is a client request. Anything else (a reply, a broadcast, a
            // control message) is not ours to answer.
            if (mode != 3) continue;

            std::uint8_t reply[kNtpPacketSize] = {0};
            const int reply_version = version == 3 ? 3 : 4;
            reply[0] = static_cast<std::uint8_t>((reply_version << 3) | 4);
            reply[1] = 2;  // stratum 2: synchronised to a source one step away
            reply[2] = packet[2];  // echo the client's poll interval
            reply[3] = static_cast<std::uint8_t>(-20);  // precision of 2^-20 s
            write_u32(reply + 4, 0);                    // root delay
            write_u32(reply + 8, 1u << 16);             // root dispersion: ~1 ms
            reply[12] = 'L';
            reply[13] = 'O';
            reply[14] = 'C';
            reply[15] = 'L';

            const auto now = std::chrono::system_clock::now();
            write_u64(reply + 16, ntp_timestamp(now - std::chrono::seconds(1)));
            // The client's transmit timestamp is our origin, which is how it
            // measures the round trip.
            std::memcpy(reply + 24, packet + 40, 8);
            write_u64(reply + 32, ntp_timestamp(now));
            write_u64(reply + 40, ntp_timestamp(std::chrono::system_clock::now()));

#if defined(_WIN32)
            sendto(socket_, reinterpret_cast<const char*>(reply), sizeof(reply), 0,
                   reinterpret_cast<const sockaddr*>(&peer), peer_length);
#else
            sendto(socket_, reply, sizeof(reply), 0, reinterpret_cast<const sockaddr*>(&peer),
                   peer_length);
#endif
            (void)state_;
        }
    }

    const FtlConfig& config_;
    FtlState& state_;
    ftlnet::socket_t socket_ = ftlnet::kInvalidSocket;
    int port_ = 0;
    std::atomic<bool> running_{false};
    std::thread worker_;
    bool rule_installed_ = false;
};

NtpServer::NtpServer(const FtlConfig& config, FtlState& state)
    : impl_(std::make_unique<Impl>(config, state)) {}

NtpServer::~NtpServer() = default;

bool NtpServer::start() { return impl_->start(); }

void NtpServer::stop() { impl_->stop(); }

int NtpServer::port() const { return impl_->port(); }

}  // namespace zanhole
