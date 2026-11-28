// DHCPv6 server implementation (RFC 8415 server subset).
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE
//
// Handles SOLICIT/ADVERTISE, REQUEST/REPLY, RENEW, REBIND, CONFIRM, RELEASE,
// DECLINE and INFORMATION-REQUEST with IA_NA leases from an explicit address
// range. Clients must be told to use DHCPv6 by the router's Router
// Advertisements; sending those is outside this server.

#include "zanhole/dhcpv6.hpp"

#include "ftl_net.hpp"
#include "zanhole/config.hpp"
#include "zanhole/core.hpp"
#include "zanhole/firewall.hpp"
#include "zanhole/ftl.hpp"
#include "zanhole/hash.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <cstring>
#include <iostream>
#include <mutex>
#include <thread>
#include <vector>

namespace zanhole {
namespace {

constexpr std::uint8_t kSolicit = 1;
constexpr std::uint8_t kAdvertise = 2;
constexpr std::uint8_t kRequest = 3;
constexpr std::uint8_t kConfirm = 4;
constexpr std::uint8_t kRenew = 5;
constexpr std::uint8_t kRebind = 6;
constexpr std::uint8_t kReply = 7;
constexpr std::uint8_t kRelease = 8;
constexpr std::uint8_t kDecline = 9;
constexpr std::uint8_t kInformationRequest = 11;

constexpr std::uint16_t kOptionClientId = 1;
constexpr std::uint16_t kOptionServerId = 2;
constexpr std::uint16_t kOptionIaNa = 3;
constexpr std::uint16_t kOptionIaAddr = 5;
constexpr std::uint16_t kOptionStatusCode = 13;
constexpr std::uint16_t kOptionRapidCommit = 14;
constexpr std::uint16_t kOptionFqdn = 39;

// Status codes that matter here.
constexpr std::uint16_t kStatusSuccess = 0;
constexpr std::uint16_t kStatusNoAddrs = 2;
constexpr std::uint16_t kStatusNotOnLink = 4;

constexpr int kMaxPoolSize = 4096;

using Address = std::array<std::uint8_t, 16>;

struct Option {
    std::uint16_t code = 0;
    std::string data;
};

struct Message {
    bool ok = false;
    std::uint8_t type = 0;
    std::array<std::uint8_t, 3> xid{};
    std::vector<Option> options;
};

std::uint32_t read_u32(const std::uint8_t* data) {
    return (static_cast<std::uint32_t>(data[0]) << 24) |
           (static_cast<std::uint32_t>(data[1]) << 16) |
           (static_cast<std::uint32_t>(data[2]) << 8) | static_cast<std::uint32_t>(data[3]);
}

void append_u16(std::string& out, std::uint16_t value) {
    out.push_back(static_cast<char>(value >> 8));
    out.push_back(static_cast<char>(value));
}

void append_u32(std::string& out, std::uint32_t value) {
    out.push_back(static_cast<char>(value >> 24));
    out.push_back(static_cast<char>(value >> 16));
    out.push_back(static_cast<char>(value >> 8));
    out.push_back(static_cast<char>(value));
}

void append_option(std::string& out, std::uint16_t code, const std::string& data) {
    append_u16(out, code);
    append_u16(out, static_cast<std::uint16_t>(data.size()));
    out += data;
}

Message parse_message(const std::uint8_t* data, std::size_t size) {
    Message message;
    if (size < 4) return message;
    message.type = data[0];
    std::memcpy(message.xid.data(), data + 1, 3);
    std::size_t at = 4;
    while (at + 4 <= size) {
        const std::uint16_t code = static_cast<std::uint16_t>((data[at] << 8) | data[at + 1]);
        const std::uint16_t length =
            static_cast<std::uint16_t>((data[at + 2] << 8) | data[at + 3]);
        at += 4;
        if (at + length > size) break;
        message.options.push_back(
            Option{code, std::string(reinterpret_cast<const char*>(data + at), length)});
        at += length;
    }
    message.ok = true;
    return message;
}

const Option* find_option(const Message& message, std::uint16_t code) {
    for (const auto& option : message.options)
        if (option.code == code) return &option;
    return nullptr;
}

std::string hex_of(const std::string& bytes) {
    static const char digits[] = "0123456789abcdef";
    std::string out;
    for (unsigned char c : bytes) {
        out += digits[c >> 4];
        out += digits[c & 0x0f];
    }
    return out;
}

std::string bytes_of_hex(const std::string& hex) {
    std::string out;
    auto value = [](char c) {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    if (hex.size() % 2 != 0) return out;
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        const int high = value(hex[i]);
        const int low = value(hex[i + 1]);
        if (high < 0 || low < 0) return std::string();
        out.push_back(static_cast<char>((high << 4) | low));
    }
    return out;
}

std::string address_text(const Address& address) {
    char buffer[INET6_ADDRSTRLEN] = {0};
    in6_addr raw{};
    std::memcpy(raw.s6_addr, address.data(), address.size());
    if (!inet_ntop(AF_INET6, &raw, buffer, sizeof(buffer))) return std::string();
    return buffer;
}

bool parse_address(const std::string& text, Address& address) {
    in6_addr raw{};
    if (inet_pton(AF_INET6, trim(text).c_str(), &raw) != 1) return false;
    std::memcpy(address.data(), raw.s6_addr, address.size());
    return true;
}

bool next_address(Address& address) {
    for (int i = 15; i >= 0; --i) {
        if (++address[i] != 0) return true;
    }
    return false;  // wrapped around ::ffff...
}

}  // namespace

struct Dhcpv6Server::Impl {
    Impl(const FtlConfig& config, FtlState& state) : config_(config), state_(state) {}

    const FtlConfig& config_;
    FtlState& state_;
    ftlnet::socket_t socket_ = ftlnet::kInvalidSocket;
    std::uint16_t bound_port_ = 0;
    std::atomic<bool> stopping_{false};
    std::thread thread_;
    std::string error_;

    mutable std::mutex mutex_;
    Address pool_start_{};
    Address pool_end_{};
    std::string duid_;  // DUID-EN payload, raw bytes
    std::string duid_path_;
    std::string lease_path_;
    struct Lease {
        std::string duid;
        std::uint32_t iaid = 0;
        Address address{};
        std::string hostname;
        long long expires = 0;
        bool declined = false;
    };
    std::vector<Lease> leases_;

    bool load_duid() {
        // Keep the identity next to the leases so an isolated configuration
        // directory (tests, --config) never writes into ProgramData.
        duid_path_ = lease_path_ + ".duid";
        const auto stored_file = fsx::read_file(duid_path_);
        const std::string stored = stored_file ? trim(*stored_file) : std::string();
        duid_ = bytes_of_hex(stored);
        if (duid_.size() >= 8) return true;
        // DUID-EN: type 2, enterprise number 0, then a stable random identifier.
        duid_.clear();
        duid_.push_back('\x00');
        duid_.push_back('\x02');
        duid_.append(4, '\0');
        duid_ += bytes_of_hex(random_hex(8));
        if (duid_.size() != 14) return false;
        fsx::write_file_atomic(duid_path_, hex_of(duid_) + "\n");
        return true;
    }

    std::string server_id_option() const { return duid_; }

    void load_leases() {
        const auto lease_file = fsx::read_file(lease_path_);
        const std::string content = lease_file ? *lease_file : std::string();
        const long long now = fsx::now_epoch();
        for (const auto& line : split(content, '\n')) {
            const std::string record = trim(line);
            if (record.empty() || record[0] == '#') continue;
            const auto fields = split_ws(record);
            if (fields.size() < 4) continue;
            long long expires = 0;
            long long iaid = 0;
            Address address{};
            if (!parse_ll(fields[0], expires) || expires <= now) continue;
            if (!parse_ll(fields[2], iaid) || !parse_address(fields[3], address)) continue;
            Lease lease;
            lease.duid = bytes_of_hex(fields[1]);
            lease.iaid = static_cast<std::uint32_t>(iaid);
            lease.address = address;
            lease.expires = expires;
            if (fields.size() >= 5 && fields[4] != "*") lease.hostname = fields[4];
            if (!lease.duid.empty()) leases_.push_back(std::move(lease));
        }
    }

    void save_leases() {
        if (lease_path_.empty()) return;
        std::string content = "# Zan-hole DHCPv6 leases: expiry duid iaid address hostname\n";
        const long long now = fsx::now_epoch();
        for (const auto& lease : leases_) {
            if (lease.expires <= now) continue;
            content += to_str(lease.expires) + " " + hex_of(lease.duid) + " " +
                       to_str(static_cast<long long>(lease.iaid)) + " " +
                       address_text(lease.address) + " " +
                       (lease.hostname.empty() ? "*" : lease.hostname) + "\n";
        }
        // A crash while saving must not truncate the leases the clients rely on.
        fsx::write_file_atomic(lease_path_, content);
    }

    bool in_pool(const Address& address) const {
        return std::memcmp(address.data(), pool_start_.data(), 16) >= 0 &&
               std::memcmp(address.data(), pool_end_.data(), 16) <= 0;
    }

    bool address_taken(const Address& address, const std::string& duid,
                       std::uint32_t iaid) const {
        const long long now = fsx::now_epoch();
        for (const auto& lease : leases_) {
            if (lease.expires <= now) continue;
            if (std::memcmp(lease.address.data(), address.data(), 16) != 0) continue;
            if (lease.duid == duid && lease.iaid == iaid) continue;
            return true;
        }
        return false;
    }

    // Finds the lease for this client, or a free address from the pool. With
    // commit false nothing is stored; the caller decides after the reply.
    bool pick_address(const std::string& duid, std::uint32_t iaid,
                      const Address* requested, Address& address) {
        const long long now = fsx::now_epoch();
        for (const auto& lease : leases_) {
            if (lease.expires <= now || lease.declined) continue;
            if (lease.duid != duid || lease.iaid != iaid) continue;
            address = lease.address;
            return true;
        }
        if (requested && in_pool(*requested) && !address_taken(*requested, duid, iaid)) {
            address = *requested;
            return true;
        }
        Address candidate = pool_start_;
        int steps = 0;
        while (steps++ < kMaxPoolSize) {
            if (!address_taken(candidate, duid, iaid)) {
                address = candidate;
                return true;
            }
            if (std::memcmp(candidate.data(), pool_end_.data(), 16) == 0) break;
            if (!next_address(candidate)) break;
        }
        return false;
    }

    void commit_lease(const std::string& duid, std::uint32_t iaid, const Address& address,
                      const std::string& hostname) {
        const long long expires = fsx::now_epoch() + config_.dhcp_lease_time;
        for (auto& lease : leases_) {
            if (lease.duid == duid && lease.iaid == iaid) {
                lease.address = address;
                lease.expires = expires;
                if (!hostname.empty()) lease.hostname = hostname;
                lease.declined = false;
                save_leases();
                return;
            }
        }
        Lease lease;
        lease.duid = duid;
        lease.iaid = iaid;
        lease.address = address;
        lease.hostname = hostname;
        lease.expires = expires;
        leases_.push_back(std::move(lease));
        save_leases();
    }

    void remove_lease(const std::string& duid, std::uint32_t iaid) {
        const long long now = fsx::now_epoch();
        // Expire rather than erase so a RELEASE does not leave a stale name in
        // the list; the next save drops it.
        for (auto& lease : leases_) {
            if (lease.duid == duid && lease.iaid == iaid) lease.expires = now;
        }
        save_leases();
    }

    void decline_lease(const std::string& duid, std::uint32_t iaid) {
        for (auto& lease : leases_) {
            if (lease.duid == duid && lease.iaid == iaid) lease.declined = true;
        }
    }

    std::string build_reply(std::uint8_t type, const Message& request, const std::string& client_id,
                            bool with_ia, std::uint32_t iaid, const Address* address,
                            std::uint16_t status) {
        std::string out;
        out.push_back(static_cast<char>(type));
        out.append(reinterpret_cast<const char*>(request.xid.data()), 3);
        append_option(out, kOptionServerId, server_id_option());
        if (!client_id.empty()) append_option(out, kOptionClientId, client_id);
        if (with_ia) {
            std::string ia;
            append_u32(ia, iaid);
            const std::uint32_t t1 = static_cast<std::uint32_t>(config_.dhcp_lease_time / 2);
            const std::uint32_t t2 = static_cast<std::uint32_t>(config_.dhcp_lease_time * 4 / 5);
            append_u32(ia, t1);
            append_u32(ia, t2);
            if (address) {
                std::string ia_address(address->begin(), address->end());
                append_u32(ia_address, static_cast<std::uint32_t>(config_.dhcp_lease_time));
                append_u32(ia_address, static_cast<std::uint32_t>(config_.dhcp_lease_time));
                append_option(ia, kOptionIaAddr, ia_address);
            } else {
                std::string code;
                append_u16(code, status);
                append_option(ia, kOptionStatusCode, code);
            }
            append_option(out, kOptionIaNa, ia);
        }
        if (find_option(request, kOptionRapidCommit)) {
            append_option(out, kOptionRapidCommit, std::string());
        }
        return out;
    }

    void send_reply(const std::string& payload, const sockaddr_in6& to) {
        if (socket_ == ftlnet::kInvalidSocket) return;
        sendto(socket_, payload.data(), static_cast<int>(payload.size()), 0,
               reinterpret_cast<const sockaddr*>(&to), sizeof(to));
    }

    std::string hostname_of(const Message& message) {
        const Option* fqdn = find_option(message, kOptionFqdn);
        if (!fqdn || fqdn->data.size() < 2) return std::string();
        // flags(1) + domain name in DNS wire format; keep the first label.
        std::size_t at = 1;
        std::string name;
        while (at < fqdn->data.size()) {
            const auto length = static_cast<unsigned char>(fqdn->data[at++]);
            if (length == 0 || at + length > fqdn->data.size()) break;
            if (!name.empty()) name += '.';
            name.append(fqdn->data, at, length);
            at += length;
        }
        return name;
    }

    void handle(const std::uint8_t* data, std::size_t size, const sockaddr_in6& from) {
        const std::string reply = process(data, size);
        if (!reply.empty()) send_reply(reply, from);
    }

    std::string process(const std::uint8_t* data, std::size_t size) {
        const Message message = parse_message(data, size);
        if (!message.ok) return std::string();
        if (message.type == kReply || message.type == kAdvertise) return std::string();

        const Option* client = find_option(message, kOptionClientId);
        if (!client && message.type != kInformationRequest) return std::string();
        const std::string client_id = client ? client->data : std::string();

        if (message.type == kInformationRequest) {
            return build_reply(kReply, message, client_id, false, 0, nullptr, 0);
        }

        const Option* ia = find_option(message, kOptionIaNa);
        if (!ia || ia->data.size() < 12) return std::string();
        const std::uint32_t iaid = read_u32(
            reinterpret_cast<const std::uint8_t*>(ia->data.data()));
        Address requested{};
        bool has_requested = false;
        std::size_t at = 12;
        while (at + 4 <= ia->data.size()) {
            const std::uint16_t code = static_cast<std::uint16_t>(
                (static_cast<unsigned char>(ia->data[at]) << 8) |
                static_cast<unsigned char>(ia->data[at + 1]));
            const std::uint16_t length = static_cast<std::uint16_t>(
                (static_cast<unsigned char>(ia->data[at + 2]) << 8) |
                static_cast<unsigned char>(ia->data[at + 3]));
            at += 4;
            if (at + length > ia->data.size()) break;
            if (code == kOptionIaAddr && length >= 16) {
                std::memcpy(requested.data(), ia->data.data() + at, 16);
                has_requested = true;
            }
            at += length;
        }

        std::lock_guard<std::mutex> lock(mutex_);
        const std::string hostname = hostname_of(message);
        Address address{};
        const bool found = pick_address(client_id, iaid, has_requested ? &requested : nullptr,
                                        address);
        const bool rapid = find_option(message, kOptionRapidCommit) != nullptr;

        if (message.type == kSolicit) {
            const std::uint8_t reply_type = rapid ? kReply : kAdvertise;
            if (rapid && found) commit_lease(client_id, iaid, address, hostname);
            if (config_.dhcp_logging && found)
                std::cout << "zanhole-FTL: DHCPv6 advertised " << address_text(address)
                          << " to DUID " << hex_of(client_id) << "\n";
            return build_reply(reply_type, message, client_id, true, iaid,
                               found ? &address : nullptr,
                               found ? kStatusSuccess : kStatusNoAddrs);
        }

        if (message.type == kRequest || message.type == kRenew || message.type == kRebind) {
            if (found) commit_lease(client_id, iaid, address, hostname);
            if (config_.dhcp_logging && found)
                std::cout << "zanhole-FTL: DHCPv6 leased " << address_text(address)
                          << " to DUID " << hex_of(client_id) << "\n";
            return build_reply(kReply, message, client_id, true, iaid,
                               found ? &address : nullptr,
                               found ? kStatusSuccess : kStatusNoAddrs);
        }

        if (message.type == kRelease) {
            remove_lease(client_id, iaid);
            return build_reply(kReply, message, client_id, true, iaid, nullptr, kStatusSuccess);
        }

        if (message.type == kDecline) {
            decline_lease(client_id, iaid);
            return build_reply(kReply, message, client_id, true, iaid, nullptr, kStatusSuccess);
        }

        if (message.type == kConfirm) {
            const bool on_link = has_requested && in_pool(requested);
            return build_reply(kReply, message, client_id, true, iaid, nullptr,
                               on_link ? kStatusSuccess : kStatusNotOnLink);
        }
        return std::string();
    }

    void run() {
        while (!stopping_.load()) {
            fd_set read_set;
            FD_ZERO(&read_set);
            FD_SET(socket_, &read_set);
            timeval timeout{0, 250000};
            const int ready = select(static_cast<int>(socket_ + 1), &read_set, nullptr, nullptr,
                                     &timeout);
            if (ready <= 0) continue;
            std::array<std::uint8_t, 2048> buffer{};
            sockaddr_in6 from{};
#if defined(_WIN32)
            int from_length = sizeof(from);
#else
            socklen_t from_length = sizeof(from);
#endif
            const int received = recvfrom(socket_, reinterpret_cast<char*>(buffer.data()),
                                          static_cast<int>(buffer.size()), 0,
                                          reinterpret_cast<sockaddr*>(&from), &from_length);
            if (received <= 0) continue;
            handle(buffer.data(), static_cast<std::size_t>(received), from);
        }
    }

    bool start() {
        if (!config_.dhcp_ipv6) return false;
        if (!ftlnet::ensure_sockets()) {
            error_ = "could not initialise the socket layer";
            return false;
        }
        if (!parse_address(config_.dhcp_ipv6_start, pool_start_) ||
            !parse_address(config_.dhcp_ipv6_end, pool_end_)) {
            error_ = "dhcp.ipv6Start and dhcp.ipv6End must be IPv6 addresses";
            return false;
        }
        if (std::memcmp(pool_start_.data(), pool_end_.data(), 16) > 0) {
            error_ = "dhcp.ipv6Start is above dhcp.ipv6End";
            return false;
        }
        lease_path_ = config_.dhcp_ipv6_lease_file;
        if (lease_path_.empty()) lease_path_ = paths::data_dir() + "/dhcpv6.leases";
        if (!load_duid()) {
            error_ = "could not create the DHCPv6 server identifier";
            return false;
        }
        load_leases();

        socket_ = socket(AF_INET6, SOCK_DGRAM, 0);
        if (socket_ == ftlnet::kInvalidSocket) {
            error_ = "could not create the DHCPv6 socket";
            return false;
        }
        int only_v6 = 1;
        setsockopt(socket_, IPPROTO_IPV6, IPV6_V6ONLY,
                   reinterpret_cast<const char*>(&only_v6), sizeof(only_v6));
        int reuse = 1;
        setsockopt(socket_, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse),
                   sizeof(reuse));

        sockaddr_in6 local{};
        local.sin6_family = AF_INET6;
        local.sin6_addr = in6addr_any;
        local.sin6_port = htons(config_.dhcp_ipv6_port);
        if (bind(socket_, reinterpret_cast<sockaddr*>(&local), sizeof(local)) != 0) {
            error_ = "could not bind the DHCPv6 port";
            ftlnet::close_socket(socket_);
            socket_ = ftlnet::kInvalidSocket;
            return false;
        }
        sockaddr_in6 bound{};
#if defined(_WIN32)
        int bound_length = sizeof(bound);
#else
        socklen_t bound_length = sizeof(bound);
#endif
        if (getsockname(socket_, reinterpret_cast<sockaddr*>(&bound), &bound_length) == 0)
            bound_port_ = ntohs(bound.sin6_port);

        // Clients send to ff02::1:2 ("All DHCP servers and relay agents"). Join
        // it on the interfaces the stack offers; a failure is not fatal, unicast
        // still works and the router may relay.
        in6_addr group{};
        inet_pton(AF_INET6, "ff02::1:2", &group);
        for (unsigned index = 1; index <= 32; ++index) {
            ipv6_mreq request{};
            request.ipv6mr_multiaddr = group;
            request.ipv6mr_interface = index;
            setsockopt(socket_, IPPROTO_IPV6, IPV6_JOIN_GROUP,
                       reinterpret_cast<const char*>(&request), sizeof(request));
        }

        // Clients send from a link-local address before they are configured, so
        // the rule has to accept every remote address.
        // A test asks for port 0; opening an ephemeral firewall rule for it would
        // only touch the host's firewall pointlessly.
        if (config_.dhcp_ipv6_port != 0) {
            std::string firewall_error;
            ensure_firewall_rule({"Zan-hole DHCPv6", "UDP", bound_port_, "any"},
                                 firewall_error);
        }

        stopping_.store(false);
        thread_ = std::thread([this] { run(); });
        return true;
    }

    void stop() {
        stopping_.store(true);
        if (thread_.joinable()) thread_.join();
        if (socket_ != ftlnet::kInvalidSocket) {
            ftlnet::close_socket(socket_);
            socket_ = ftlnet::kInvalidSocket;
        }
        remove_firewall_rule("Zan-hole DHCPv6");
        std::lock_guard<std::mutex> lock(mutex_);
        save_leases();
    }
};

Dhcpv6Server::Dhcpv6Server(const FtlConfig& config, FtlState& state)
    : impl_(std::make_unique<Impl>(config, state)) {}

Dhcpv6Server::~Dhcpv6Server() { impl_->stop(); }

bool Dhcpv6Server::start() { return impl_->start(); }

void Dhcpv6Server::stop() { impl_->stop(); }

std::uint16_t Dhcpv6Server::port() const { return impl_->bound_port_; }

std::vector<Dhcpv6Lease> Dhcpv6Server::leases() const {
    std::lock_guard<std::mutex> lock(impl_->mutex_);
    std::vector<Dhcpv6Lease> out;
    const long long now = fsx::now_epoch();
    for (const auto& lease : impl_->leases_) {
        if (lease.expires <= now || lease.declined) continue;
        Dhcpv6Lease entry;
        entry.duid = hex_of(lease.duid);
        entry.iaid = static_cast<long long>(lease.iaid);
        entry.address = address_text(lease.address);
        entry.hostname = lease.hostname;
        entry.expires = lease.expires;
        out.push_back(std::move(entry));
    }
    return out;
}

std::string Dhcpv6Server::process(const std::string& request) {
    return impl_->process(reinterpret_cast<const std::uint8_t*>(request.data()),
                          request.size());
}

std::string Dhcpv6Server::error() const { return impl_->error_; }

}  // namespace zanhole
