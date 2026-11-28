// DHCPv4 server implementation (RFC 2131 server subset).
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE
//
// The server answers DISCOVER, REQUEST, RELEASE, DECLINE and INFORM on the
// configured UDP port (67). It is deliberately small: a flat address range, one
// subnet, one gateway and this machine as the DNS server. Leases are kept in
// the dnsmasq lease format so the DNS side answers the names it hands out and
// the web interface can list and delete them.

#include "zanhole/dhcp.hpp"

#include "ftl_net.hpp"
#include "zanhole/config.hpp"
#include "zanhole/core.hpp"
#include "zanhole/firewall.hpp"
#include "zanhole/ftl.hpp"
#include "zanhole/platform.hpp"

#include <array>
#include <cctype>
#include <atomic>
#include <chrono>
#include <cstring>
#include <iostream>
#include <map>
#include <thread>
#include <vector>

namespace zanhole {
namespace {

constexpr int kClientPort = 68;
constexpr std::size_t kDhcpHeaderSize = 240;
constexpr std::size_t kMaxPacketSize = 576;

enum MessageType : std::uint8_t {
    kDiscover = 1,
    kOffer = 2,
    kRequest = 3,
    kDecline = 4,
    kAck = 5,
    kNak = 6,
    kRelease = 7,
    kInform = 8,
};

enum OptionCode : std::uint8_t {
    kOptionNetmask = 1,
    kOptionRouter = 3,
    kOptionDns = 6,
    kOptionHostname = 12,
    kOptionDomain = 15,
    kOptionBroadcast = 28,
    kOptionRequestedIp = 50,
    kOptionLeaseTime = 51,
    kOptionMessageType = 53,
    kOptionServerId = 54,
    kOptionRenewal = 58,
    kOptionRebinding = 59,
    kOptionClientId = 61,
    kOptionEnd = 255,
};

struct Request {
    std::uint8_t op = 0;
    std::uint8_t htype = 0;
    std::uint8_t hlen = 0;
    std::uint32_t xid = 0;
    std::uint16_t flags = 0;
    std::uint32_t ciaddr = 0;
    std::uint32_t giaddr = 0;
    std::array<std::uint8_t, 16> chaddr{};
    std::string mac;
    std::uint8_t message_type = 0;
    std::uint32_t requested_ip = 0;
    std::uint32_t server_id = 0;
    std::string hostname;
    std::string client_id;
};

std::uint32_t read_u32(const std::uint8_t* data) {
    return (static_cast<std::uint32_t>(data[0]) << 24) |
           (static_cast<std::uint32_t>(data[1]) << 16) |
           (static_cast<std::uint32_t>(data[2]) << 8) | static_cast<std::uint32_t>(data[3]);
}

void write_u32(std::uint8_t* out, std::uint32_t value) {
    out[0] = static_cast<std::uint8_t>(value >> 24);
    out[1] = static_cast<std::uint8_t>(value >> 16);
    out[2] = static_cast<std::uint8_t>(value >> 8);
    out[3] = static_cast<std::uint8_t>(value);
}

bool parse_ipv4(const std::string& text, std::uint32_t& address) {
    in_addr parsed{};
    if (inet_pton(AF_INET, trim(text).c_str(), &parsed) != 1) return false;
    address = ntohl(parsed.s_addr);
    return true;
}

std::string ipv4_text(std::uint32_t address) {
    in_addr value{};
    value.s_addr = htonl(address);
    char buffer[INET_ADDRSTRLEN] = {0};
    if (!inet_ntop(AF_INET, &value, buffer, sizeof(buffer))) return {};
    return buffer;
}

std::string mac_text(const std::uint8_t* bytes, std::size_t size) {
    static const char kHex[] = "0123456789abcdef";
    std::string out;
    for (std::size_t i = 0; i < size; ++i) {
        if (i > 0) out += ':';
        out += kHex[bytes[i] >> 4];
        out += kHex[bytes[i] & 0x0F];
    }
    return out;
}

// Accepts "aa:bb:cc:dd:ee:ff", "aa-bb-..." and the bare 12 digit form, and
// returns the colon form in lower case (empty when it is not a MAC).
std::string normalize_mac(const std::string& text) {
    std::string digits;
    for (const char c : text) {
        if (std::isxdigit(static_cast<unsigned char>(c)))
            digits += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        else if (c == ':' || c == '-' || c == '.')
            continue;
        else
            return {};
    }
    if (digits.size() != 12) return {};
    std::string out;
    for (std::size_t i = 0; i < 12; i += 2) {
        if (!out.empty()) out += ':';
        out += digits.substr(i, 2);
    }
    return out;
}

}  // namespace

bool parse_dhcp_reservation(std::string record, DhcpReservation& reservation) {
    reservation = DhcpReservation{};
    const auto comment = record.find('#');
    if (comment != std::string::npos) record.erase(comment);
    const auto fields = split(record, ',');
    if (fields.size() < 2) return false;

    reservation.hardware = normalize_mac(trim(fields.front()));
    if (reservation.hardware.empty()) return false;

    std::uint32_t address = 0;
    std::size_t address_index = fields.size();
    for (std::size_t i = 1; i < fields.size(); ++i) {
        const std::string value = trim(fields[i]);
        // A prefix length or an IPv6 assignment does not name one IPv4 address.
        if (value.empty() || value.front() == '[' || value.find('/') != std::string::npos)
            continue;
        if (parse_ipv4(value, address)) {
            address_index = i;
            break;
        }
    }
    if (address_index == fields.size()) return false;
    reservation.address = ipv4_text(address);

    // The hostname follows the address; it is optional, a reservation without
    // one still has to hand out its address.
    if (address_index + 1 < fields.size()) {
        const std::string name = trim(fields[address_index + 1]);
        if (!name.empty() && name != "*" && name != "ignore") reservation.hostname = name;
    }
    return true;
}

namespace {

struct Lease {
    std::uint32_t address = 0;
    long long expires = 0;  // Unix time, 0 for an infinite lease
    std::string hostname;
    std::string client_id;
};

bool parse_request(const std::uint8_t* data, std::size_t size, Request& request) {
    if (size < kDhcpHeaderSize + 4) return false;
    if (data[0] != 1) return false;  // BOOTREQUEST
    request.op = data[0];
    request.htype = data[1];
    request.hlen = data[2];
    request.xid = read_u32(data + 4);
    request.flags = static_cast<std::uint16_t>((data[10] << 8) | data[11]);
    request.ciaddr = read_u32(data + 12);
    request.giaddr = read_u32(data + 24);
    std::memcpy(request.chaddr.data(), data + 28, request.chaddr.size());
    if (request.hlen != 0 && request.hlen <= request.chaddr.size())
        request.mac = mac_text(request.chaddr.data(), request.hlen);
    else
        request.mac = mac_text(request.chaddr.data(), 6);
    if (request.mac.empty()) return false;

    // The magic cookie ends the fixed header at 236; options start at 240.
    if (read_u32(data + 236) != 0x63825363u) return false;
    const std::uint8_t* options = data + kDhcpHeaderSize;
    const std::size_t options_size = size - kDhcpHeaderSize;

    std::size_t at = 0;
    while (at < options_size) {
        const std::uint8_t code = options[at++];
        if (code == 0) continue;
        if (code == kOptionEnd) break;
        if (at >= options_size) break;
        const std::size_t length = options[at++];
        if (at + length > options_size) break;
        const std::uint8_t* value = options + at;
        switch (code) {
            case kOptionMessageType:
                if (length >= 1) request.message_type = value[0];
                break;
            case kOptionRequestedIp:
                if (length >= 4) request.requested_ip = read_u32(value);
                break;
            case kOptionServerId:
                if (length >= 4) request.server_id = read_u32(value);
                break;
            case kOptionHostname:
                request.hostname.assign(reinterpret_cast<const char*>(value), length);
                break;
            case kOptionClientId:
                request.client_id.assign(reinterpret_cast<const char*>(value), length);
                break;
            default:
                break;
        }
        at += length;
    }
    return request.message_type != 0;
}

constexpr char kDhcpRuleName[] = "Zan-hole DHCP";

}  // namespace

std::vector<std::string> dhcp_firewall_rule_arguments(int port) {
    return firewall_rule_arguments({kDhcpRuleName, "UDP", port, "any"});
}

bool ensure_dhcp_firewall_rule(int port, std::string& error) {
    if (port <= 0) {
        error.clear();
        return true;
    }
    return ensure_firewall_rule({kDhcpRuleName, "UDP", port, "any"}, error);
}

void remove_dhcp_firewall_rule() { remove_firewall_rule(kDhcpRuleName); }

struct DhcpServer::Impl {
    Impl(const FtlConfig& config, FtlState& state) : config_(config), state_(state) {}

    ~Impl() { stop(); }

    bool start() {
        if (!config_.dhcp_active) {
            // Turning the server off has to close the port again; a stale rule
            // would keep advertising a service that is not running.
            if (config_.dhcp_port != 0) remove_dhcp_firewall_rule();
            return false;
        }
        if (running_.load()) return true;
        if (!ftlnet::ensure_sockets()) return false;

        if (!parse_ipv4(config_.dhcp_start, pool_start_) ||
            !parse_ipv4(config_.dhcp_end, pool_end_) || pool_start_ == 0 ||
            pool_end_ < pool_start_) {
            std::cerr << "zanhole-FTL: DHCP needs a valid dhcp.start and dhcp.end\n";
            return false;
        }
        parse_ipv4(config_.dhcp_netmask, netmask_);
        if (netmask_ == 0) netmask_ = 0xFFFFFF00u;
        parse_ipv4(config_.dhcp_router, router_);

        // The server identifier has to be reachable from the clients: renewals
        // and releases are unicast to it. Prefer an address on the served
        // subnet, and never the loopback address or an APIPA one.
        const std::uint32_t pool_network = pool_start_ & netmask_;
        std::uint32_t same_network = 0;
        std::uint32_t other_network = 0;
        for (const auto& address : config_.local_addresses) {
            std::uint32_t parsed = 0;
            if (!parse_ipv4(address, parsed) || parsed == 0) continue;
            if ((parsed >> 24) == 127) continue;              // loopback
            if ((parsed >> 16) == 0xA9FEu) continue;          // 169.254/16 link-local
            if ((parsed & netmask_) == pool_network) {
                same_network = parsed;
                break;
            }
            if (other_network == 0) other_network = parsed;
        }
        server_ip_ = same_network != 0 ? same_network : other_network;
        if (server_ip_ == 0) server_ip_ = router_;
        if (server_ip_ == 0) {
            std::cerr << "zanhole-FTL: DHCP cannot tell which address to offer as the server\n";
            return false;
        }
        broadcast_ = (pool_start_ & netmask_) | ~netmask_;

        for (const auto& record : config_.dhcp_hosts) {
            DhcpReservation reservation;
            if (!parse_dhcp_reservation(record, reservation)) continue;
            std::uint32_t address = 0;
            if (!parse_ipv4(reservation.address, address)) continue;
            reservations_[reservation.hardware] =
                Reservation{address, reservation.hostname};
        }

        lease_file_ = config_.dhcp_lease_file.empty()
                          ? paths::config_dir() + "/dhcp.leases"
                          : config_.dhcp_lease_file;
        load_leases();

        ftlnet::socket_t socket_fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (socket_fd == ftlnet::kInvalidSocket) {
            std::cerr << "zanhole-FTL: cannot create the DHCP socket\n";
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
        // Replies to a client without an address yet are broadcasts.
        setsockopt(socket_fd, SOL_SOCKET, SO_BROADCAST,
#if defined(_WIN32)
                   reinterpret_cast<const char*>(&yes),
#else
                   &yes,
#endif
                   sizeof(yes));

        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_port = htons(static_cast<unsigned short>(config_.dhcp_port));
        address.sin_addr.s_addr = htonl(INADDR_ANY);
        if (bind(socket_fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
            std::cerr << "zanhole-FTL: cannot bind the DHCP port " << config_.dhcp_port
                      << " (another DHCP server may be running)\n";
            ftlnet::close_socket(socket_fd);
            return false;
        }

        sockaddr_in bound{};
        socklen_t length = sizeof(bound);
        port_ = config_.dhcp_port;
        if (getsockname(socket_fd, reinterpret_cast<sockaddr*>(&bound), &length) == 0)
            port_ = ntohs(bound.sin_port);

        // Other devices can only use the server if the port is open. The rule
        // accepts every remote address because clients send from 0.0.0.0
        // before they have been given one. A port of 0 is a test/free port and
        // never gets a rule.
        if (config_.dhcp_port != 0) {
            std::string firewall_error;
            if (ensure_dhcp_firewall_rule(port_, firewall_error))
                rule_installed_ = true;
            else
                std::cerr << "zanhole-FTL: warning: could not open UDP " << port_
                          << " for the DHCP server (" << firewall_error << ")\n";
        }

        ftlnet::set_timeout(socket_fd, 200);
        socket_ = socket_fd;
        running_ = true;
        worker_ = std::thread([this] { loop(); });
        std::cout << "zanhole-FTL: DHCP server listening on UDP port " << port_ << " ("
                  << ipv4_text(pool_start_) << "-" << ipv4_text(pool_end_) << ")\n";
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
        // back when DHCP is enabled again.
        if (rule_installed_) {
            remove_dhcp_firewall_rule();
            rule_installed_ = false;
        }
    }

    int port() const { return port_; }

    struct Reservation {
        std::uint32_t address = 0;
        std::string hostname;
    };

    void loop() {
        std::vector<std::uint8_t> packet(kMaxPacketSize);
        while (running_.load()) {
            sockaddr_storage peer{};
            socklen_t peer_length = sizeof(peer);
#if defined(_WIN32)
            const int received = recvfrom(socket_, reinterpret_cast<char*>(packet.data()),
                                           static_cast<int>(packet.size()), 0,
                                           reinterpret_cast<sockaddr*>(&peer), &peer_length);
#else
            const int received = static_cast<int>(
                recvfrom(socket_, packet.data(), packet.size(), 0,
                         reinterpret_cast<sockaddr*>(&peer), &peer_length));
#endif
            if (received < static_cast<int>(kDhcpHeaderSize)) continue;
            Request request;
            if (!parse_request(packet.data(), static_cast<std::size_t>(received), request))
                continue;
            peer_ = peer;
            peer_length_ = peer_length;
            handle(request);
            (void)state_;
        }
    }

    void handle(const Request& request) {
        switch (request.message_type) {
            case kDiscover: {
                const std::uint32_t offered = offer_for(request);
                if (offered == 0) return;
                send_reply(request, offered, kOffer, false);
                return;
            }
            case kRequest:
                handle_request(request);
                return;
            case kRelease:
                handle_release(request);
                return;
            case kDecline:
                handle_decline(request);
                return;
            case kInform:
                // The client already has an address: repeat the configuration.
                send_reply(request, 0, kAck, true);
                return;
            default:
                return;
        }
    }

    Reservation* reservation_for(const std::string& mac) {
        auto it = reservations_.find(mac);
        return it == reservations_.end() ? nullptr : &it->second;
    }

    bool leased_to_other(std::uint32_t address, const std::string& mac) const {
        for (const auto& entry : leases_) {
            if (entry.first == mac) continue;
            if (entry.second.address != address) continue;
            if (entry.second.expires == 0) return true;
            if (entry.second.expires > fsx::now_epoch()) return true;
        }
        return false;
    }

    bool reserved_to_other(std::uint32_t address, const std::string& mac) const {
        for (const auto& entry : reservations_) {
            if (entry.first == mac) continue;
            if (entry.second.address == address) return true;
        }
        return false;
    }

    bool usable_for(std::uint32_t address, const std::string& mac) const {
        if (address < pool_start_ || address > pool_end_) return false;
        if (address == server_ip_ || address == router_ || address == broadcast_) return false;
        if (leased_to_other(address, mac)) return false;
        if (reserved_to_other(address, mac)) return false;
        return true;
    }

    std::uint32_t offer_for(const Request& request) {
        const Lease* existing = lease_for(request.mac);
        if (Reservation* fixed = reservation_for(request.mac)) return fixed->address;
        if (config_.dhcp_ignore_unknown) return 0;
        if (existing && existing->address >= pool_start_ && existing->address <= pool_end_ &&
            !reserved_to_other(existing->address, request.mac) &&
            existing->address != server_ip_)
            return existing->address;
        if (request.requested_ip != 0 && usable_for(request.requested_ip, request.mac))
            return request.requested_ip;
        for (std::uint32_t candidate = pool_start_;; ++candidate) {
            if (usable_for(candidate, request.mac)) return candidate;
            if (candidate == pool_end_) break;
        }
        return 0;
    }

    void handle_request(const Request& request) {
        // A client that picked another server also broadcasts its request here;
        // only the server it named may answer.
        if (request.server_id != 0 && request.server_id != server_ip_) return;

        const Reservation* fixed = reservation_for(request.mac);
        if (config_.dhcp_ignore_unknown && fixed == nullptr) return;

        std::uint32_t wanted = request.requested_ip;
        if (wanted == 0) wanted = request.ciaddr;
        if (wanted == 0 && fixed) wanted = fixed->address;
        if (wanted == 0) {
            if (const Lease* existing = lease_for(request.mac)) wanted = existing->address;
        }
        if (wanted == 0) {
            send_reply(request, 0, kNak, false);
            return;
        }

        bool allowed = false;
        if (fixed) {
            allowed = wanted == fixed->address;
        } else {
            allowed = usable_for(wanted, request.mac);
        }
        if (!allowed) {
            send_reply(request, 0, kNak, false);
            return;
        }

        commit(request.mac, wanted, request);
        send_reply(request, wanted, kAck, false);
    }

    void handle_release(const Request& request) {
        auto it = leases_.find(request.mac);
        if (it == leases_.end()) return;
        if (request.ciaddr != 0 && it->second.address != request.ciaddr) return;
        leases_.erase(it);
        save_leases();
        log_line(cat("DHCPRELEASE(", request.mac, ") ", ipv4_text(request.ciaddr)));
    }

    void handle_decline(const Request& request) {
        // The client found the address in use. Forget the lease so the address
        // can be offered again, and leave a trace in the log.
        auto it = leases_.find(request.mac);
        if (it != leases_.end() && (request.requested_ip == 0 ||
                                    it->second.address == request.requested_ip)) {
            const std::uint32_t address = it->second.address;
            leases_.erase(it);
            save_leases();
            log_line(cat("DHCPDECLINE(", request.mac, ") ", ipv4_text(address)));
        }
    }

    const Lease* lease_for(const std::string& mac) const {
        auto it = leases_.find(mac);
        if (it == leases_.end()) return nullptr;
        if (it->second.expires != 0 && it->second.expires <= fsx::now_epoch()) return nullptr;
        return &it->second;
    }

    void commit(const std::string& mac, std::uint32_t address, const Request& request) {
        Lease lease;
        lease.address = address;
        lease.expires = config_.dhcp_lease_time > 0
                            ? fsx::now_epoch() + config_.dhcp_lease_time
                            : 0;
        if (Reservation* fixed = reservation_for(mac)) lease.hostname = fixed->hostname;
        if (lease.hostname.empty() && !request.hostname.empty()) lease.hostname = request.hostname;
        lease.client_id = request.client_id;
        const bool new_lease = leases_.find(mac) == leases_.end();
        leases_[mac] = lease;
        save_leases();
        if (new_lease)
            log_line(cat("DHCPACK(", mac, ") ", ipv4_text(address),
                         lease.hostname.empty() ? "" : " " + lease.hostname));
    }

    void send_reply(const Request& request, std::uint32_t address, std::uint8_t type,
                    bool inform) {
        std::vector<std::uint8_t> reply(kDhcpHeaderSize + 128, 0);
        reply[0] = 2;  // BOOTREPLY
        reply[1] = request.htype == 0 ? 1 : request.htype;
        reply[2] = request.hlen == 0 ? 6 : request.hlen;
        write_u32(reply.data() + 4, request.xid);
        reply[10] = static_cast<std::uint8_t>(request.flags >> 8);
        reply[11] = static_cast<std::uint8_t>(request.flags & 0xFF);
        if (!inform && address != 0) write_u32(reply.data() + 16, address);
        write_u32(reply.data() + 24, request.giaddr);
        std::memcpy(reply.data() + 28, request.chaddr.data(), request.chaddr.size());

        std::size_t at = kDhcpHeaderSize;
        write_u32(reply.data() + 236, 0x63825363u);

        auto add = [&](std::uint8_t code, const std::vector<std::uint8_t>& value) {
            if (at + 2 + value.size() > reply.size()) return;
            reply[at++] = code;
            reply[at++] = static_cast<std::uint8_t>(value.size());
            std::copy(value.begin(), value.end(), reply.begin() + static_cast<long>(at));
            at += value.size();
        };
        auto add_u32 = [&](std::uint8_t code, std::uint32_t value) {
            std::vector<std::uint8_t> bytes(4);
            write_u32(bytes.data(), value);
            add(code, bytes);
        };
        auto add_u8 = [&](std::uint8_t code, std::uint8_t value) {
            add(code, std::vector<std::uint8_t>{value});
        };

        add_u8(kOptionMessageType, type);
        add_u32(kOptionServerId, server_ip_);
        if (type == kNak) {
            add(kOptionEnd, {});
            send(reply, at, request);
            return;
        }

        // An INFORM answer repeats the configuration but carries no lease.
        if (!inform) {
            const long long lease_seconds =
                config_.dhcp_lease_time > 0 ? config_.dhcp_lease_time : 0;
            add_u32(kOptionLeaseTime, static_cast<std::uint32_t>(lease_seconds));
            if (lease_seconds > 0) {
                add_u32(kOptionRenewal, static_cast<std::uint32_t>(lease_seconds / 2));
                add_u32(kOptionRebinding,
                        static_cast<std::uint32_t>(lease_seconds - lease_seconds / 8));
            }
        }
        add_u32(kOptionNetmask, netmask_);
        if (router_ != 0) add_u32(kOptionRouter, router_);
        add_u32(kOptionDns, server_ip_);
        add_u32(kOptionBroadcast, broadcast_);
        if (!config_.dhcp_domain.empty()) {
            std::vector<std::uint8_t> domain(config_.dhcp_domain.begin(),
                                             config_.dhcp_domain.end());
            add(kOptionDomain, domain);
        }
        add(kOptionEnd, {});
        send(reply, at, request);
    }

    void send(const std::vector<std::uint8_t>& reply, std::size_t size,
              const Request& request) {
        sockaddr_in destination{};
        destination.sin_family = AF_INET;
        if (request.giaddr != 0) {
            // A relay agent expects the answer on its own address.
            destination.sin_addr.s_addr = htonl(request.giaddr);
            destination.sin_port = htons(67);
        } else if (peer_.ss_family == AF_INET && peer_length_ >= sizeof(sockaddr_in) &&
                   reinterpret_cast<const sockaddr_in*>(&peer_)->sin_addr.s_addr != 0) {
            // The client already has an address it sends from (also how the
            // tests reach the server over loopback).
            destination = *reinterpret_cast<const sockaddr_in*>(&peer_);
            if (destination.sin_port == 0) destination.sin_port = htons(kClientPort);
        } else {
            destination.sin_addr.s_addr = htonl(INADDR_BROADCAST);
            destination.sin_port = htons(kClientPort);
        }
#if defined(_WIN32)
        sendto(socket_, reinterpret_cast<const char*>(reply.data()), static_cast<int>(size), 0,
               reinterpret_cast<const sockaddr*>(&destination), sizeof(destination));
#else
        sendto(socket_, reply.data(), size, 0,
               reinterpret_cast<const sockaddr*>(&destination), sizeof(destination));
#endif
    }

    void load_leases() {
        leases_.clear();
        const auto content = fsx::read_file(lease_file_);
        if (!content) return;
        const long long now = fsx::now_epoch();
        for (const auto& line : split(*content, '\n')) {
            const auto fields = split_ws(line);
            if (fields.size() < 4) continue;
            long long expires = 0;
            if (!parse_ll(fields[0], expires)) continue;
            if (expires != 0 && expires <= now) continue;
            std::uint32_t address = 0;
            if (!parse_ipv4(fields[2], address)) continue;
            Lease lease;
            lease.address = address;
            lease.expires = expires;
            if (fields[3] != "*") lease.hostname = fields[3];
            if (fields.size() > 4 && fields[4] != "*") lease.client_id = fields[4];
            leases_[fields[1]] = lease;
        }
    }

    void save_leases() {
        std::string data;
        for (const auto& entry : leases_) {
            data += cat(to_str(entry.second.expires), " ", entry.first, " ",
                        ipv4_text(entry.second.address), " ",
                        entry.second.hostname.empty() ? "*" : entry.second.hostname, " ",
                        entry.second.client_id.empty() ? "*" : entry.second.client_id, "\n");
        }
        fsx::mkdir_p(paths::config_dir(), 0755);
        if (data.empty()) {
            fsx::remove_file(lease_file_);
            return;
        }
        const std::string temporary = lease_file_ + ".tmp";
        if (!fsx::write_file(temporary, data, 0644)) return;
        if (!fsx::rename_path(temporary, lease_file_)) fsx::remove_file(temporary);
    }

    void log_line(const std::string& line) {
        if (!config_.dhcp_logging) return;
        fsx::append_file(cfg::dnsmasq_log(), line + "\n");
    }

    const FtlConfig& config_;
    FtlState& state_;
    ftlnet::socket_t socket_ = ftlnet::kInvalidSocket;
    int port_ = 0;
    std::atomic<bool> running_{false};
    std::thread worker_;
    std::uint32_t pool_start_ = 0;
    std::uint32_t pool_end_ = 0;
    std::uint32_t netmask_ = 0;
    std::uint32_t router_ = 0;
    std::uint32_t server_ip_ = 0;
    std::uint32_t broadcast_ = 0;
    std::string lease_file_;
    std::map<std::string, Lease> leases_;
    std::map<std::string, Reservation> reservations_;
    bool rule_installed_ = false;
    // The peer of the request being handled; the worker is single threaded, so
    // the answer can be addressed without threading it through every call.
    sockaddr_storage peer_{};
    socklen_t peer_length_ = 0;
};

DhcpServer::DhcpServer(const FtlConfig& config, FtlState& state)
    : impl_(std::make_unique<Impl>(config, state)) {}

DhcpServer::~DhcpServer() = default;

bool DhcpServer::start() { return impl_->start(); }

void DhcpServer::stop() { impl_->stop(); }

int DhcpServer::port() const { return impl_->port(); }

}  // namespace zanhole
