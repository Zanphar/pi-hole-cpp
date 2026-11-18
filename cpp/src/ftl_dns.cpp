// C++ Zan-hole FTL substitute: filtering DNS server (UDP and TCP).
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/ftl.hpp"

#include "ftl_net.hpp"
#include "zanhole/config.hpp"
#include "zanhole/core.hpp"
#include "zanhole/platform.hpp"
#include "zanhole/query_store.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <filesystem>
#include <functional>
#include <future>
#include <iostream>
#include <mutex>
#include <shared_mutex>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#if defined(_WIN32)
#include <mswsock.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

#ifndef ZANHOLE_FTL_VERSION
#define ZANHOLE_FTL_VERSION "v6.156.24-cpp"
#endif

namespace zanhole {
namespace {

using ftlnet::close_socket;
using ftlnet::kInvalidSocket;
using ftlnet::socket_t;

constexpr int kMaxPacket = 4096;
constexpr std::size_t kMaxConcurrentRefreshes = 32;
constexpr std::size_t kMaxQueuedQueries = 1024;
constexpr int kStaleServeTtl = 30;
constexpr int kUpstreamTimeoutMs = 1000;

long long process_id() {
#if defined(_WIN32)
    return static_cast<long long>(GetCurrentProcessId());
#else
    return static_cast<long long>(getpid());
#endif
}

std::string path_join(const std::string& directory, const char* name) {
    return directory + (platform::is_windows() ? "\\" : "/") + name;
}

std::string log_file() {
    std::string configured = cfg::dnsmasq_log();
    if (!configured.empty()) return configured;
    return path_join(paths::log_dir(), "zanhole.log");
}

std::string type_name(std::uint16_t type) {
    switch (type) {
        case 1: return "A";
        case 2: return "NS";
        case 5: return "CNAME";
        case 6: return "SOA";
        case 12: return "PTR";
        case 15: return "MX";
        case 16: return "TXT";
        case 28: return "AAAA";
        case 33: return "SRV";
        case 64: return "SVCB";
        case 65: return "HTTPS";
        case 255: return "ANY";
        default: return "type" + to_str(static_cast<long long>(type));
    }
}

bool is_blockable(std::uint16_t type) {
    return type == 1 || type == 28 || type == 64 || type == 65;
}

bool is_loopback_client(const std::string& address) {
    std::string value = address;
    const auto zone = value.find('%');
    if (zone != std::string::npos) value.resize(zone);
    if (starts_with(value, "::ffff:")) value = value.substr(7);
    return value == "::1" || starts_with(value, "127.");
}

std::filesystem::file_time_type mtime_of(const std::string& path) {
    std::error_code error;
    auto time = std::filesystem::last_write_time(path, error);
    if (error) return std::filesystem::file_time_type::min();
    return time;
}

struct Upstream {
    std::string host;
    int port = 53;
};

struct ResolvedUpstream {
    sockaddr_storage address{};
    socklen_t length = 0;
    int family = AF_UNSPEC;
};

Upstream parse_upstream(std::string value) {
    value = trim(value);
    Upstream upstream;
    if (value.empty()) return upstream;

    if (value.front() == '[') {
        auto close = value.find(']');
        if (close != std::string::npos) {
            upstream.host = value.substr(1, close - 1);
            if (close + 1 < value.size() && value[close + 1] == ':') {
                long long port = 0;
                if (parse_ll(value.substr(close + 2), port) && port > 0 && port <= 65535)
                    upstream.port = static_cast<int>(port);
            }
            return upstream;
        }
    }

    auto hash = value.rfind('#');
    if (hash != std::string::npos) {
        upstream.host = value.substr(0, hash);
        long long port = 0;
        if (parse_ll(value.substr(hash + 1), port) && port > 0 && port <= 65535)
            upstream.port = static_cast<int>(port);
        return upstream;
    }

    if (std::count(value.begin(), value.end(), ':') == 1) {
        auto colon = value.find(':');
        upstream.host = value.substr(0, colon);
        long long port = 0;
        if (parse_ll(value.substr(colon + 1), port) && port > 0 && port <= 65535)
            upstream.port = static_cast<int>(port);
        return upstream;
    }

    upstream.host = value;
    return upstream;
}

bool valid_reply(const std::vector<std::uint8_t>& query,
                 const std::vector<std::uint8_t>& reply) {
    if (reply.size() < 12 || query.size() < 2) return false;
    if ((reply[2] & 0x80) == 0) return false;          // QR must be set
    return reply[0] == query[0] && reply[1] == query[1];  // matching transaction ID
}

#if defined(_WIN32)
using WsaRecvMsg = INT(WSAAPI*)(SOCKET, LPWSAMSG, LPDWORD, LPWSAOVERLAPPED,
                                LPWSAOVERLAPPED_COMPLETION_ROUTINE);

// The receive-from-with-control-data entry point is not exported by name; the
// provider hands it out once for the whole process.
WsaRecvMsg wsa_recv_msg() {
    static const WsaRecvMsg function = [] {
        const socket_t probe = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        WsaRecvMsg found = nullptr;
        if (probe != kInvalidSocket) {
            GUID guid = WSAID_WSARECVMSG;
            DWORD bytes = 0;
            if (WSAIoctl(probe, SIO_GET_EXTENSION_FUNCTION_POINTER, &guid, sizeof(guid),
                         &found, sizeof(found), &bytes, nullptr, nullptr) != 0)
                found = nullptr;
            close_socket(probe);
        }
        return found;
    }();
    return function;
}
#endif

// Reads one datagram and, where the platform reports it, the address it was
// sent to. `destination` is left alone when the platform cannot tell, and an
// empty destination means the interface of the query is unknown.
int receive_udp(socket_t socket_fd, std::vector<std::uint8_t>& packet,
                sockaddr_storage& from, socklen_t& from_length, std::string& destination) {
#if defined(_WIN32)
    const WsaRecvMsg recvmsg = wsa_recv_msg();
    if (recvmsg != nullptr) {
        WSABUF buffer{};
        buffer.buf = reinterpret_cast<char*>(packet.data());
        buffer.len = static_cast<ULONG>(packet.size());
        std::array<char, 128> control{};
        WSAMSG message{};
        message.name = reinterpret_cast<LPSOCKADDR>(&from);
        message.namelen = from_length;
        message.lpBuffers = &buffer;
        message.dwBufferCount = 1;
        message.Control.buf = control.data();
        message.Control.len = static_cast<ULONG>(control.size());
        DWORD received = 0;
        if (recvmsg(socket_fd, &message, &received, nullptr, nullptr) != 0) return -1;
        from_length = message.namelen;
        for (WSACMSGHDR* header = WSA_CMSG_FIRSTHDR(&message); header != nullptr;
             header = WSA_CMSG_NXTHDR(&message, header)) {
            if (header->cmsg_level == IPPROTO_IP && header->cmsg_type == IP_PKTINFO) {
                const auto* info = reinterpret_cast<const IN_PKTINFO*>(WSA_CMSG_DATA(header));
                char text[INET_ADDRSTRLEN] = {0};
                if (inet_ntop(AF_INET, &info->ipi_addr, text, sizeof(text)) != nullptr)
                    destination = text;
            } else if (header->cmsg_level == IPPROTO_IPV6 &&
                       header->cmsg_type == IPV6_PKTINFO) {
                const auto* info = reinterpret_cast<const IN6_PKTINFO*>(WSA_CMSG_DATA(header));
                char text[INET6_ADDRSTRLEN] = {0};
                if (inet_ntop(AF_INET6, &info->ipi6_addr, text, sizeof(text)) != nullptr)
                    destination = text;
            }
        }
        return static_cast<int>(received);
    }
    return recvfrom(socket_fd, reinterpret_cast<char*>(packet.data()),
                    static_cast<int>(packet.size()), 0,
                    reinterpret_cast<sockaddr*>(&from), &from_length);
#elif defined(__linux__)
    std::array<char, 128> control{};
    iovec vector{};
    vector.iov_base = packet.data();
    vector.iov_len = packet.size();
    msghdr message{};
    message.msg_name = &from;
    message.msg_namelen = from_length;
    message.msg_iov = &vector;
    message.msg_iovlen = 1;
    message.msg_control = control.data();
    message.msg_controllen = control.size();
    const ssize_t received = recvmsg(socket_fd, &message, 0);
    if (received < 0) return -1;
    from_length = message.msg_namelen;
    for (cmsghdr* header = CMSG_FIRSTHDR(&message); header != nullptr;
         header = CMSG_NXTHDR(&message, header)) {
        if (header->cmsg_level == IPPROTO_IP && header->cmsg_type == IP_PKTINFO) {
            in_pktinfo info{};
            std::memcpy(&info, CMSG_DATA(header), sizeof(info));
            char text[INET_ADDRSTRLEN] = {0};
            if (inet_ntop(AF_INET, &info.ipi_addr, text, sizeof(text)) != nullptr)
                destination = text;
        } else if (header->cmsg_level == IPPROTO_IPV6 && header->cmsg_type == IPV6_PKTINFO) {
            in6_pktinfo info{};
            std::memcpy(&info, CMSG_DATA(header), sizeof(info));
            char text[INET6_ADDRSTRLEN] = {0};
            if (inet_ntop(AF_INET6, &info.ipi6_addr, text, sizeof(text)) != nullptr)
                destination = text;
        }
    }
    return static_cast<int>(received);
#else
    (void)destination;
    return recvfrom(socket_fd, reinterpret_cast<char*>(packet.data()),
                    static_cast<int>(packet.size()), 0,
                    reinterpret_cast<sockaddr*>(&from), &from_length);
#endif
}

class DnsServer {
  public:
    DnsServer(const FtlConfig& config, BlockingEngine& engine, FtlState& state)
        : config_(config), engine_(engine), state_(state) {
        query_logging_ = config_.query_logging;
        load_local_records();
        arm_watches();
        refresh_interfaces();
        start_workers();
    }

    ~DnsServer() {
        stop_workers();
        // Background cache refreshes may still be querying an upstream server.
        for (auto& worker : refreshers_) {
            try {
                worker.get();
            } catch (...) {
            }
        }
    }

    void process_udp(socket_t socket_fd, const std::string& bound_address) {
        std::vector<std::uint8_t> packet(kMaxPacket);
        sockaddr_storage from{};
        socklen_t from_length = sizeof(from);
        // A socket bound to one address already knows its interface; a wildcard
        // socket learns it from the address the datagram was sent to.
        std::string destination = bound_address;
        const int received =
            receive_udp(socket_fd, packet, from, from_length, destination);
        if (received <= 0) return;
        packet.resize(static_cast<std::size_t>(received));

        // Apply a settings change before the query that follows it is handled,
        // so the first lookup after a local record was added already sees it.
        apply_pending_reload();

        // A cache miss can wait for an upstream server. Handling it on a worker
        // keeps a single slow resolver from stalling every other lookup (and
        // with it the whole machine's internet access).
        enqueue([this, socket_fd, packet = std::move(packet), from, from_length,
                 destination = std::move(destination)]() mutable {
            const std::string address = ftlnet::address_string(from);
            const std::string interface_name = interface_for(destination);
            std::vector<std::uint8_t> reply;
            {
                std::shared_lock<std::shared_mutex> lock(reload_mutex_);
                reply = handle(packet, address, interface_name);
            }
            if (reply.empty()) return;
            sendto(socket_fd, reinterpret_cast<const char*>(reply.data()),
                   static_cast<int>(reply.size()), 0,
                   reinterpret_cast<const sockaddr*>(&from), from_length);
        });
    }

    void process_tcp(socket_t listener, const std::string& bound_address) {
        sockaddr_storage from{};
        socklen_t from_length = sizeof(from);
        socket_t client = accept(listener, reinterpret_cast<sockaddr*>(&from), &from_length);
        if (client == kInvalidSocket) return;
        const std::string address = ftlnet::address_string(from);
        // The accepted connection knows the local address it arrived on, which
        // names the interface even when the listener is a wildcard socket.
        std::string destination = bound_address;
        sockaddr_storage local{};
        socklen_t local_length = sizeof(local);
        if (getsockname(client, reinterpret_cast<sockaddr*>(&local), &local_length) == 0)
            destination = ftlnet::address_string(local);
        const std::string interface_name = interface_for(destination);
        // TCP clients are served on a worker: an idle or stalled connection must
        // not hold up the UDP listener.
        enqueue([this, client, address, interface_name] {
            serve_tcp_client(client, address, interface_name);
        });
    }

    void serve_tcp_client(socket_t client, const std::string& address,
                          const std::string& interface_name) {
        ftlnet::set_timeout(client, 3000);
        for (;;) {
            std::uint8_t header[2] = {0, 0};
            if (!ftlnet::recv_all(client, header, sizeof(header))) break;
            std::size_t length =
                (static_cast<std::size_t>(header[0]) << 8) | static_cast<std::size_t>(header[1]);
            if (length < 12 || length > 65535) break;
            std::vector<std::uint8_t> packet(length);
            if (!ftlnet::recv_all(client, packet.data(), length)) break;
            apply_pending_reload();
            std::vector<std::uint8_t> reply;
            {
                std::shared_lock<std::shared_mutex> lock(reload_mutex_);
                reply = handle(packet, address, interface_name);
            }
            if (reply.empty() || reply.size() > 65535) break;
            std::uint8_t prefix[2] = {static_cast<std::uint8_t>(reply.size() >> 8),
                                      static_cast<std::uint8_t>(reply.size() & 0xFF)};
            if (!ftlnet::send_all(client, prefix, sizeof(prefix)) ||
                !ftlnet::send_all(client, reply.data(), reply.size()))
                break;
        }
        close_socket(client);
    }

    void start_workers() {
        const unsigned hardware = std::thread::hardware_concurrency();
        const unsigned count = std::clamp(hardware == 0 ? 4u : hardware, 2u, 8u);
        for (unsigned i = 0; i < count; ++i) workers_.emplace_back([this] { worker_loop(); });
    }

    void stop_workers() {
        {
            std::lock_guard<std::mutex> lock(queue_mutex_);
            stopping_ = true;
        }
        queue_cv_.notify_all();
        for (auto& worker : workers_)
            if (worker.joinable()) worker.join();
        workers_.clear();
    }

    void worker_loop() {
        for (;;) {
            std::function<void()> task;
            {
                std::unique_lock<std::mutex> lock(queue_mutex_);
                queue_cv_.wait(lock, [this] { return stopping_ || !queue_.empty(); });
                if (stopping_ && queue_.empty()) return;
                task = std::move(queue_.front());
                queue_.pop_front();
            }
            try {
                task();
            } catch (...) {
                // A failed query must not take the worker (and DNS) down.
            }
        }
    }

    void enqueue(std::function<void()> task) {
        {
            std::lock_guard<std::mutex> lock(queue_mutex_);
            if (!stopping_ && queue_.size() < kMaxQueuedQueries) {
                queue_.push_back(std::move(task));
                queue_cv_.notify_one();
                return;
            }
        }
        // Queue full (or shutting down): answer inline instead of dropping it.
        try {
            task();
        } catch (...) {
        }
    }

    // Reloads the blocklists when zanhole.toml, gravity.db or the blocklist
    // changes, or when `zanhole reloaddns` drops the reload trigger file.
    void tick() {
        const auto now = std::chrono::steady_clock::now();
        // tick() runs after every packet; stat'ing the watched files that often
        // is pure overhead at normal query rates. Once a second is enough.
        if (now < next_sweep_) return;
        next_sweep_ = now + std::chrono::seconds(1);
        sweep_cache();
        reap_refreshers();
        if (now >= next_interfaces_) {
            next_interfaces_ = now + std::chrono::seconds(15);
            refresh_interfaces();
        }

        bool reload = fsx::exists(path_join(paths::run_dir(), "reload"));
        for (std::size_t i = 0; i < watch_.size(); ++i) {
            auto current = mtime_of(watch_[i]);
            if (current != last_mtime_[i]) {
                last_mtime_[i] = current;
                reload = true;
            }
        }
        if (!reload) {
            // Lease files are rewritten in place without the reload marker and
            // a coarse timestamp can repeat between two writes, so reread them
            // at the sweep rate instead of relying on the mtime alone.
            refresh_leases();
            return;
        }

        std::cerr << "zanhole-FTL: reloading configuration and blocklists\n";
        std::unique_lock<std::shared_mutex> lock(reload_mutex_);
        // Take the marker and look at the files before reading them, so a
        // save that arrives while this reload runs leaves a fresh marker or
        // a newer timestamp behind and is applied by the next sweep.
        fsx::remove_file(path_join(paths::run_dir(), "reload"));
        reload_locked();
    }

    // A settings write drops the reload marker. Apply it before the next query
    // is answered instead of waiting for the once-a-second sweep: the first
    // lookup after adding a local record used to fail, and clients cache that
    // negative answer, which made the record look like it never worked.
    void apply_pending_reload() {
        const std::string marker = path_join(paths::run_dir(), "reload");
        if (!fsx::exists(marker)) return;
        std::unique_lock<std::shared_mutex> lock(reload_mutex_);
        // Another thread may have applied the same marker while this one waited
        if (!fsx::exists(marker)) return;
        std::cerr << "zanhole-FTL: reloading configuration and blocklists\n";
        fsx::remove_file(marker);
        reload_locked();
    }

  private:
    // Adapter name for the address a query was sent to, i.e. the interface it
    // arrived on. Empty when the address belongs to no adapter Zan-hole knows,
    // or when the platform did not report a destination at all.
    std::string interface_for(const std::string& destination) {
        if (destination.empty()) return {};
        std::lock_guard<std::mutex> lock(interfaces_mutex_);
        return interface_for_address(adapters_, destination);
    }

    // Ports and addresses move, so the list is rebuilt on the sweep instead of
    // once at start.
    void refresh_interfaces() {
        auto adapters = platform::network_adapters();
        std::lock_guard<std::mutex> lock(interfaces_mutex_);
        adapters_ = std::move(adapters);
    }

    void refresh_leases() {
        std::unique_lock<std::shared_mutex> lock(reload_mutex_);
        records_.load_leases(lease_file(), fsx::now_epoch());
    }

    // Must be called with reload_mutex_ held exclusively
    void reload_locked() {
        arm_watches();
        config_ = load_ftl_config();
        load_local_records();
        clear_cache();
        state_.blocking = config_.blocking;
        query_logging_ = config_.query_logging;
        engine_.load(config_);
        {
            std::lock_guard<std::mutex> resolve_lock(resolve_mutex_);
            resolved_.clear();
        }
    }

    void load_local_records() {
        records_.load(config_);
        records_.load_leases(lease_file(), fsx::now_epoch());
    }

    std::string lease_file() const {
        std::string path = cfg::file_get("dhcp.leasefile");
        if (path.empty() || path == "null")
            path = path_join(paths::config_dir(), "dhcp.leases");
        return path;
    }

    std::vector<std::uint8_t> local_reply(const std::vector<std::uint8_t>& packet,
                                          const DnsQuestion& question,
                                          bool local_client) const {
        return records_.reply(packet, question, fsx::now_epoch(), local_client);
    }

    void arm_watches() {
        watch_.clear();
        watch_.push_back(path_join(paths::config_dir(), "zanhole.toml"));
        watch_.push_back(platform::hosts_file());
        watch_.push_back(cfg::gravity_db());
        watch_.push_back(lease_file());
        std::string blocklist = cfg::file_get("files.blocklist");
        if (blocklist.empty())
            blocklist = path_join(paths::config_dir(), "blocklist.txt");
        watch_.push_back(blocklist);
        last_mtime_.clear();
        for (const auto& path : watch_) last_mtime_.push_back(mtime_of(path));
    }

    void log(const std::string& text) {
        if (!query_logging_.load(std::memory_order_relaxed)) return;
        fsx::mkdir_p(paths::log_dir(), 0755);
        const std::string line = fsx::format_now("%b %e %H:%M:%S") + " dnsmasq[" +
                                 to_str(process_id()) + "]: " + text + "\n";
        std::lock_guard<std::mutex> lock(state_.log_mutex);
        fsx::append_file(log_file(), line);
    }

    void record_query(const DnsQuestion& question, const std::string& client,
                      const std::string& interface_name, const std::string& status,
                      const std::string& rule,
                      std::chrono::steady_clock::time_point started) {
        // The root page's "today" tiles count queries themselves instead of
        // scanning the capped history ring, so they also keep their value when
        // the log is cleared.
        count_day_query(state_, status == "blocked");
        if (!config_.query_logging) return;
        QueryRecord entry;
        entry.timestamp = fsx::now_epoch();
        entry.domain = question.name;
        entry.client = client;
        entry.interface_name = interface_name;
        entry.type = type_name(question.type);
        entry.status = status;
        entry.rule = rule;
        entry.duration_ms = static_cast<long long>(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - started)
                .count());
        append_history_record(state_, entry);
        append_query_history(state_, entry);
        // Long-term storage keeps every query past the ring's cap. It is
        // optional: without SQLite the daemon keeps only the recent history.
        if (state_.query_store) state_.query_store->record(entry, rule);
    }

    std::vector<std::uint8_t> handle(const std::vector<std::uint8_t>& packet,
                                     const std::string& client,
                                     const std::string& interface_name) {
        if (packet.size() < 12 || packet.size() > kMaxPacket) return {};
        DnsQuestion question;
        if (!parse_dns_question(packet, question)) return {};
        if (packet[2] & 0x80) return {};  // never answer a response
        if ((packet[2] & 0x78) != 0)      // opcode must be QUERY
            return build_dns_response(packet, question, 4, {}, {}, {}, 0);

        const auto started = std::chrono::steady_clock::now();
        state_.queries.fetch_add(1, std::memory_order_relaxed);
        state_.lifetime_queries.fetch_add(1, std::memory_order_relaxed);
        log(cat("query[", question.qclass == 3 ? "CHAOS " : "", type_name(question.type), "] ",
                question.name, " from ", client));

        if (question.qclass == 3) {
            auto reply = chaos(packet, question, client);
            state_.local_replies.fetch_add(1, std::memory_order_relaxed);
            state_.lifetime_local_replies.fetch_add(1, std::memory_order_relaxed);
            record_query(question, client, interface_name, "answered", "", started);
            return reply;
        }
        if (question.qclass != 1) {
            auto reply = build_dns_response(packet, question, 5, {}, {}, {}, 0);
            state_.local_replies.fetch_add(1, std::memory_order_relaxed);
            state_.lifetime_local_replies.fetch_add(1, std::memory_order_relaxed);
            record_query(question, client, interface_name, "refused", "", started);
            return reply;
        }

        // Local DNS records are authoritative and take precedence over
        // gravity. A name that exists locally but has no record of the
        // requested type gets an empty NOERROR reply instead of being leaked
        // to an upstream resolver.
        auto local = local_reply(packet, question, is_loopback_client(client));
        if (!local.empty()) {
            log(cat("local answer ", question.name));
            state_.local_replies.fetch_add(1, std::memory_order_relaxed);
            state_.lifetime_local_replies.fetch_add(1, std::memory_order_relaxed);
            record_query(question, client, interface_name, "answered", "local", started);
            return local;
        }

        if (config_.blocking && state_.blocking.load(std::memory_order_relaxed) &&
            is_blockable(question.type)) {
            auto match = engine_.check(question.name, client);
            if (match.blocked) {                state_.blocked.fetch_add(1, std::memory_order_relaxed);
                state_.lifetime_blocked.fetch_add(1, std::memory_order_relaxed);
                state_.local_replies.fetch_add(1, std::memory_order_relaxed);
                state_.lifetime_local_replies.fetch_add(1, std::memory_order_relaxed);
                auto reply = block_reply(packet, question);
                log(cat("gravity blocked ", question.name, " is ",
                        question.type == 28 ? config_.blocking_ipv6 : config_.blocking_ipv4,
                        " (rule: ", match.rule, ")"));
                record_query(question, client, interface_name, "blocked", match.rule, started);
                return reply;
            }
        }

        const std::string key = cat(question.name, "|", question.type, "|", question.qclass);
        std::vector<std::uint8_t> cached;
        int stale_ttl = 0;
        const CacheResult cache_result = lookup_cache(key, cached, stale_ttl);
        if (cache_result != CacheResult::miss) {
            cached[0] = packet[0];
            cached[1] = packet[1];
            if (cache_result == CacheResult::stale) {
                dns_rewrite_ttl(cached, stale_ttl);
                state_.cache_optimized.fetch_add(1, std::memory_order_relaxed);
                log(cat("cache optimizer served stale ", question.name, " with TTL ", stale_ttl));
                refresh_cache(key, packet, question.type);
            } else {
                state_.cached.fetch_add(1, std::memory_order_relaxed);
                state_.lifetime_cached.fetch_add(1, std::memory_order_relaxed);
                log(cat("cached ", question.name));
            }
            state_.local_replies.fetch_add(1, std::memory_order_relaxed);
            state_.lifetime_local_replies.fetch_add(1, std::memory_order_relaxed);
            record_query(question, client, interface_name,
                         cache_result == CacheResult::stale ? "optimized" : "cached", "",
                         started);
            return cached;
        }

        auto reply = forward(packet);
        if (reply.empty()) {
            state_.unanswered.fetch_add(1, std::memory_order_relaxed);
            state_.lifetime_unanswered.fetch_add(1, std::memory_order_relaxed);
            log(cat("upstream failure for ", question.name));
            record_query(question, client, interface_name, "failed", "", started);
            return build_dns_response(packet, question, 2, {}, {}, {}, 0);
        }

        const int ttl = dns_message_ttl(reply);
        if (ttl > 0)
            store_cache(key, reply, std::min(ttl, 86400), question.type, config_.cache_optimizer);
        state_.forwarded.fetch_add(1, std::memory_order_relaxed);
        state_.lifetime_forwarded.fetch_add(1, std::memory_order_relaxed);
        log(cat("forwarded ", question.name, " to ", config_.upstreams.front()));
        record_query(question, client, interface_name, "forwarded", config_.upstreams.front(),
                     started);
        return reply;
    }

    std::vector<std::uint8_t> chaos(const std::vector<std::uint8_t>& packet,
                                    const DnsQuestion& question, const std::string& client) {
        std::string value;
        if (question.type == 16) {
            if (iequals(question.name, "local.api.ftl")) {
                value = state_.api_url.empty() ? "http://127.0.0.1/" : state_.api_url;
            } else if (iequals(question.name, "version.bind") ||
                       iequals(question.name, "version.server")) {
                value = ZANHOLE_FTL_VERSION;
            }
        }
        if (value.empty()) return build_dns_response(packet, question, 5, {}, {}, {}, 0);
        return build_dns_response(packet, question, 0, {}, {}, {value}, 0);
    }

    std::vector<std::uint8_t> block_reply(const std::vector<std::uint8_t>& packet,
                                          const DnsQuestion& question) {
        const int ttl = config_.block_ttl;
        const std::string mode = upper(config_.blocking_mode);
        if (mode == "NXDOMAIN") return build_dns_response(packet, question, 3, {}, {}, {}, ttl);
        if (mode == "NODATA") return build_dns_response(packet, question, 0, {}, {}, {}, 0);

        if (question.type == 1) {
            const std::string address =
                mode == "IP" && !config_.blocking_ipv4.empty() ? config_.blocking_ipv4 : "0.0.0.0";
            return build_dns_response(packet, question, 0, {address}, {}, {}, ttl);
        }
        if (question.type == 28) {
            if (mode == "IP-NODATA-AAAA")
                return build_dns_response(packet, question, 0, {}, {}, {}, 0);
            const std::string address =
                mode == "IP" && !config_.blocking_ipv6.empty() ? config_.blocking_ipv6 : "::";
            return build_dns_response(packet, question, 0, {}, {address}, {}, ttl);
        }
        // HTTPS/SVCB and anything else: empty NOERROR (NODATA) reply.
        return build_dns_response(packet, question, 0, {}, {}, {}, 0);
    }

    std::vector<std::uint8_t> forward(const std::vector<std::uint8_t>& query) {
        return forward_with(config_.upstreams, query);
    }

    std::vector<std::uint8_t> forward_with(const std::vector<std::string>& upstreams,
                                           const std::vector<std::uint8_t>& query) {
        for (const auto& entry : upstreams) {
            Upstream upstream = parse_upstream(entry);
            if (upstream.host.empty()) continue;
            auto reply = query_udp(upstream, query);
            if (reply.empty()) continue;
            if (reply.size() > 2 && (reply[2] & 0x02)) {  // truncated: retry over TCP
                auto full = query_tcp(upstream, query);
                if (!full.empty()) return full;
            }
            return reply;
        }
        return {};
    }

    std::vector<std::uint8_t> query_udp(const Upstream& upstream,
                                        const std::vector<std::uint8_t>& query) {
        std::vector<std::uint8_t> reply;
        for (const auto& resolved : resolve(upstream, SOCK_DGRAM)) {
            socket_t socket_fd = socket(resolved.family, SOCK_DGRAM, IPPROTO_UDP);
            if (socket_fd == kInvalidSocket) continue;
            ftlnet::set_timeout(socket_fd, kUpstreamTimeoutMs);
            if (sendto(socket_fd, reinterpret_cast<const char*>(query.data()),
                       static_cast<int>(query.size()), 0,
                       reinterpret_cast<const sockaddr*>(&resolved.address),
                       resolved.length) > 0) {
                std::vector<std::uint8_t> buffer(kMaxPacket);
                int received = recv(socket_fd, reinterpret_cast<char*>(buffer.data()),
                                    static_cast<int>(buffer.size()), 0);
                if (received >= 12) {
                    buffer.resize(static_cast<std::size_t>(received));
                    if (valid_reply(query, buffer)) reply = std::move(buffer);
                }
            }
            close_socket(socket_fd);
            if (!reply.empty()) break;
        }
        return reply;
    }

    std::vector<std::uint8_t> query_tcp(const Upstream& upstream,
                                        const std::vector<std::uint8_t>& query) {
        std::vector<std::uint8_t> reply;
        for (const auto& resolved : resolve(upstream, SOCK_STREAM)) {
            socket_t socket_fd = socket(resolved.family, SOCK_STREAM, IPPROTO_TCP);
            if (socket_fd == kInvalidSocket) continue;
            ftlnet::set_timeout(socket_fd, kUpstreamTimeoutMs);
            if (connect(socket_fd, reinterpret_cast<const sockaddr*>(&resolved.address),
                        resolved.length) == 0) {
                std::uint8_t prefix[2] = {static_cast<std::uint8_t>(query.size() >> 8),
                                          static_cast<std::uint8_t>(query.size() & 0xFF)};
                if (ftlnet::send_all(socket_fd, prefix, sizeof(prefix)) &&
                    ftlnet::send_all(socket_fd, query.data(), query.size())) {
                    std::uint8_t header[2] = {0, 0};
                    if (ftlnet::recv_all(socket_fd, header, sizeof(header))) {
                        std::size_t length = (static_cast<std::size_t>(header[0]) << 8) |
                                             static_cast<std::size_t>(header[1]);
                        if (length >= 12 && length <= 65535) {
                            std::vector<std::uint8_t> buffer(length);
                            if (ftlnet::recv_all(socket_fd, buffer.data(), length) &&
                                valid_reply(query, buffer))
                                reply = std::move(buffer);
                        }
                    }
                }
            }
            close_socket(socket_fd);
            if (!reply.empty()) break;
        }
        return reply;
    }

    // Upstreams are usually literal IP addresses, but resolving them (and
    // creating sockets) for every single query adds noticeable latency on
    // Windows. Cache the resolved addresses until the configuration reloads.
    std::vector<ResolvedUpstream> resolve(const Upstream& upstream, int socktype) {
        const std::string key = upstream.host + "|" + to_str(upstream.port) + "|" +
                                to_str(socktype);
        {
            std::lock_guard<std::mutex> lock(resolve_mutex_);
            auto found = resolved_.find(key);
            if (found != resolved_.end()) return found->second;
        }

        addrinfo hints{};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = socktype;
        addrinfo* result = nullptr;
        std::vector<ResolvedUpstream> entries;
        const std::string service = to_str(upstream.port);
        if (getaddrinfo(upstream.host.c_str(), service.c_str(), &hints, &result) == 0) {
            for (addrinfo* entry = result; entry != nullptr && entries.size() < 4;
                 entry = entry->ai_next) {
                if (entry->ai_addr == nullptr || entry->ai_addrlen > sizeof(sockaddr_storage))
                    continue;
                ResolvedUpstream resolved;
                std::memcpy(&resolved.address, entry->ai_addr, entry->ai_addrlen);
                resolved.length = static_cast<socklen_t>(entry->ai_addrlen);
                resolved.family = entry->ai_family;
                entries.push_back(resolved);
            }
            freeaddrinfo(result);
        }
        if (!entries.empty()) {
            std::lock_guard<std::mutex> lock(resolve_mutex_);
            resolved_[key] = entries;
        }
        return entries;
    }

    struct CacheEntry {
        std::vector<std::uint8_t> data;
        std::chrono::steady_clock::time_point expires;
        // Last moment this entry may be served stale by the cache optimizer.
        std::chrono::steady_clock::time_point stale_deadline;
        int rrtype = 0;
        bool stale = false;
    };

    enum class CacheResult { miss, fresh, stale };

    // Caller must hold cache_mutex_. Keeps the per-type counters in sync with
    // the cache contents; entries are dropped from the report when empty.
    void adjust_stats(int rrtype, long long valid_delta, long long stale_delta) {
        std::lock_guard<std::mutex> lock(state_.cache_stats_mutex);
        CacheTypeStats& stats = state_.cache_content[rrtype];
        stats.rrtype = rrtype;
        if (stats.name.empty()) stats.name = type_name(static_cast<std::uint16_t>(rrtype));
        stats.valid += valid_delta;
        stats.stale += stale_delta;
        if (stats.valid < 0) stats.valid = 0;
        if (stats.stale < 0) stats.stale = 0;
        if (stats.valid == 0 && stats.stale == 0) state_.cache_content.erase(rrtype);
    }

    // Caller must hold cache_mutex_. Expired entries are discarded first; only
    // when that does not free enough space is the cache cleared entirely.
    void make_room_locked() {
        if (cache_.size() < kDnsCacheLimit) return;
        const auto now = std::chrono::steady_clock::now();
        for (auto it = cache_.begin(); it != cache_.end();) {
            if (now >= it->second.expires) {
                adjust_stats(it->second.rrtype, it->second.stale ? 0 : -1,
                             it->second.stale ? -1 : 0);
                it = cache_.erase(it);
            } else {
                ++it;
            }
        }
        if (cache_.size() < kDnsCacheLimit) return;
        for (const auto& entry : cache_)
            adjust_stats(entry.second.rrtype, -1, entry.second.stale ? -1 : 0);
        state_.cache_evicted.fetch_add(cache_.size(), std::memory_order_relaxed);
        cache_.clear();
    }

    void erase_entry_locked(std::unordered_map<std::string, CacheEntry>::iterator it) {
        adjust_stats(it->second.rrtype, it->second.stale ? 0 : -1,
                     it->second.stale ? -1 : 0);
        cache_.erase(it);
    }

    CacheResult lookup_cache(const std::string& key, std::vector<std::uint8_t>& data,
                             int& stale_ttl) {
        std::lock_guard<std::mutex> lock(cache_mutex_);
        auto it = cache_.find(key);
        if (it == cache_.end()) return CacheResult::miss;
        const auto now = std::chrono::steady_clock::now();
        if (now < it->second.expires) {
            data = it->second.data;
            return CacheResult::fresh;
        }
        if (config_.cache_optimizer <= 0 || now >= it->second.stale_deadline) {
            erase_entry_locked(it);
            return CacheResult::miss;
        }
        if (!it->second.stale) {
            it->second.stale = true;
            adjust_stats(it->second.rrtype, -1, 1);
        }
        const long long remaining = std::chrono::duration_cast<std::chrono::seconds>(
                                        it->second.stale_deadline - now)
                                        .count();
        stale_ttl = static_cast<int>(
            std::min<long long>(kStaleServeTtl, std::max<long long>(1, remaining)));
        data = it->second.data;
        return CacheResult::stale;
    }

    void store_cache(const std::string& key, const std::vector<std::uint8_t>& data, int ttl,
                     int rrtype, int optimizer_seconds) {
        std::lock_guard<std::mutex> lock(cache_mutex_);
        auto existing = cache_.find(key);
        if (existing != cache_.end()) {
            adjust_stats(existing->second.rrtype, existing->second.stale ? 0 : -1,
                         existing->second.stale ? -1 : 0);
            cache_.erase(existing);
        }
        make_room_locked();
        const auto now = std::chrono::steady_clock::now();
        CacheEntry entry;
        entry.data = data;
        entry.rrtype = rrtype;
        entry.expires = now + std::chrono::seconds(ttl);
        entry.stale_deadline =
            entry.expires + std::chrono::seconds(std::max(0, optimizer_seconds));
        cache_[key] = std::move(entry);
        state_.cache_inserted.fetch_add(1, std::memory_order_relaxed);
        adjust_stats(rrtype, 1, 0);
    }

    // Moves newly expired entries into the stale bucket and drops entries whose
    // optimizer window has passed. Runs once per second from tick().
    void clear_cache() {
        std::lock_guard<std::mutex> lock(cache_mutex_);
        cache_.clear();
        std::lock_guard<std::mutex> stats_lock(state_.cache_stats_mutex);
        state_.cache_content.clear();
    }

    // Moves newly expired entries into the stale bucket and drops entries whose
    // optimizer window has passed. Runs once per second from tick().
    void sweep_cache() {
        std::lock_guard<std::mutex> lock(cache_mutex_);
        const auto now = std::chrono::steady_clock::now();
        for (auto it = cache_.begin(); it != cache_.end();) {
            if (!it->second.stale && now >= it->second.expires) {
                it->second.stale = true;
                adjust_stats(it->second.rrtype, -1, 1);
                ++it;
            } else if (it->second.stale && now >= it->second.stale_deadline) {
                erase_entry_locked(it++);
            } else {
                ++it;
            }
        }
    }

    void reap_refreshers() {
        while (!refreshers_.empty() &&
               refreshers_.front().wait_for(std::chrono::seconds(0)) ==
                   std::future_status::ready) {
            try {
                refreshers_.front().get();
            } catch (...) {
            }
            refreshers_.pop_front();
        }
    }

    // Refreshes an expired cache entry in the background so the stale answer is
    // returned immediately. At most one refresh per key is in flight.
    void refresh_cache(const std::string& key, const std::vector<std::uint8_t>& query,
                       int rrtype) {
        {
            std::lock_guard<std::mutex> lock(refresh_mutex_);
            if (refreshing_.size() >= kMaxConcurrentRefreshes) return;
            if (!refreshing_.insert(key).second) return;
        }
        const std::vector<std::string> upstreams = config_.upstreams;
        const int optimizer = config_.cache_optimizer;
        try {
            refreshers_.push_back(std::async(
                std::launch::async, [this, key, query, rrtype, upstreams, optimizer]() {
                    auto reply = forward_with(upstreams, query);
                    if (!reply.empty()) {
                        const int ttl = dns_message_ttl(reply);
                        if (ttl > 0)
                            store_cache(key, reply, std::min(ttl, 86400), rrtype, optimizer);
                    }
                    std::lock_guard<std::mutex> lock(refresh_mutex_);
                    refreshing_.erase(key);
                }));
        } catch (const std::exception& error) {
            log(cat("cache refresh launch failed for ", key, ": ", error.what()));
            std::lock_guard<std::mutex> lock(refresh_mutex_);
            refreshing_.erase(key);
        } catch (...) {
            log(cat("cache refresh launch failed for ", key));
            std::lock_guard<std::mutex> lock(refresh_mutex_);
            refreshing_.erase(key);
        }
    }

    FtlConfig config_;
    BlockingEngine& engine_;
    FtlState& state_;
    LocalRecords records_;
    std::vector<std::string> watch_;
    std::vector<std::filesystem::file_time_type> last_mtime_;
    std::unordered_map<std::string, CacheEntry> cache_;
    std::mutex cache_mutex_;
    std::mutex refresh_mutex_;
    std::unordered_set<std::string> refreshing_;
    std::deque<std::future<void>> refreshers_;
    std::chrono::steady_clock::time_point next_sweep_{};
    // Guards config_, the local record tables and the blocking engine against a
    // reload while worker threads are answering queries.
    std::shared_mutex reload_mutex_;
    std::atomic<bool> query_logging_{true};
    std::mutex resolve_mutex_;
    std::unordered_map<std::string, std::vector<ResolvedUpstream>> resolved_;
    // Adapter list behind interface_for(), guarded by interfaces_mutex_.
    std::vector<platform::NetworkAdapter> adapters_;
    std::mutex interfaces_mutex_;
    std::chrono::steady_clock::time_point next_interfaces_{};
    std::mutex queue_mutex_;
    std::condition_variable queue_cv_;
    std::deque<std::function<void()>> queue_;
    std::vector<std::thread> workers_;
    bool stopping_ = false;
};

// An empty `bind_address` is the wildcard address, i.e. every interface.
socket_t open_udp(int port, int family, const std::string& bind_address) {
    socket_t socket_fd = socket(family, SOCK_DGRAM, IPPROTO_UDP);
    if (socket_fd == kInvalidSocket) return kInvalidSocket;

    int yes = 1;
    setsockopt(socket_fd, SOL_SOCKET, SO_REUSEADDR,
#if defined(_WIN32)
               reinterpret_cast<const char*>(&yes),
#else
               &yes,
#endif
               sizeof(yes));
    if (family == AF_INET6) {
        int only_v6 = 1;
        setsockopt(socket_fd, IPPROTO_IPV6, IPV6_V6ONLY,
#if defined(_WIN32)
                   reinterpret_cast<const char*>(&only_v6),
#else
                   &only_v6,
#endif
                   sizeof(only_v6));
    }

    // Ask for the address each datagram was sent to. A wildcard socket cannot
    // tell which interface a query arrived on without it; a failed request is
    // not fatal, the query is then simply not attributed to an interface.
#if defined(_WIN32)
    int pktinfo = 1;
    setsockopt(socket_fd, family == AF_INET ? IPPROTO_IP : IPPROTO_IPV6,
               family == AF_INET ? IP_PKTINFO : IPV6_PKTINFO,
               reinterpret_cast<const char*>(&pktinfo), sizeof(pktinfo));
#elif defined(__linux__)
    int pktinfo = 1;
    setsockopt(socket_fd, family == AF_INET ? IPPROTO_IP : IPPROTO_IPV6,
               family == AF_INET ? IP_PKTINFO : IPV6_RECVPKTINFO, &pktinfo,
               sizeof(pktinfo));
#endif

    sockaddr_storage storage{};
    socklen_t length = 0;
    if (family == AF_INET) {
        auto* local = reinterpret_cast<sockaddr_in*>(&storage);
        local->sin_family = AF_INET;
        local->sin_port = htons(static_cast<unsigned short>(port));
        if (bind_address.empty()) {
            local->sin_addr.s_addr = htonl(INADDR_ANY);
        } else if (inet_pton(AF_INET, bind_address.c_str(), &local->sin_addr) != 1) {
            close_socket(socket_fd);
            return kInvalidSocket;
        }
        length = sizeof(sockaddr_in);
    } else {
        auto* local = reinterpret_cast<sockaddr_in6*>(&storage);
        local->sin6_family = AF_INET6;
        local->sin6_port = htons(static_cast<unsigned short>(port));
        if (bind_address.empty()) {
            local->sin6_addr = in6addr_any;
        } else if (inet_pton(AF_INET6, bind_address.c_str(), &local->sin6_addr) != 1) {
            close_socket(socket_fd);
            return kInvalidSocket;
        }
        length = sizeof(sockaddr_in6);
    }

    if (bind(socket_fd, reinterpret_cast<sockaddr*>(&storage), length) != 0) {
        close_socket(socket_fd);
        return kInvalidSocket;
    }
    return socket_fd;
}

// `bind_address` follows the same rule as open_udp: empty is every address.
socket_t open_tcp(int port, const std::string& bind_address) {
    socket_t socket_fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (socket_fd == kInvalidSocket) return kInvalidSocket;

    int yes = 1;
    setsockopt(socket_fd, SOL_SOCKET, SO_REUSEADDR,
#if defined(_WIN32)
               reinterpret_cast<const char*>(&yes),
#else
               &yes,
#endif
               sizeof(yes));

    sockaddr_in local{};
    local.sin_family = AF_INET;
    local.sin_port = htons(static_cast<unsigned short>(port));
    if (bind_address.empty()) {
        local.sin_addr.s_addr = htonl(INADDR_ANY);
    } else if (inet_pton(AF_INET, bind_address.c_str(), &local.sin_addr) != 1) {
        close_socket(socket_fd);
        return kInvalidSocket;
    }
    if (bind(socket_fd, reinterpret_cast<sockaddr*>(&local), sizeof(local)) != 0 ||
        listen(socket_fd, 16) != 0) {
        close_socket(socket_fd);
        return kInvalidSocket;
    }
    return socket_fd;
}

}  // namespace

ListenAddresses listen_addresses(const std::string& mode, const std::string& interface_name,
                                 const std::vector<platform::NetworkAdapter>& adapters) {
    ListenAddresses target;
    const std::string normalized = upper(trim(mode));
    // LOCAL and ALL have always taken the wildcard socket, and they keep it.
    if (normalized != "SINGLE" && normalized != "BIND") return target;

    const std::string wanted = trim(interface_name);
    for (const auto& adapter : adapters) {
        if (!iequals(adapter.name, wanted)) continue;
        for (const auto& address : adapter.addresses) {
            const std::string value = trim(address);
            if (value.empty()) continue;
            // A scope id (fe80::1%12) names the interface, not the address, and
            // binding needs it in a different form on every adapter.
            if (value.find('%') != std::string::npos) continue;
            if (iequals(value.substr(0, std::min<std::size_t>(value.size(), 5)), "fe80:"))
                continue;
            std::vector<std::string>& list =
                value.find(':') != std::string::npos ? target.v6 : target.v4;
            if (std::find(list.begin(), list.end(), value) == list.end())
                list.push_back(value);
        }
        break;
    }
    if (target.v4.empty() && target.v6.empty()) target.interface_missing = true;
    return target;
}

bool run_dns(const FtlConfig& config, BlockingEngine& engine, FtlState& state,
             const std::function<void()>& ready) {
    if (!ftlnet::ensure_sockets()) {
        std::cerr << "zanhole-FTL: unable to initialise the socket layer\n";
        state.running = false;
        return false;
    }

    // SINGLE and BIND name one interface; every other mode keeps the wildcard.
    // An empty target list means "every address", so the loop below then binds
    // exactly one wildcard socket per family as before.
    const ListenAddresses targets =
        listen_addresses(config.listening_mode, config.listening_interface,
                         platform::network_adapters());
    if (targets.interface_missing) {
        std::cerr << "zanhole-FTL: dns.listeningMode " << config.listening_mode
                  << " was given "
                  << (config.listening_interface.empty()
                          ? std::string("no interface")
                          : "interface \"" + config.listening_interface +
                                "\", which is not up")
                  << ": listening on every address instead\n";
    }
    const std::vector<std::string> v4_targets =
        targets.v4.empty() ? std::vector<std::string>{std::string()} : targets.v4;

    // Each listener remembers the address it was bound to: an empty one is the
    // wildcard, and the address is how a query is attributed to an interface.
    struct Listener {
        socket_t socket_fd;
        std::string address;
    };
    std::vector<Listener> udp_sockets;
    std::vector<Listener> tcp_sockets;
    // At boot the network stack, or a resolver that is still shutting down, can
    // hold UDP port 53 for a moment. Giving up on the first failure stops the
    // service, and every client pointed at it loses name resolution until the
    // service is started again, so keep trying for a bounded time instead.
    constexpr int kBindAttempts = 60;  // 60 * 500 ms = 30 s
    for (int attempt = 0; udp_sockets.empty() && attempt < kBindAttempts; ++attempt) {
        if (attempt > 0) {
            if (!state.running.load(std::memory_order_relaxed)) return true;
            if (attempt == 1)
                std::cout << "zanhole-FTL: UDP port " << config.dns_port
                          << " is busy, retrying for up to 30 seconds\n";
            std::this_thread::sleep_for(std::chrono::milliseconds(500));
        }
        for (const auto& address : v4_targets) {
            const socket_t socket_fd = open_udp(config.dns_port, AF_INET, address);
            if (socket_fd != kInvalidSocket) udp_sockets.push_back({socket_fd, address});
        }
    }
    if (udp_sockets.empty()) {
        std::cerr << "zanhole-FTL: cannot bind UDP port " << config.dns_port
                  << " (is another DNS server using it?)\n";
        state.running = false;
        return false;
    }
    // IPv6 stays optional, in every mode.
    std::size_t ipv6_bound = 0;
    for (const auto& address : targets.v6) {
        const socket_t socket_fd = open_udp(config.dns_port, AF_INET6, address);
        if (socket_fd == kInvalidSocket) continue;
        udp_sockets.push_back({socket_fd, address});
        ++ipv6_bound;
    }
    for (const auto& address : v4_targets) {
        const socket_t socket_fd = open_tcp(config.dns_port, address);
        if (socket_fd != kInvalidSocket) tcp_sockets.push_back({socket_fd, address});
    }
    if (tcp_sockets.empty())
        std::cerr << "zanhole-FTL: TCP DNS unavailable on port " << config.dns_port << "\n";

    DnsServer server(config, engine, state);
    std::cout << "zanhole-FTL: DNS server listening on port " << config.dns_port << " ("
              << (targets.v4.empty() ? std::string("every address")
                                     : "interface " + config.listening_interface)
              << ", UDP" << (ipv6_bound > 0 ? "+IPv6" : "") << ", TCP)\n";

    // Both protocols are bound and the server is about to answer, so this is
    // the earliest point where a Windows service really is running.
    if (ready) ready();

    while (state.running.load(std::memory_order_relaxed)) {
        fd_set readable;
        FD_ZERO(&readable);
#if !defined(_WIN32)
        int highest = 0;
#endif
        for (const Listener& listener : udp_sockets) {
            FD_SET(listener.socket_fd, &readable);
#if !defined(_WIN32)
            if (static_cast<int>(listener.socket_fd) > highest)
                highest = static_cast<int>(listener.socket_fd);
#endif
        }
        for (const Listener& listener : tcp_sockets) {
            FD_SET(listener.socket_fd, &readable);
#if !defined(_WIN32)
            if (static_cast<int>(listener.socket_fd) > highest)
                highest = static_cast<int>(listener.socket_fd);
#endif
        }

        timeval timeout{};
        timeout.tv_sec = 0;
        timeout.tv_usec = 200000;
#if defined(_WIN32)
        int ready = select(0, &readable, nullptr, nullptr, &timeout);
#else
        int ready = select(highest + 1, &readable, nullptr, nullptr, &timeout);
#endif
        if (ready > 0) {
            for (const Listener& listener : tcp_sockets)
                if (FD_ISSET(listener.socket_fd, &readable))
                    server.process_tcp(listener.socket_fd, listener.address);
            for (const Listener& listener : udp_sockets)
                if (FD_ISSET(listener.socket_fd, &readable))
                    server.process_udp(listener.socket_fd, listener.address);
        }
        server.tick();
    }

    std::cout << "zanhole-FTL: DNS server stopping\n";
    for (const Listener& listener : udp_sockets) close_socket(listener.socket_fd);
    for (const Listener& listener : tcp_sockets) close_socket(listener.socket_fd);
    return true;
}

}  // namespace zanhole
