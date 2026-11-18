// C++ Zan-hole FTL substitute: DNS filtering engine and local REST API.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#pragma once

#include <array>
#include <atomic>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <regex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "zanhole/platform.hpp"

namespace zanhole {

struct LocalHostRecord {
    std::string address;
    std::vector<std::string> names;
};

// One dhcp.hosts entry: the MAC address, the IPv4 address that machine always
// receives and an optional hostname. The DNS side answers the hostname too.
struct DhcpReservation {
    std::string hardware;  // aa:bb:cc:dd:ee:ff, lower case
    std::string address;   // DHCPv4 address in text form
    std::string hostname;  // empty when the entry assigns no name
};
bool parse_dhcp_reservation(std::string record, DhcpReservation& reservation);

struct LocalCnameRecord {
    std::string name;
    std::string target;
    int ttl = 0;
};

// Parses one dns.hosts entry ("address name [name...]", a '#' starts a
// comment). Returns false when the address is not a valid IPv4/IPv6 address or
// no name is left: such a record would be listed in the UI but could never
// answer a query.
bool parse_local_host(std::string record, LocalHostRecord& host);
// Static DHCP assignments carry the hostname and address for a machine in
// dnsmasq's [hwaddr][,id:..][,set:..][,tag:..][,ipaddr][,hostname][,lease_time]
// syntax. Only the pair that DNS can answer is kept.
bool parse_dhcp_host(std::string record, LocalHostRecord& host);
// One line of a dnsmasq lease file: expiry mac ip hostname clientid. Expired
// leases and clients that sent no hostname are ignored. The hardware address is
// reported through `hardware` when the caller asks for it.
bool parse_dhcp_lease(std::string line, long long now, LocalHostRecord& host,
                      long long* expires = nullptr, std::string* hardware = nullptr);

// Parsed form of Zan-hole's webserver.port setting ("80", "443s", ...).
struct ApiPort {
    int port = 80;
    bool tls = false;
    // "80o" marks a port as optional: it is skipped when it cannot be bound
    // instead of taking the web server down.
    bool optional = false;
};

ApiPort parse_webserver_port(const std::string& value);
// Every listener named by the setting, in the order given: the value may list
// several ports ("80o,443os") so the interface answers on HTTP and HTTPS.
std::vector<ApiPort> parse_webserver_ports(const std::string& value);

struct FtlConfig {
    int dns_port = 53;
    // dns.listeningMode: ALL and LOCAL accept on every address, SINGLE and BIND
    // listen on dns.interface alone. The name is a Windows friendly name, as the
    // adapter list shows it.
    std::string listening_mode = "LOCAL";
    std::string listening_interface;
    int api_port = 80;
    bool api_tls = false;
    // All web listeners; api_port/api_tls above are the first of them.
    std::vector<ApiPort> api_ports;
    std::string tls_cert;
    bool blocking = true;
    std::string blocking_mode = "NULL";  // NULL, IP, NXDOMAIN, NODATA, IP-NODATA-AAAA
    std::string blocking_ipv4 = "0.0.0.0";
    std::string blocking_ipv6 = "::";
    int block_ttl = 2;
    // Maximum number of seconds an expired (stale) cache entry may still be
    // served by the cache optimizer while it is refreshed in the background.
    // Zero disables the optimizer.
    int cache_optimizer = 3600;
    std::vector<std::string> upstreams;
    std::string password;
    bool query_logging = true;
    // SNTP server (ntp.ipv4.active). Off unless an administrator enables it, so
    // the Windows Time service keeps port 123 by default.
    bool ntp_active = false;
    int ntp_port = 123;
    // DHCPv4 server (dhcp.active). Addresses stay as text here because that is
    // how zanhole.toml stores them; the server parses them when it starts.
    bool dhcp_active = false;
    int dhcp_port = 67;
    std::string dhcp_start;
    std::string dhcp_end;
    std::string dhcp_router;
    std::string dhcp_netmask;
    std::string dhcp_domain;
    long long dhcp_lease_time = 86400;
    bool dhcp_ignore_unknown = false;
    bool dhcp_logging = false;
    std::string dhcp_lease_file;
    std::vector<std::string> dhcp_hosts;
    // DHCPv6 (dhcp.ipv6). The range is explicit because Zan-hole does not send
    // Router Advertisements: the router has to point clients here.
    bool dhcp_ipv6 = false;
    int dhcp_ipv6_port = 547;
    std::string dhcp_ipv6_start;
    std::string dhcp_ipv6_end;
    std::string dhcp_ipv6_lease_file;
    std::vector<LocalHostRecord> local_hosts;
    std::vector<LocalCnameRecord> local_cnames;
    // Addresses assigned to this computer (loopback included). The Zan-hole's
    // own names answer loopback addresses to local clients and these addresses
    // to every other client.
    std::vector<std::string> local_addresses;
};

struct DnsQuestion;

// Answers a query from the local sources only: Local DNS Records, static DHCP
// assignments, local CNAMEs, the system hosts file and - weakest - unexpired
// DHCP lease hostnames. Names that resolve only to loopback are this machine:
// loopback clients get the loopback address, all other clients get the
// machine's IPv4 LAN address. The DNS server asks this before blocking and
// forwarding, so a name with an explicit record never falls through to a lease
// or to the upstreams.
class LocalRecords {
  public:
    void load(const FtlConfig& config);
    // Adds records from hosts-file content (one "address name [name...]" per
    // line, '#' starts a comment). Names with an explicit record are kept.
    void load_hosts(const std::string& content);
    void load_leases(const std::string& lease_file, long long now);
    // Empty when the name is not known locally at all. `local_client` selects
    // the loopback answer for the machine's own names; other clients receive
    // the configured LAN addresses instead.
    std::vector<std::uint8_t> reply(const std::vector<std::uint8_t>& packet,
                                    const DnsQuestion& question, long long now,
                                    bool local_client = true) const;
    bool empty() const;

  private:
    std::unordered_map<std::string, std::vector<std::string>> a_;
    std::unordered_map<std::string, std::vector<std::string>> aaaa_;
    std::unordered_map<std::string, LocalCnameRecord> cnames_;
    std::unordered_set<std::string> names_;
    // Names that resolve only to loopback, answered with the machine's LAN
    // addresses to clients that are not using loopback themselves.
    std::unordered_set<std::string> local_host_names_;
    std::vector<std::string> lan_v4_;
    std::unordered_map<std::string, std::vector<std::string>> lease_a_;
    std::unordered_map<std::string, std::vector<std::string>> lease_aaaa_;
    std::unordered_map<std::string, long long> lease_expiry_;
};

// What Zan-hole knows about a client address without being told: the first name
// of a Local DNS Record or static DHCP assignment for it, the hostname of an
// unexpired lease, and the MAC address that lease reports. Either part may be
// empty. An explicit record beats a lease handing out the same address.
struct LocalClientIdentity {
    std::string name;
    std::string hardware;  // aa:bb:cc:dd:ee:ff, as the lease file writes it
};

// Identities for the client addresses that need no assignment. Addresses stay
// in the text form they are stored in, which is how the query log reports its
// clients.
std::unordered_map<std::string, LocalClientIdentity> local_clients(
    const std::vector<LocalHostRecord>& hosts, const std::string& lease_file, long long now);

// True when `address` is inside `subnet`, given in CIDR notation. A value with
// no prefix length is not a subnet: the client table accepts plain addresses
// too, and those are matched exactly.
bool address_in_subnet(const std::string& address, const std::string& subnet);

// Name of the adapter that owns `address`, or empty when no adapter does. Used
// to attribute a query to the interface it arrived on, so a client entry keyed
// by an interface (":eth0") can name the client.
// True for an adapter that no query from the network can arrive on: loopback,
// a Teredo tunnel, or an adapter that currently has no address at all.
bool adapter_is_pseudo(const platform::NetworkAdapter& adapter);

std::string interface_for_address(const std::vector<platform::NetworkAdapter>& adapters,
                                  const std::string& address);


// Returns an empty string when the configured TLS certificate path is usable.
// An empty path is valid and selects the generated self-signed certificate.
std::string tls_certificate_problem(const std::string& path);

constexpr std::size_t kQueryHistoryLimit = 2000;
constexpr std::size_t kMinQueryHistoryLimit = 100;
constexpr std::size_t kMaxQueryHistoryLimit = 1000000;
constexpr std::size_t kDnsCacheLimit = 4096;

// database.maxHistory, clamped to the range the web interface accepts. Falls
// back to kQueryHistoryLimit when the key is missing or not a number.
std::size_t configured_history_limit();

class QueryStore;

// One entry in the query log shown by the web dashboard. The ring is also
// mirrored to a dependency-free JSONL sidecar so it survives service restarts,
// and copied into zanhole-FTL.db for the long-term pages.
struct QueryRecord {
    long long timestamp = 0;
    std::string domain;
    std::string client;
    // Interface the query arrived on, or empty when the platform does not
    // report the address a datagram was sent to. Client entries keyed by an
    // interface (":eth0") are matched against it.
    std::string interface_name;
    std::string type;
    std::string status;  // blocked, cached, forwarded, failed, answered
    std::string rule;
    long long duration_ms = 0;
};

// True when a query matches the web interface's "upstream" filter. Besides a
// resolver address, that filter accepts "blocklist" and "cache", which select
// queries by their state; the dashboard's blocked-query card links with
// upstream=blocklist.
bool query_matches_upstream(const QueryRecord& record, const std::string& filter);

// Live DNS cache entries per record type, reported by /api/info/metrics.
struct CacheTypeStats {
    int rrtype = 0;
    std::string name;
    long long valid = 0;
    long long stale = 0;
};

// DNS activity for the current local day, shown on the root page. The counters
// are incremented for every query, so they neither fall behind when the
// 2000-record history ring drops old entries nor reset when the log is cleared.
struct DayTotals {
    long long start = 0;
    unsigned long long queries = 0;
    unsigned long long blocked = 0;
    // The same day split into clock hours, so the control panel can show the
    // shape of the day without depending on how much of the query ring is left.
    std::array<unsigned long long, 24> hour_queries{};
    std::array<unsigned long long, 24> hour_blocked{};
};

struct FtlState {
    // Long-term query storage; null when SQLite is unavailable. The owner is
    // run_engine, which keeps it alive for the whole engine lifetime.
    QueryStore* query_store = nullptr;
    std::atomic<bool> blocking{true};
    std::atomic<bool> running{true};
    std::atomic<bool> reload{false};
    std::atomic<unsigned long long> queries{0};
    std::atomic<unsigned long long> blocked{0};
    std::atomic<unsigned long long> cached{0};
    std::atomic<unsigned long long> forwarded{0};
    // Replies answered from local data (including cache and blocking), replies
    // that never arrived from upstream, and cache bookkeeping counters.
    std::atomic<unsigned long long> local_replies{0};
    std::atomic<unsigned long long> unanswered{0};
    std::atomic<unsigned long long> cache_inserted{0};
    std::atomic<unsigned long long> cache_evicted{0};
    // Replies served from an expired cache entry by the cache optimizer.
    std::atomic<unsigned long long> cache_optimized{0};
    // Totals behind the dashboard. They are seeded from the restored history at
    // startup and only ever incremented, so clearing the query log does not
    // reset what the dashboard reports.
    std::atomic<unsigned long long> lifetime_queries{0};
    std::atomic<unsigned long long> lifetime_blocked{0};
    std::atomic<unsigned long long> lifetime_cached{0};
    std::atomic<unsigned long long> lifetime_forwarded{0};
    std::atomic<unsigned long long> lifetime_local_replies{0};
    std::atomic<unsigned long long> lifetime_unanswered{0};
    std::mutex cache_stats_mutex;
    std::unordered_map<int, CacheTypeStats> cache_content;
    std::mutex log_mutex;
    std::mutex history_mutex;
    std::mutex day_mutex;
    DayTotals day;
    std::mutex history_file_mutex;
    std::mutex network_mutex;
    std::deque<QueryRecord> history;
    // Number of records kept in the ring; database.maxHistory at startup and
    // whenever the setting changes.
    std::size_t history_limit = kQueryHistoryLimit;
    // Refcounts behind the unique-domain and unique-client tiles, kept in step
    // with the ring so /api/stats/summary never rescans the whole history.
    std::unordered_map<std::string, std::size_t> history_domains;
    std::unordered_map<std::string, std::size_t> history_clients;
    std::unordered_set<std::string> ignored_networks;
    std::string api_url;
};

FtlConfig load_ftl_config();

// Persistent query history (JSONL, last 2000 records).
std::string query_history_file();
void load_query_history(FtlState& state);
void append_query_history(FtlState& state, const QueryRecord& record);

// Drops the in-memory and on-disk query history. Returns the number of
// records that were removed so the web interface can report it.
std::size_t clear_query_history(FtlState& state);

// Appends a record to the in-memory ring, trimming the oldest entries while
// keeping the unique-domain and unique-client counts current.
void append_history_record(FtlState& state, const QueryRecord& record);

// Changes the ring size and trims the oldest records when it shrinks.
void set_history_limit(FtlState& state, std::size_t limit);

// Counts one query for the root page's "today" tiles, rolling the counters
// over at local midnight.
void count_day_query(FtlState& state, bool blocked);
DayTotals day_totals(FtlState& state);

// Day and lifetime counters are saved next to the query history because the
// 2000-record ring cannot restore totals it has already dropped. The file is
// rewritten periodically and at shutdown, so a restart keeps today's tiles and
// the dashboard totals.
std::string query_counters_file();
void load_query_counters(FtlState& state);
void save_query_counters(FtlState& state);

// Number of distinct domains and clients in the ring (constant time).
std::size_t history_unique_domains(FtlState& state);
std::size_t history_unique_clients(FtlState& state);

// ---------------------------------------------------------------------------
// Blocking
// ---------------------------------------------------------------------------
std::string normalize_domain(std::string_view domain);

struct SearchHit {
    std::string domain;
    bool allow = false;
    bool gravity = false;
};

class BlockingEngine {
  public:
    struct Match {
        bool blocked = false;
        std::string rule;
    };

    // Loads gravity.db (when sqlite3 is available) and the optional plain-text
    // blocklist at <config_dir>/blocklist.txt.
    void load(const FtlConfig& config);
    Match check(const std::string& domain) const;
    // Group-aware check. An empty client means "apply every rule" (used by
    // callers that have no client context, e.g. the search endpoint).
    Match check(const std::string& domain, const std::string& client) const;

    // Public helpers (also used by the tests).
    void add_block(const std::string& domain);          // gravity-style, covers subdomains
    void add_exact_block(const std::string& domain);    // domainlist type 1
    void add_allow(const std::string& domain);          // domainlist type 0
    void add_regex(const std::string& pattern, bool allow);

    std::size_t block_count() const;
    bool empty() const;
    std::vector<SearchHit> search(const std::string& domain, bool partial,
                                  std::size_t max_results) const;

    // Persistent list management. `type` matches the gravity domainlist
    // schema: 0 = allow exact, 1 = deny exact, 2 = allow regex, 3 = deny regex.
    std::vector<std::string> list(int type) const;
    bool add(const std::string& rule, int type);
    bool remove(const std::string& rule, int type);

  private:
    std::unordered_set<std::string> exact_block_;
    std::unordered_set<std::string> exact_allow_;
    // Manually denylisted domains. A denylist entry blocks the site, i.e. the
    // domain itself and all of its subdomains, exactly like a gravity entry.
    std::unordered_set<std::string> deny_suffix_;
    std::vector<std::string> suffix_block_;
    std::unordered_set<std::string> suffix_block_set_;
    std::vector<std::pair<std::string, std::regex>> regex_block_;
    std::vector<std::pair<std::string, std::regex>> regex_allow_;
    // Group assignments are only stored when they differ from the default
    // group 0, which keeps per-domain memory use negligible on normal setups.
    std::unordered_map<std::string, std::vector<int>> rule_groups_;
    std::unordered_map<std::string, std::vector<int>> client_groups_;
    bool group_filtering_ = false;
    mutable std::mutex mutex_;

    void clear_unlocked();
    void add_block_unlocked(const std::string& domain);
    void add_exact_block_unlocked(const std::string& domain);
    void add_allow_unlocked(const std::string& domain);
    void add_regex_unlocked(const std::string& pattern, bool allow);
    std::vector<SearchHit> search_unlocked(const std::string& domain, bool partial,
                                           std::size_t max_results) const;
};

// ---------------------------------------------------------------------------
// DNS messages
// ---------------------------------------------------------------------------
struct DnsQuestion {
    std::string name;
    std::uint16_t type = 0;
    std::uint16_t qclass = 0;
    std::size_t end = 12;
};

bool parse_dns_question(const std::vector<std::uint8_t>& packet, DnsQuestion& question);

// Builds a reply reusing the query header and question. Records are encoded
// with a compression pointer to the question name.
std::vector<std::uint8_t> build_dns_response(const std::vector<std::uint8_t>& query,
                                             const DnsQuestion& question, int rcode,
                                             const std::vector<std::string>& a_records,
                                             const std::vector<std::string>& aaaa_records,
                                             const std::vector<std::string>& txt_records,
                                             int ttl);

// Builds a reply containing a single CNAME record for local CNAME entries.
std::vector<std::uint8_t> build_dns_cname_response(const std::vector<std::uint8_t>& query,
                                                   const DnsQuestion& question,
                                                   const std::string& target, int ttl);

// Minimum TTL across A/AAAA/CNAME/TXT answers, or 0 when there is none.
int dns_message_ttl(const std::vector<std::uint8_t>& packet);

// Rewrites the TTL of every answer/authority/additional record in a DNS
// response (EDNS OPT records are left untouched). Returns the number of
// records that were changed.
int dns_rewrite_ttl(std::vector<std::uint8_t>& packet, int ttl);

// ---------------------------------------------------------------------------
// Servers
// ---------------------------------------------------------------------------
class ApiServer {
  public:
    ApiServer(const FtlConfig& config, BlockingEngine& engine, FtlState& state);
    ~ApiServer();

    bool start();
    void stop();
    const std::string& url() const;

  private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// Hidden entry point for the dashboard's service controls
// (`zanhole-FTL __service-control <stop|restart> <name>`): stops the Windows
// service and, for a restart, waits for it to stop before starting it again.
// The service cannot restart itself because stopping it ends this process.
int run_service_control_helper(const std::string& action, const std::string& name);

// The addresses the DNS sockets bind to. Both lists empty means the wildcard
// address, which is what ALL and LOCAL use.
struct ListenAddresses {
    std::vector<std::string> v4;
    std::vector<std::string> v6;
    // SINGLE or BIND asked for an interface that is not up or has no address it
    // can be bound to: the caller listens on every address and says so instead
    // of serving nobody.
    bool interface_missing = false;
};

// Resolves dns.listeningMode and dns.interface against the adapters that are up.
// Link-local IPv6 addresses are left out: binding one needs a scope id that the
// address text does not carry.
ListenAddresses listen_addresses(const std::string& mode, const std::string& interface_name,
                                 const std::vector<platform::NetworkAdapter>& adapters);

// Runs the UDP/TCP DNS server until state.running becomes false.
// Serves DNS until `state.running` is cleared. Returns false when the server
// could not start (socket layer or the DNS port), which the service reports to
// Windows as a failure so its recovery actions can restart it.
// `ready` runs once the DNS sockets are bound and the server is about to serve,
// which is the moment a Windows service may report SERVICE_RUNNING: the web
// sockets are already bound by then, and the installer and GUI act on that
// state by pointing the adapters here.
bool run_dns(const FtlConfig& config, BlockingEngine& engine, FtlState& state,
             const std::function<void()>& ready = {});

}  // namespace zanhole
