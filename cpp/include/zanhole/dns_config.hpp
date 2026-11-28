// DNS configuration check: finds adapters that do not send their queries to
// Zan-hole and repairs the settings Windows lets us change.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#pragma once

#include <string>
#include <vector>

namespace zanhole {
namespace dnsconf {

// Windows answers with three deprecated site-local IPv6 addresses when an
// interface has no IPv6 resolver of its own:
//   fec0:0:0:ffff::1, fec0:0:0:ffff::2, fec0:0:0:ffff::3
// Nothing listens on them, so they are placeholders and never a configured
// resolver. A scope index (%1) names the interface and is ignored.
bool is_placeholder_server(const std::string& server);

// Drops the placeholders, keeping the order of the remaining servers.
std::vector<std::string> without_placeholders(const std::vector<std::string>& servers);

// One adapter and the resolvers Windows reports for it.
struct Adapter {
    std::string name;
    std::string description;
    bool connected = false;
    bool default_route = false;  // carries a gateway, so it is a real path out
    bool loopback = false;       // the pseudo adapter Windows keeps for 127.0.0.1
    std::vector<std::string> v4;
    std::vector<std::string> v6;

    // Both families, IPv4 first, without duplicates. This is what Windows has
    // configured, placeholders included, so a report can show it unchanged.
    std::vector<std::string> configured_servers() const;

    // The same list without the placeholders: the servers that can answer.
    std::vector<std::string> servers() const;
};

// The resolvers of one adapter as a single line for a report. An adapter with
// only placeholders reads as having no DNS server, because it has none.
std::string server_text(const Adapter& adapter);

enum class Status {
    ok,           // this Zan-hole answers first in every family and a fallback
                  // answers when it does not
    no_fallback,  // Zan-hole is the only resolver: if the service stops or is
                  // disabled, this computer has no DNS at all
    no_servers,   // no usable resolver: DHCP, the router or another adapter decides
                  // (a set of Windows placeholder addresses is this state)
    foreign,      // real resolvers, none of them is Zan-hole
    mixed,        // Zan-hole is listed, but another resolver is asked first
};

const char* status_text(Status status);

// Classifies one adapter. `local_addresses` are this computer's own addresses
// (loopback included); a resolver that matches one of them is Zan-hole. The
// resolvers are compared in the order Windows asks them, per address family, so
// a backup behind Zan-hole (what `zanhole dns --set --backup` installs) is fine.
Status classify(const Adapter& adapter, const std::vector<std::string>& local_addresses);

struct Issue {
    std::string adapter;
    Status status = Status::ok;
    std::vector<std::string> servers;  // as currently configured
    std::string problem;               // one sentence for the report
    bool fix_v4 = false;               // the IPv4 setting has to change
    bool fix_v6 = false;               // the IPv6 setting has to change

    bool fixable() const { return fix_v4 || fix_v6; }
};

// One line for `zanhole status` and `zanhole dns`: the adapter with the resolvers
// it uses, then what is wrong with them. The problem is left out when there is
// none, so the same call describes a healthy adapter too.
std::string issue_text(const Adapter& adapter, const Issue& issue);

// The status command's list: one line per adapter that needs attention, in the
// order the adapters were passed in. Empty when every adapter with a resolver
// sends it to Zan-hole.
std::vector<std::string> issue_lines(const std::vector<Adapter>& adapters,
                                     const std::vector<std::string>& local_addresses);

// Every adapter that needs attention, in the order they were passed in.
std::vector<Issue> scan(const std::vector<Adapter>& adapters,
                        const std::vector<std::string>& local_addresses);

struct Command {
    std::vector<std::string> argv;
    // The command as it can be pasted into a terminal, with the adapter name
    // quoted. `argv` is what gets run, so no shell sees the name.
    std::string text() const;
};

// The resolvers this port installs on an adapter: this Zan-hole first, then a
// backup that keeps answering when Zan-hole is down. An empty backup is left
// out, and an empty primary leaves that address family alone.
struct ResolverList {
    std::string primary_v4 = "127.0.0.1";
    std::string backup_v4;
    std::string primary_v6 = "::1";
    std::string backup_v6;

    // The servers in the order they are configured, without the empty entries.
    std::vector<std::string> servers() const;

    // The list for a report ("127.0.0.1, 1.1.1.1, ::1").
    std::string text() const;
};

// The list both commands install: this Zan-hole first and Cloudflare behind it
// in both families (`1.1.1.1` and `2606:4700:4700::1111`). `zanhole dns --set`
// starts from it and `fix_commands` adds its backups, so the two paths cannot
// disagree about the fallback.
ResolverList default_resolvers();

// True when `value` is an IPv4 (ipv6 == false) or IPv6 address literal that can
// be used as a resolver. Host names are refused: a resolver is contacted for
// every lookup, so it must not need a lookup of its own to be found.
bool is_resolver_address(const std::string& value, bool ipv6);

// The netsh commands that make one adapter use this list. The primary is set,
// replacing what was configured, and the backup is added as the second server,
// so Windows only falls back to it when Zan-hole does not answer.
std::vector<Command> set_commands(const std::string& adapter, const ResolverList& list);

// The netsh commands that repair one issue: a family that starts somewhere else
// is pointed at this Zan-hole, and the fallback in `resolvers` is added behind
// it; a family that already starts at Zan-hole only gains that fallback. An
// empty backup (`--backup none`) adds nothing, so an adapter deliberately left
// with Zan-hole alone is not rewritten. Empty when there is nothing to change
// (for example the placeholder addresses Windows lists by itself).
std::vector<Command> fix_commands(const Issue& issue,
                                  const ResolverList& resolvers = default_resolvers());

// Why a fix cannot run without administrator rights. Worded once so the CLI and
// the web panel refuse for the same reason; each adds the step that fits it.
extern const char* const fix_needs_elevation;

// The two lines `zanhole dns --fix` prints when it may not change anything, or an
// empty string when the fix may run. It takes the facts it acts on instead of
// reading the machine, so a machine with no adapters and no administrator rights
// can still test the rule; `rerun` is what the user typed after `zanhole dns`.
std::string fix_refusal_text(bool dry_run, int fixable, bool admin, const std::string& rerun);

// This computer's adapters, including the ones that are down right now.
std::vector<Adapter> adapters();

// Empties the DNS resolver cache so changed settings take effect at once.
bool flush_cache();

}  // namespace dnsconf
}  // namespace zanhole
