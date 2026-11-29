// The hotspot engine: applies settings through the Windows mobile hotspot API
// and reports what Windows is actually broadcasting.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#pragma once

#include "zanhole/hotspot/common.hpp"

#include <vector>

namespace hotspot {
namespace engine {

// A connection the hotspot can share, and a Wi-Fi adapter it can broadcast
// from.  Both are identified by the adapter GUID Windows uses.
struct Source {
    std::wstring id;
    std::wstring name;
    std::wstring kind;  // wifi | ethernet | mobile
    bool current = false;
};

struct Adapter {
    std::wstring id;
    std::wstring name;
};

struct ApplyResult {
    bool ok = false;
    Status status;
    std::wstring error;
    // Something the user should know although the apply succeeded, such as
    // Windows refusing to store its own copy of the settings.  Empty when there
    // is nothing.
    std::wstring warning;
};

// Applies the configuration and starts the hotspot.
ApplyResult apply(const Config& config);

// Stops the hotspot.
bool stop(std::wstring& error);

// Reads the current state without changing anything.
bool query(Status& status);

// Reads which bands and security kinds the adapter supports.
bool query_caps(Caps& caps);

// Lists the connected sharing candidates and the Wi-Fi adapters that can
// broadcast.  These are the choices the Windows Settings page offers.
bool query_sources(std::vector<Source>& sources, std::wstring& error);
bool query_adapters(std::vector<Adapter>& adapters, std::wstring& error);

// "Wi-Fi \"HomeNet\"" or "Ethernet (Intel ...)", for the sharing card.
std::wstring upstream_name();

}  // namespace engine
}  // namespace hotspot
