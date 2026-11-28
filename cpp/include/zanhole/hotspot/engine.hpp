// The hotspot engine: applies settings through the Windows mobile hotspot API
// and reports what Windows is actually broadcasting.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#pragma once

#include "zanhole/hotspot/common.hpp"

namespace hotspot {
namespace engine {

struct ApplyResult {
    bool ok = false;
    Status status;
    std::wstring error;
};

// Applies the configuration and starts the hotspot.
ApplyResult apply(const Config& config);

// Stops the hotspot.
bool stop(std::wstring& error);

// Reads the current state without changing anything.
bool query(Status& status);

// Reads which bands and security kinds the adapter supports.
bool query_caps(Caps& caps);

// "Wi-Fi \"HomeNet\"" or "Ethernet (Intel ...)", for the sharing card.
std::wstring upstream_name();

}  // namespace engine
}  // namespace hotspot
