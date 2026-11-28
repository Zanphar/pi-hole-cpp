// Embedded Zan-hole v6 web interface assets.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/web_admin.hpp"

#include <unordered_map>
#include <string>

#if defined(_WIN32)
#include <windows.h>
#endif

namespace zanhole {

namespace {

const std::unordered_map<std::string, int>& asset_ids() {
    static const std::unordered_map<std::string, int> values = {
#include "zanhole/web_assets.inc"
    };
    return values;
}

}  // namespace

std::optional<std::string> web_asset(std::string_view path) {
    if (path.empty() || path.find("..") != std::string_view::npos ||
        path.front() == '/' || path.front() == '\\') {
        return std::nullopt;
    }
#if defined(_WIN32)
    const auto found = asset_ids().find(std::string(path));
    if (found == asset_ids().end()) return std::nullopt;
    HRSRC resource = FindResourceA(GetModuleHandleA(nullptr),
                                   MAKEINTRESOURCEA(found->second), RT_RCDATA);
    if (resource == nullptr) return std::nullopt;
    const DWORD size = SizeofResource(GetModuleHandleA(nullptr), resource);
    HGLOBAL loaded = LoadResource(GetModuleHandleA(nullptr), resource);
    if (loaded == nullptr) return std::nullopt;
    const void* data = LockResource(loaded);
    if (data == nullptr) return std::nullopt;
    return std::string(static_cast<const char*>(data), static_cast<std::size_t>(size));
#else
    (void)path;
    return std::nullopt;
#endif
}

const char* web_admin_html() {
    static const std::string page = [] {
        auto asset = web_asset("index.html");
        return asset ? *asset : std::string();
    }();
    return page.c_str();
}

}  // namespace zanhole
