// Headless watchdog started at sign-in, and the command line entry points.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/hotspot/watch.hpp"

#include "zanhole/hotspot/common.hpp"
#include "zanhole/hotspot/config.hpp"
#include "zanhole/hotspot/engine.hpp"

#include <algorithm>
#include <string>

namespace hotspot {
namespace {

std::wstring state_text(State state) {
    switch (state) {
        case State::On: return L"on";
        case State::Off: return L"off";
        case State::Transitioning: return L"starting";
        default: return L"unknown";
    }
}

std::wstring status_text(const Status& status) {
    std::wstring text;
    text += L"state=" + state_text(status.state) + L"\r\n";
    text += L"ssid=" + status.ssid + L"\r\n";
    text += L"clients=" + std::to_wstring(status.clients) + L"\r\n";
    text += L"maxclients=" + std::to_wstring(status.max_clients) + L"\r\n";
    text += L"no_network=" + std::wstring(status.no_network ? L"1" : L"0") + L"\r\n";
    return text;
}

void print_text(const std::wstring& text) {
    std::size_t start = 0;
    while (start < text.size()) {
        const std::size_t end = text.find(L"\r\n", start);
        const std::size_t stop = end == std::wstring::npos ? text.size() : end;
        if (stop > start) write_stdout(text.substr(start, stop - start));
        if (end == std::wstring::npos) break;
        start = end + 2;
    }
}

void print_status(const Status& status) { print_text(status_text(status)); }

}  // namespace

int run_watch() {
    // One watchdog per machine, whatever the task scheduler or a curious user
    // starts.
    HANDLE guard = CreateMutexW(nullptr, TRUE, L"Global\\HotspotControlWatcher");
    if (guard && GetLastError() == ERROR_ALREADY_EXISTS) {
        CloseHandle(guard);
        return 0;
    }

    log_line(L"watchdog: started");

    int failures = 0;
    for (;;) {
        const Config config = load_config();
        if (!config.autostart) {
            log_line(L"watchdog: automatic start is off, exiting");
            break;
        }
        if (config.passphrase.empty()) {
            log_line(
                L"watchdog: the saved password cannot be read here, open the Hotspot area to enter it");
            break;
        }
        if (!desired_on()) {
            std::wstring error;
            engine::stop(error);
            log_line(L"watchdog: stopped on request");
            break;
        }

        Status status;
        const bool known = engine::query(status);
        if (!known || status.state != State::On) {
            const engine::ApplyResult result = engine::apply(config);
            if (result.ok) {
                log_line(L"watchdog: hotspot is running");
                failures = 0;
            } else {
                log_line(L"watchdog: " + result.error);
                ++failures;
            }
        }

        const int wait_ms = failures > 0 ? std::min(60000, 5000 * failures) : 15000;
        bool stopped = false;
        for (int elapsed = 0; elapsed < wait_ms; elapsed += 500) {
            Sleep(500);
            if (!desired_on()) {
                stopped = true;
                break;
            }
        }
        if (stopped) {
            std::wstring error;
            engine::stop(error);
            log_line(L"watchdog: stopped on request");
            break;
        }
    }

    log_line(L"watchdog: finished");
    if (guard) {
        ReleaseMutex(guard);
        CloseHandle(guard);
    }
    return 0;
}

int run_apply(std::wstring* report) {
    const Config config = load_config();
    set_desired(true);
    const engine::ApplyResult result = engine::apply(config);
    std::wstring text;
    int code = 0;
    if (!result.ok) {
        text = L"error=" + result.error + L"\r\n";
        code = 1;
    } else {
        text = status_text(result.status);
    }
    if (report) {
        *report = std::move(text);
    } else {
        print_text(text);
    }
    return code;
}

int run_status_line() {
    Status status;
    if (!engine::query(status)) {
        write_stdout(L"error=" + status.error);
        return 1;
    }
    print_status(status);
    return 0;
}

}  // namespace hotspot
