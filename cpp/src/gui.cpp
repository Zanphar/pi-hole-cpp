// Native Windows control panel for the C++ Zan-hole port.
// Shows blocking and service state, toggles blocking, starts, stops and
// restarts the DNS service, edits the DNS port and upstreams in zanhole.toml,
// and points this computer's adapters at Zan-hole or back at DHCP.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WINVER
#define WINVER 0x0A00
#endif

#include <windows.h>
#include <windowsx.h>
#include <dwmapi.h>
#include <gdiplus.h>
#include <shellapi.h>

#include "resource.h"

#include "zanhole/config.hpp"
#include "zanhole/core.hpp"
#include "zanhole/db.hpp"
#include "zanhole/dns_config.hpp"
#include "zanhole/json.hpp"
#include "zanhole/net.hpp"
#include "zanhole/platform.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cwchar>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

using namespace Gdiplus;

namespace {

constexpr int kBaseWidth = 780;
// Starting size before the adapter list is known; WM_CREATE sizes the window
// from the rows the This computer card needs.
constexpr int kBaseHeight = 920;
constexpr UINT_PTR kPollTimer = 1;
constexpr UINT_PTR kSpinTimer = 2;
// Posted by the stats thread once a fresh counter snapshot is available.
constexpr UINT kTrafficMessage = WM_APP + 1;
constexpr int kSpinFrames = 12;
constexpr UINT kPortEdit = 100;
constexpr UINT kUpstreamEdit = 101;

// Click targets shared by hit testing and painting.
constexpr int kHitNone = 0;
constexpr int kHitToggle = 1;
constexpr int kHitStart = 2;
constexpr int kHitSave = 3;
constexpr int kHitWeb = 4;
constexpr int kHitStop = 5;
constexpr int kHitRestart = 6;
constexpr int kHitUseDns = 7;
constexpr int kHitAutoDns = 8;
constexpr int kHitAdapterBase = 20;  // + the adapter's index in the list
// One bar per hour of the current day.
constexpr int kHourSlots = 24;

enum class ServiceAction { Start, Stop, Restart };
constexpr wchar_t kWindowClass[] = L"ZanHoleControlPanel";
constexpr wchar_t kWebDisabledHint[] =
    L"Start the DNS service to open the web interface.";

const Color kBackground(255, 11, 13, 18);
const Color kCard(255, 23, 26, 33);
const Color kCardBorder(255, 36, 41, 52);
const Color kText(255, 236, 240, 247);
const Color kMuted(255, 138, 147, 163);
const Color kGreen(255, 34, 197, 94);
const Color kRed(255, 239, 68, 68);
const Color kBarFill(255, 58, 66, 82);
const Color kInput(255, 15, 18, 24);
const Color kInputBorder(255, 38, 45, 58);

// One hour of traffic, as the engine recorded it.
struct HourlyBucket {
    unsigned long long total = 0;
    unsigned long long blocked = 0;
};

struct App {
    HINSTANCE instance = nullptr;
    HWND hwnd = nullptr;
    HWND port_edit = nullptr;
    HWND upstream_edit = nullptr;
    HFONT edit_font = nullptr;
    HBRUSH edit_brush = nullptr;
    int dpi = 96;

    Font* f_title = nullptr;
    Font* f_status = nullptr;
    Font* f_body = nullptr;
    Font* f_small = nullptr;
    Font* f_value = nullptr;
    Font* f_button = nullptr;

    bool blocking = true;
    bool service_installed = false;
    bool service_running = false;
    bool service_pending = false;
    bool want_service = false;
    bool restarting = false;
    bool restart_started = false;
    int poll_ticks = 0;
    int spin_frame = 0;
    long long domains = 0;
    std::string port_value = "53";
    // Today's counters, as the running engine reports them. The worker thread
    // fills the stats_ fields, and the window copies them into today_ under
    // the mutex, so the panel never waits on a request of its own.
    long long today_queries = 0;
    long long today_blocked = 0;
    double today_percent = 0.0;
    bool today_known = false;
    std::array<HourlyBucket, kHourSlots> today_hours{};
    int today_hour_count = 0;

    std::thread stats_worker;
    std::atomic<bool> stats_running{false};
    std::atomic<bool> stats_service_running{false};
    std::mutex stats_mutex;
    long long stats_queries = 0;
    long long stats_blocked = 0;
    double stats_percent = 0.0;
    bool stats_known = false;
    std::array<HourlyBucket, kHourSlots> stats_hours{};
    int stats_hour_count = 0;

    int hover = 0;  // one of the kHit* click targets
    int pressed = 0;

    std::wstring message;
    bool message_error = false;

    RectF hero;
    RectF traffic_card;
    RectF service_card;
    RectF settings_card;
    RectF toggle;
    RectF web_button;
    RectF start_button;
    RectF stop_button;
    RectF restart_button;
    RectF save_button;
    RectF port_input;
    RectF upstream_input;

    // This computer's own resolver, as the adapters report it.
    RectF dns_card;
    RectF use_dns_button;
    RectF auto_dns_button;

    // One row per connected adapter: the ones checked are the ones Use Zan-hole
    // points at the filter. Virtual adapters start unchecked.
    struct AdapterChoice {
        std::string name;
        bool included = true;
        RectF row;
        RectF box;
    };
    std::vector<AdapterChoice> dns_choices;
    std::wstring dns_state;
    std::wstring dns_hint;
    bool dns_using_zanhole = false;
    bool dns_can_apply = false;
    bool dns_can_restore = false;
};

int S(const App& app, int value) { return MulDiv(value, app.dpi, 96); }

std::wstring wide(const std::string& text) {
    if (text.empty()) return std::wstring();
    int size = MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()),
                                   nullptr, 0);
    std::wstring result(static_cast<std::size_t>(size), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), result.data(),
                        size);
    return result;
}

std::string narrow(const std::wstring& text) {
    if (text.empty()) return std::string();
    int size = WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()),
                                   nullptr, 0, nullptr, nullptr);
    std::string result(static_cast<std::size_t>(size), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), result.data(),
                        size, nullptr, nullptr);
    return result;
}

std::wstring format_count(long long value) {
    std::wstring digits = std::to_wstring(value < 0 ? -value : value);
    for (int index = static_cast<int>(digits.size()) - 3; index > 0; index -= 3)
        digits.insert(static_cast<std::size_t>(index), L",");
    return value < 0 ? L"-" + digits : digits;
}

void AddRounded(GraphicsPath& path, const RectF& rect, float radius) {
    const float diameter = radius * 2;
    path.AddArc(rect.X, rect.Y, diameter, diameter, 180, 90);
    path.AddArc(rect.GetRight() - diameter, rect.Y, diameter, diameter, 270, 90);
    path.AddArc(rect.GetRight() - diameter, rect.GetBottom() - diameter, diameter, diameter, 0,
                90);
    path.AddArc(rect.X, rect.GetBottom() - diameter, diameter, diameter, 90, 90);
    path.CloseFigure();
}

void FillRound(Graphics& graphics, const RectF& rect, float radius, const Color& color) {
    GraphicsPath path;
    AddRounded(path, rect, radius);
    SolidBrush brush(color);
    graphics.FillPath(&brush, &path);
}

void DrawText(Graphics& graphics, const std::wstring& text, Font* font, const Color& color,
              const RectF& rect, StringAlignment align = StringAlignmentNear,
              StringAlignment valign = StringAlignmentCenter) {
    if (!font) return;
    StringFormat format;
    format.SetAlignment(align);
    format.SetLineAlignment(valign);
    format.SetTrimming(StringTrimmingEllipsisCharacter);
    SolidBrush brush(color);
    graphics.DrawString(text.c_str(), static_cast<INT>(text.size()), font, rect, &format,
                        &brush);
}

void Card(Graphics& graphics, const RectF& rect) {
    FillRound(graphics, rect, 14, kCard);
    GraphicsPath path;
    AddRounded(path, rect, 14);
    Pen border(kCardBorder, 1);
    graphics.DrawPath(&border, &path);
}

void DrawInput(Graphics& graphics, const RectF& rect) {
    FillRound(graphics, rect, 10, kInput);
    GraphicsPath path;
    AddRounded(path, rect, 10);
    Pen border(kInputBorder, 1);
    graphics.DrawPath(&border, &path);
}

void DrawToggle(Graphics& graphics, const RectF& rect, bool on, int state, bool pressed) {
    Color track = on ? kGreen : Color(255, 45, 51, 64);
    if (pressed)
        track = on ? Color(255, 22, 163, 74) : Color(255, 35, 40, 50);
    else if (state == 1)
        track = on ? Color(255, 48, 211, 105) : Color(255, 55, 62, 76);

    GraphicsPath path;
    AddRounded(path, rect, rect.Height / 2);
    SolidBrush track_brush(track);
    graphics.FillPath(&track_brush, &path);

    const float knob = rect.Height - 8;
    const float left = on ? rect.GetRight() - knob - 4 : rect.X + 4;
    SolidBrush knob_brush(Color(255, 248, 250, 252));
    graphics.FillEllipse(&knob_brush, left, rect.Y + 4, knob, knob);
}

// A checkbox for the adapter list: the tick is drawn rather than a glyph, so it
// stays crisp at every DPI.
void DrawCheck(Graphics& graphics, const RectF& rect, bool checked, bool hovered) {
    SolidBrush fill(checked ? kGreen : kInput);
    Pen border(checked ? kGreen : (hovered ? Color(255, 74, 84, 103) : kInputBorder), 1);
    graphics.FillRectangle(&fill, rect);
    graphics.DrawRectangle(&border, rect);
    if (!checked) return;
    Pen tick(kBackground, 2);
    tick.SetStartCap(LineCapRound);
    tick.SetEndCap(LineCapRound);
    graphics.DrawLine(&tick, rect.X + rect.Width * 0.22f, rect.Y + rect.Height * 0.52f,
                      rect.X + rect.Width * 0.42f, rect.Y + rect.Height * 0.72f);
    graphics.DrawLine(&tick, rect.X + rect.Width * 0.42f, rect.Y + rect.Height * 0.72f,
                      rect.X + rect.Width * 0.78f, rect.Y + rect.Height * 0.28f);
}

void DrawButton(Graphics& graphics, const RectF& rect, const std::wstring& label, Font* font,
                bool primary, int state) {
    if (state < 0) {
        FillRound(graphics, rect, 10, Color(255, 28, 32, 41));
        DrawText(graphics, label, font, kMuted, rect, StringAlignmentCenter,
                 StringAlignmentCenter);
        return;
    }

    Color fill = primary ? kGreen : Color(255, 30, 36, 47);
    if (state == 2)
        fill = primary ? Color(255, 22, 163, 74) : Color(255, 38, 45, 58);
    else if (state == 1)
        fill = primary ? Color(255, 45, 205, 100) : Color(255, 36, 42, 54);

    FillRound(graphics, rect, 10, fill);
    if (!primary) {
        GraphicsPath path;
        AddRounded(path, rect, 10);
        Pen border(Color(255, 45, 52, 66), 1);
        graphics.DrawPath(&border, &path);
    }
    DrawText(graphics, label, font, primary ? Color(255, 6, 20, 12) : kText, rect,
             StringAlignmentCenter, StringAlignmentCenter);
}

std::wstring configured_upstreams() {
    std::string raw = zanhole::cfg::file_get("dns.upstreams");
    std::string cleaned;
    for (char value : raw) {
        if (value != '[' && value != ']' && value != '"') cleaned += value;
    }
    std::wstring result;
    for (const auto& part : zanhole::split(cleaned, ',')) {
        std::string item = zanhole::trim(part);
        if (item.empty()) continue;
        if (!result.empty()) result += L", ";
        result += wide(item);
    }
    if (result.empty()) result = L"1.1.1.1, 1.0.0.1";
    return result;
}

std::string toml_upstreams(const std::vector<std::string>& values) {
    std::string result = "[ ";
    for (std::size_t index = 0; index < values.size(); ++index) {
        if (index > 0) result += ", ";
        result += "\"" + values[index] + "\"";
    }
    result += " ]";
    return result;
}

void OpenWeb(App& app) {
    const std::wstring url = wide(zanhole::cfg::web_local_url());
    const HINSTANCE result =
        ShellExecuteW(nullptr, L"open", url.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    if (reinterpret_cast<INT_PTR>(result) <= 32) {
        app.message = L"Could not open the web interface in the default browser.";
        app.message_error = true;
    } else {
        app.message = L"Opening " + url + L" in your browser.";
        app.message_error = false;
    }
    InvalidateRect(app.hwnd, nullptr, FALSE);
}

void TriggerReload() {
    zanhole::fsx::mkdir_p(zanhole::paths::run_dir());
    zanhole::fsx::write_file(zanhole::paths::run_dir() + "/reload", "1");
}

void RefreshDnsState(App& app);
bool adapter_included(const App& app, const std::string& name);

void RefreshState(App& app) {
    app.blocking = zanhole::cfg::file_get("dns.blocking.active") != "false";
    app.port_value = zanhole::trim(zanhole::cfg::file_get("dns.port"));
    if (app.port_value.empty()) app.port_value = "53";

    app.service_installed = false;
    app.service_running = false;
    SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (manager) {
        SC_HANDLE service = OpenServiceW(manager, L"zanhole-FTL", SERVICE_QUERY_STATUS);
        if (service) {
            app.service_installed = true;
            SERVICE_STATUS_PROCESS status{};
            DWORD needed = 0;
            if (QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO,
                                     reinterpret_cast<LPBYTE>(&status), sizeof(status),
                                     &needed)) {
                app.service_running = status.dwCurrentState == SERVICE_RUNNING;
            }
            CloseServiceHandle(service);
        }
        CloseServiceHandle(manager);
    }

    zanhole::Db db(zanhole::cfg::gravity_db());
    if (auto count = db.integer("SELECT COUNT(*) FROM gravity;")) app.domains = *count;
    RefreshDnsState(app);
    app.stats_service_running.store(app.service_running);
}

// The engine is reached on its own local address; the web page path is dropped
// so the API underneath it can be called directly.
std::string api_base_url() {
    const std::string url = zanhole::cfg::web_local_url();
    const std::size_t scheme = url.find("://");
    const std::size_t path =
        scheme == std::string::npos ? std::string::npos : url.find('/', scheme + 3);
    if (path == std::string::npos) return {};
    return url.substr(0, path);
}

// Today's counters are served by the running engine, so the panel reports what
// the filter has actually handled rather than counting on its own. The endpoints
// need no session, which keeps the panel independent of the web password.
void FetchTraffic(App* app, bool with_hours) {
    const std::string base = api_base_url();
    if (base.empty()) return;

    zanhole::HttpOptions options;
    options.connect_timeout = 1;
    options.timeout = 2;
    const zanhole::HttpResponse today =
        zanhole::http_request(base + "/api/stats/today", options);
    if (!today.transport_ok() || today.status != 200) return;
    std::string error;
    const zanhole::Json summary = zanhole::Json::parse(today.body, &error);
    if (!error.empty() || !summary.is_object()) return;

    std::array<HourlyBucket, kHourSlots> hours{};
    std::size_t hour_count = 0;
    if (with_hours) {
        const zanhole::HttpResponse history =
            zanhole::http_request(base + "/api/stats/hourly", options);
        if (history.transport_ok() && history.status == 200) {
            std::string history_error;
            const zanhole::Json root = zanhole::Json::parse(history.body, &history_error);
            if (history_error.empty() && root.is_object() && root["history"].is_array()) {
                const zanhole::Json& series = root["history"];
                for (std::size_t index = 0;
                     index < series.size() && hour_count < hours.size(); ++index) {
                    const zanhole::Json& bucket = series[index];
                    hours[hour_count].total =
                        static_cast<unsigned long long>(bucket["total"].as_int(0));
                    hours[hour_count].blocked =
                        static_cast<unsigned long long>(bucket["blocked"].as_int(0));
                    ++hour_count;
                }
            }
        }
    }

    {
        std::lock_guard<std::mutex> lock(app->stats_mutex);
        app->stats_queries = summary["queries"].as_int(0);
        app->stats_blocked = summary["blocked"].as_int(0);
        app->stats_percent = summary["percent_blocked"].as_number(0.0);
        app->stats_known = true;
        if (hour_count > 0) {
            app->stats_hours = hours;
            app->stats_hour_count = static_cast<int>(hour_count);
        }
    }
    PostMessageW(app->hwnd, kTrafficMessage, 0, 0);
}

// Twice a second, off the UI thread, so the figures keep moving with the
// traffic without ever stalling the window. The hourly series is only needed
// every couple of seconds, so it is fetched on every fourth pass.
void StatsWorker(App* app) {
    int pass = 0;
    while (app->stats_running.load()) {
        if (app->stats_service_running.load()) {
            FetchTraffic(app, pass % 4 == 0);
        } else if (app->stats_known) {
            {
                std::lock_guard<std::mutex> lock(app->stats_mutex);
                app->stats_known = false;
                app->stats_hour_count = 0;
            }
            PostMessageW(app->hwnd, kTrafficMessage, 0, 0);
        }
        ++pass;
        for (int waited = 0; waited < 5 && app->stats_running.load(); ++waited)
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
}

// Takes the newest snapshot for drawing. Runs on the UI thread.
void ApplyTraffic(App& app) {
    std::lock_guard<std::mutex> lock(app.stats_mutex);
    app.today_queries = app.stats_queries;
    app.today_blocked = app.stats_blocked;
    app.today_percent = app.stats_percent;
    app.today_known = app.stats_known;
    app.today_hours = app.stats_hours;
    app.today_hour_count = app.stats_hour_count;
}

// What Windows currently hands this computer's queries to. A resolver that is
// one of this machine's own addresses means the queries reach Zan-hole; no
// resolver at all means DHCP or the router decides.
void RefreshDnsState(App& app) {
    const std::vector<zanhole::dnsconf::Adapter> adapters = zanhole::dnsconf::adapters();
    const std::vector<std::string> local = zanhole::platform::local_addresses();
    const std::vector<zanhole::dnsconf::Issue> issues = zanhole::dnsconf::scan(adapters, local);

    // Only the adapter with a default route decides where this computer's
    // queries go. Virtual adapters and loopback normally have no resolver of
    // their own, and counting them would keep the panel from ever reporting a
    // working setup.
    std::vector<zanhole::dnsconf::Adapter> deciding;
    for (const auto& adapter : adapters) {
        if (adapter.connected && adapter.default_route) deciding.push_back(adapter);
    }
    if (deciding.empty()) {
        for (const auto& adapter : adapters) {
            if (adapter.connected) deciding.push_back(adapter);
        }
    }

    bool any_connected = false;
    bool all_ok = true;
    bool restore_possible = false;
    bool saw_automatic = false;
    bool saw_mixed = false;
    bool saw_no_fallback = false;
    std::wstring foreign_server;

    for (const auto& adapter : deciding) {
        any_connected = true;
        const zanhole::dnsconf::Status status = zanhole::dnsconf::classify(adapter, local);
        if (status != zanhole::dnsconf::Status::ok) all_ok = false;
        if (status == zanhole::dnsconf::Status::ok ||
            status == zanhole::dnsconf::Status::mixed ||
            status == zanhole::dnsconf::Status::no_fallback)
            restore_possible = true;
        if (status == zanhole::dnsconf::Status::mixed) saw_mixed = true;
        if (status == zanhole::dnsconf::Status::no_fallback) saw_no_fallback = true;
        if (status == zanhole::dnsconf::Status::no_servers) saw_automatic = true;
        if (foreign_server.empty() && status == zanhole::dnsconf::Status::foreign) {
            const std::vector<std::string> servers = adapter.servers();
            if (!servers.empty()) foreign_server = wide(servers.front());
        }
    }

    app.dns_can_apply = false;
    for (const auto& issue : issues) {
        if (issue.fixable() && adapter_included(app, issue.adapter)) app.dns_can_apply = true;
    }
    app.dns_can_restore = restore_possible;
    app.dns_using_zanhole = any_connected && all_ok;

    if (!any_connected) {
        app.dns_state = L"No network adapter";
        app.dns_hint = L"Connect to a network, then point this computer at Zan-hole.";
    } else if (all_ok) {
        app.dns_state = L"Using Zan-hole";
        app.dns_hint = L"This computer's DNS queries go through the filter.";
    } else if (saw_no_fallback) {
        app.dns_state = L"Zan-hole without a backup";
        app.dns_hint = L"A stopped DNS service would leave this PC without DNS.";
    } else if (saw_mixed) {
        app.dns_state = L"Mixed resolvers";
        app.dns_hint = L"Zan-hole is only one of them; make it the only one.";
    } else if (!foreign_server.empty()) {
        app.dns_state = L"Using " + foreign_server;
        app.dns_hint = L"Click Use Zan-hole to filter this computer's DNS.";
    } else if (saw_automatic) {
        app.dns_state = L"Automatic (from the network)";
        app.dns_hint = L"Click Use Zan-hole to filter this computer's DNS.";
    } else {
        app.dns_state = L"Not using Zan-hole";
        app.dns_hint = L"Click Use Zan-hole to filter this computer's DNS.";
    }
}

// The adapters the panel should leave alone are kept next to the configuration,
// so the choice survives a restart of the panel. Only the excluded ones are
// stored; an adapter that appears later is included unless it is virtual.
std::string gui_settings_path() {
    return zanhole::paths::config_dir() + "/zanhole-gui.conf";
}

void SaveAdapterChoices(const App& app) {
    std::string content =
        "# Adapters the control panel leaves alone when it points this computer at Zan-hole.\n";
    for (const auto& choice : app.dns_choices) {
        if (!choice.included) content += "leave_alone=" + choice.name + "\n";
    }
    zanhole::fsx::mkdir_p(zanhole::paths::config_dir());
    zanhole::fsx::write_file(gui_settings_path(), content);
}

void LoadAdapterChoices(App& app) {
    std::vector<std::string> left_alone;
    bool saved = false;
    if (auto content = zanhole::fsx::read_file(gui_settings_path())) {
        saved = true;
        const std::string prefix = "leave_alone=";
        for (const auto& line : zanhole::split(*content, '\n')) {
            const std::string text = zanhole::trim(line);
            if (text.rfind(prefix, 0) == 0)
                left_alone.push_back(zanhole::trim(text.substr(prefix.size())));
        }
    }

    app.dns_choices.clear();
    for (const auto& adapter : zanhole::dnsconf::adapters()) {
        if (!adapter.connected) continue;
        App::AdapterChoice choice;
        choice.name = adapter.name;
        if (saved) {
            choice.included = true;
            for (const auto& name : left_alone) {
                if (zanhole::iequals(name, adapter.name)) choice.included = false;
            }
        } else {
            // First run: only the adapter with the default route is pointed at
            // Zan-hole, so VMware, WSL and loopback adapters are left alone.
            choice.included = adapter.default_route;
        }
        app.dns_choices.push_back(choice);
    }
}

bool adapter_included(const App& app, const std::string& name) {
    for (const auto& choice : app.dns_choices) {
        if (zanhole::iequals(choice.name, name)) return choice.included;
    }
    return false;
}

// Rows in the card, at most four (eight adapters, two per row).
int adapter_rows(const App& app) {
    const int shown = static_cast<int>(std::min<std::size_t>(app.dns_choices.size(), 8));
    return std::max(1, (shown + 1) / 2);
}

bool start_zanhole_service();
bool wait_for_dns_service(int timeout_ms);

// Point every adapter that can be changed at the local resolver.
void UseZanholeForDns(App& app) {
    // Pointing the adapters at a service that is not listening would leave the
    // computer without a resolver, so start it first and wait until it answers.
    bool started = false;
    if (!app.service_running) {
        if (!start_zanhole_service()) {
            app.message = L"The DNS service could not be started, so this computer's DNS was left alone.";
            app.message_error = true;
            InvalidateRect(app.hwnd, nullptr, FALSE);
            return;
        }
        if (!wait_for_dns_service(10000)) {
            app.message =
                L"The DNS service did not start in time, so this computer's DNS was left alone.";
            app.message_error = true;
            RefreshState(app);
            InvalidateRect(app.hwnd, nullptr, FALSE);
            return;
        }
        started = true;
    }
    const std::vector<zanhole::dnsconf::Adapter> adapters = zanhole::dnsconf::adapters();
    const std::vector<std::string> local = zanhole::platform::local_addresses();
    bool had_fixable = false;
    int applied = 0;
    int failed = 0;
    for (const auto& issue : zanhole::dnsconf::scan(adapters, local)) {
        if (!issue.fixable() || !adapter_included(app, issue.adapter)) continue;
        had_fixable = true;
        for (const auto& command : zanhole::dnsconf::fix_commands(issue)) {
            if (zanhole::run(command.argv).ok())
                ++applied;
            else
                ++failed;
        }
    }
    if (applied > 0) zanhole::dnsconf::flush_cache();

    RefreshState(app);
    if (failed > 0) {
        app.message = L"Some adapters could not be changed. Change them in Windows settings.";
        app.message_error = true;
    } else if (app.dns_using_zanhole) {
        if (started)
            app.message = L"Started the DNS service; this computer now sends its DNS queries to Zan-hole.";
        else if (applied > 0)
            app.message = L"This computer now sends its DNS queries to Zan-hole.";
        else
            app.message = L"This computer already sends its DNS queries to Zan-hole.";
        app.message_error = false;
    } else if (applied > 0) {
        app.message = L"The adapters that could be changed now use Zan-hole.";
        app.message_error = false;
    } else if (!had_fixable) {
        app.message = L"No adapter you selected needs a different DNS setting.";
        app.message_error = false;
    } else {
        app.message = L"Windows would not let this panel change this computer's DNS.";
        app.message_error = true;
    }
    InvalidateRect(app.hwnd, nullptr, FALSE);
}

// Hand the adapters back to DHCP, which is how a machine that was never set up
// for Zan-hole gets its resolvers.
void RestoreAutomaticDns(App& app) {
    const std::vector<zanhole::dnsconf::Adapter> adapters = zanhole::dnsconf::adapters();
    const std::vector<std::string> local = zanhole::platform::local_addresses();
    int changed = 0;
    int failed = 0;
    for (const auto& adapter : adapters) {
        if (!adapter.connected) continue;
        const zanhole::dnsconf::Status status = zanhole::dnsconf::classify(adapter, local);
        if (status != zanhole::dnsconf::Status::ok &&
            status != zanhole::dnsconf::Status::mixed &&
            status != zanhole::dnsconf::Status::no_fallback)
            continue;
        for (const bool ipv6 : {false, true}) {
            const std::vector<std::string> argv = {"netsh", "interface",
                                                   ipv6 ? "ipv6" : "ipv4", "set",
                                                   "dnsservers", "name=" + adapter.name,
                                                   "source=dhcp"};
            if (zanhole::run(argv).ok())
                ++changed;
            else
                ++failed;
        }
    }
    if (changed > 0) zanhole::dnsconf::flush_cache();

    RefreshDnsState(app);
    if (failed > 0) {
        app.message = L"Some adapters kept their DNS setting. Change them in Windows settings.";
        app.message_error = true;
    } else if (changed > 0) {
        app.message = L"DNS is automatic again: Windows takes the servers from the network.";
        app.message_error = false;
    } else {
        app.message = L"This computer was not using Zan-hole for DNS.";
        app.message_error = false;
    }
    InvalidateRect(app.hwnd, nullptr, FALSE);
}

void LoadFields(App& app) {
    std::string port = zanhole::cfg::file_get("dns.port");
    if (port.empty()) port = "53";
    SetWindowTextW(app.port_edit, wide(port).c_str());
    SetWindowTextW(app.upstream_edit, configured_upstreams().c_str());
}

void SetBlocking(App& app, bool enabled) {
    if (zanhole::cfg::file_set("dns.blocking.active", enabled ? "true" : "false") != 0) {
        app.message = L"Could not update zanhole.toml. Run this panel as administrator.";
        app.message_error = true;
    } else {
        TriggerReload();
        app.blocking = enabled;
        app.message = enabled ? L"Blocking enabled. DNS filtering is active."
                              : L"Blocking disabled. All DNS queries are allowed.";
        app.message_error = false;
    }
    InvalidateRect(app.hwnd, nullptr, FALSE);
}

// The installer registers the service with automatic start. A service that was
// switched off in Windows settings refuses to start, so it is put back to that
// start type first; otherwise a disabled service would need a trip to the
// services list before the panel could use it.
bool start_zanhole_service() {
    SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!manager) return false;
    SC_HANDLE service = OpenServiceW(
        manager, L"zanhole-FTL", SERVICE_START | SERVICE_QUERY_STATUS | SERVICE_CHANGE_CONFIG);
    bool okay = false;
    if (service) {
        okay = StartServiceW(service, 0, nullptr) != 0;
        if (!okay && GetLastError() == ERROR_SERVICE_DISABLED) {
            if (ChangeServiceConfigW(service, SERVICE_NO_CHANGE, SERVICE_AUTO_START,
                                     SERVICE_NO_CHANGE, nullptr, nullptr, nullptr, nullptr,
                                     nullptr, nullptr, nullptr))
                okay = StartServiceW(service, 0, nullptr) != 0;
        }
        if (!okay && GetLastError() == ERROR_SERVICE_ALREADY_RUNNING) okay = true;
        CloseServiceHandle(service);
    }
    CloseServiceHandle(manager);
    return okay;
}

// The service reports SERVICE_RUNNING only once it is ready to answer, so a
// start that is still pending is not good enough to send the adapters at it.
bool wait_for_dns_service(int timeout_ms) {
    SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!manager) return false;
    SC_HANDLE service = OpenServiceW(manager, L"zanhole-FTL", SERVICE_QUERY_STATUS);
    bool running = false;
    if (service) {
        for (int waited = 0; waited < timeout_ms && !running; waited += 200) {
            SERVICE_STATUS_PROCESS status{};
            DWORD needed = 0;
            if (!QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO,
                                      reinterpret_cast<LPBYTE>(&status), sizeof(status),
                                      &needed))
                break;
            if (status.dwCurrentState == SERVICE_RUNNING)
                running = true;
            else if (status.dwCurrentState == SERVICE_STOPPED)
                break;
            else
                Sleep(200);
        }
        CloseServiceHandle(service);
    }
    CloseServiceHandle(manager);
    return running;
}

bool stop_zanhole_service() {
    SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!manager) return false;
    SC_HANDLE service =
        OpenServiceW(manager, L"zanhole-FTL", SERVICE_STOP | SERVICE_QUERY_STATUS);
    bool okay = false;
    if (service) {
        SERVICE_STATUS status{};
        okay = ControlService(service, SERVICE_CONTROL_STOP, &status) != 0;
        if (!okay && GetLastError() == ERROR_SERVICE_NOT_ACTIVE) okay = true;
        CloseServiceHandle(service);
    }
    CloseServiceHandle(manager);
    return okay;
}

void SetService(App& app, ServiceAction action) {
    // There is nothing to restart while the service is stopped.
    if (action == ServiceAction::Restart && !app.service_running)
        action = ServiceAction::Start;

    app.service_pending = true;
    app.restarting = action == ServiceAction::Restart;
    app.restart_started = false;
    app.want_service = action != ServiceAction::Stop;
    app.poll_ticks = 50;
    app.message = action == ServiceAction::Start
                      ? L"Starting the DNS service..."
                      : action == ServiceAction::Stop ? L"Stopping the DNS service..."
                                                      : L"Restarting the DNS service...";
    app.message_error = false;

    const bool okay = action == ServiceAction::Start ? start_zanhole_service()
                                                     : stop_zanhole_service();

    if (!okay) {
        app.message = L"Could not control the zanhole-FTL service.";
        app.message_error = true;
        app.service_pending = false;
        app.restarting = false;
    } else {
        app.spin_frame = 0;
        SetTimer(app.hwnd, kSpinTimer, 80, nullptr);
        SetTimer(app.hwnd, kPollTimer, 400, nullptr);
    }
    InvalidateRect(app.hwnd, nullptr, FALSE);
}

void RestartService(App& app) {
    (void)app;
    SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!manager) return;
    SC_HANDLE service = OpenServiceW(
        manager, L"zanhole-FTL", SERVICE_START | SERVICE_STOP | SERVICE_QUERY_STATUS);
    if (!service) {
        CloseServiceHandle(manager);
        return;
    }

    SERVICE_STATUS status{};
    ControlService(service, SERVICE_CONTROL_STOP, &status);
    for (int attempt = 0; attempt < 80; ++attempt) {
        SERVICE_STATUS_PROCESS info{};
        DWORD needed = 0;
        if (!QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO,
                                  reinterpret_cast<LPBYTE>(&info), sizeof(info), &needed)) {
            break;
        }
        if (info.dwCurrentState == SERVICE_STOPPED) break;
        Sleep(100);
    }
    StartServiceW(service, 0, nullptr);
    CloseServiceHandle(service);
    CloseServiceHandle(manager);
}

void SaveSettings(App& app) {
    wchar_t port_buffer[32]{};
    GetWindowTextW(app.port_edit, port_buffer, 32);
    const std::string port_text = zanhole::trim(narrow(port_buffer));
    long long port = 0;
    if (!zanhole::parse_ll(port_text, port) || port < 1 || port > 65535) {
        app.message = L"DNS port must be a number between 1 and 65535.";
        app.message_error = true;
        InvalidateRect(app.hwnd, nullptr, FALSE);
        return;
    }

    wchar_t upstream_buffer[1024]{};
    GetWindowTextW(app.upstream_edit, upstream_buffer, 1024);
    std::string upstream_text = narrow(upstream_buffer);
    std::replace(upstream_text.begin(), upstream_text.end(), ',', ' ');
    std::vector<std::string> upstreams;
    for (const auto& part : zanhole::split_ws(upstream_text)) {
        if (part.find('"') != std::string::npos || part.find('\\') != std::string::npos) {
            app.message = L"Upstream servers cannot contain quotes or backslashes.";
            app.message_error = true;
            InvalidateRect(app.hwnd, nullptr, FALSE);
            return;
        }
        upstreams.push_back(part);
    }
    if (upstreams.empty()) {
        app.message = L"Enter at least one upstream DNS server.";
        app.message_error = true;
        InvalidateRect(app.hwnd, nullptr, FALSE);
        return;
    }

    const std::string old_port = zanhole::trim(zanhole::cfg::file_get("dns.port"));
    const bool port_changed = old_port != zanhole::to_str(port);
    if (zanhole::cfg::file_set("dns.port", zanhole::to_str(port)) != 0 ||
        zanhole::cfg::file_set("dns.upstreams", toml_upstreams(upstreams)) != 0) {
        app.message = L"Could not write zanhole.toml. Run this panel as administrator.";
        app.message_error = true;
        InvalidateRect(app.hwnd, nullptr, FALSE);
        return;
    }

    TriggerReload();
    if (port_changed && app.service_running) RestartService(app);
    app.message = port_changed && app.service_running
                      ? L"Configuration saved. The DNS service was restarted for the new port."
                      : L"Configuration saved and applied.";
    app.message_error = false;
    RefreshState(app);
    InvalidateRect(app.hwnd, nullptr, FALSE);
}

void CreateFonts(App& app) {
    delete app.f_title;
    delete app.f_status;
    delete app.f_body;
    delete app.f_small;
    delete app.f_value;
    delete app.f_button;

    app.f_title = new Font(L"Segoe UI", static_cast<REAL>(S(app, 30)), FontStyleBold, UnitPixel);
    app.f_status = new Font(L"Segoe UI", static_cast<REAL>(S(app, 34)), FontStyleBold, UnitPixel);
    app.f_body = new Font(L"Segoe UI", static_cast<REAL>(S(app, 15)), FontStyleRegular, UnitPixel);
    app.f_small = new Font(L"Segoe UI", static_cast<REAL>(S(app, 12)), FontStyleRegular, UnitPixel);
    app.f_value = new Font(L"Segoe UI", static_cast<REAL>(S(app, 19)), FontStyleBold, UnitPixel);
    app.f_button = new Font(L"Segoe UI", static_cast<REAL>(S(app, 13)), FontStyleBold, UnitPixel);

    if (app.edit_font) DeleteObject(app.edit_font);
    app.edit_font = CreateFontW(-S(app, 15), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, L"Segoe UI");
    if (app.port_edit)
        SendMessageW(app.port_edit, WM_SETFONT, reinterpret_cast<WPARAM>(app.edit_font), TRUE);
    if (app.upstream_edit)
        SendMessageW(app.upstream_edit, WM_SETFONT, reinterpret_cast<WPARAM>(app.edit_font),
                     TRUE);
}

void Layout(App& app, int width, int height) {
    (void)height;
    const int margin = S(app, 32);
    const float card_width = static_cast<float>(width - 2 * margin);
    app.hero = RectF(static_cast<REAL>(margin), static_cast<REAL>(S(app, 108)), card_width,
                     static_cast<REAL>(S(app, 150)));
    app.traffic_card =
        RectF(static_cast<REAL>(margin), static_cast<REAL>(S(app, 274)), card_width,
              static_cast<REAL>(S(app, 104)));
    app.service_card =
        RectF(static_cast<REAL>(margin), static_cast<REAL>(S(app, 394)), card_width,
              static_cast<REAL>(S(app, 104)));
    const int dns_height = 110 + adapter_rows(app) * 24 + 8;
    app.dns_card =
        RectF(static_cast<REAL>(margin), static_cast<REAL>(S(app, 514)), card_width,
              static_cast<REAL>(S(app, dns_height)));
    app.settings_card =
        RectF(static_cast<REAL>(margin),
              static_cast<REAL>(app.dns_card.GetBottom() + S(app, 16)), card_width,
              static_cast<REAL>(S(app, 214)));
    app.toggle = RectF(app.hero.GetRight() - S(app, 28) - S(app, 86),
                       app.hero.Y + S(app, 52), static_cast<REAL>(S(app, 86)),
                       static_cast<REAL>(S(app, 44)));
    const float service_button_width = static_cast<REAL>(S(app, 104));
    const float service_button_gap = static_cast<REAL>(S(app, 10));
    const float service_button_top = app.service_card.Y + S(app, 33);
    const float service_button_height = static_cast<REAL>(S(app, 38));
    app.restart_button = RectF(app.service_card.GetRight() - S(app, 28) - service_button_width,
                               service_button_top, service_button_width,
                               service_button_height);
    app.stop_button = RectF(app.restart_button.X - service_button_gap - service_button_width,
                            service_button_top, service_button_width, service_button_height);
    app.start_button = RectF(app.stop_button.X - service_button_gap - service_button_width,
                             service_button_top, service_button_width, service_button_height);
    const float dns_button_height = static_cast<REAL>(S(app, 38));
    const float dns_button_top = app.dns_card.Y + S(app, 32);
    app.auto_dns_button = RectF(app.dns_card.GetRight() - S(app, 28) - S(app, 128),
                                dns_button_top, static_cast<REAL>(S(app, 128)),
                                dns_button_height);
    app.use_dns_button = RectF(app.auto_dns_button.X - S(app, 10) - S(app, 150),
                               dns_button_top, static_cast<REAL>(S(app, 150)),
                               dns_button_height);
    const float column_width = (app.dns_card.Width - S(app, 52)) / 2;
    for (std::size_t index = 0; index < app.dns_choices.size() && index < 8; ++index) {
        const int column = static_cast<int>(index) % 2;
        const int row = static_cast<int>(index) / 2;
        const float x = app.dns_card.X + S(app, 26) + column * column_width;
        const float y = app.dns_card.Y + S(app, 110 + row * 24);
        app.dns_choices[index].row =
            RectF(x, y, column_width - S(app, 10), static_cast<REAL>(S(app, 20)));
        app.dns_choices[index].box = RectF(x, y + S(app, 3), static_cast<REAL>(S(app, 14)),
                                           static_cast<REAL>(S(app, 14)));
    }
    app.save_button = RectF(app.settings_card.GetRight() - S(app, 28) - S(app, 170),
                            app.settings_card.GetBottom() - S(app, 26) - S(app, 40),
                            static_cast<REAL>(S(app, 170)),
                            static_cast<REAL>(S(app, 40)));
    app.web_button = RectF(static_cast<REAL>(width - margin - S(app, 150)),
                           static_cast<REAL>(S(app, 20)), static_cast<REAL>(S(app, 150)),
                           static_cast<REAL>(S(app, 36)));
    app.port_input = RectF(app.settings_card.X + S(app, 190),
                           app.settings_card.Y + S(app, 46),
                           static_cast<REAL>(S(app, 150)),
                           static_cast<REAL>(S(app, 36)));
    app.upstream_input = RectF(app.settings_card.X + S(app, 190),
                               app.settings_card.Y + S(app, 98),
                               app.settings_card.Width - S(app, 190) - S(app, 28),
                               static_cast<REAL>(S(app, 36)));

    if (app.port_edit) {
        SetWindowPos(app.port_edit, nullptr, static_cast<int>(app.port_input.X) + S(app, 10),
                     static_cast<int>(app.port_input.Y) + S(app, 8),
                     static_cast<int>(app.port_input.Width) - S(app, 20), S(app, 20),
                     SWP_NOZORDER);
        SetWindowPos(app.upstream_edit, nullptr,
                     static_cast<int>(app.upstream_input.X) + S(app, 10),
                     static_cast<int>(app.upstream_input.Y) + S(app, 8),
                     static_cast<int>(app.upstream_input.Width) - S(app, 20), S(app, 20),
                     SWP_NOZORDER);
    }
}

// A rotating arc next to the service state while a start, stop or restart is
// still settling. The spin timer advances the frame until the poll timer sees
// the service reach the requested state.
void DrawSpinner(Graphics& graphics, const RectF& rect, int frame) {
    Pen track(kCardBorder, 2);
    graphics.DrawEllipse(&track, rect);
    Pen arc(kGreen, 2);
    arc.SetStartCap(LineCapRound);
    arc.SetEndCap(LineCapRound);
    const float step = 360.0f / static_cast<float>(kSpinFrames);
    graphics.DrawArc(&arc, rect, static_cast<REAL>((frame % kSpinFrames) * step), 100.0f);
}

void Paint(App& app, Graphics& graphics, int width, int height) {
    graphics.SetSmoothingMode(SmoothingModeAntiAlias);
    graphics.SetTextRenderingHint(TextRenderingHintClearTypeGridFit);

    SolidBrush background(kBackground);
    graphics.FillRectangle(&background, 0, 0, width, height);

    SolidBrush accent(kGreen);
    graphics.FillRectangle(&accent, S(app, 32), S(app, 24), S(app, 4), S(app, 30));

    DrawText(graphics, L"Zan-hole", app.f_title, kText,
             RectF(static_cast<REAL>(S(app, 46)), static_cast<REAL>(S(app, 16)),
                   static_cast<REAL>(S(app, 500)), static_cast<REAL>(S(app, 40))),
             StringAlignmentNear, StringAlignmentNear);
    DrawText(graphics, L"DNS filtering for Windows", app.f_small, kMuted,
             RectF(static_cast<REAL>(S(app, 47)), static_cast<REAL>(S(app, 58)),
                   static_cast<REAL>(S(app, 500)), static_cast<REAL>(S(app, 18))),
             StringAlignmentNear, StringAlignmentNear);
    // The web interface is served by zanhole-FTL, so there is nothing to open
    // while the service is stopped; show the button greyed out instead.
    DrawButton(graphics, app.web_button, L"Launch Web", app.f_button, false,
               app.service_running
                   ? (app.pressed == kHitWeb ? 2 : (app.hover == kHitWeb ? 1 : 0))
                   : -1);

    Card(graphics, app.hero);
    DrawText(graphics, L"BLOCKING", app.f_small, kMuted,
             RectF(app.hero.X + S(app, 26), app.hero.Y + S(app, 18),
                   static_cast<REAL>(S(app, 240)), static_cast<REAL>(S(app, 16))),
             StringAlignmentNear, StringAlignmentNear);
    DrawText(graphics, app.blocking ? L"On" : L"Off", app.f_status,
             app.blocking ? kGreen : kRed,
             RectF(app.hero.X + S(app, 26), app.hero.Y + S(app, 40),
                   static_cast<REAL>(S(app, 300)), static_cast<REAL>(S(app, 52))),
             StringAlignmentNear, StringAlignmentNear);
    DrawToggle(graphics, app.toggle, app.blocking, app.hover == kHitToggle ? 1 : 0,
               app.pressed == kHitToggle);
    DrawText(graphics, L"click to toggle", app.f_small, kMuted,
             RectF(app.toggle.X - S(app, 10), app.toggle.GetBottom() + S(app, 4),
                   app.toggle.Width + S(app, 20), static_cast<REAL>(S(app, 16))),
             StringAlignmentCenter, StringAlignmentNear);

    const std::wstring summary =
        (app.domains > 0 ? format_count(app.domains) + L" blocked domains"
                         : std::wstring(L"gravity.db not built")) +
        L"    \xC2\xB7    DNS port " + wide(app.port_value);
    DrawText(graphics, summary, app.f_body, kMuted,
             RectF(app.hero.X + S(app, 26), app.hero.Y + S(app, 100),
                   app.hero.Width - S(app, 52), static_cast<REAL>(S(app, 26))),
             StringAlignmentNear, StringAlignmentNear);

    Card(graphics, app.traffic_card);
    DrawText(graphics, L"TODAY", app.f_small, kMuted,
             RectF(app.traffic_card.X + S(app, 26), app.traffic_card.Y + S(app, 16),
                   static_cast<REAL>(S(app, 240)), static_cast<REAL>(S(app, 16))),
             StringAlignmentNear, StringAlignmentNear);
    const std::wstring unknown = L"\u2014";
    const std::wstring values[3] = {
        app.today_known ? format_count(app.today_queries) : unknown,
        app.today_known ? format_count(app.today_blocked) : unknown,
        app.today_known ? std::to_wstring(static_cast<long long>(std::lround(app.today_percent))) +
                              L"%"
                        : unknown,
    };
    const wchar_t* const captions[3] = {L"queries", L"blocked", L"share blocked"};
    // The figures take the left of the card and the hourly bars the right, so
    // the card keeps the height the rest of the panel is laid out around.
    const float numbers_width = S(app, 336);
    const float stats_column = numbers_width / 3;
    for (int index = 0; index < 3; ++index) {
        const float x = app.traffic_card.X + S(app, 26) + stats_column * index;
        DrawText(graphics, values[index], app.f_value,
                 app.today_known ? kText : kMuted,
                 RectF(x, app.traffic_card.Y + S(app, 38), stats_column - S(app, 10),
                       static_cast<REAL>(S(app, 30))),
                 StringAlignmentNear, StringAlignmentNear);
        DrawText(graphics, captions[index], app.f_small, kMuted,
                 RectF(x, app.traffic_card.Y + S(app, 70), stats_column - S(app, 10),
                       static_cast<REAL>(S(app, 16))),
                 StringAlignmentNear, StringAlignmentNear);
    }

    const float chart_left = app.traffic_card.X + S(app, 26) + numbers_width + S(app, 18);
    const float chart_right = app.traffic_card.GetRight() - S(app, 26);
    const float chart_top = app.traffic_card.Y + S(app, 36);
    const float chart_base = app.traffic_card.Y + S(app, 80);

    // A key in the corner of the card, so the two shades of bar read at a glance.
    const wchar_t* const key_names[2] = {L"queries", L"blocked"};
    float key_x = chart_right - S(app, 150);
    for (int index = 0; index < 2; ++index) {
        SolidBrush swatch(index == 0 ? kBarFill : kGreen);
        graphics.FillRectangle(&swatch, key_x, app.traffic_card.Y + S(app, 20),
                               static_cast<REAL>(S(app, 8)), static_cast<REAL>(S(app, 8)));
        DrawText(graphics, key_names[index], app.f_small, kMuted,
                 RectF(key_x + S(app, 12), app.traffic_card.Y + S(app, 15), S(app, 60),
                       static_cast<REAL>(S(app, 16))),
                 StringAlignmentNear, StringAlignmentNear);
        key_x += S(app, 76);
    }

    const float slot = (chart_right - chart_left) / kHourSlots;
    const float bar_width = std::max<REAL>(2.0f, slot * 0.62f);
    const float bar_span = chart_base - chart_top;
    unsigned long long peak = 1;
    for (int index = 0; index < app.today_hour_count; ++index)
        peak = std::max(peak, app.today_hours[index].total);
    for (int index = 0; index < app.today_hour_count; ++index) {
        const HourlyBucket& bucket = app.today_hours[index];
        const float x = chart_left + slot * index + (slot - bar_width) / 2;
        const float total_height =
            static_cast<float>(static_cast<double>(bucket.total) / peak) * bar_span;
        if (total_height >= 1.0f) {
            SolidBrush fill(kBarFill);
            graphics.FillRectangle(&fill, x, chart_base - total_height, bar_width, total_height);
        }
        const float blocked_height =
            static_cast<float>(static_cast<double>(bucket.blocked) / peak) * bar_span;
        if (blocked_height >= 1.0f) {
            SolidBrush blocked_fill(kGreen);
            graphics.FillRectangle(&blocked_fill, x, chart_base - blocked_height, bar_width,
                                   blocked_height);
        }
    }
    // The baseline keeps an empty day reading as a chart rather than a gap.
    Pen baseline(kCardBorder, 1);
    graphics.DrawLine(&baseline, chart_left, chart_base + 1, chart_right, chart_base + 1);

    Card(graphics, app.service_card);
    DrawText(graphics, L"DNS SERVICE", app.f_small, kMuted,
             RectF(app.service_card.X + S(app, 26), app.service_card.Y + S(app, 16),
                   static_cast<REAL>(S(app, 240)), static_cast<REAL>(S(app, 16))),
             StringAlignmentNear, StringAlignmentNear);
    if (app.service_pending) {
        DrawSpinner(graphics,
                    RectF(static_cast<REAL>(app.service_card.X + S(app, 23)),
                          static_cast<REAL>(app.service_card.Y + S(app, 41)),
                          static_cast<REAL>(S(app, 16)), static_cast<REAL>(S(app, 16))),
                    app.spin_frame);
    } else {
        SolidBrush dot(app.service_running ? kGreen : kRed);
        graphics.FillEllipse(&dot, static_cast<REAL>(app.service_card.X + S(app, 26)),
                             static_cast<REAL>(app.service_card.Y + S(app, 44)),
                             static_cast<REAL>(S(app, 10)), static_cast<REAL>(S(app, 10)));
    }
    std::wstring service_label;
    if (app.service_pending) {
        if (app.restarting)
            service_label = app.restart_started ? L"Starting\u2026" : L"Stopping\u2026";
        else
            service_label = app.want_service ? L"Starting\u2026" : L"Stopping\u2026";
    } else if (!app.service_installed) {
        service_label = L"Not installed";
    } else {
        service_label = app.service_running ? L"Running" : L"Stopped";
    }
    DrawText(graphics, service_label, app.f_value,
             app.service_installed ? kText : kMuted,
             RectF(app.service_card.X + S(app, 44), app.service_card.Y + S(app, 34),
                   static_cast<REAL>(S(app, 300)), static_cast<REAL>(S(app, 30))),
             StringAlignmentNear, StringAlignmentNear);
    const auto button_state = [&](int hit, bool enabled) {
        return enabled ? (app.pressed == hit ? 2 : (app.hover == hit ? 1 : 0)) : -1;
    };
    DrawButton(graphics, app.start_button, L"Start", app.f_button, false,
               button_state(kHitStart,
                            app.service_installed && !app.service_pending &&
                                !app.service_running));
    DrawButton(graphics, app.stop_button, L"Stop", app.f_button, false,
               button_state(kHitStop,
                            app.service_installed && !app.service_pending &&
                                app.service_running));
    DrawButton(graphics, app.restart_button, L"Restart", app.f_button, false,
               button_state(kHitRestart,
                            app.service_installed && !app.service_pending &&
                                app.service_running));

    Card(graphics, app.dns_card);
    DrawText(graphics, L"THIS COMPUTER", app.f_small, kMuted,
             RectF(app.dns_card.X + S(app, 26), app.dns_card.Y + S(app, 16),
                   static_cast<REAL>(S(app, 240)), static_cast<REAL>(S(app, 16))),
             StringAlignmentNear, StringAlignmentNear);
    DrawText(graphics, app.dns_state, app.f_value,
             app.dns_using_zanhole ? kGreen : kText,
             RectF(app.dns_card.X + S(app, 26), app.dns_card.Y + S(app, 32),
                   app.use_dns_button.X - app.dns_card.X - S(app, 40),
                   static_cast<REAL>(S(app, 30))),
             StringAlignmentNear, StringAlignmentNear);
    DrawText(graphics, app.dns_hint, app.f_small, kMuted,
             RectF(app.dns_card.X + S(app, 26), app.dns_card.Y + S(app, 70),
                   app.dns_card.Width - S(app, 52), static_cast<REAL>(S(app, 18))),
             StringAlignmentNear, StringAlignmentNear);
    DrawButton(graphics, app.use_dns_button, L"Use Zan-hole", app.f_button, true,
               app.pressed == kHitUseDns ? 2 : (app.hover == kHitUseDns ? 1 : 0));
    DrawButton(graphics, app.auto_dns_button, L"Automatic", app.f_button, false,
               app.pressed == kHitAutoDns ? 2 : (app.hover == kHitAutoDns ? 1 : 0));
    DrawText(graphics, L"Adapters to change", app.f_small, kMuted,
             RectF(app.dns_card.X + S(app, 26), app.dns_card.Y + S(app, 92),
                   static_cast<REAL>(S(app, 240)), static_cast<REAL>(S(app, 14))),
             StringAlignmentNear, StringAlignmentNear);
    for (std::size_t index = 0; index < app.dns_choices.size() && index < 8; ++index) {
        const auto& choice = app.dns_choices[index];
        const bool hovered = app.hover == kHitAdapterBase + static_cast<int>(index);
        DrawCheck(graphics, choice.box, choice.included, hovered);
        DrawText(graphics, wide(choice.name), app.f_small,
                 choice.included ? kText : kMuted,
                 RectF(choice.row.X + S(app, 22), choice.row.Y,
                       choice.row.Width - S(app, 22), choice.row.Height),
                 StringAlignmentNear, StringAlignmentCenter);
    }

    Card(graphics, app.settings_card);
    DrawText(graphics, L"CONFIGURATION", app.f_small, kMuted,
             RectF(app.settings_card.X + S(app, 26), app.settings_card.Y + S(app, 16),
                   static_cast<REAL>(S(app, 300)), static_cast<REAL>(S(app, 16))),
             StringAlignmentNear, StringAlignmentNear);
    DrawText(graphics, L"DNS port", app.f_body, kText,
             RectF(app.settings_card.X + S(app, 26), app.port_input.Y,
                   static_cast<REAL>(S(app, 150)), app.port_input.Height),
             StringAlignmentNear, StringAlignmentCenter);
    DrawText(graphics, L"Upstream DNS", app.f_body, kText,
             RectF(app.settings_card.X + S(app, 26), app.upstream_input.Y,
                   static_cast<REAL>(S(app, 150)), app.upstream_input.Height),
             StringAlignmentNear, StringAlignmentCenter);
    DrawInput(graphics, app.port_input);
    DrawInput(graphics, app.upstream_input);
    DrawText(graphics, L"Comma-separated, e.g. 1.1.1.1, 1.0.0.1", app.f_small, kMuted,
             RectF(app.upstream_input.X, app.upstream_input.GetBottom() + S(app, 6),
                   app.upstream_input.Width, static_cast<REAL>(S(app, 16))),
             StringAlignmentNear, StringAlignmentNear);
    DrawButton(graphics, app.save_button, L"Save changes", app.f_button, true,
               app.pressed == kHitSave ? 2 : (app.hover == kHitSave ? 1 : 0));

    if (!app.message.empty()) {
        DrawText(graphics, app.message, app.f_small, app.message_error ? kRed : kMuted,
                 RectF(static_cast<REAL>(S(app, 32)), static_cast<REAL>(height - S(app, 38)),
                       static_cast<REAL>(width - S(app, 64)), static_cast<REAL>(S(app, 24))),
                 StringAlignmentNear, StringAlignmentCenter);
    }

    // Explain why Launch Web is inactive instead of leaving the greyed-out
    // button unexplained.  Drawn last so the tooltip sits above the cards.
    if (app.hover == kHitWeb && !app.service_running && app.f_small) {
        RectF text_size;
        graphics.MeasureString(kWebDisabledHint,
                               static_cast<INT>(std::wcslen(kWebDisabledHint)), app.f_small,
                               PointF(0, 0), &text_size);
        const float pad_x = static_cast<float>(S(app, 12));
        const float pad_y = static_cast<float>(S(app, 8));
        const float box_width = std::min(text_size.Width + 2 * pad_x,
                                         static_cast<float>(width - 2 * S(app, 32)));
        const float box_height = text_size.Height + 2 * pad_y;
        const float x = std::max(static_cast<float>(S(app, 32)),
                                 app.web_button.GetRight() - box_width);
        const float y = app.web_button.GetBottom() + static_cast<float>(S(app, 10));
        const RectF box(x, y, box_width, box_height);
        FillRound(graphics, box, 8, Color(255, 30, 36, 47));
        GraphicsPath border_path;
        AddRounded(border_path, box, 8);
        Pen border(Color(255, 52, 60, 76), 1);
        graphics.DrawPath(&border, &border_path);
        DrawText(graphics, kWebDisabledHint, app.f_small, kText,
                 RectF(box.X + pad_x, box.Y + pad_y, box.Width - 2 * pad_x,
                       box.Height - 2 * pad_y),
                 StringAlignmentNear, StringAlignmentCenter);
    }
}

int HitTest(App& app, int x, int y) {
    const auto contains = [&](const RectF& rect) {
        return rect.Contains(static_cast<REAL>(x), static_cast<REAL>(y));
    };
    for (std::size_t index = 0; index < app.dns_choices.size() && index < 8; ++index) {
        if (contains(app.dns_choices[index].row))
            return kHitAdapterBase + static_cast<int>(index);
    }
    if (contains(app.web_button)) return kHitWeb;
    if (contains(app.use_dns_button)) return kHitUseDns;
    if (contains(app.auto_dns_button)) return kHitAutoDns;
    if (contains(app.toggle)) return kHitToggle;
    // Only offer actions that can change the current state.
    if (app.service_pending) return kHitNone;
    if (app.service_installed && !app.service_running && contains(app.start_button))
        return kHitStart;
    if (app.service_installed && app.service_running && contains(app.stop_button))
        return kHitStop;
    if (app.service_installed && app.service_running && contains(app.restart_button))
        return kHitRestart;
    if (contains(app.save_button)) return kHitSave;
    return kHitNone;
}

// Stopping or restarting takes DNS down for a moment, so ask first. The
// Cancel button is the default, making Enter or an accidental double click
// harmless.
bool ConfirmServiceAction(HWND hwnd, ServiceAction action) {
    const wchar_t* text =
        action == ServiceAction::Stop
            ? L"Stop the Zan-hole DNS service?\n\nDNS filtering stops answering queries "
              L"until the service is started again."
            : L"Restart the Zan-hole DNS service?\n\nDNS filtering pauses briefly while the "
              L"service restarts.";
    return MessageBoxW(hwnd, text, L"Zan-hole",
                       MB_OKCANCEL | MB_ICONWARNING | MB_DEFBUTTON2) == IDOK;
}

LRESULT CALLBACK WindowProc(HWND hwnd, UINT message, WPARAM wparam, LPARAM lparam) {
    auto* app = reinterpret_cast<App*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));

    switch (message) {
        case WM_CREATE: {
            auto* create = reinterpret_cast<CREATESTRUCTW*>(lparam);
            app = static_cast<App*>(create->lpCreateParams);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(app));
            app->hwnd = hwnd;
            app->dpi = static_cast<int>(GetDpiForWindow(hwnd));
            if (app->dpi <= 0) app->dpi = 96;

            CreateFonts(*app);
            app->port_edit = CreateWindowExW(
                0, L"EDIT", L"", WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL | ES_NUMBER, 0, 0, 10,
                10, hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kPortEdit)),
                app->instance, nullptr);
            app->upstream_edit = CreateWindowExW(
                0, L"EDIT", L"", WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL, 0, 0, 10, 10, hwnd,
                reinterpret_cast<HMENU>(static_cast<INT_PTR>(kUpstreamEdit)), app->instance,
                nullptr);
            SendMessageW(app->port_edit, WM_SETFONT,
                         reinterpret_cast<WPARAM>(app->edit_font), TRUE);
            SendMessageW(app->upstream_edit, WM_SETFONT,
                         reinterpret_cast<WPARAM>(app->edit_font), TRUE);

            LoadFields(*app);
            LoadAdapterChoices(*app);
            RefreshState(*app);
            app->stats_running.store(true);
            app->stats_worker = std::thread(StatsWorker, app);

            // The window is created at the base pixel size; scale it once the
            // monitor DPI is known so the layout fits at 125%/150% scaling. The
            // height follows the adapter rows in the This computer card.
            const int base_height =
                514 + (110 + adapter_rows(*app) * 24 + 8) + 16 + 214 + 50;
            RECT frame{0, 0, S(*app, kBaseWidth), S(*app, base_height)};
            AdjustWindowRectEx(&frame,
                               WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX, FALSE,
                               0);
            RECT work{};
            SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
            const int frame_width = frame.right - frame.left;
            const int frame_height = frame.bottom - frame.top;
            SetWindowPos(hwnd, nullptr,
                         work.left + (work.right - work.left - frame_width) / 2,
                         work.top + (work.bottom - work.top - frame_height) / 2, frame_width,
                         frame_height, SWP_NOZORDER);

            RECT client{};
            GetClientRect(hwnd, &client);
            Layout(*app, static_cast<int>(client.right), static_cast<int>(client.bottom));
            app->message = L"Changes apply immediately.";
            return 0;
        }
        case WM_SIZE:
            if (app) Layout(*app, LOWORD(lparam), HIWORD(lparam));
            InvalidateRect(hwnd, nullptr, FALSE);
            return 0;
        case WM_DPICHANGED:
            if (app) {
                app->dpi = static_cast<int>(HIWORD(wparam));
                CreateFonts(*app);
                RECT* suggested = reinterpret_cast<RECT*>(lparam);
                SetWindowPos(hwnd, nullptr, suggested->left, suggested->top,
                             suggested->right - suggested->left,
                             suggested->bottom - suggested->top, SWP_NOZORDER);
                RECT client{};
                GetClientRect(hwnd, &client);
                Layout(*app, static_cast<int>(client.right), static_cast<int>(client.bottom));
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            return 0;
        case WM_ERASEBKGND:
            return 1;
        case WM_PAINT: {
            PAINTSTRUCT paint{};
            HDC dc = BeginPaint(hwnd, &paint);
            RECT client{};
            GetClientRect(hwnd, &client);
            HDC memory = CreateCompatibleDC(dc);
            HBITMAP bitmap = CreateCompatibleBitmap(dc, client.right, client.bottom);
            HGDIOBJ previous = SelectObject(memory, bitmap);
            {
                Graphics graphics(memory);
                if (app) Paint(*app, graphics, static_cast<int>(client.right),
                               static_cast<int>(client.bottom));
            }
            BitBlt(dc, 0, 0, client.right, client.bottom, memory, 0, 0, SRCCOPY);
            SelectObject(memory, previous);
            DeleteObject(bitmap);
            DeleteDC(memory);
            EndPaint(hwnd, &paint);
            return 0;
        }
        case WM_CTLCOLOREDIT: {
            HDC dc = reinterpret_cast<HDC>(wparam);
            SetTextColor(dc, RGB(232, 236, 244));
            SetBkColor(dc, RGB(15, 18, 24));
            return reinterpret_cast<LRESULT>(app ? app->edit_brush : nullptr);
        }
        case WM_MOUSEMOVE:
            if (app) {
                const int hit = HitTest(*app, GET_X_LPARAM(lparam), GET_Y_LPARAM(lparam));
                if (hit != app->hover) {
                    app->hover = hit;
                    InvalidateRect(hwnd, nullptr, FALSE);
                }
                TRACKMOUSEEVENT track{};
                track.cbSize = sizeof(track);
                track.dwFlags = TME_LEAVE;
                track.hwndTrack = hwnd;
                TrackMouseEvent(&track);
            }
            return 0;
        case WM_MOUSELEAVE:
            if (app && app->hover != 0) {
                app->hover = 0;
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            return 0;
        case WM_SETCURSOR:
            if (app && LOWORD(lparam) == HTCLIENT && app->hover != kHitNone &&
                (app->hover != kHitWeb || app->service_running)) {
                SetCursor(LoadCursorW(nullptr, IDC_HAND));
                return TRUE;
            }
            break;
        case WM_LBUTTONDOWN:
            if (app) {
                const int hit = HitTest(*app, GET_X_LPARAM(lparam), GET_Y_LPARAM(lparam));
                if (hit != 0) {
                    app->pressed = hit;
                    SetCapture(hwnd);
                    InvalidateRect(hwnd, nullptr, FALSE);
                }
            }
            return 0;
        case WM_LBUTTONUP:
            if (app) {
                const int hit = HitTest(*app, GET_X_LPARAM(lparam), GET_Y_LPARAM(lparam));
                const int pressed = app->pressed;
                app->pressed = 0;
                ReleaseCapture();
                InvalidateRect(hwnd, nullptr, FALSE);
                if (pressed != 0 && pressed == hit) {
                    if (pressed == kHitToggle) SetBlocking(*app, !app->blocking);
                    if (pressed == kHitStart) SetService(*app, ServiceAction::Start);
                    if (pressed == kHitStop &&
                        ConfirmServiceAction(hwnd, ServiceAction::Stop))
                        SetService(*app, ServiceAction::Stop);
                    if (pressed == kHitRestart &&
                        ConfirmServiceAction(hwnd, ServiceAction::Restart))
                        SetService(*app, ServiceAction::Restart);
                    if (pressed == kHitSave) SaveSettings(*app);
                    if (pressed == kHitUseDns) UseZanholeForDns(*app);
                    if (pressed == kHitAutoDns) RestoreAutomaticDns(*app);
                    if (pressed >= kHitAdapterBase) {
                        const std::size_t index =
                            static_cast<std::size_t>(pressed - kHitAdapterBase);
                        if (index < app->dns_choices.size()) {
                            app->dns_choices[index].included = !app->dns_choices[index].included;
                            SaveAdapterChoices(*app);
                            RefreshState(*app);
                            app->message = app->dns_choices[index].included
                                               ? L"Use Zan-hole will change this adapter."
                                               : L"Use Zan-hole will leave this adapter alone.";
                            app->message_error = false;
                            InvalidateRect(hwnd, nullptr, FALSE);
                        }
                    }
                    if (pressed == kHitWeb) {
                        if (app->service_running) {
                            OpenWeb(*app);
                        } else {
                            app->message = kWebDisabledHint;
                            app->message_error = false;
                            InvalidateRect(hwnd, nullptr, FALSE);
                        }
                    }
                }
            }
            return 0;
        case kTrafficMessage:
            if (app) {
                ApplyTraffic(*app);
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            return 0;
        case WM_TIMER:
            if (app && wparam == kSpinTimer) {
                if (app->service_pending) {
                    app->spin_frame = (app->spin_frame + 1) % kSpinFrames;
                    InvalidateRect(hwnd, nullptr, FALSE);
                } else {
                    KillTimer(hwnd, kSpinTimer);
                }
                return 0;
            }
            if (app && wparam == kPollTimer) {
                RefreshState(*app);
                bool finished = false;
                if (app->service_pending) {
                    if (app->restarting) {
                        // A restart stops the service first and starts it again
                        // once it has actually reached the stopped state.
                        if (!app->restart_started) {
                            if (!app->service_running) {
                                if (start_zanhole_service()) {
                                    app->restart_started = true;
                                } else {
                                    app->message = L"Could not start the zanhole-FTL service.";
                                    app->message_error = true;
                                    finished = true;
                                }
                            }
                        } else if (app->service_running) {
                            app->message = L"The DNS service was restarted.";
                            app->message_error = false;
                            finished = true;
                        }
                    } else if (app->service_running == app->want_service) {
                        app->message = app->service_running ? L"The DNS service is running."
                                                            : L"The DNS service is stopped.";
                        app->message_error = false;
                        finished = true;
                    }
                    if (!finished && --app->poll_ticks <= 0) {
                        app->message = L"The DNS service did not reach the requested state.";
                        app->message_error = true;
                        finished = true;
                    }
                }
                if (finished) {
                    app->service_pending = false;
                    app->restarting = false;
                    app->restart_started = false;
                    KillTimer(hwnd, kPollTimer);
                    KillTimer(hwnd, kSpinTimer);
                }
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            return 0;
        case WM_DESTROY:
            if (app) {
                KillTimer(hwnd, kPollTimer);
                KillTimer(hwnd, kSpinTimer);
                app->stats_running.store(false);
                if (app->stats_worker.joinable()) app->stats_worker.join();
                delete app->f_title;
                delete app->f_status;
                delete app->f_body;
                delete app->f_small;
                delete app->f_value;
                delete app->f_button;
                app->f_title = app->f_status = app->f_body = app->f_small = app->f_value =
                    app->f_button = nullptr;
                if (app->edit_font) DeleteObject(app->edit_font);
                app->edit_font = nullptr;
            }
            PostQuitMessage(0);
            return 0;
        default:
            break;
    }
    return DefWindowProcW(hwnd, message, wparam, lparam);
}

}  // namespace

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR, int) {
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);

    // The panel writes zanhole.toml and controls the service, so relaunch
    // elevated when started normally.  This is done at runtime instead of via
    // a manifest because GNU ld injects its own manifest on MinGW.
    if (!zanhole::platform::is_admin()) {
        wchar_t executable[MAX_PATH]{};
        GetModuleFileNameW(nullptr, executable, MAX_PATH);
        SHELLEXECUTEINFOW info{};
        info.cbSize = sizeof(info);
        info.fMask = SEE_MASK_NOCLOSEPROCESS;
        info.lpVerb = L"runas";
        info.lpFile = executable;
        info.nShow = SW_SHOWNORMAL;
        if (ShellExecuteExW(&info)) {
            if (info.hProcess) CloseHandle(info.hProcess);
        } else if (GetLastError() != ERROR_CANCELLED) {
            MessageBoxW(nullptr, L"The Zan-hole control panel needs administrator rights.",
                        L"Zan-hole", MB_OK | MB_ICONERROR);
        }
        return 0;
    }

    GdiplusStartupInput gdiplus_input;
    ULONG_PTR gdiplus_token = 0;
    if (GdiplusStartup(&gdiplus_token, &gdiplus_input, nullptr) != Ok) return 1;

    App app;
    app.instance = instance;
    app.edit_brush = CreateSolidBrush(RGB(15, 18, 24));

    WNDCLASSEXW window_class{};
    window_class.cbSize = sizeof(window_class);
    window_class.style = CS_HREDRAW | CS_VREDRAW;
    window_class.lpfnWndProc = WindowProc;
    window_class.hInstance = instance;
    window_class.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    window_class.hIcon = static_cast<HICON>(LoadImageW(
        instance, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON,
        GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON),
        LR_DEFAULTCOLOR | LR_SHARED));
    if (!window_class.hIcon) window_class.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
    window_class.hIconSm = static_cast<HICON>(LoadImageW(
        instance, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON,
        GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON),
        LR_DEFAULTCOLOR | LR_SHARED));
    if (!window_class.hIconSm) window_class.hIconSm = LoadIconW(nullptr, IDI_APPLICATION);
    window_class.lpszClassName = kWindowClass;
    if (!RegisterClassExW(&window_class)) {
        if (app.edit_brush) DeleteObject(app.edit_brush);
        GdiplusShutdown(gdiplus_token);
        return 1;
    }

    const DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
    RECT rect{0, 0, kBaseWidth, kBaseHeight};
    AdjustWindowRectEx(&rect, style, FALSE, 0);
    const int width = rect.right - rect.left;
    const int height = rect.bottom - rect.top;
    const int left = (GetSystemMetrics(SM_CXSCREEN) - width) / 2;
    const int top = (GetSystemMetrics(SM_CYSCREEN) - height) / 2;

    HWND hwnd = CreateWindowExW(0, kWindowClass, L"Zan-hole", style, left, top, width, height,
                                nullptr, nullptr, instance, &app);
    if (!hwnd) {
        if (app.edit_brush) DeleteObject(app.edit_brush);
        GdiplusShutdown(gdiplus_token);
        return 1;
    }

    SendMessageW(hwnd, WM_SETICON, ICON_BIG, reinterpret_cast<LPARAM>(window_class.hIcon));
    SendMessageW(hwnd, WM_SETICON, ICON_SMALL,
                 reinterpret_cast<LPARAM>(window_class.hIconSm));

    BOOL dark = TRUE;
    if (FAILED(DwmSetWindowAttribute(hwnd, 20, &dark, sizeof(dark))))
        DwmSetWindowAttribute(hwnd, 19, &dark, sizeof(dark));

    ShowWindow(hwnd, SW_SHOW);
    UpdateWindow(hwnd);

    MSG message{};
    while (GetMessageW(&message, nullptr, 0, 0) > 0) {
        TranslateMessage(&message);
        DispatchMessageW(&message);
    }

    if (app.edit_brush) DeleteObject(app.edit_brush);
    GdiplusShutdown(gdiplus_token);
    return static_cast<int>(message.wParam);
}
