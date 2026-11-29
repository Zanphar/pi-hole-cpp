// The Zan-hole Hotspot window: an owner-drawn panel with the broadcast settings,
// the sharing status, the sign-in persistence switch and the activity line.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/hotspot/ui.hpp"

#include "zanhole/hotspot/config.hpp"
#include "zanhole/hotspot/engine.hpp"
#include "zanhole/hotspot/startup.hpp"

#include <windows.h>
#include <windowsx.h>
#include <commctrl.h>
#include <shellapi.h>
#include <dwmapi.h>
#include <gdiplus.h>

#include <algorithm>
#include <atomic>
#include <functional>
#include <iterator>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

using Gdiplus::Color;
using Gdiplus::Font;
using Gdiplus::Graphics;
using Gdiplus::GraphicsPath;
using Gdiplus::Pen;
using Gdiplus::RectF;
using Gdiplus::SolidBrush;
using Gdiplus::StringFormat;

namespace hotspot {
namespace {

constexpr wchar_t kWindowClass[] = L"HotspotControlWindow";
constexpr wchar_t kWindowTitle[] = L"Zan-hole Hotspot";
constexpr wchar_t kSingleInstance[] = L"Global\\HotspotControlUi";

constexpr int kClientWidth = 800;
constexpr int kClientHeight = 744;

constexpr UINT kMsgApplied = WM_APP + 1;
constexpr UINT kMsgStatus = WM_APP + 2;

// A status refresh starts a PowerShell process, so the panel asks once a minute
// and only while it is on screen; showing or re-activating the window asks
// sooner, and an apply or a stop updates the display from its own answer.
constexpr UINT_PTR kRefreshTimer = 1;
constexpr UINT kRefreshInterval = 60000;
constexpr ULONGLONG kRefreshOnReturnMs = 30000;
constexpr ULONGLONG kUpstreamMaxAgeMs = 5 * 60 * 1000;

constexpr int kSsidEditId = 200;
constexpr int kPassEditId = 201;
constexpr int kApplyCommand = 900;

const Color kBackground(255, 9, 11, 16);
const Color kCard(255, 22, 25, 32);
const Color kCardBorder(255, 36, 42, 54);
const Color kText(255, 237, 241, 248);
const Color kMuted(255, 141, 150, 166);
const Color kAccent(255, 45, 212, 191);
const Color kAccentHot(255, 74, 222, 205);
const Color kAccentText(255, 6, 22, 24);
const Color kGreen(255, 34, 197, 94);
const Color kAmber(255, 245, 176, 65);
const Color kRed(255, 248, 113, 113);
const Color kInput(255, 14, 17, 23);
const Color kInputBorder(255, 40, 47, 61);
const Color kSegment(255, 17, 20, 27);

const wchar_t kReadyMessage[] =
    L"Ready. Choose a network name and password, then start the hotspot.";

enum : int {
    kHitNone = 0,
    kHitApply = 1,
    kHitStop = 2,
    kHitAutostart = 3,
    kHitReveal = 4,
    kHitAdvanced = 5,
    kHitSecurityFirst = 100,
    kHitBandFirst = 200,
};

enum class LastAction { None, Apply, Stop };

struct Hit {
    int id = kHitNone;
    RectF rect;
};

struct Segment {
    int hit = kHitNone;
    RectF rect;
    std::wstring label;
    bool selected = false;
    bool enabled = true;
};

struct App {
    HINSTANCE instance = nullptr;
    HWND hwnd = nullptr;
    HWND ssid_edit = nullptr;
    HWND pass_edit = nullptr;
    HFONT edit_font = nullptr;
    HBRUSH edit_brush = nullptr;
    int dpi = 96;

    Font* f_title = nullptr;
    Font* f_subtitle = nullptr;
    Font* f_card = nullptr;
    Font* f_label = nullptr;
    Font* f_value = nullptr;
    Font* f_small = nullptr;
    Font* f_button = nullptr;
    Font* f_pill = nullptr;

    Config config;
    Status status;
    Caps caps;
    std::wstring upstream = L"Checking…";
    bool busy = false;
    std::atomic<bool> caps_loaded{false};
    std::atomic<bool> refresh_running{false};
    std::atomic<ULONGLONG> refresh_at{0};
    std::atomic<ULONGLONG> upstream_at{0};
    bool edited = false;
    bool syncing = false;
    bool password_shown = false;
    bool focus_ssid = false;
    bool focus_pass = false;
    LastAction last_action = LastAction::None;
    std::wstring last_error;
    std::wstring warning;
    std::wstring activity = kReadyMessage;
    bool activity_error = false;

    std::vector<Hit> hits;
    std::vector<Segment> segments;

    int hover = kHitNone;
    int pressed = kHitNone;

    RectF title_rect;
    RectF subtitle_rect;
    RectF pill_rect;
    RectF broadcast_card;
    RectF connection_card;
    RectF autostart_card;
    RectF ssid_field;
    RectF pass_field;
    RectF ssid_row;
    RectF pass_row;
    RectF security_row;
    RectF band_row;
    RectF channel_info;
    RectF broadcast_note;
    RectF reveal_button;
    RectF apply_button;
    RectF stop_button;
    RectF advanced_button;
    RectF activity_rect;
    RectF checkbox;

    std::mutex mtx;
    bool window_gone = false;
};

std::shared_ptr<App> g_app;

int S(const App& app, int value) { return MulDiv(value, app.dpi, 96); }
float SF(const App& app, int value) { return static_cast<float>(MulDiv(value, app.dpi, 96)); }

void spawn(std::function<void()> work) { std::thread(std::move(work)).detach(); }

// ---------------------------------------------------------------- drawing ---

void fill_round(Graphics& g, const RectF& rect, float radius, const Color& color) {
    const float diameter = radius * 2.0f;
    GraphicsPath path;
    path.AddArc(rect.X, rect.Y, diameter, diameter, 180.0f, 90.0f);
    path.AddArc(rect.X + rect.Width - diameter, rect.Y, diameter, diameter, 270.0f, 90.0f);
    path.AddArc(rect.X + rect.Width - diameter, rect.Y + rect.Height - diameter, diameter, diameter,
                0.0f, 90.0f);
    path.AddArc(rect.X, rect.Y + rect.Height - diameter, diameter, diameter, 90.0f, 90.0f);
    path.CloseFigure();
    SolidBrush brush(color);
    g.FillPath(&brush, &path);
}

void stroke_round(Graphics& g, const RectF& rect, float radius, const Color& color, float width) {
    const float diameter = radius * 2.0f;
    GraphicsPath path;
    path.AddArc(rect.X, rect.Y, diameter, diameter, 180.0f, 90.0f);
    path.AddArc(rect.X + rect.Width - diameter, rect.Y, diameter, diameter, 270.0f, 90.0f);
    path.AddArc(rect.X + rect.Width - diameter, rect.Y + rect.Height - diameter, diameter, diameter,
                0.0f, 90.0f);
    path.AddArc(rect.X, rect.Y + rect.Height - diameter, diameter, diameter, 90.0f, 90.0f);
    path.CloseFigure();
    Pen pen(color, width);
    g.DrawPath(&pen, &path);
}

void draw_text(Graphics& g, const std::wstring& text, Font* font, const RectF& area,
               const Color& color, INT alignment = Gdiplus::StringAlignmentNear,
               INT line = Gdiplus::StringAlignmentCenter, bool wrap = false) {
    if (!font || text.empty()) return;
    StringFormat format;
    format.SetAlignment(static_cast<Gdiplus::StringAlignment>(alignment));
    format.SetLineAlignment(static_cast<Gdiplus::StringAlignment>(line));
    format.SetTrimming(Gdiplus::StringTrimmingEllipsisCharacter);
    format.SetFormatFlags(wrap ? 0 : Gdiplus::StringFormatFlagsNoWrap);
    SolidBrush brush(color);
    g.DrawString(text.c_str(), static_cast<INT>(text.size()), font, area, &format, &brush);
}

// ------------------------------------------------------------------ model ---

// The token is what the configuration file and the engine script understand;
// the label is what the panel shows.
struct Option {
    const wchar_t* token;
    const wchar_t* label;
};

const Option kSecurity[] = {
    {L"wpa2", L"WPA2"},
    {L"wpa3transition", L"Transition"},
    {L"wpa3", L"WPA3"},
};
const Option kBand[] = {
    {L"auto", L"Auto"},
    {L"2.4", L"2.4 GHz"},
    {L"5", L"5 GHz"},
    {L"6", L"6 GHz"},
};
constexpr int kSecurityCount = static_cast<int>(std::size(kSecurity));
constexpr int kBandCount = static_cast<int>(std::size(kBand));

bool security_supported(const App& app, int index) {
    if (!app.caps.known) return true;
    const bool supported[] = {app.caps.auth_wpa2, app.caps.auth_wpa3transition, app.caps.auth_wpa3};
    return supported[index];
}

bool band_supported(const App& app, int index) {
    if (!app.caps.known) return true;
    const bool supported[] = {true, app.caps.band_24, app.caps.band_5, app.caps.band_6};
    return supported[index];
}

std::wstring edit_text(HWND edit) {
    if (!edit) return {};
    const int length = GetWindowTextLengthW(edit);
    if (length <= 0) return {};
    std::wstring text(static_cast<std::size_t>(length) + 1, L'\0');
    const int copied = GetWindowTextW(edit, text.data(), length + 1);
    text.resize(copied > 0 ? static_cast<std::size_t>(copied) : 0);
    return text;
}

void set_activity(App& app, const std::wstring& text, bool error) {
    app.activity = text;
    app.activity_error = error;
    if (app.hwnd) InvalidateRect(app.hwnd, nullptr, FALSE);
}

void set_edits(App& app) {
    app.syncing = true;
    if (app.ssid_edit) SetWindowTextW(app.ssid_edit, app.config.ssid.c_str());
    if (app.pass_edit) SetWindowTextW(app.pass_edit, app.config.passphrase.c_str());
    app.syncing = false;
}

bool validate(const Config& config, std::wstring& error) {
    if (config.ssid.empty()) {
        error = L"Enter a network name.";
        return false;
    }
    if (config.ssid.size() > 32) {
        error = L"The network name can be at most 32 characters.";
        return false;
    }
    for (wchar_t ch : config.ssid) {
        if (ch < 0x20) {
            error = L"The network name contains a control character.";
            return false;
        }
    }
    if (config.passphrase.size() < 8) {
        error = L"The password must be at least 8 characters.";
        return false;
    }
    if (config.passphrase.size() > 63) {
        error = L"The password can be at most 63 characters.";
        return false;
    }
    for (wchar_t ch : config.passphrase) {
        if (ch < 0x20) {
            error = L"The password contains a control character.";
            return false;
        }
    }
    return true;
}

// ----------------------------------------------------------------- layout ---

void layout(App& app) {
    if (!app.hwnd) return;
    RECT client{};
    GetClientRect(app.hwnd, &client);
    const float width = static_cast<float>(client.right);
    const int margin = S(app, 26);
    const float card_x = static_cast<float>(margin);
    const float card_w = width - 2.0f * margin;

    float y = SF(app, 22);
    app.title_rect = RectF(card_x, y, card_w - SF(app, 160), SF(app, 34));
    app.subtitle_rect = RectF(card_x, y + SF(app, 33), card_w - SF(app, 160), SF(app, 20));
    app.pill_rect = RectF(width - margin - SF(app, 136), y + SF(app, 2), SF(app, 136), SF(app, 30));
    y += SF(app, 82);

    const float row_height = SF(app, 34);
    const float row_step = SF(app, 48);

    app.broadcast_card = RectF(card_x, y, card_w, SF(app, 316));
    const float inner_x = card_x + SF(app, 20);
    const float label_width = SF(app, 138);
    const float control_x = inner_x + label_width;
    const float control_width = card_w - label_width - SF(app, 40);

    float row_y = app.broadcast_card.Y + SF(app, 52);
    app.ssid_row = RectF(control_x, row_y, control_width, row_height);
    app.pass_row = RectF(control_x, row_y + row_step, control_width, row_height);
    app.security_row = RectF(control_x, row_y + row_step * 2, control_width, row_height);
    app.band_row = RectF(control_x, row_y + row_step * 3, control_width, row_height);
    app.channel_info = RectF(control_x, row_y + row_step * 4, control_width, row_height);
    app.broadcast_note = RectF(control_x, app.channel_info.Y + row_height + SF(app, 4),
                               control_width, SF(app, 18));

    app.ssid_field = app.ssid_row;
    app.pass_field = RectF(app.pass_row.X, app.pass_row.Y, app.pass_row.Width - SF(app, 72),
                           row_height);
    app.reveal_button = RectF(app.pass_field.X + app.pass_field.Width + SF(app, 6), app.pass_row.Y,
                              SF(app, 66), row_height);

    app.segments.clear();
    const float gap = SF(app, 6);
    const float security_width = std::min(app.security_row.Width, SF(app, 372));
    const float security_item = (security_width - gap * (kSecurityCount - 1)) / kSecurityCount;
    for (int i = 0; i < kSecurityCount; ++i) {
        Segment segment;
        segment.hit = kHitSecurityFirst + i;
        segment.rect = RectF(app.security_row.X + i * (security_item + gap), app.security_row.Y,
                             security_item, row_height);
        segment.label = kSecurity[i].label;
        segment.selected = app.config.security == kSecurity[i].token;
        segment.enabled = security_supported(app, i);
        app.segments.push_back(segment);
    }
    const float band_width = std::min(app.band_row.Width, SF(app, 430));
    const float band_item = (band_width - gap * (kBandCount - 1)) / kBandCount;
    for (int i = 0; i < kBandCount; ++i) {
        Segment segment;
        segment.hit = kHitBandFirst + i;
        segment.rect = RectF(app.band_row.X + i * (band_item + gap), app.band_row.Y, band_item,
                             row_height);
        segment.label = kBand[i].label;
        segment.selected = app.config.band == kBand[i].token;
        segment.enabled = band_supported(app, i);
        app.segments.push_back(segment);
    }

    app.connection_card = RectF(card_x, app.broadcast_card.Y + app.broadcast_card.Height + SF(app, 14),
                                card_w, SF(app, 86));
    app.autostart_card = RectF(card_x, app.connection_card.Y + app.connection_card.Height + SF(app, 14),
                               card_w, SF(app, 80));
    app.checkbox = RectF(app.autostart_card.X + SF(app, 20), app.autostart_card.Y + SF(app, 30),
                         SF(app, 20), SF(app, 20));

    const float buttons_y = app.autostart_card.Y + app.autostart_card.Height + SF(app, 20);
    app.apply_button = RectF(width - margin - SF(app, 176), buttons_y, SF(app, 176), SF(app, 44));
    app.stop_button = RectF(app.apply_button.X - SF(app, 12) - SF(app, 120), buttons_y, SF(app, 120),
                            SF(app, 44));
    app.advanced_button = RectF(card_x, buttons_y, SF(app, 150), SF(app, 44));
    app.activity_rect = RectF(card_x, buttons_y + SF(app, 56), card_w, SF(app, 40));

    app.hits.clear();
    app.hits.push_back({kHitAutostart,
                        RectF(app.autostart_card.X, app.autostart_card.Y, app.autostart_card.Width,
                              app.autostart_card.Height)});
    app.hits.push_back({kHitApply, app.apply_button});
    app.hits.push_back({kHitStop, app.stop_button});
    app.hits.push_back({kHitAdvanced, app.advanced_button});
    app.hits.push_back({kHitReveal, app.reveal_button});
    for (const auto& segment : app.segments) app.hits.push_back({segment.hit, segment.rect});

    auto place = [&app](HWND edit, const RectF& field) {
        if (!edit) return;
        const int x = static_cast<int>(field.X) + S(app, 10);
        const int y = static_cast<int>(field.Y) + S(app, 7);
        const int w = static_cast<int>(field.Width) - S(app, 20);
        const int h = static_cast<int>(field.Height) - S(app, 14);
        SetWindowPos(edit, nullptr, x, y, std::max(20, w), std::max(18, h),
                     SWP_NOZORDER | SWP_NOACTIVATE);
    };
    place(app.ssid_edit, app.ssid_field);
    place(app.pass_edit, app.pass_field);
}

// ---------------------------------------------------------------- painting ---

void paint_pill(App& app, Graphics& g) {
    Color fill = kCardBorder;
    Color text = kMuted;
    std::wstring label = L"Checking…";

    if (app.busy) {
        fill = kAmber;
        text = kBackground;
        label = app.last_action == LastAction::Stop ? L"Stopping…" : L"Working…";
    } else {
        switch (app.status.state) {
            case State::On:
                fill = kGreen;
                text = kBackground;
                label = L"Running";
                break;
            case State::Off:
                fill = Color(255, 30, 34, 44);
                text = kMuted;
                label = L"Stopped";
                break;
            case State::Transitioning:
                fill = kAmber;
                text = kBackground;
                label = L"Starting…";
                break;
            default:
                break;
        }
    }

    fill_round(g, app.pill_rect, app.pill_rect.Height / 2.0f, fill);
    const float dot = SF(app, 6);
    RectF dot_rect(app.pill_rect.X + SF(app, 14),
                   app.pill_rect.Y + (app.pill_rect.Height - dot) / 2.0f, dot, dot);
    fill_round(g, dot_rect, dot / 2.0f, text);
    draw_text(g, label, app.f_pill,
              RectF(app.pill_rect.X + SF(app, 26), app.pill_rect.Y,
                    app.pill_rect.Width - SF(app, 32), app.pill_rect.Height),
              text, Gdiplus::StringAlignmentNear);
}

void paint_card(Graphics& g, const RectF& rect) {
    fill_round(g, rect, 12.0f, kCard);
    stroke_round(g, rect, 12.0f, kCardBorder, 1.0f);
}

void paint_input(Graphics& g, const RectF& rect, bool focused) {
    fill_round(g, rect, 8.0f, kInput);
    stroke_round(g, rect, 8.0f, focused ? kAccent : kInputBorder, focused ? 1.6f : 1.0f);
}

void paint_button(Graphics& g, const RectF& rect, const std::wstring& label, Font* font,
                  bool primary, bool enabled, bool hot) {
    Color fill = kSegment;
    Color text = enabled ? kText : Color(255, 98, 106, 120);
    if (primary) {
        fill = enabled ? (hot ? kAccentHot : kAccent) : Color(255, 26, 38, 44);
        text = enabled ? kAccentText : Color(255, 86, 96, 100);
    } else {
        fill = hot ? Color(255, 31, 36, 46) : kSegment;
    }
    fill_round(g, rect, 10.0f, fill);
    if (!primary) stroke_round(g, rect, 10.0f, kInputBorder, 1.0f);
    draw_text(g, label, font, rect, text, Gdiplus::StringAlignmentCenter);
}

void paint_check(Graphics& g, const RectF& rect, bool checked, bool hot) {
    if (checked) {
        fill_round(g, rect, 6.0f, hot ? kAccentHot : kAccent);
        Pen pen(kAccentText, 2.2f);
        pen.SetStartCap(Gdiplus::LineCapRound);
        pen.SetEndCap(Gdiplus::LineCapRound);
        g.DrawLine(&pen, rect.X + rect.Width * 0.26f, rect.Y + rect.Height * 0.52f,
                   rect.X + rect.Width * 0.44f, rect.Y + rect.Height * 0.70f);
        g.DrawLine(&pen, rect.X + rect.Width * 0.44f, rect.Y + rect.Height * 0.70f,
                   rect.X + rect.Width * 0.76f, rect.Y + rect.Height * 0.32f);
    } else {
        fill_round(g, rect, 6.0f, kInput);
        stroke_round(g, rect, 6.0f, hot ? kMuted : kInputBorder, 1.2f);
    }
}

void paint_segment(Graphics& g, const Segment& segment, Font* font, bool hot) {
    Color fill = kSegment;
    Color border = kInputBorder;
    Color text = kText;
    if (!segment.enabled) {
        fill = Color(255, 19, 22, 28);
        border = Color(255, 29, 34, 42);
        text = Color(255, 92, 100, 114);
    } else if (segment.selected) {
        fill = kAccent;
        border = kAccent;
        text = kAccentText;
    } else if (hot) {
        fill = Color(255, 30, 35, 45);
    }
    fill_round(g, segment.rect, 8.0f, fill);
    if (!(segment.enabled && segment.selected)) stroke_round(g, segment.rect, 8.0f, border, 1.0f);
    draw_text(g, segment.label, font, segment.rect, text, Gdiplus::StringAlignmentCenter);
}

std::wstring button_label(const App& app) {
    if (app.busy) return app.last_action == LastAction::Stop ? L"Stopping…" : L"Starting…";
    if (app.status.state == State::On) return L"Apply changes";
    if (app.edited) return L"Apply and start";
    return L"Start hotspot";
}

void paint(App& app, Graphics& g, int width, int height) {
    g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
    g.SetTextRenderingHint(Gdiplus::TextRenderingHintAntiAliasGridFit);
    SolidBrush background(kBackground);
    g.FillRectangle(&background, 0, 0, width, height);

    draw_text(g, L"Zan-hole Hotspot", app.f_title, app.title_rect, kText,
              Gdiplus::StringAlignmentNear, Gdiplus::StringAlignmentNear);
    draw_text(g, L"Share this computer's internet connection over Wi-Fi.", app.f_subtitle,
              app.subtitle_rect, kMuted, Gdiplus::StringAlignmentNear, Gdiplus::StringAlignmentNear);
    paint_pill(app, g);

    // --- broadcast card ---
    paint_card(g, app.broadcast_card);
    draw_text(g, L"Broadcast", app.f_card,
              RectF(app.broadcast_card.X + SF(app, 20), app.broadcast_card.Y + SF(app, 14),
                    SF(app, 300), SF(app, 20)),
              kText, Gdiplus::StringAlignmentNear, Gdiplus::StringAlignmentNear);

    const float label_x = app.broadcast_card.X + SF(app, 20);
    auto row_label = [&](const wchar_t* text, const RectF& row) {
        draw_text(g, text, app.f_label, RectF(label_x, row.Y, SF(app, 130), row.Height), kMuted,
                  Gdiplus::StringAlignmentNear);
    };
    row_label(L"Network name", app.ssid_row);
    row_label(L"Password", app.pass_row);
    row_label(L"Security", app.security_row);
    row_label(L"Band", app.band_row);
    row_label(L"Channel", app.channel_info);

    paint_input(g, app.ssid_field, app.focus_ssid);
    paint_input(g, app.pass_field, app.focus_pass);
    paint_button(g, app.reveal_button, app.password_shown ? L"Hide" : L"Show", app.f_small, false,
                 true, app.hover == kHitReveal);

    for (const auto& segment : app.segments) {
        paint_segment(g, segment, app.f_small, app.hover == segment.hit);
    }

    // Only the band is this program's to choose: the hotspot API has no channel
    // number, so the panel says who picks the channel instead of offering a
    // picker that would change nothing.
    draw_text(g, L"Windows chooses the channel for the band you pick.", app.f_small,
              app.channel_info, kMuted, Gdiplus::StringAlignmentNear);
    draw_text(g, L"Windows always broadcasts the network name, so it cannot be hidden.",
              app.f_small, app.broadcast_note, kMuted, Gdiplus::StringAlignmentNear,
              Gdiplus::StringAlignmentNear);

    // --- connection card ---
    paint_card(g, app.connection_card);
    const float column = app.connection_card.Width / 3.0f;
    const float info_x = app.connection_card.X + SF(app, 20);
    const float info_y = app.connection_card.Y + SF(app, 16);
    auto info = [&](int index, const wchar_t* caption, const std::wstring& value) {
        const float x = info_x + column * index;
        draw_text(g, caption, app.f_small, RectF(x, info_y, column - SF(app, 12), SF(app, 16)),
                  kMuted, Gdiplus::StringAlignmentNear, Gdiplus::StringAlignmentNear);
        draw_text(g, value, app.f_value, RectF(x, info_y + SF(app, 22), column - SF(app, 12),
                                               SF(app, 24)),
                  kText, Gdiplus::StringAlignmentNear, Gdiplus::StringAlignmentNear);
    };
    info(0, L"SHARING", app.upstream);
    info(1, L"CONNECTED DEVICES",
         app.status.max_clients > 0
             ? std::to_wstring(app.status.clients) + L" of " + std::to_wstring(app.status.max_clients)
             : L"—");
    info(2, L"BROADCASTING AS",
         app.status.ssid.empty() ? (app.status.state == State::On ? app.config.ssid : L"—")
                                 : app.status.ssid);

    // --- persistence card ---
    paint_card(g, app.autostart_card);
    paint_check(g, app.checkbox, app.config.autostart, app.hover == kHitAutostart);
    draw_text(g, L"Start this hotspot automatically when I sign in", app.f_value,
              RectF(app.checkbox.GetRight() + SF(app, 12), app.autostart_card.Y + SF(app, 18),
                    app.autostart_card.Width - SF(app, 60), SF(app, 22)),
              kText, Gdiplus::StringAlignmentNear, Gdiplus::StringAlignmentNear);
    draw_text(g, L"Runs in the background and brings the hotspot back after a restart.", app.f_small,
              RectF(app.checkbox.GetRight() + SF(app, 12), app.autostart_card.Y + SF(app, 42),
                    app.autostart_card.Width - SF(app, 60), SF(app, 20)),
              kMuted, Gdiplus::StringAlignmentNear, Gdiplus::StringAlignmentNear);

    // --- actions ---
    const bool stop_enabled = !app.busy && (app.status.state == State::On ||
                                           app.status.state == State::Transitioning);
    paint_button(g, app.apply_button, button_label(app), app.f_button, true, !app.busy,
                 app.hover == kHitApply);
    paint_button(g, app.stop_button, L"Stop", app.f_button, false, stop_enabled,
                 stop_enabled && app.hover == kHitStop);
    paint_button(g, app.advanced_button, L"More settings", app.f_button, false, true,
                 app.hover == kHitAdvanced);

    {
        const float dot = SF(app, 6);
        const Color dot_color = app.activity_error ? kRed
                              : (app.status.state == State::On ? kGreen : kMuted);
        RectF dot_rect(app.activity_rect.X, app.activity_rect.Y + (app.activity_rect.Height - dot) / 2.0f,
                       dot, dot);
        fill_round(g, dot_rect, dot / 2.0f, dot_color);
        draw_text(g, app.activity, app.f_small,
                  RectF(app.activity_rect.X + dot + SF(app, 10), app.activity_rect.Y,
                        app.activity_rect.Width - dot - SF(app, 10), app.activity_rect.Height),
                  app.activity_error ? kRed : kMuted, Gdiplus::StringAlignmentNear);
    }
}

// ------------------------------------------------------------------ fonts ---

void destroy_fonts(App& app) {
    delete app.f_title;
    delete app.f_subtitle;
    delete app.f_card;
    delete app.f_label;
    delete app.f_value;
    delete app.f_small;
    delete app.f_button;
    delete app.f_pill;
    app.f_title = app.f_subtitle = app.f_card = app.f_label = app.f_value = app.f_small =
        app.f_button = app.f_pill = nullptr;
}

void create_fonts(App& app) {
    destroy_fonts(app);
    auto make = [&app](int pixels, INT style) {
        return new Font(L"Segoe UI", SF(app, pixels), style, Gdiplus::UnitPixel);
    };
    app.f_title = make(24, Gdiplus::FontStyleBold);
    app.f_subtitle = make(13, Gdiplus::FontStyleRegular);
    app.f_card = make(14, Gdiplus::FontStyleBold);
    app.f_label = make(13, Gdiplus::FontStyleRegular);
    app.f_value = make(14, Gdiplus::FontStyleRegular);
    app.f_small = make(12, Gdiplus::FontStyleRegular);
    app.f_button = make(13, Gdiplus::FontStyleBold);
    app.f_pill = make(12, Gdiplus::FontStyleBold);

    if (app.edit_font) DeleteObject(app.edit_font);
    app.edit_font = CreateFontW(-MulDiv(14, app.dpi, 96), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, L"Segoe UI");
}

// --------------------------------------------------------------- actions ---

void apply_startup_task(App& app) {
    std::wstring error;
    app.warning.clear();
    if (app.config.autostart) {
        if (!startup::install(module_path(), error)) {
            app.warning = L"the hotspot runs now but will not return after a restart: " + error;
        }
    } else {
        if (!startup::remove(error)) {
            app.warning = L"the old startup task could not be removed: " + error;
        }
    }
}

// Persistence is only real when the sign-in task exists and runs this copy.  A
// task that was deleted (by policy, by a cleanup tool, or by a failed upgrade)
// breaks it just as silently as one left pointing at a moved copy, so both are
// checked here and repaired when that is safe.
void reconcile_startup_task(App& app) {
    if (!app.config.autostart) return;
    const std::wstring running = module_path();
    if (running.empty()) return;

    const std::wstring registered = startup::registered_command();
    if (registered.empty()) {
        // Nothing to read: either the task is gone or it exists but could not be
        // read.  Only the first one is this program's to fix.
        if (startup::installed()) return;
        log_line(L"startup: the task is missing although autostart is on");

        std::wstring error;
        if (startup::install(running, error)) {
            set_activity(app,
                         L"The sign-in task was missing, so it has been recreated for this copy.",
                         false);
        } else {
            set_activity(app,
                         L"The sign-in task is missing and could not be recreated, so the hotspot "
                    L"will not come back after a restart: " + error,
                         true);
        }
        return;
    }

    if (iequals(registered, running)) return;
    log_line(L"startup: the task runs " + registered + L", this copy is " + running);

    if (GetFileAttributesW(registered.c_str()) != INVALID_FILE_ATTRIBUTES) {
        set_activity(app,
                     L"The sign-in task runs another copy of this program. Start the hotspot here "
                     L"to point it at this one.",
                     false);
        return;
    }

    std::wstring error;
    if (startup::install(running, error)) {
        set_activity(app,
                     L"The sign-in task pointed at a copy that is gone, so it now runs this one.",
                     false);
    } else {
        set_activity(
            app, L"The sign-in task points at a missing copy and could not be fixed: " + error, true);
    }
}

void begin_apply(const std::shared_ptr<App>& app) {
    if (app->busy) return;

    app->config.ssid = trim(edit_text(app->ssid_edit));
    app->config.passphrase = edit_text(app->pass_edit);

    std::wstring error;
    if (!validate(app->config, error)) {
        set_activity(*app, error, true);
        return;
    }
    if (!save_config(app->config, error)) {
        set_activity(*app, L"Could not save the settings: " + error, true);
        return;
    }
    app->config.passphrase_unreadable = false;

    set_desired(true);
    apply_startup_task(*app);

    {
        std::lock_guard<std::mutex> lock(app->mtx);
        app->busy = true;
        app->edited = false;
        app->last_error.clear();
        app->last_action = LastAction::Apply;
    }
    set_activity(*app, L"Starting the hotspot…", false);

    Config config = app->config;
    spawn([app, config] {
        engine::ApplyResult result = engine::apply(config);
        // Whether the hotspot came up can change which connection is shared, so
        // this action refreshes that too instead of leaving it to the timer.
        const std::wstring upstream = engine::upstream_name();
        std::lock_guard<std::mutex> lock(app->mtx);
        app->busy = false;
        app->status = result.status;
        app->refresh_at = GetTickCount64();
        if (!upstream.empty()) {
            app->upstream = upstream;
            app->upstream_at = GetTickCount64();
        }
        app->last_error = result.error;
        // The kMsgApplied handler appends this to a successful result; a stale
        // note from an earlier apply is replaced by the current one.
        app->warning = result.warning;
        HWND hwnd = app->window_gone ? nullptr : app->hwnd;
        if (hwnd) PostMessageW(hwnd, kMsgApplied, 0, 0);
    });
}

void begin_stop(const std::shared_ptr<App>& app) {
    if (app->busy) return;
    set_desired(false);
    {
        std::lock_guard<std::mutex> lock(app->mtx);
        app->busy = true;
        app->last_error.clear();
        app->last_action = LastAction::Stop;
    }
    set_activity(*app, L"Stopping the hotspot…", false);

    spawn([app] {
        std::wstring error;
        const bool ok = engine::stop(error);
        std::lock_guard<std::mutex> lock(app->mtx);
        app->busy = false;
        if (ok) {
            app->status.state = State::Off;
            app->status.clients = 0;
            app->refresh_at = GetTickCount64();
            app->last_error.clear();
        } else {
            app->last_error = error;
        }
        HWND hwnd = app->window_gone ? nullptr : app->hwnd;
        if (hwnd) PostMessageW(hwnd, kMsgApplied, 0, 0);
    });
}

void toggle_autostart(const std::shared_ptr<App>& app) {
    app->config.autostart = !app->config.autostart;
    std::wstring error;
    if (app->config.autostart) {
        if (!startup::install(module_path(), error)) {
            app->config.autostart = false;
            set_activity(*app, L"Could not register the start-up task: " + error, true);
        } else {
            set_desired(true);
            set_activity(*app, L"The hotspot will start automatically when you sign in.", false);
        }
    } else {
        startup::remove(error);
        set_activity(*app, L"The hotspot will no longer start automatically.", false);
    }
    save_config(app->config, error);
    InvalidateRect(app->hwnd, nullptr, FALSE);
}

void toggle_password(App& app) {
    app.password_shown = !app.password_shown;
    SendMessageW(app.pass_edit, EM_SETPASSWORDCHAR, app.password_shown ? 0 : 0x25CF, 0);
    InvalidateRect(app.pass_edit, nullptr, TRUE);
    InvalidateRect(app.hwnd, nullptr, FALSE);
}

void handle_hit(const std::shared_ptr<App>& app, int id) {
    if (id >= kHitSecurityFirst && id < kHitSecurityFirst + kSecurityCount) {
        const int index = id - kHitSecurityFirst;
        if (!security_supported(*app, index)) {
            set_activity(*app, L"This adapter and Windows build do not offer that security type.",
                         true);
            return;
        }
        app->config.security = kSecurity[index].token;
        app->edited = true;
        InvalidateRect(app->hwnd, nullptr, FALSE);
        return;
    }
    if (id >= kHitBandFirst && id < kHitBandFirst + kBandCount) {
        const int index = id - kHitBandFirst;
        if (!band_supported(*app, index)) {
            set_activity(*app, L"This Wi-Fi adapter cannot broadcast on that band.", true);
            return;
        }
        app->config.band = kBand[index].token;
        app->edited = true;
        InvalidateRect(app->hwnd, nullptr, FALSE);
        return;
    }
    switch (id) {
        case kHitApply:
            begin_apply(app);
            break;
        case kHitStop:
            begin_stop(app);
            break;
        case kHitAutostart:
            toggle_autostart(app);
            break;
        case kHitReveal:
            toggle_password(*app);
            break;
        case kHitAdvanced:
            // The page carries the rest of the tethering API (share source,
            // broadcast adapter, idle turn-off, priority and client details)
            // that the compact panel does not have room for.
            ShellExecuteW(nullptr, L"open", L"http://127.0.0.1/admin/hotspot", nullptr,
                          nullptr, SW_SHOWNORMAL);
            break;
        default:
            break;
    }
}

int hit_test(const App& app, int x, int y) {
    const Gdiplus::PointF point(static_cast<float>(x), static_cast<float>(y));
    for (auto it = app.hits.rbegin(); it != app.hits.rend(); ++it) {
        if (it->rect.Contains(point)) return it->id;
    }
    return kHitNone;
}

// ---------------------------------------------------------------- threads ---

// One refresh at a time, and only when something asked for one.  Nothing runs
// in the background of a closed, minimised or idle panel.
void start_refresh(const std::shared_ptr<App>& app, bool with_caps, bool with_upstream,
                   ULONGLONG min_age_ms = 0) {
    {
        std::lock_guard<std::mutex> lock(app->mtx);
        if (app->window_gone || app->busy) return;
    }
    if (app->refresh_running.exchange(true)) return;

    const ULONGLONG now = GetTickCount64();
    if (min_age_ms != 0 && now - app->refresh_at.load() < min_age_ms) {
        app->refresh_running = false;
        return;
    }
    app->refresh_at = now;

    spawn([app, with_caps, with_upstream] {
        Status status;
        const bool have_status = engine::query(status);
        Caps caps;
        const bool have_caps = with_caps && engine::query_caps(caps);
        std::wstring upstream;
        if (with_upstream) upstream = engine::upstream_name();

        std::lock_guard<std::mutex> lock(app->mtx);
        app->refresh_running = false;
        if (have_status) app->status = status;
        if (with_caps) {
            if (have_caps) app->caps = caps;
            // A refused probe is not retried on every tick; an adapter that
            // cannot answer will not start answering a minute later.
            app->caps_loaded = true;
        }
        if (!upstream.empty()) {
            app->upstream = upstream;
            app->upstream_at = GetTickCount64();
        }
        HWND hwnd = app->window_gone ? nullptr : app->hwnd;
        if (hwnd) PostMessageW(hwnd, kMsgStatus, 0, 0);
    });
}

// -------------------------------------------------------------- window ---

LRESULT CALLBACK edit_proc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam, UINT_PTR,
                           DWORD_PTR reference) {
    auto* app = reinterpret_cast<App*>(reference);
    if (message == WM_CHAR && wParam == VK_RETURN) {
        if (app && app->hwnd) PostMessageW(app->hwnd, WM_COMMAND, kApplyCommand, 0);
        return 0;
    }
    return DefSubclassProc(hwnd, message, wParam, lParam);
}

LRESULT CALLBACK window_proc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam) {
    const std::shared_ptr<App> app = g_app;
    if (!app) return DefWindowProcW(hwnd, message, wParam, lParam);

    switch (message) {
        case WM_CREATE:
            app->hwnd = hwnd;
            return 0;

        case WM_ERASEBKGND:
            return 1;

        case WM_PAINT: {
            PAINTSTRUCT paint_struct{};
            HDC dc = BeginPaint(hwnd, &paint_struct);
            RECT client{};
            GetClientRect(hwnd, &client);
            const int width = client.right;
            const int height = client.bottom;
            if (width > 0 && height > 0) {
                HDC memory = CreateCompatibleDC(dc);
                HBITMAP bitmap = CreateCompatibleBitmap(dc, width, height);
                HGDIOBJ previous = SelectObject(memory, bitmap);
                {
                    std::lock_guard<std::mutex> lock(app->mtx);
                    Graphics graphics(memory);
                    paint(*app, graphics, width, height);
                }
                BitBlt(dc, 0, 0, width, height, memory, 0, 0, SRCCOPY);
                SelectObject(memory, previous);
                DeleteObject(bitmap);
                DeleteDC(memory);
            }
            EndPaint(hwnd, &paint_struct);
            return 0;
        }

        case WM_CTLCOLOREDIT: {
            HDC dc = reinterpret_cast<HDC>(wParam);
            SetTextColor(dc, RGB(237, 241, 248));
            SetBkColor(dc, RGB(14, 17, 23));
            return reinterpret_cast<LRESULT>(app->edit_brush);
        }

        case WM_COMMAND: {
            const int id = LOWORD(wParam);
            const int notification = HIWORD(wParam);
            if (notification == EN_CHANGE) {
                if (!app->syncing) {
                    app->edited = true;
                    InvalidateRect(hwnd, nullptr, FALSE);
                }
            } else if (notification == EN_SETFOCUS) {
                if (id == kSsidEditId) app->focus_ssid = true;
                if (id == kPassEditId) app->focus_pass = true;
                InvalidateRect(hwnd, nullptr, FALSE);
            } else if (notification == EN_KILLFOCUS) {
                if (id == kSsidEditId) app->focus_ssid = false;
                if (id == kPassEditId) app->focus_pass = false;
                InvalidateRect(hwnd, nullptr, FALSE);
            } else if (id == kApplyCommand) {
                begin_apply(app);
            }
            return 0;
        }

        case WM_MOUSEMOVE: {
            const int hit = hit_test(*app, GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam));
            if (hit != app->hover) {
                app->hover = hit;
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            TRACKMOUSEEVENT track{sizeof(track), TME_LEAVE, hwnd, 0};
            TrackMouseEvent(&track);
            return 0;
        }

        case WM_MOUSELEAVE:
            if (app->hover != kHitNone) {
                app->hover = kHitNone;
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            return 0;

        case WM_LBUTTONDOWN: {
            const int hit = hit_test(*app, GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam));
            app->pressed = hit;
            if (hit != kHitNone) SetCapture(hwnd);
            return 0;
        }

        case WM_LBUTTONUP: {
            const int hit = hit_test(*app, GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam));
            if (GetCapture() == hwnd) ReleaseCapture();
            if (hit != kHitNone && hit == app->pressed) handle_hit(app, hit);
            app->pressed = kHitNone;
            return 0;
        }

        case WM_SETCURSOR:
            if (LOWORD(lParam) == HTCLIENT) {
                POINT point{};
                GetCursorPos(&point);
                ScreenToClient(hwnd, &point);
                const int hit = hit_test(*app, point.x, point.y);
                SetCursor(LoadCursorW(nullptr, hit == kHitNone ? IDC_ARROW : IDC_HAND));
                return TRUE;
            }
            break;

        case WM_DPICHANGED: {
            app->dpi = HIWORD(wParam);
            const RECT* suggested = reinterpret_cast<const RECT*>(lParam);
            SetWindowPos(hwnd, nullptr, suggested->left, suggested->top,
                         suggested->right - suggested->left, suggested->bottom - suggested->top,
                         SWP_NOZORDER | SWP_NOACTIVATE);
            create_fonts(*app);
            for (HWND edit : {app->ssid_edit, app->pass_edit}) {
                if (edit) SendMessageW(edit, WM_SETFONT, reinterpret_cast<WPARAM>(app->edit_font),
                                       TRUE);
            }
            layout(*app);
            InvalidateRect(hwnd, nullptr, TRUE);
            return 0;
        }

        case kMsgApplied: {
            std::wstring text;
            bool error = false;
            {
                std::lock_guard<std::mutex> lock(app->mtx);
                if (!app->last_error.empty()) {
                    text = app->last_error;
                    error = true;
                } else if (app->last_action == LastAction::Stop) {
                    text = L"Hotspot stopped. It starts again at your next sign-in.";
                } else if (app->status.state != State::On) {
                    text = L"The settings were saved, but Windows did not start the hotspot.";
                    error = true;
                } else {
                    const std::wstring& name =
                        app->status.ssid.empty() ? app->config.ssid : app->status.ssid;
                    text = L"Hotspot \"" + name + L"\" is running";
                    if (!app->status.ssid_match) {
                        text += L". Windows kept its own network name for this session";
                    }
                    text += L".";
                    if (!app->warning.empty()) text += L" " + app->warning + L".";
                }
                app->activity_error = error;
                app->activity = text;
            }
            InvalidateRect(hwnd, nullptr, FALSE);
            return 0;
        }

        case kMsgStatus: {
            {
                std::lock_guard<std::mutex> lock(app->mtx);
                if (!app->busy && app->status.no_network && app->activity == kReadyMessage) {
                    app->activity = L"Connect this computer to a network to share it.";
                    app->activity_error = false;
                }
            }
            InvalidateRect(hwnd, nullptr, FALSE);
            return 0;
        }

        case WM_SETFOCUS:
            if (app->ssid_edit) SetFocus(app->ssid_edit);
            return 0;

        case WM_TIMER:
            if (wParam == kRefreshTimer && IsWindowVisible(hwnd) && !IsIconic(hwnd)) {
                start_refresh(app, !app->caps_loaded.load(),
                              GetTickCount64() - app->upstream_at.load() > kUpstreamMaxAgeMs);
            }
            return 0;

        case WM_SHOWWINDOW:
            if (wParam) start_refresh(app, !app->caps_loaded.load(), true, kRefreshOnReturnMs);
            return 0;

        case WM_SIZE:
            layout(*app);
            if (wParam == SIZE_RESTORED) {
                start_refresh(app, false, false, kRefreshOnReturnMs);
            }
            InvalidateRect(hwnd, nullptr, FALSE);
            return 0;

        case WM_ACTIVATE:
            if (LOWORD(wParam) == WA_ACTIVE) {
                start_refresh(app, false, false, kRefreshOnReturnMs);
            }
            return 0;

        case WM_CLOSE:
            DestroyWindow(hwnd);
            return 0;

        case WM_DESTROY: {
            std::lock_guard<std::mutex> lock(app->mtx);
            app->window_gone = true;
            app->hwnd = nullptr;
        }
            PostQuitMessage(0);
            return 0;

        default:
            break;
    }
    return DefWindowProcW(hwnd, message, wParam, lParam);
}

}  // namespace

int run_ui(HINSTANCE instance) {
    HANDLE instance_guard = CreateMutexW(nullptr, TRUE, kSingleInstance);
    if (instance_guard && GetLastError() == ERROR_ALREADY_EXISTS) {
        if (HWND existing = FindWindowW(kWindowClass, nullptr)) {
            ShowWindow(existing, SW_RESTORE);
            SetForegroundWindow(existing);
        }
        CloseHandle(instance_guard);
        return 0;
    }

    Gdiplus::GdiplusStartupInput startup_input;
    ULONG_PTR gdiplus_token = 0;
    if (Gdiplus::GdiplusStartup(&gdiplus_token, &startup_input, nullptr) != Gdiplus::Ok) {
        return 1;
    }
    INITCOMMONCONTROLSEX controls{sizeof(controls), ICC_STANDARD_CLASSES};
    InitCommonControlsEx(&controls);

    g_app = std::make_shared<App>();
    App& app = *g_app;
    app.instance = instance;
    app.config = load_config();
    if (app.config.passphrase_unreadable) {
        // The sign-in run exits without a password it can read, so that notice
        // is the one worth showing; the task itself is repaired on the next
        // successful start.
        set_activity(app,
                     L"The saved password cannot be read on this account or machine. Enter it again.",
                     false);
    } else {
        reconcile_startup_task(app);
    }

    HDC screen = GetDC(nullptr);
    app.dpi = GetDeviceCaps(screen, LOGPIXELSX);
    ReleaseDC(nullptr, screen);
    if (app.dpi <= 0) app.dpi = 96;

    WNDCLASSEXW window_class{};
    window_class.cbSize = sizeof(window_class);
    window_class.style = CS_HREDRAW | CS_VREDRAW;
    window_class.lpfnWndProc = window_proc;
    window_class.hInstance = instance;
    window_class.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    window_class.lpszClassName = kWindowClass;
    if (!RegisterClassExW(&window_class)) {
        Gdiplus::GdiplusShutdown(gdiplus_token);
        return 1;
    }

    const int client_width = MulDiv(kClientWidth, app.dpi, 96);
    const int client_height = MulDiv(kClientHeight, app.dpi, 96);
    const DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
    RECT frame{0, 0, client_width, client_height};
    AdjustWindowRectEx(&frame, style, FALSE, WS_EX_CONTROLPARENT);
    const int window_width = client_width + MulDiv(frame.right - frame.left - client_width, app.dpi, 96);
    const int window_height =
        client_height + MulDiv(frame.bottom - frame.top - client_height, app.dpi, 96);
    const int x = std::max(0, (GetSystemMetrics(SM_CXSCREEN) - window_width) / 2);
    const int y = std::max(0, (GetSystemMetrics(SM_CYSCREEN) - window_height) / 2);

    HWND hwnd = CreateWindowExW(WS_EX_CONTROLPARENT, kWindowClass, kWindowTitle, style, x, y,
                                window_width, window_height, nullptr, nullptr, instance, nullptr);
    if (!hwnd) {
        Gdiplus::GdiplusShutdown(gdiplus_token);
        return 1;
    }

    app.edit_brush = CreateSolidBrush(RGB(14, 17, 23));
    create_fonts(app);

    auto create_edit = [&](int id, bool password) {
        const DWORD edit_style =
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL | (password ? ES_PASSWORD : 0);
        HWND edit = CreateWindowExW(0, L"EDIT", L"", edit_style, 0, 0, 10, 10, hwnd,
                                    reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), instance,
                                    nullptr);
        if (!edit) return static_cast<HWND>(nullptr);
        SendMessageW(edit, WM_SETFONT, reinterpret_cast<WPARAM>(app.edit_font), TRUE);
        SendMessageW(edit, EM_SETLIMITTEXT, password ? 63 : 32, 0);
        if (password) SendMessageW(edit, EM_SETPASSWORDCHAR, 0x25CF, 0);
        SetWindowSubclass(edit, edit_proc, static_cast<UINT_PTR>(id),
                          reinterpret_cast<DWORD_PTR>(&app));
        return edit;
    };
    app.ssid_edit = create_edit(kSsidEditId, false);
    app.pass_edit = create_edit(kPassEditId, true);
    set_edits(app);

    // Dark title bar; the attribute number differs between the first Windows 10
    // builds that had it and the later ones.
    BOOL dark = TRUE;
    DwmSetWindowAttribute(hwnd, 20, &dark, sizeof(dark));
    DwmSetWindowAttribute(hwnd, 19, &dark, sizeof(dark));

    layout(app);
    ShowWindow(hwnd, SW_SHOW);
    UpdateWindow(hwnd);
    start_refresh(g_app, true, true);
    SetTimer(hwnd, kRefreshTimer, kRefreshInterval, nullptr);

    MSG message{};
    while (GetMessageW(&message, nullptr, 0, 0) > 0) {
        if (!IsDialogMessageW(hwnd, &message)) {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }

    destroy_fonts(app);
    if (app.edit_font) DeleteObject(app.edit_font);
    if (app.edit_brush) DeleteObject(app.edit_brush);
    if (instance_guard) {
        ReleaseMutex(instance_guard);
        CloseHandle(instance_guard);
    }
    Gdiplus::GdiplusShutdown(gdiplus_token);
    return 0;
}

}  // namespace hotspot
