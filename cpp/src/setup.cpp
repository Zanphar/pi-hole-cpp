// Self-contained Windows installer stub for the C++ Zan-hole port.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include <windows.h>
#include <shellapi.h>

#include "setup_common.hpp"

#include "zanhole/config.hpp"

#include <winhttp.h>

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

namespace {

using namespace setup_common;

std::wstring widen(const std::string& text) {
    if (text.empty()) return std::wstring();
    const int size = MultiByteToWideChar(CP_UTF8, 0, text.data(),
                                         static_cast<int>(text.size()), nullptr, 0);
    std::wstring result(static_cast<std::size_t>(size), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()),
                        result.data(), size);
    return result;
}

// Ask the web server for any page; a redirect to the login page or a 401
// still proves the listener is answering.
bool web_interface_ready() {
    const std::wstring url = widen(zanhole::cfg::web_local_url());
    if (url.empty()) return false;

    URL_COMPONENTS parts{};
    parts.dwStructSize = sizeof(parts);
    parts.dwSchemeLength = static_cast<DWORD>(-1);
    parts.dwHostNameLength = static_cast<DWORD>(-1);
    parts.dwUrlPathLength = static_cast<DWORD>(-1);
    if (!WinHttpCrackUrl(url.c_str(), static_cast<DWORD>(url.size()), 0, &parts)) return false;

    const bool secure = parts.nScheme == INTERNET_SCHEME_HTTPS;
    const std::wstring host(parts.lpszHostName, parts.dwHostNameLength);
    const std::wstring path = parts.lpszUrlPath && parts.dwUrlPathLength > 0
                                  ? std::wstring(parts.lpszUrlPath, parts.dwUrlPathLength)
                                  : std::wstring(L"/");

    HINTERNET session = WinHttpOpen(L"Zan-hole installer", WINHTTP_ACCESS_TYPE_NO_PROXY,
                                    WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session) return false;
    WinHttpSetTimeouts(session, 500, 500, 500, 500);

    HINTERNET connection = WinHttpConnect(session, host.c_str(),
                                          static_cast<INTERNET_PORT>(parts.nPort), 0);
    bool ready = false;
    if (connection) {
        HINTERNET request = WinHttpOpenRequest(
            connection, L"GET", path.c_str(), nullptr, WINHTTP_NO_REFERER,
            WINHTTP_DEFAULT_ACCEPT_TYPES, secure ? WINHTTP_FLAG_SECURE : 0);
        if (request) {
            if (secure) {
                // The local web server may use a self-signed certificate.
                DWORD flags = SECURITY_FLAG_IGNORE_UNKNOWN_CA |
                              SECURITY_FLAG_IGNORE_CERT_CN_INVALID |
                              SECURITY_FLAG_IGNORE_CERT_DATE_INVALID;
                WinHttpSetOption(request, WINHTTP_OPTION_SECURITY_FLAGS, &flags, sizeof(flags));
            }
            if (WinHttpSendRequest(request, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                   WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
                WinHttpReceiveResponse(request, nullptr)) {
                DWORD status = 0;
                DWORD size = sizeof(status);
                ready = WinHttpQueryHeaders(
                            request,
                            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &status, &size,
                            WINHTTP_NO_HEADER_INDEX) != 0 &&
                        status >= 200 && status < 500;
            }
            WinHttpCloseHandle(request);
        }
        WinHttpCloseHandle(connection);
    }
    WinHttpCloseHandle(session);
    return ready;
}

// Give the freshly started service a few seconds to bind its listener instead
// of opening a browser tab that shows a connection error.
bool wait_for_web_interface() {
    constexpr int attempts = 40;  // 40 * 250 ms = 10 s
    for (int attempt = 0; attempt < attempts; ++attempt) {
        if (web_interface_ready()) return true;
        Sleep(250);
    }
    return false;
}

// The service is expected to be running by now, so send the browser to the
// same local URL the control panel's Launch Web button uses.
bool open_web_interface() {
    const std::wstring url = widen(zanhole::cfg::web_local_url());
    if (url.empty()) return false;
    const HINSTANCE result =
        ShellExecuteW(nullptr, L"open", url.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    return reinterpret_cast<INT_PTR>(result) > 32;
}

bool ensure_service_running() {
    SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!manager) return false;
    SC_HANDLE service =
        OpenServiceW(manager, L"zanhole-FTL", SERVICE_QUERY_STATUS | SERVICE_START);
    bool running = false;
    if (service) {
        for (int attempt = 0; attempt < 20 && !running; ++attempt) {
            SERVICE_STATUS status{};
            if (!QueryServiceStatus(service, &status)) break;
            if (status.dwCurrentState == SERVICE_RUNNING) {
                running = true;
                break;
            }
            if (status.dwCurrentState == SERVICE_STOPPED) StartServiceW(service, 0, nullptr);
            Sleep(500);
        }
        CloseServiceHandle(service);
    }
    CloseServiceHandle(manager);
    return running;
}

}  // namespace

int main() {
    set_console_icon();
    const std::wstring executable = module_path();
    if (executable.empty()) {
        std::cout << "Could not determine the setup path.\n";
        show_message(L"Could not determine the setup path.", MB_OK | MB_ICONERROR);
        return 1;
    }

    if (!is_admin()) {
        if (relaunch_elevated(executable)) return 0;
        std::cout << "Zan-hole setup requires administrator rights.\n";
        show_message(L"Administrator rights are required to install Zan-hole.",
                     MB_OK | MB_ICONERROR);
        return 1;
    }

    fs::path work;
    if (!make_temp_directory(work)) {
        std::cout << "Could not create a temporary directory.\n";
        show_message(L"Could not create a temporary directory.", MB_OK | MB_ICONERROR);
        return 1;
    }

    const fs::path archive = work / L"payload.zip";
    bool okay = extract_payload(fs::path(executable), archive) &&
                expand_payload(archive, work);
    if (okay) {
        const fs::path payload_bin = work / L"bin";
        for (const wchar_t* name : {L"zanhole.exe", L"zanhole-FTL.exe", L"zanhole-gui.exe"}) {
            if (!fs::is_regular_file(payload_bin / name)) {
                okay = false;
                break;
            }
        }
        if (!fs::is_directory(work / L"templates")) okay = false;
    }
    if (!okay) {
        std::cout << "The installer payload is missing or corrupt.\n";
        show_message(L"The installer payload is missing or corrupt.",
                     MB_OK | MB_ICONERROR);
        return 1;
    }

    std::cout << "Installing Zan-hole...\n";
    const std::wstring installer =
        L"\"" + (work / L"bin" / L"zanhole.exe").wstring() + L"\" install --unattended";
    DWORD install_code = 1;
    okay = run_process(installer, work.wstring(), install_code) && install_code == 0;

    if (okay) {
        std::cout << "Checking the zanhole-FTL service...\n";
        okay = ensure_service_running();
    }

    if (!okay) {
        std::wcout << L"Setup failed. Temporary files were kept at " << work.wstring()
                   << L"\n";
        show_message(L"Zan-hole setup failed. Review the console output for details.",
                     MB_OK | MB_ICONERROR);
        return 1;
    }

    std::error_code error;
    fs::remove_all(work, error);
    std::cout << "Zan-hole is installed. Desktop shortcuts and the zanhole-FTL service "
                 "are ready.\n";
    if (!quiet_mode()) {
        std::cout << "Waiting for the web interface to start...\n" << std::flush;
        if (wait_for_web_interface() && open_web_interface())
            std::cout << "Opening the web interface in the default browser.\n";
        else
            std::cout << "The web interface is not answering yet; use the Zan-hole Control "
                         "Panel shortcut to open it.\n";
    }
    show_message(L"Zan-hole is installed.\n\nUse the Zan-hole Control Panel shortcut on "
                 L"the Desktop to manage it.",
                 MB_ICONINFORMATION);
    return 0;
}
