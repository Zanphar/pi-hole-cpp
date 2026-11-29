// Entry point: the window, the sign-in watchdog, or a one-shot command.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/hotspot/common.hpp"
#include "zanhole/hotspot/startup.hpp"
#include "zanhole/hotspot/ui.hpp"
#include "zanhole/hotspot/watch.hpp"

#include <shellapi.h>

#include <string>

namespace {

void print_usage() {
    hotspot::write_stdout(L"Zan-hole Hotspot");
    hotspot::write_stdout(L"  zanhole-hotspot.exe            open the window (asks for administrator rights)");
    hotspot::write_stdout(L"  zanhole-hotspot.exe --apply    apply the saved settings and start the hotspot");
    hotspot::write_stdout(L"  zanhole-hotspot.exe --stop     stop the hotspot and disable automatic restart");
    hotspot::write_stdout(L"  zanhole-hotspot.exe --status   print the state Windows reports");
    hotspot::write_stdout(L"  zanhole-hotspot.exe --sources  list the connections the hotspot can share");
    hotspot::write_stdout(L"  zanhole-hotspot.exe --adapters list the Wi-Fi adapters it can broadcast from");
    hotspot::write_stdout(L"  zanhole-hotspot.exe --clients  list the connected devices (MAC and names)");
    hotspot::write_stdout(L"  zanhole-hotspot.exe --current  print the configuration Windows is broadcasting");
    hotspot::write_stdout(L"  zanhole-hotspot.exe --capability  print Windows' tethering capability and idle setting");
    hotspot::write_stdout(L"  zanhole-hotspot.exe --watch    keep the hotspot running (used by the sign-in task)");
    hotspot::write_stdout(
        L"  zanhole-hotspot.exe --autostart on|off [account]\n"
        L"                         register or remove the sign-in task (administrator)");
    hotspot::write_stdout(
        L"  zanhole-hotspot.exe --apply-as <account>\n"
        L"                         apply the saved settings for the signed-in user (used by the web "
        L"interface)");
    hotspot::write_stdout(
        L"  zanhole-hotspot.exe --stop-as <account>\n"
        L"                         stop the hotspot for the signed-in user (used by the web "
        L"interface)");
    hotspot::write_stdout(
        L"  zanhole-hotspot.exe --verify-task [report]\n"
        L"                         create the sign-in task, check it and remove it (administrator)");
}

// The panel is a window application, so an elevated check started without a
// console still needs somewhere to leave its result.
void write_report(const std::wstring& path, const std::wstring& text) {
    if (path.empty()) return;
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return;
    const std::string bytes = hotspot::narrow(text);
    DWORD written = 0;
    WriteFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr);
    CloseHandle(file);
}

// The web interface runs inside the Zan-hole service, so it cannot use the
// account of the calling process to register the sign-in task.  It passes the
// account that is signed in at the console instead.
int run_autostart(bool on, const std::wstring& account) {
    std::wstring error;
    const bool ok = on ? hotspot::startup::install(hotspot::module_path(), error,
                                                   hotspot::startup::kTaskName, account)
                       : hotspot::startup::remove(error);
    if (!ok) {
        hotspot::write_stdout(L"error=" + error);
        return 1;
    }
    hotspot::write_stdout(on ? L"autostart=on" : L"autostart=off");
    return 0;
}

void print_lines(const std::wstring& text) {
    std::wstring line;
    for (const wchar_t ch : text) {
        if (ch == L'\r') continue;
        if (ch == L'\n') {
            const std::wstring trimmed = hotspot::trim(line);
            if (!trimmed.empty()) hotspot::write_stdout(trimmed);
            line.clear();
        } else {
            line += ch;
        }
    }
    const std::wstring trimmed = hotspot::trim(line);
    if (!trimmed.empty()) hotspot::write_stdout(trimmed);
}

// The service cannot call the mobile hotspot API from its own session, so it
// asks Task Scheduler to run this program once as the signed-in user and hands
// the result back through a file.
int run_apply_as(const std::wstring& account) {
    if (account.empty()) {
        hotspot::write_stdout(L"error=an account is required");
        return 2;
    }
    std::wstring report;
    std::wstring error;
    if (!hotspot::startup::apply_as(hotspot::module_path(), account, report, error)) {
        hotspot::write_stdout(L"error=" + error);
        return 1;
    }
    print_lines(report);
    return report.find(L"error=") == std::wstring::npos ? 0 : 1;
}

int run_stop_as(const std::wstring& account) {
    if (account.empty()) {
        hotspot::write_stdout(L"error=an account is required");
        return 2;
    }
    std::wstring report;
    std::wstring error;
    if (!hotspot::startup::stop_as(hotspot::module_path(), account, report, error)) {
        hotspot::write_stdout(L"error=" + error);
        return 1;
    }
    print_lines(report);
    return report.find(L"error=") == std::wstring::npos ? 0 : 1;
}

int run_verify(const std::wstring& report_path) {
    std::wstring report;
    int exit_code = 2;
    if (!hotspot::is_elevated()) {
        report = L"SKIP administrator rights are required to register an elevated task\r\n";
    } else {
        const std::wstring exe = hotspot::module_path();
        if (exe.empty()) {
            report = L"FAIL the path of this program is unknown\r\n";
            exit_code = 1;
        } else {
            const bool ok = hotspot::startup::verify(exe, report);
            exit_code = ok ? 0 : 1;
        }
    }
    hotspot::write_stdout(report);
    write_report(report_path, report);
    return exit_code;
}

}  // namespace

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR, int) {
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);

    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);

    bool watch = false;
    bool status = false;
    bool sources = false;
    bool adapters = false;
    bool clients = false;
    bool current = false;
    bool capability = false;
    bool apply = false;
    bool stop_hotspot = false;
    bool stop_as = false;
    std::wstring stop_account;
    bool verify = false;
    bool autostart = false;
    bool autostart_on = false;
    std::wstring autostart_account;
    bool apply_as = false;
    std::wstring apply_account;
    bool help = false;
    std::wstring report_path;
    for (int i = 1; i < argc; ++i) {
        const std::wstring argument = argv[i];
        if (argument == L"--watch") {
            watch = true;
        } else if (argument == L"--status") {
            status = true;
        } else if (argument == L"--sources") {
            sources = true;
        } else if (argument == L"--adapters") {
            adapters = true;
        } else if (argument == L"--clients") {
            clients = true;
        } else if (argument == L"--current") {
            current = true;
        } else if (argument == L"--capability") {
            capability = true;
        } else if (argument == L"--apply") {
            apply = true;
        } else if (argument == L"--stop") {
            stop_hotspot = true;
        } else if (argument == L"--stop-as") {
            stop_as = true;
            if (i + 1 < argc) stop_account = argv[++i];
        } else if (argument == L"--apply-as") {
            apply_as = true;
            if (i + 1 < argc) apply_account = argv[++i];
        } else if (argument == L"--report") {
            if (i + 1 < argc) report_path = argv[++i];
        } else if (argument == L"--autostart") {
            autostart = true;
            if (i + 1 < argc) {
                const std::wstring value = argv[++i];
                autostart_on = _wcsicmp(value.c_str(), L"on") == 0;
                if (!autostart_on && _wcsicmp(value.c_str(), L"off") != 0) {
                    hotspot::write_stdout(L"error=--autostart needs on or off");
                    if (argv) LocalFree(argv);
                    return 2;
                }
            } else {
                hotspot::write_stdout(L"error=--autostart needs on or off");
                if (argv) LocalFree(argv);
                return 2;
            }
            if (i + 1 < argc && argv[i + 1][0] != L'-') autostart_account = argv[++i];
        } else if (argument == L"--verify-task") {
            verify = true;
            if (i + 1 < argc) {
                const std::wstring next = argv[i + 1];
                if (next.rfind(L"--", 0) != 0) {
                    report_path = next;
                    ++i;
                }
            }
        } else if (argument == L"--help" || argument == L"-h" || argument == L"/?") {
            help = true;
        }
    }
    // Everything this program changes needs administrator rights, so the
    // window and the scheduled-task commands start again elevated.  This is
    // done at runtime, like the control panel, because GNU ld injects its own
    // manifest on MinGW.  The watchdog, the status query and --apply-as are
    // already started by SYSTEM or the signed-in task and stay as they are.
    std::wstring relaunch_arguments;
    for (int i = 1; i < argc; ++i) {
        if (!relaunch_arguments.empty()) relaunch_arguments += L' ';
        relaunch_arguments += L'"';
        relaunch_arguments += argv[i];
        relaunch_arguments += L'"';
    }
    if (argv) LocalFree(argv);

    if (help) {
        print_usage();
        return 0;
    }
    if (!hotspot::is_elevated() && (argc == 1 || autostart || apply || stop_hotspot)) {
        wchar_t executable[4096]{};
        GetModuleFileNameW(nullptr, executable, 4096);
        SHELLEXECUTEINFOW info{};
        info.cbSize = sizeof(info);
        info.fMask = SEE_MASK_NOCLOSEPROCESS;
        info.lpVerb = L"runas";
        info.lpFile = executable;
        info.lpParameters = relaunch_arguments.empty() ? nullptr : relaunch_arguments.c_str();
        info.nShow = SW_SHOWNORMAL;
        if (ShellExecuteExW(&info)) {
            if (info.hProcess) CloseHandle(info.hProcess);
        } else if (GetLastError() != ERROR_CANCELLED) {
            MessageBoxW(nullptr, L"The Zan-hole Hotspot needs administrator rights.",
                        L"Zan-hole Hotspot", MB_OK | MB_ICONERROR);
        }
        return 0;
    }
    if (autostart) return run_autostart(autostart_on, autostart_account);
    if (apply_as) return run_apply_as(apply_account);
    if (stop_as) return run_stop_as(stop_account);
    if (verify) return run_verify(report_path);
    if (watch) return hotspot::run_watch();
    if (sources) return hotspot::run_sources();
    if (adapters) return hotspot::run_adapters();
    if (clients) return hotspot::run_clients();
    if (current) return hotspot::run_current();
    if (capability) return hotspot::run_capability();
    if (status) return hotspot::run_status_line();
    if (stop_hotspot) {
        if (report_path.empty()) return hotspot::run_stop();
        std::wstring report;
        const int code = hotspot::run_stop(&report);
        write_report(report_path, report);
        return code;
    }
    if (apply) {
        if (report_path.empty()) return hotspot::run_apply();
        std::wstring report;
        const int code = hotspot::run_apply(&report);
        write_report(report_path, report);
        return code;
    }
    return hotspot::run_ui(instance);
}
