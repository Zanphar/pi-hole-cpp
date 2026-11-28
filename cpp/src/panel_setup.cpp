// Separate Windows installer for the Zan-hole Control Panel.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE
//
// The control panel also ships with the main installer.  This stub builds the
// standalone Control Panel package, which adds or refreshes zanhole-gui.exe and
// its shortcuts without touching the service, the scheduled tasks or the
// configuration.  Before it changes anything it looks for a Zan-hole
// installation and asks the user whether to continue, both on a computer that
// already runs Zan-hole and on one where the product itself is missing.

#include "setup_common.hpp"

#include "zanhole/config.hpp"
#include "zanhole/core.hpp"
#include "zanhole/platform.hpp"

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <string>
#include <vector>

namespace fs = std::filesystem;
namespace fsx = zanhole::fsx;

namespace {

using namespace setup_common;

constexpr wchar_t kSetupTitle[] = L"Zan-hole Control Panel Setup";
constexpr wchar_t kPanelBinary[] = L"zanhole-gui.exe";

std::wstring widen(const std::string& text) {
    if (text.empty()) return std::wstring();
    const int size = MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()),
                                         nullptr, 0);
    std::wstring result(static_cast<std::size_t>(size), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), result.data(),
                        size);
    return result;
}

// Escapes a value for a single-quoted PowerShell string.
std::string quote_single(const std::string& value) {
    std::string out;
    for (char c : value) {
        if (c == '\'') out += "''";
        else out += c;
    }
    return out;
}

bool service_exists(const std::string& name) {
    SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!manager) return false;
    const std::wstring wide = widen(name);
    SC_HANDLE service = OpenServiceW(manager, wide.c_str(), SERVICE_QUERY_CONFIG);
    const bool found = service != nullptr;
    if (service) CloseServiceHandle(service);
    CloseServiceHandle(manager);
    return found;
}

// The probes the main installer uses, narrowed to the product itself: the CLI,
// the daemon, the configuration directory and the service.  The control panel
// on its own is deliberately not evidence of an installation, otherwise the
// first run of this package would report a second copy of itself.
std::vector<std::string> installation_evidence() {
    std::vector<std::string> evidence;

    const std::string bin = zanhole::paths::bin_dir();
    for (const char* binary : {"zanhole.exe", "zanhole-FTL.exe"}) {
        const std::string path = bin + "\\" + binary;
        if (fsx::is_file(path)) evidence.push_back("binary " + path);
    }

    const std::string etc = zanhole::paths::config_dir();
    if (fsx::is_dir(etc) && !fsx::list_dir(etc).empty())
        evidence.push_back("configuration directory " + etc);

    for (const std::string& service :
         {zanhole::paths::service_name(), zanhole::paths::legacy_service_name()}) {
        if (service_exists(service)) evidence.push_back("Windows service " + service);
    }

    return evidence;
}

// Returns true when the user chose to continue.  Unattended runs (and the
// elevated test) set ZANHOLE_SETUP_QUIET=1 and are never blocked on a dialog.
bool confirmed(const std::vector<std::string>& evidence) {
    std::wstring text;
    UINT flags = MB_YESNO | MB_DEFBUTTON1;

    if (evidence.empty()) {
        text = L"Zan-hole does not appear to be installed on this computer.\n\n"
               L"The Control Panel controls the Zan-hole service, edits zanhole.toml and "
               L"points this computer's adapters at Zan-hole, so it needs Zan-hole itself "
               L"to be installed to be useful.\n\n"
               L"Install the Zan-hole Control Panel anyway?";
        flags |= MB_ICONWARNING;
    } else {
        text = L"Zan-hole is already installed on this computer:\n\n";
        const std::size_t shown = std::min<std::size_t>(evidence.size(), 4);
        for (std::size_t i = 0; i < shown; ++i)
            text += L"    " + widen(evidence[i]) + L"\n";
        if (evidence.size() > shown)
            text += L"    and " + std::to_wstring(evidence.size() - shown) + L" more\n";
        text += L"\nThis package installs or updates the Control Panel only. The service, "
                L"the scheduled tasks and the configuration are left untouched.\n\n"
                L"Continue?";
        flags |= MB_ICONQUESTION;
    }

    if (quiet_mode()) return true;
    return MessageBoxW(nullptr, text.c_str(), kSetupTitle, flags) == IDYES;
}

std::string panel_target() {
    return zanhole::paths::bin_dir() + "\\zanhole-gui.exe";
}

bool deploy_panel(const fs::path& payload_bin) {
    if (!fsx::mkdir_p(zanhole::paths::bin_dir())) {
        std::cout << "  Could not create " << zanhole::paths::bin_dir() << "\n";
        return false;
    }

    const fs::path source = payload_bin / kPanelBinary;
    const std::string target = panel_target();

    if (fsx::exists(target)) {
        const auto installed = fsx::read_file(target);
        const auto shipped = fsx::read_file(source);
        if (installed && shipped && *installed == *shipped) {
            std::cout << "  The installed Control Panel is already up to date\n";
            return true;
        }
        // The panel is usually closed while it is being replaced; when it is
        // open the copy fails and the message below says what to do about it.
    }

    if (!fsx::copy_file(source, target)) {
        std::cout << "  Could not write " << target << "\n"
                  << "  Close the Zan-hole Control Panel and run this setup again.\n";
        return false;
    }
    std::cout << "  Installed " << target << "\n";
    return true;
}

bool create_start_menu_shortcut() {
    const std::string target = panel_target();
    if (!fsx::is_file(target)) return false;

    const std::string link = zanhole::platform::program_data() +
                             "\\Microsoft\\Windows\\Start Menu\\Programs\\"
                             "Zan-hole Control Panel.lnk";
    const std::string script =
        "$ErrorActionPreference = 'Stop'; try { "
        "$shell = New-Object -ComObject WScript.Shell; "
        "$shortcut = $shell.CreateShortcut('" +
        quote_single(link) +
        "'); "
        "$shortcut.TargetPath = '" +
        quote_single(target) +
        "'; "
        "$shortcut.WorkingDirectory = '" +
        quote_single(zanhole::paths::bin_dir()) +
        "'; "
        "$shortcut.IconLocation = '" +
        quote_single(target) +
        ",0'; "
        "$shortcut.Description = 'Zan-hole DNS filtering control panel'; "
        "$shortcut.Save() } catch { exit 1 }";
    return zanhole::run({"powershell", "-NoProfile", "-NonInteractive", "-Command", script})
        .ok();
}

bool create_desktop_shortcut() {
    const std::string target = panel_target();
    if (!fsx::is_file(target)) return false;

    const std::string script =
        "$ErrorActionPreference = 'Stop'; try { "
        "$desktop = [Environment]::GetFolderPath('CommonDesktopDirectory'); "
        "$shell = New-Object -ComObject WScript.Shell; "
        "$shortcut = $shell.CreateShortcut((Join-Path $desktop 'Zan-hole Control Panel.lnk')); "
        "$shortcut.TargetPath = '" +
        quote_single(target) +
        "'; "
        "$shortcut.WorkingDirectory = '" +
        quote_single(zanhole::paths::bin_dir()) +
        "'; "
        "$shortcut.IconLocation = '" +
        quote_single(target) +
        ",0'; "
        "$shortcut.Description = 'Zan-hole DNS filtering control panel'; "
        "$shortcut.Save() } catch { exit 1 }";
    return zanhole::run({"powershell", "-NoProfile", "-NonInteractive", "-Command", script})
        .ok();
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

    if (!zanhole::platform::is_admin()) {
        if (relaunch_elevated(executable)) return 0;
        std::cout << "The Zan-hole Control Panel setup requires administrator rights.\n";
        show_message(L"Administrator rights are required to install the Zan-hole Control Panel.",
                     MB_OK | MB_ICONERROR);
        return 1;
    }

    std::cout << "Zan-hole Control Panel setup\n\n";

    fs::path work;
    if (!make_temp_directory(work)) {
        std::cout << "Could not create a temporary directory.\n";
        show_message(L"Could not create a temporary directory.", MB_OK | MB_ICONERROR);
        return 1;
    }

    const fs::path archive = work / L"payload.zip";
    const fs::path payload_bin = work / L"bin";
    bool okay = extract_payload(fs::path(executable), archive) &&
                expand_payload(archive, work);
    if (okay && !fs::is_regular_file(payload_bin / kPanelBinary)) okay = false;
    if (!okay) {
        std::cout << "The installer payload is missing or corrupt.\n";
        show_message(L"The installer payload is missing or corrupt.",
                     MB_OK | MB_ICONERROR);
        return 1;
    }

    std::cout << "Checking for an existing Zan-hole installation...\n";
    const std::vector<std::string> evidence = installation_evidence();
    if (evidence.empty()) {
        std::cout << "  Zan-hole does not appear to be installed on this computer\n";
    } else {
        std::cout << "  Existing Zan-hole installation detected:\n";
        for (const std::string& item : evidence) std::cout << "    " << item << "\n";
    }
    std::cout << std::flush;

    if (!confirmed(evidence)) {
        std::cout << "\nCancelled. Nothing was changed.\n";
        std::error_code error;
        fs::remove_all(work, error);
        return 0;
    }

    if (!deploy_panel(payload_bin)) {
        std::cout << "\nSetup failed. Temporary files were kept at " << work.string() << "\n";
        show_message(L"The Zan-hole Control Panel could not be installed. Review the console "
                     L"output for details.",
                     MB_OK | MB_ICONERROR);
        return 1;
    }

    // Shortcuts are machine-wide, so they are skipped when the installer runs
    // against a temporary root (installing for a test or a side-by-side copy).
    if (zanhole::paths::test_root().empty()) {
        if (create_start_menu_shortcut())
            std::cout << "  Added the Control Panel to the Start Menu\n";
        else
            std::cout << "  Could not add the Start Menu shortcut\n";
        if (create_desktop_shortcut())
            std::cout << "  Added the Control Panel shortcut to the Desktop\n";
        else
            std::cout << "  Could not add the Desktop shortcut\n";
    }

    std::error_code error;
    fs::remove_all(work, error);

    std::cout << "\nThe Zan-hole Control Panel is installed.\n";
    if (evidence.empty())
        std::cout << "Zan-hole is still not installed: the Control Panel shows the service as\n"
                     "stopped until Zan-hole is installed.\n";

    show_message(L"The Zan-hole Control Panel is installed.\n\nOpen it from the Start "
                 L"Menu or the Desktop shortcut.",
                 MB_ICONINFORMATION);
    return 0;
}
