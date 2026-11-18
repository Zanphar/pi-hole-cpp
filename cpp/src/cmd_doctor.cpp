// `zanhole doctor`: everything a broken installation can be diagnosed from, in
// one pass and without changing anything.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/commands.hpp"

#include "zanhole/config.hpp"
#include "zanhole/core.hpp"
#include "zanhole/installer.hpp"
#include "zanhole/platform.hpp"

#include <fstream>
#include <iostream>
#include <vector>

namespace zanhole {
namespace {

constexpr std::size_t kTailBytes = 64 * 1024;
constexpr int kTailLines = 20;

void section(const char* title) {
    std::cout << "\n  " << col::bold() << title << col::nc() << "\n";
}

void line(const std::string& text) { std::cout << "      " << text << "\n"; }

// The last `count` lines of a file, read from its end: FTL.log can be hundreds
// of megabytes, and the doctor must not read all of it to show the last few.
std::vector<std::string> tail_lines(const std::string& path, int count) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return {};
    in.seekg(0, std::ios::end);
    const std::streamoff size = in.tellg();
    if (size < 0) return {};
    const std::streamoff from =
        size > static_cast<std::streamoff>(kTailBytes) ? size - static_cast<std::streamoff>(kTailBytes)
                                                       : 0;
    in.seekg(from, std::ios::beg);
    std::string data(static_cast<std::size_t>(size - from), '\0');
    in.read(data.data(), static_cast<std::streamsize>(data.size()));
    data.resize(static_cast<std::size_t>(in.gcount()));

    std::vector<std::string> lines;
    std::size_t start = 0;
    while (start <= data.size()) {
        const std::size_t end = data.find('\n', start);
        std::string text =
            data.substr(start, end == std::string::npos ? std::string::npos : end - start);
        if (!text.empty() && text.back() == '\r') text.pop_back();
        lines.push_back(text);
        if (end == std::string::npos) break;
        start = end + 1;
    }
    // A file ending in a newline leaves an empty last entry, and reading from
    // the middle of the file leaves a partial first line: drop both, so the
    // report shows whole lines only.
    if (!lines.empty() && lines.back().empty()) lines.pop_back();
    if (from > 0 && !lines.empty()) lines.erase(lines.begin());
    if (lines.size() > static_cast<std::size_t>(count))
        lines.erase(lines.begin(), lines.end() - count);
    return lines;
}

// Runs a PowerShell snippet and returns its non-empty output lines. The script
// is one argument, so nothing in it is interpreted by a shell.
std::vector<std::string> powershell_lines(const std::string& script) {
    Proc proc =
        run({"powershell", "-NoProfile", "-NonInteractive", "-Command", script}, "", true, 60);
    std::vector<std::string> lines;
    for (const std::string& raw : split(proc.out, '\n')) {
        const std::string text = trim(raw);
        if (!text.empty()) lines.push_back(text);
    }
    return lines;
}

// Each shortcut on the Desktop or in the Start Menu, with the file it starts and
// whether that file is there. A shortcut pointing at nothing is what the icons
// looked like when the binaries went away, and only the target says so.
void print_shortcuts() {
    section("Shortcuts");
    const std::string script =
        "$shell = New-Object -ComObject WScript.Shell; "
        "$folders = @([Environment]::GetFolderPath('CommonDesktopDirectory'), "
        "[Environment]::GetFolderPath('Desktop'), "
        "(Join-Path $env:ProgramData 'Microsoft\\Windows\\Start Menu\\Programs'), "
        "[Environment]::GetFolderPath('Programs')); "
        "foreach ($folder in $folders) { "
        "foreach ($name in 'Zan-hole Control Panel.lnk', 'Zan-hole Command Prompt.lnk', "
        "'Zan-hole Admin Console.url') { "
        "$path = Join-Path $folder $name; "
        "if (-not (Test-Path -LiteralPath $path)) { continue }; "
        "$target = ''; "
        "try { $target = [string]$shell.CreateShortcut($path).TargetPath } catch { $target = '' }; "
        "Write-Output ($path + '|' + $target) } }";

    const std::vector<std::string> found = powershell_lines(script);
    if (found.empty()) {
        line(std::string(col::cross()) +
             " no Zan-hole shortcut on the Desktop or in the Start Menu");
        return;
    }
    for (const std::string& entry : found) {
        const std::size_t bar = entry.find('|');
        const std::string path = bar == std::string::npos ? entry : trim(entry.substr(0, bar));
        const std::string target =
            bar == std::string::npos ? std::string() : trim(entry.substr(bar + 1));
        if (target.empty()) {
            line(std::string(col::cross()) + " " + path + " has no target");
        } else if (starts_with(lower(target), "http")) {
            line(std::string(col::tick()) + " " + path + " -> " + target + " (web address)");
        } else if (fsx::is_file(target)) {
            line(std::string(col::tick()) + " " + path + " -> " + target + " (exists)");
        } else {
            line(std::string(col::cross()) + " " + path + " -> " + target + " (missing)");
        }
    }
}

// What the service manager recorded for this installation since the machine
// started: a service that came up late, was killed, or failed to start says so
// here and nowhere else.
void print_service_events(const std::string& service) {
    section("Service events since the last boot");
    const std::string script =
        "$os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue; "
        "if ($os) { 'booting|' + ('{0:yyyy-MM-dd HH:mm:ss}' -f $os.LastBootUpTime) }; "
        "Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Service Control Manager'; "
        "StartTime=(Get-CimInstance Win32_OperatingSystem).LastBootUpTime} "
        "-ErrorAction SilentlyContinue | "
        "Where-Object { $_.Message -match 'zan.?hole' } | Sort-Object TimeCreated | "
        "ForEach-Object { 'event|' + ('{0:yyyy-MM-dd HH:mm:ss}  {1}  {2}' -f $_.TimeCreated, "
        "$_.Id, (($_.Message -replace '\\s+', ' ').Trim())) }";

    std::string booted;
    std::vector<std::string> events;
    for (const std::string& text : powershell_lines(script)) {
        if (starts_with(text, "booting|")) booted = text.substr(8);
        else if (starts_with(text, "event|")) events.push_back(text.substr(6));
    }
    if (!booted.empty()) line(std::string(col::info()) + " this computer started at " + booted);
    if (events.empty()) {
        line(std::string(col::info()) + " nothing recorded for " + service +
             " since this computer started");
        if (!platform::is_admin())
            line(std::string(col::info()) +
                 " (the service log of a SYSTEM installation reads better from an elevated prompt)");
        return;
    }
    for (const std::string& event : events) line(event);
}

// Defender's own history. A binary that keeps disappearing usually has a
// detection behind it, and the detection names the file.
void print_defender() {
    section("Defender detections");
    const std::string script =
        "if (-not (Get-Command Get-MpThreatDetection -ErrorAction SilentlyContinue)) "
        "{ 'unavailable'; exit }; "
        "$names = @{}; "
        "Get-MpThreat -ErrorAction SilentlyContinue | "
        "ForEach-Object { $names[[string]$_.ThreatID] = [string]$_.ThreatName }; "
        "Get-MpThreatDetection -ErrorAction SilentlyContinue | "
        "Sort-Object InitialDetectionTime -Descending | Select-Object -First 5 | "
        "ForEach-Object { $name = $names[[string]$_.ThreatID]; "
        "if (-not $name) { $name = [string]$_.ThreatID }; "
        "'{0:yyyy-MM-dd HH:mm:ss}  {1}  {2}' -f $_.InitialDetectionTime, $name, "
        "(($_.Resources -join ';')) }";

    const std::vector<std::string> found = powershell_lines(script);
    if (found.empty()) {
        line(std::string(col::info()) + " none recorded");
        return;
    }
    for (const std::string& detection : found) {
        if (detection == "unavailable")
            line(std::string(col::info()) +
                 " Defender's detection history is not available on this computer");
        else
            line(std::string(col::cross()) + " " + detection);
    }
}

void print_ftl_log() {
    const std::string path = cfg::ftl_log();
    section("FTL.log (last 20 lines)");
    std::cout << "      " << col::info() << " " << path << "\n";
    const std::vector<std::string> lines = tail_lines(path, kTailLines);
    if (lines.empty()) {
        line(std::string(col::cross()) + " the log is empty or not there yet");
        return;
    }
    for (const std::string& text : lines) line(text);
}

}  // namespace

int cmd_doctor() {
    std::cout << "\n  " << col::bold() << "Zan-hole doctor" << col::nc() << "\n";
    line(install::self_executable());

    section("installation check");
    const install::InstallationState state = install::inspect_installation();
    install::print_installation_state(state);

    if (platform::is_windows()) {
        print_shortcuts();
        print_service_events(paths::service_name());
        print_defender();
    } else {
        section("Shortcuts");
        line(std::string(col::info()) + " Windows only");
        section("Service events since the last boot");
        line(std::string(col::info()) + " Windows only");
        section("Defender detections");
        line(std::string(col::info()) + " Windows only");
    }

    print_ftl_log();

    std::cout << "\n  " << col::info()
              << " Paste this whole output when asking for help: the verdict, the shortcut "
                 "targets and the log lines are what decide the diagnosis.\n\n";
    // The exit status is the check's, so a script can use the report as a test.
    if (!state.installed) return 1;
    return state.healthy ? 0 : 2;
}

}  // namespace zanhole
