// The logon task that brings the hotspot back after a reboot.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

// sspi.h, reached through security.h below, insists on being told which side
// it is built for; it only guards declarations here.
#define SECURITY_WIN32
#include "zanhole/hotspot/startup.hpp"

#include "zanhole/hotspot/config.hpp"

// security.h includes sspi.h before secext.h, which the MSVC headers require;
// including secext.h directly leaves the SEC_ENTRY declarations undefined.
#include <security.h>

#include <cstring>
#include <string>

namespace hotspot {
namespace startup {
namespace {

constexpr wchar_t kTaskFile[] = L"hotspot-task.xml";
constexpr wchar_t kVerifyTaskName[] = L"Zan-hole Hotspot Verify";

std::wstring xml_escape(const std::wstring& text) {
    std::wstring escaped;
    escaped.reserve(text.size());
    for (wchar_t ch : text) {
        switch (ch) {
            case L'&': escaped += L"&amp;"; break;
            case L'<': escaped += L"&lt;"; break;
            case L'>': escaped += L"&gt;"; break;
            case L'"': escaped += L"&quot;"; break;
            default: escaped.push_back(ch); break;
        }
    }
    return escaped;
}

std::wstring xml_unescape(const std::wstring& text) {
    std::wstring plain;
    plain.reserve(text.size());
    for (std::size_t i = 0; i < text.size(); ++i) {
        if (text[i] != L'&') {
            plain.push_back(text[i]);
            continue;
        }
        const std::size_t end = text.find(L';', i);
        if (end == std::wstring::npos) {
            plain.push_back(text[i]);
            continue;
        }
        const std::wstring entity = text.substr(i + 1, end - i - 1);
        if (entity == L"amp") {
            plain.push_back(L'&');
        } else if (entity == L"lt") {
            plain.push_back(L'<');
        } else if (entity == L"gt") {
            plain.push_back(L'>');
        } else if (entity == L"quot") {
            plain.push_back(L'"');
        } else if (entity == L"apos") {
            plain.push_back(L'\'');
        } else {
            plain.push_back(text[i]);
            continue;
        }
        i = end;
    }
    return plain;
}

// DOMAIN\user as Task Scheduler wants it.  GetUserNameEx also gives the
// AzureAD\user form, which the environment variables do not.
std::wstring current_account() {
    wchar_t buffer[256]{};
    ULONG size = 256;
    if (GetUserNameExW(NameSamCompatible, buffer, &size)) return buffer;

    wchar_t domain[256]{};
    wchar_t user[256]{};
    if (GetEnvironmentVariableW(L"USERDOMAIN", domain, 256) > 0 &&
        GetEnvironmentVariableW(L"USERNAME", user, 256) > 0) {
        return std::wstring(domain) + L"\\" + user;
    }
    return {};
}

// One line of Task Scheduler output, whitespace collapsed and shortened, so a
// failure can be shown in the activity line instead of a wall of text.
std::wstring compact(const std::string& output) {
    if (output.empty()) return {};
    const std::wstring text = decode_task_output(output);
    std::wstring cleaned;
    bool space = false;
    for (wchar_t ch : text) {
        if (ch == L'\r' || ch == L'\n' || ch == L'\t' || ch == L' ') {
            space = !cleaned.empty();
            continue;
        }
        if (space) {
            cleaned.push_back(L' ');
            space = false;
        }
        cleaned.push_back(ch);
    }
    if (cleaned.size() > 180) cleaned = cleaned.substr(0, 180) + L"…";
    return cleaned;
}

// Task Scheduler reads the task description as UTF-16, so the BOM and the
// code units are written as they are.
bool write_utf16(const std::wstring& path, const std::wstring& text, std::wstring& error) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        error = L"Could not write " + path + L": " + error_text(GetLastError());
        return false;
    }

    std::string bytes("\xFF\xFE", 2);
    bytes.append(reinterpret_cast<const char*>(text.data()), text.size() * sizeof(wchar_t));

    DWORD written = 0;
    const bool ok = WriteFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &written,
                              nullptr) != FALSE;
    CloseHandle(file);
    if (!ok) error = L"Could not write " + path + L".";
    return ok;
}

std::wstring task_file() { return data_dir() + L"\\" + kTaskFile; }

}  // namespace

std::wstring decode_task_output(const std::string& bytes) {
    // schtasks writes UTF-16 to the console, but a redirected pipe can hold
    // UTF-8 or the OEM code page, so all three are accepted.
    if (bytes.size() >= 2 && static_cast<unsigned char>(bytes[0]) == 0xFF &&
        static_cast<unsigned char>(bytes[1]) == 0xFE) {
        const std::size_t units = (bytes.size() - 2) / sizeof(wchar_t);
        std::wstring text(units, L'\0');
        if (units > 0) std::memcpy(text.data(), bytes.data() + 2, units * sizeof(wchar_t));
        while (!text.empty() && text.back() == L'\0') text.pop_back();
        return text;
    }
    if (bytes.size() >= 3 && static_cast<unsigned char>(bytes[0]) == 0xEF &&
        static_cast<unsigned char>(bytes[1]) == 0xBB &&
        static_cast<unsigned char>(bytes[2]) == 0xBF) {
        return widen(bytes.substr(3));
    }
    return widen_oem(bytes);
}

std::wstring task_xml(const std::wstring& exe_path, const std::wstring& account) {
    const std::wstring user = xml_escape(account.empty() ? current_account() : account);
    const std::wstring command = xml_escape(exe_path);

    std::wstring xml;
    xml += L"<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n";
    xml += L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n";
    xml += L"  <RegistrationInfo>\r\n";
    xml += L"    <Description>Starts the Zan-hole Wi-Fi hotspot when this user signs in.</Description>\r\n";
    xml += L"  </RegistrationInfo>\r\n";
    xml += L"  <Triggers>\r\n";
    xml += L"    <LogonTrigger>\r\n";
    xml += L"      <Enabled>true</Enabled>\r\n";
    xml += L"      <UserId>" + user + L"</UserId>\r\n";
    xml += L"    </LogonTrigger>\r\n";
    xml += L"  </Triggers>\r\n";
    xml += L"  <Principals>\r\n";
    xml += L"    <Principal id=\"Author\">\r\n";
    xml += L"      <UserId>" + user + L"</UserId>\r\n";
    xml += L"      <LogonType>InteractiveToken</LogonType>\r\n";
    xml += L"      <RunLevel>HighestAvailable</RunLevel>\r\n";
    xml += L"    </Principal>\r\n";
    xml += L"  </Principals>\r\n";
    xml += L"  <Settings>\r\n";
    xml += L"    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n";
    xml += L"    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n";
    xml += L"    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n";
    xml += L"    <AllowHardTerminate>true</AllowHardTerminate>\r\n";
    xml += L"    <StartWhenAvailable>true</StartWhenAvailable>\r\n";
    xml += L"    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\r\n";
    xml += L"    <AllowStartOnDemand>true</AllowStartOnDemand>\r\n";
    xml += L"    <Enabled>true</Enabled>\r\n";
    xml += L"    <IdleSettings>\r\n";
    xml += L"      <StopOnIdleEnd>false</StopOnIdleEnd>\r\n";
    xml += L"      <RestartOnIdle>false</RestartOnIdle>\r\n";
    xml += L"    </IdleSettings>\r\n";
    xml += L"    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n";
    xml += L"  </Settings>\r\n";
    xml += L"  <Actions Context=\"Author\">\r\n";
    xml += L"    <Exec>\r\n";
    xml += L"      <Command>" + command + L"</Command>\r\n";
    xml += L"      <Arguments>--watch</Arguments>\r\n";
    xml += L"    </Exec>\r\n";
    xml += L"  </Actions>\r\n";
    xml += L"</Task>\r\n";
    return xml;
}

std::wstring registered_command(const std::wstring& name) {
    const RunResult run = run_capture(L"schtasks /Query /TN \"" + name + L"\" /XML", 30000);
    if (run.exit_code != 0) return {};
    const std::wstring xml = decode_task_output(run.output);

    constexpr wchar_t kOpen[] = L"<Command>";
    constexpr wchar_t kClose[] = L"</Command>";
    const std::size_t open = xml.find(kOpen);
    if (open == std::wstring::npos) return {};
    const std::size_t begin = open + std::wstring(kOpen).size();
    const std::size_t end = xml.find(kClose, begin);
    if (end == std::wstring::npos) return {};
    return trim(xml_unescape(xml.substr(begin, end - begin)));
}

bool installed(const std::wstring& name) {
    const RunResult run = run_capture(L"schtasks /Query /TN \"" + name + L"\"", 20000);
    return run.exit_code == 0;
}

bool install(const std::wstring& exe_path, std::wstring& error, const std::wstring& name,
             const std::wstring& account) {
    if (exe_path.empty()) {
        error = L"the path of this program is unknown";
        return false;
    }
    const std::wstring user = account.empty() ? current_account() : account;
    if (user.empty()) {
        error = L"the signed-in account could not be determined";
        return false;
    }
    if (!ensure_data_dir(error)) return false;

    const std::wstring file = task_file();
    if (!write_utf16(file, task_xml(exe_path, user), error)) return false;

    // The task is registered from XML, so the program path and its --watch
    // argument are separate elements and no quoting has to survive a command
    // line.  The XML also states the run level, which /RL HIGHEST cannot.
    const RunResult run = run_capture(L"schtasks /Create /TN \"" + name + L"\" /XML \"" + file +
                                          L"\" /F",
                                      40000);
    if (run.exit_code != 0) {
        error = compact(run.output);
        if (error.empty()) error = L"Task Scheduler returned " + std::to_wstring(run.exit_code);
        log_line(L"startup: could not register \"" + name + L"\": " + error);
        return false;
    }
    if (!installed(name)) {
        error = L"Task Scheduler did not keep the task";
        log_line(L"startup: \"" + name + L"\" disappeared after registration");
        return false;
    }
    log_line(L"startup: registered \"" + name + L"\"");
    return true;
}

bool remove(std::wstring& error, const std::wstring& name) {
    if (!installed(name)) return true;
    const RunResult run = run_capture(L"schtasks /Delete /TN \"" + name + L"\" /F", 20000);
    if (run.exit_code != 0) {
        error = compact(run.output);
        if (error.empty()) error = L"Task Scheduler returned " + std::to_wstring(run.exit_code);
        return false;
    }
    log_line(L"startup: removed \"" + name + L"\"");
    return true;
}

namespace {

// A task with no trigger: it exists only to be run on demand, once.
std::wstring run_task_xml(const std::wstring& exe_path, const std::wstring& account,
                          const std::wstring& report_path, const std::wstring& action) {
    const std::wstring user = xml_escape(account);
    const std::wstring command = xml_escape(exe_path);
    const std::wstring arguments =
        xml_escape(L"--" + action + L" --report \"" + report_path + L"\"");

    std::wstring xml;
    xml += L"<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n";
    xml += L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n";
    xml += L"  <RegistrationInfo>\r\n";
    xml += L"    <Description>Runs one Zan-hole Hotspot request as the signed-in user.</Description>\r\n";
    xml += L"  </RegistrationInfo>\r\n";
    xml += L"  <Triggers />\r\n";
    xml += L"  <Principals>\r\n";
    xml += L"    <Principal id=\"Author\">\r\n";
    xml += L"      <UserId>" + user + L"</UserId>\r\n";
    xml += L"      <LogonType>InteractiveToken</LogonType>\r\n";
    xml += L"      <RunLevel>HighestAvailable</RunLevel>\r\n";
    xml += L"    </Principal>\r\n";
    xml += L"  </Principals>\r\n";
    xml += L"  <Settings>\r\n";
    xml += L"    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n";
    xml += L"    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n";
    xml += L"    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n";
    xml += L"    <AllowHardTerminate>true</AllowHardTerminate>\r\n";
    xml += L"    <StartWhenAvailable>true</StartWhenAvailable>\r\n";
    xml += L"    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\r\n";
    xml += L"    <AllowStartOnDemand>true</AllowStartOnDemand>\r\n";
    xml += L"    <Enabled>true</Enabled>\r\n";
    xml += L"    <Hidden>false</Hidden>\r\n";
    xml += L"    <ExecutionTimeLimit>PT5M</ExecutionTimeLimit>\r\n";
    xml += L"  </Settings>\r\n";
    xml += L"  <Actions Context=\"Author\">\r\n";
    xml += L"    <Exec>\r\n";
    xml += L"      <Command>" + command + L"</Command>\r\n";
    xml += L"      <Arguments>" + arguments + L"</Arguments>\r\n";
    xml += L"    </Exec>\r\n";
    xml += L"  </Actions>\r\n";
    xml += L"</Task>\r\n";
    return xml;
}

std::string read_file_bytes(const std::wstring& path) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return {};
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file, &size) || size.QuadPart <= 0 || size.QuadPart > 65536) {
        CloseHandle(file);
        return {};
    }
    std::string bytes(static_cast<std::size_t>(size.QuadPart), '\0');
    DWORD read = 0;
    const bool ok = ReadFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &read,
                             nullptr) != FALSE;
    CloseHandle(file);
    if (!ok) return {};
    bytes.resize(read);
    return bytes;
}

}  // namespace

namespace {

bool run_as_action(const std::wstring& exe_path, const std::wstring& account,
                   const std::wstring& action, const std::wstring& label,
                   std::wstring& report, std::wstring& error) {
    report.clear();
    error.clear();
    if (exe_path.empty()) {
        error = L"the path of this program is unknown";
        return false;
    }
    if (account.empty()) {
        error = L"the signed-in account could not be determined";
        return false;
    }
    if (!ensure_data_dir(error)) return false;

    const std::wstring id = std::to_wstring(GetCurrentProcessId());
    const std::wstring name = L"Zan-hole Hotspot " + label + L" " + id;
    const std::wstring xml_file = data_dir() + L"\\" + action + L"-" + id + L".xml";
    const std::wstring result_file = data_dir() + L"\\" + action + L"-" + id + L".txt";
    DeleteFileW(result_file.c_str());

    auto cleanup = [&] {
        std::wstring ignored;
        (void)remove(ignored, name);
        DeleteFileW(xml_file.c_str());
        DeleteFileW(result_file.c_str());
    };

    if (!write_utf16(xml_file, run_task_xml(exe_path, account, result_file, action), error)) {
        DeleteFileW(xml_file.c_str());
        return false;
    }

    const RunResult create =
        run_capture(L"schtasks /Create /TN \"" + name + L"\" /XML \"" + xml_file + L"\" /F",
                    40000);
    if (create.exit_code != 0) {
        error = compact(create.output);
        if (error.empty()) error = L"Task Scheduler returned " + std::to_wstring(create.exit_code);
        cleanup();
        return false;
    }

    const RunResult start = run_capture(L"schtasks /Run /TN \"" + name + L"\"", 20000);
    if (start.exit_code != 0) {
        error = compact(start.output);
        if (error.empty()) error = L"Task Scheduler returned " + std::to_wstring(start.exit_code);
        cleanup();
        return false;
    }

    bool answered = false;
    for (int attempt = 0; attempt < 180; ++attempt) {
        Sleep(500);
        const std::string bytes = read_file_bytes(result_file);
        if (bytes.empty()) continue;
        report = widen(bytes);
        answered = true;
        break;
    }
    if (!answered) {
        (void)run_capture(L"schtasks /End /TN \"" + name + L"\"", 15000);
        error = L"Windows did not finish the " + label + L" request in time";
    }
    cleanup();
    return answered;
}

}  // namespace

bool apply_as(const std::wstring& exe_path, const std::wstring& account, std::wstring& report,
              std::wstring& error) {
    return run_as_action(exe_path, account, L"apply", L"Apply", report, error);
}

bool stop_as(const std::wstring& exe_path, const std::wstring& account, std::wstring& report,
             std::wstring& error) {
    return run_as_action(exe_path, account, L"stop", L"Stop", report, error);
}

bool verify(const std::wstring& exe_path, std::wstring& report) {
    report.clear();
    bool ok = true;
    auto note = [&](bool pass, const std::wstring& text) {
        report += (pass ? L"PASS " : L"FAIL ") + text + L"\r\n";
        if (!pass) ok = false;
    };

    // A name of its own: the check must never disturb the user's real task,
    // which may be the thing keeping their hotspot alive.
    const std::wstring name = kVerifyTaskName;
    std::wstring error;
    remove(error, name);

    if (!install(exe_path, error, name)) {
        note(false, L"create \"" + name + L"\": " + error);
        remove(error, name);
        return false;
    }
    note(true, L"created \"" + name + L"\"");

    // Read the task back from Task Scheduler rather than trusting the request:
    // this is what proves the registered action is the one that was intended.
    const RunResult query = run_capture(L"schtasks /Query /TN \"" + name + L"\" /XML", 30000);
    const std::wstring xml = decode_task_output(query.output);
    note(query.exit_code == 0, L"read the task back with schtasks /Query /XML");

    const std::wstring command = L"<Command>" + xml_escape(exe_path) + L"</Command>";
    note(xml.find(command) != std::wstring::npos,
         L"action command is \"" + exe_path + L"\"" + (xml.find(command) == std::wstring::npos &&
                                                       !query.output.empty()
                                                   ? L" (found: " + compact(query.output) + L")"
                                                   : L""));
    note(xml.find(L"<Arguments>--watch</Arguments>") != std::wstring::npos,
         L"action arguments are --watch");
    note(xml.find(L"<RunLevel>HighestAvailable</RunLevel>") != std::wstring::npos,
         L"runs with the highest available rights");
    note(xml.find(L"<LogonTrigger>") != std::wstring::npos, L"triggered at sign-in");

    if (!remove(error, name)) {
        note(false, L"remove \"" + name + L"\": " + error);
    } else {
        note(!installed(name), L"removed \"" + name + L"\"");
    }
    return ok;
}

}  // namespace startup
}  // namespace hotspot
