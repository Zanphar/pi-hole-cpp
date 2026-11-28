// Small shared helpers: text conversion, process capture, labels.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/hotspot/common.hpp"

#include <algorithm>
#include <cwchar>
#include <vector>

namespace hotspot {

void write_stdout(const std::wstring& line) {
    const std::string bytes = narrow(line) + "\r\n";
    DWORD written = 0;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), bytes.data(), static_cast<DWORD>(bytes.size()), &written,
              nullptr);
}

std::wstring module_path() {
    wchar_t buffer[4096]{};
    const DWORD length = GetModuleFileNameW(nullptr, buffer, 4096);
    if (length == 0 || length >= 4096) return {};
    return std::wstring(buffer, length);
}

bool is_elevated() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    TOKEN_ELEVATION elevation{};
    DWORD size = sizeof(elevation);
    const bool elevated =
        GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &size) != FALSE &&
        elevation.TokenIsElevated != 0;
    CloseHandle(token);
    return elevated;
}

std::wstring widen(const std::string& utf8) {
    if (utf8.empty()) return {};
    int size = MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    if (size <= 0) return {};
    std::wstring text(static_cast<std::size_t>(size), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), text.data(), size);
    return text;
}

std::wstring widen_oem(const std::string& bytes) {
    if (bytes.empty()) return {};
    int size = MultiByteToWideChar(CP_OEMCP, 0, bytes.data(), static_cast<int>(bytes.size()), nullptr, 0);
    if (size <= 0) return widen(bytes);
    std::wstring text(static_cast<std::size_t>(size), L'\0');
    MultiByteToWideChar(CP_OEMCP, 0, bytes.data(), static_cast<int>(bytes.size()), text.data(), size);
    return text;
}

std::string narrow(const std::wstring& text) {
    if (text.empty()) return {};
    int size = WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()),
                                   nullptr, 0, nullptr, nullptr);
    if (size <= 0) return {};
    std::string bytes(static_cast<std::size_t>(size), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), bytes.data(), size,
                        nullptr, nullptr);
    return bytes;
}

std::wstring trim(const std::wstring& text) {
    std::size_t begin = 0;
    std::size_t end = text.size();
    auto space = [](wchar_t ch) {
        return ch == L' ' || ch == L'\t' || ch == L'\r' || ch == L'\n' || ch == 0x00A0;
    };
    while (begin < end && space(text[begin])) ++begin;
    while (end > begin && space(text[end - 1])) --end;
    return text.substr(begin, end - begin);
}

bool iequals(const std::wstring& a, const std::wstring& b) {
    if (a.size() != b.size()) return false;
    return CompareStringOrdinal(a.c_str(), static_cast<int>(a.size()), b.c_str(),
                                static_cast<int>(b.size()), TRUE) == CSTR_EQUAL;
}

bool starts_with(const std::wstring& text, const std::wstring& prefix) {
    if (text.size() < prefix.size()) return false;
    return _wcsnicmp(text.c_str(), prefix.c_str(), prefix.size()) == 0;
}

std::wstring error_text(DWORD code) {
    wchar_t* buffer = nullptr;
    DWORD length = FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
                                      FORMAT_MESSAGE_IGNORE_INSERTS,
                                  nullptr, code, 0, reinterpret_cast<wchar_t*>(&buffer), 0, nullptr);
    std::wstring text;
    if (length && buffer) {
        text = trim(std::wstring(buffer, length));
    }
    if (buffer) LocalFree(buffer);
    if (text.empty()) text = L"error " + std::to_wstring(code);
    return text;
}

std::wstring now_stamp() {
    SYSTEMTIME now{};
    GetLocalTime(&now);
    wchar_t text[32]{};
    swprintf(text, 32, L"%04u-%02u-%02u %02u:%02u:%02u", now.wYear, now.wMonth, now.wDay,
             now.wHour, now.wMinute, now.wSecond);
    return text;
}

RunResult run_capture(const std::wstring& command_line, DWORD timeout_ms,
                      const std::string& input) {
    RunResult result;

    SECURITY_ATTRIBUTES attributes{sizeof(attributes), nullptr, TRUE};
    HANDLE read_pipe = nullptr;
    HANDLE write_pipe = nullptr;
    if (!CreatePipe(&read_pipe, &write_pipe, &attributes, 0)) {
        result.launch_error = GetLastError();
        return result;
    }
    SetHandleInformation(read_pipe, HANDLE_FLAG_INHERIT, 0);

    // Standard input is always a pipe: the secret, if any, is written to it here
    // and the child sees end of input instead of the parent's console.
    HANDLE input_read = nullptr;
    HANDLE input_write = nullptr;
    if (!CreatePipe(&input_read, &input_write, &attributes, 0)) {
        result.launch_error = GetLastError();
        CloseHandle(write_pipe);
        CloseHandle(read_pipe);
        return result;
    }
    SetHandleInformation(input_write, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    startup.wShowWindow = SW_HIDE;
    startup.hStdInput = input_read;
    startup.hStdOutput = write_pipe;
    startup.hStdError = write_pipe;

    PROCESS_INFORMATION process{};
    std::wstring mutable_command = command_line;
    if (!CreateProcessW(nullptr, mutable_command.data(), nullptr, nullptr, TRUE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process)) {
        result.launch_error = GetLastError();
        CloseHandle(input_write);
        CloseHandle(input_read);
        CloseHandle(write_pipe);
        CloseHandle(read_pipe);
        return result;
    }
    CloseHandle(write_pipe);
    CloseHandle(input_read);

    // A write to a child that has already exited fails with a broken pipe; that
    // is reported through the exit code, not here.
    if (!input.empty()) {
        DWORD written = 0;
        WriteFile(input_write, input.data(), static_cast<DWORD>(input.size()), &written, nullptr);
    }
    CloseHandle(input_write);

    const ULONGLONG started = GetTickCount64();
    std::vector<char> buffer(8192);
    for (;;) {
        DWORD available = 0;
        if (!PeekNamedPipe(read_pipe, nullptr, 0, nullptr, &available, nullptr)) break;
        if (available > 0) {
            DWORD read = 0;
            DWORD want = std::min<DWORD>(available, static_cast<DWORD>(buffer.size()));
            if (ReadFile(read_pipe, buffer.data(), want, &read, nullptr) && read > 0) {
                result.output.append(buffer.data(), read);
                continue;
            }
        }
        if (WaitForSingleObject(process.hProcess, 25) == WAIT_OBJECT_0) {
            for (;;) {
                DWORD left = 0;
                if (!PeekNamedPipe(read_pipe, nullptr, 0, nullptr, &left, nullptr) || left == 0) break;
                DWORD read = 0;
                DWORD want = std::min<DWORD>(left, static_cast<DWORD>(buffer.size()));
                if (!ReadFile(read_pipe, buffer.data(), want, &read, nullptr) || read == 0) break;
                result.output.append(buffer.data(), read);
            }
            break;
        }
        if (timeout_ms != 0 && GetTickCount64() - started > timeout_ms) {
            result.timed_out = true;
            TerminateProcess(process.hProcess, 1);
            WaitForSingleObject(process.hProcess, 3000);
            break;
        }
    }

    DWORD exit_code = 0;
    GetExitCodeProcess(process.hProcess, &exit_code);
    result.exit_code = exit_code;
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    CloseHandle(read_pipe);
    return result;
}

std::wstring band_label(const std::wstring& band) {
    if (band == L"2.4") return L"2.4 GHz";
    if (band == L"5") return L"5 GHz";
    if (band == L"6") return L"6 GHz";
    return L"Automatic";
}

std::wstring security_label(const std::wstring& security) {
    if (security == L"wpa3") return L"WPA3-Personal";
    if (security == L"wpa3transition") return L"WPA3 transition";
    return L"WPA2-Personal";
}

}  // namespace hotspot
