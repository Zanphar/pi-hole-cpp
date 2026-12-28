// Zan-hole C++ core utilities
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/core.hpp"

#include "zanhole/platform.hpp"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <random>
#include <thread>

#if defined(_WIN32)
#include <conio.h>
#include <io.h>
#include <windows.h>
#else
#include <csignal>
#include <fcntl.h>
#include <pwd.h>
#include <grp.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>
#endif

namespace zanhole {

// ===========================================================================
// Strings
// ===========================================================================
namespace {
bool is_space(char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}
}  // namespace

std::string ltrim(std::string_view s) {
    std::size_t i = 0;
    while (i < s.size() && is_space(s[i])) ++i;
    return std::string(s.substr(i));
}

std::string rtrim(std::string_view s) {
    std::size_t i = s.size();
    while (i > 0 && is_space(s[i - 1])) --i;
    return std::string(s.substr(0, i));
}

std::string trim(std::string_view s) { return ltrim(rtrim(s)); }

std::string lower(std::string_view s) {
    std::string out(s);
    std::transform(out.begin(), out.end(), out.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return out;
}

std::string upper(std::string_view s) {
    std::string out(s);
    std::transform(out.begin(), out.end(), out.begin(),
                   [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
    return out;
}

bool starts_with(std::string_view s, std::string_view prefix) {
    return s.size() >= prefix.size() && s.compare(0, prefix.size(), prefix) == 0;
}

bool ends_with(std::string_view s, std::string_view suffix) {
    return s.size() >= suffix.size() &&
           s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

bool iequals(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(a[i])) !=
            std::tolower(static_cast<unsigned char>(b[i])))
            return false;
    }
    return true;
}

bool contains(std::string_view haystack, std::string_view needle) {
    return haystack.find(needle) != std::string_view::npos;
}

std::vector<std::string> split(std::string_view s, char delim) {
    std::vector<std::string> out;
    if (s.empty()) return out;
    std::size_t start = 0;
    while (start <= s.size()) {
        std::size_t pos = s.find(delim, start);
        if (pos == std::string_view::npos) {
            out.emplace_back(s.substr(start));
            break;
        }
        out.emplace_back(s.substr(start, pos - start));
        start = pos + 1;
    }
    return out;
}

std::vector<std::string> split_ws(std::string_view s) {
    std::vector<std::string> out;
    std::size_t i = 0;
    while (i < s.size()) {
        while (i < s.size() && is_space(s[i])) ++i;
        std::size_t start = i;
        while (i < s.size() && !is_space(s[i])) ++i;
        if (i > start) out.emplace_back(s.substr(start, i - start));
    }
    return out;
}

std::string join(const std::vector<std::string>& parts, std::string_view sep) {
    std::string out;
    for (std::size_t i = 0; i < parts.size(); ++i) {
        if (i) out += sep;
        out += parts[i];
    }
    return out;
}

namespace {

// "C:\\ProgramData\\Zan-hole\\bin\\" and "c:/programdata/zan-hole/bin" are the
// same PATH entry; compare them that way so an entry is never added twice or
// left behind because of its spelling.
std::string normalized_path_entry(std::string_view entry) {
    std::string out = trim(entry);
    while (!out.empty() && (out.back() == '\\' || out.back() == '/')) out.pop_back();
    return out;
}

bool same_path_entry(std::string_view a, std::string_view b) {
    return iequals(normalized_path_entry(a), normalized_path_entry(b));
}

}  // namespace

bool path_entry_contains(std::string_view path, std::string_view dir) {
    if (normalized_path_entry(dir).empty()) return false;
    for (const auto& entry : split(path, ';'))
        if (!normalized_path_entry(entry).empty() && same_path_entry(entry, dir)) return true;
    return false;
}

std::string path_entry_add(std::string_view path, std::string_view dir) {
    if (normalized_path_entry(dir).empty() || path_entry_contains(path, dir))
        return std::string(path);
    std::string out = trim(path);
    if (!out.empty() && out.back() != ';') out += ';';
    out += std::string(dir);
    return out;
}

std::string path_entry_remove(std::string_view path, std::string_view dir) {
    std::vector<std::string> kept;
    for (const auto& entry : split(path, ';')) {
        if (normalized_path_entry(entry).empty()) continue;
        if (same_path_entry(entry, dir)) continue;
        kept.push_back(trim(entry));
    }
    return join(kept, ";");
}

std::string replace_all(std::string s, std::string_view from, std::string_view to) {
    if (from.empty()) return s;
    std::size_t pos = 0;
    while ((pos = s.find(from, pos)) != std::string::npos) {
        s.replace(pos, from.size(), to);
        pos += to.size();
    }
    return s;
}

bool parse_ll(std::string_view s, long long& out) {
    std::string t = trim(s);
    if (t.empty()) return false;
    std::size_t i = (t[0] == '+' || t[0] == '-') ? 1 : 0;
    if (i == t.size()) return false;
    for (std::size_t j = i; j < t.size(); ++j)
        if (!std::isdigit(static_cast<unsigned char>(t[j]))) return false;
    errno = 0;
    char* end = nullptr;
    long long v = std::strtoll(t.c_str(), &end, 10);
    if (errno != 0 || end == nullptr || *end != '\0') return false;
    out = v;
    return true;
}

bool parse_ull(std::string_view s, unsigned long long& out) {
    std::string t = trim(s);
    if (t.empty()) return false;
    for (char c : t)
        if (!std::isdigit(static_cast<unsigned char>(c))) return false;
    errno = 0;
    char* end = nullptr;
    unsigned long long v = std::strtoull(t.c_str(), &end, 10);
    if (errno != 0 || end == nullptr || *end != '\0') return false;
    out = v;
    return true;
}

std::string to_str(long long v) { return std::to_string(v); }
std::string to_str(unsigned long long v) { return std::to_string(v); }
std::string to_str(int v) { return std::to_string(v); }

namespace {
// The port of a netstat local address: "0.0.0.0:53", "[::]:53", "*:53".
int address_port(std::string_view address) {
    const auto colon = address.rfind(':');
    if (colon == std::string_view::npos) return 0;
    long long port = 0;
    if (!parse_ll(address.substr(colon + 1), port)) return 0;
    return port > 0 && port <= 65535 ? static_cast<int>(port) : 0;
}
}  // namespace

bool netstat_local_socket(std::string_view line, int port, bool& udp, bool& ipv6) {
    udp = false;
    ipv6 = false;
    const std::string text = trim(line);
    const bool is_udp = starts_with(text, "UDP");
    if (!is_udp && !starts_with(text, "TCP")) return false;
    const auto fields = split_ws(text);
    if (fields.size() < 2) return false;
    const std::string& local = fields[1];
    if (address_port(local) != port) return false;
    // netstat lists every TCP connection, including the ones that only have
    // the port as a local endpoint. A listening socket has the wildcard peer
    // (0.0.0.0:0 / [::]:0); a connection has a real peer there instead. The
    // state column alone is not enough: Windows reports a freshly started
    // listener as CLOSED and switches it to LISTENING only once it has seen a
    // connection, so the wildcard peer is the reliable signal, with LISTENING
    // accepted as well. UDP entries carry no state column at all.
    if (!is_udp) {
        if (fields.size() < 3) return false;
        const std::string& peer = fields[2];
        const bool wildcard = peer == "0.0.0.0:0" || peer == "[::]:0" || peer == "*:*";
        const bool listening = fields.size() >= 4 && iequals(fields[3], "LISTENING");
        if (!wildcard && !listening) return false;
    }
    udp = is_udp;
    ipv6 = local.front() == '[';
    return true;
}

std::string quote_shell(std::string_view s) {
    std::string out = "'";
    for (char c : s) {
        if (c == '\'')
            out += "'\\''";
        else
            out += c;
    }
    out += "'";
    return out;
}

// ===========================================================================
// Colours
// ===========================================================================
namespace col {
namespace {
bool g_enabled = false;
bool g_initialised = false;

const char* kNC = "\033[0m";
const char* kBold = "\033[1m";
const char* kGray = "\033[90m";
const char* kRed = "\033[91m";
const char* kGreen = "\033[32m";
const char* kYellow = "\033[33m";
const char* kBlue = "\033[94m";
const char* kPurple = "\033[95m";
const char* kCyan = "\033[96m";
}  // namespace

void init(bool force) {
    if (g_initialised) return;
    g_initialised = true;
    const char* no_color = std::getenv("NO_COLOR");
    const char* term = std::getenv("TERM");
    if (no_color && *no_color) {
        g_enabled = false;
    } else if (force || (std::getenv("FORCE_COLOR") && *std::getenv("FORCE_COLOR"))) {
        g_enabled = true;
    } else {
        g_enabled = stdout_is_tty() && !(term && std::strcmp(term, "dumb") == 0);
    }
}

bool enabled() {
    if (!g_initialised) init();
    return g_enabled;
}

std::string nc() { return enabled() ? kNC : ""; }
std::string bold() { return enabled() ? kBold : ""; }
std::string gray() { return enabled() ? kGray : ""; }
std::string red() { return enabled() ? kRed : ""; }
std::string green() { return enabled() ? kGreen : ""; }
std::string yellow() { return enabled() ? kYellow : ""; }
std::string blue() { return enabled() ? kBlue : ""; }
std::string purple() { return enabled() ? kPurple : ""; }
std::string cyan() { return enabled() ? kCyan : ""; }

std::string paint(bool use_colour, std::string_view code, std::string_view text) {
    if (!use_colour || !enabled()) return std::string(text);
    return std::string(code) + std::string(text) + kNC;
}

std::string tick() { return enabled() ? cat("[", kGreen, "\u2713", kNC, "]") : "[\u2713]"; }
std::string cross() { return enabled() ? cat("[", kRed, "\u2717", kNC, "]") : "[\u2717]"; }
std::string info() { return "[i]"; }
std::string qst() { return "[?]"; }
std::string over() { return "\r\033[K"; }
}  // namespace col

// ===========================================================================
// Filesystem
// ===========================================================================
namespace fsx {

std::optional<std::string> read_file(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return std::nullopt;
    std::ostringstream ss;
    ss << in.rdbuf();
    if (in.bad()) return std::nullopt;
    return ss.str();
}

bool write_file(const fs::path& path, std::string_view data, unsigned mode) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) return false;
    out.write(data.data(), static_cast<std::streamsize>(data.size()));
    out.close();
    if (!out) return false;
    return chmod_path(path, mode);
}

// Forces the file's contents to the disk. Closing a stream returns once the
// data is in the page cache, which a power cut still loses.
bool flush_file(const fs::path& path) {
#if defined(_WIN32)
    HANDLE handle = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (handle == INVALID_HANDLE_VALUE) return false;
    const bool flushed = FlushFileBuffers(handle) != 0;
    CloseHandle(handle);
    return flushed;
#else
    const int fd = ::open(path.c_str(), O_RDONLY);
    if (fd < 0) return false;
    const bool flushed = ::fsync(fd) == 0;
    ::close(fd);
    return flushed;
#endif
}

namespace {

// Best effort: a power cut can also lose the directory entry the rename wrote.
// Windows commits the replacement itself, POSIX wants the parent synced.
void flush_directory(const fs::path& path) {
#if defined(_WIN32)
    (void)path;
#else
    fs::path parent = path.parent_path();
    if (parent.empty()) parent = ".";
    const int fd = ::open(parent.c_str(), O_RDONLY);
    if (fd < 0) return;
    ::fsync(fd);
    ::close(fd);
#endif
}

}  // namespace

bool write_file_atomic(const fs::path& path, std::string_view data, unsigned mode) {
    const fs::path temporary(path.string() + ".tmp." + random_token(8));
    if (!write_file(temporary, data, mode)) {
        remove_file(temporary);
        return false;
    }
    if (!flush_file(temporary)) {
        remove_file(temporary);
        return false;
    }
    if (!rename_path(temporary, path)) {
        remove_file(temporary);
        return false;
    }
    flush_directory(path);
    return true;
}

bool append_file(const fs::path& path, std::string_view data) {
    std::ofstream out(path, std::ios::binary | std::ios::app);
    if (!out) return false;
    out.write(data.data(), static_cast<std::streamsize>(data.size()));
    return static_cast<bool>(out);
}

bool mkdir_p(const fs::path& path, unsigned mode) {
    std::error_code ec;
    if (path.empty()) return false;
    if (fs::exists(path, ec)) return fs::is_directory(path, ec);
    fs::create_directories(path, ec);
    if (ec) return false;
#if !defined(_WIN32)
    ::chmod(path.c_str(), static_cast<mode_t>(mode));
#else
    (void)mode;
#endif
    return true;
}

bool remove_file(const fs::path& path) {
    std::error_code ec;
    return fs::remove(path, ec);
}

#if defined(_WIN32)
namespace {

// Git marks pack files read-only. std::filesystem refuses to delete those on
// Windows, which used to leave .zanhole and www/admin behind and block a
// reinstall's clone into the same path.
void clear_readonly_attributes(const fs::path& path) {
    std::error_code ec;
    if (!fs::exists(path, ec)) return;
    if (fs::is_directory(path, ec)) {
        fs::recursive_directory_iterator it(
            path, fs::directory_options::skip_permission_denied, ec);
        const fs::recursive_directory_iterator end;
        while (!ec && it != end) {
            SetFileAttributesW(it->path().c_str(), FILE_ATTRIBUTE_NORMAL);
            it.increment(ec);
        }
    }
    SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_NORMAL);
}

}  // namespace
#endif

bool remove_all(const fs::path& path) {
    std::error_code ec;
    fs::remove_all(path, ec);
    if (ec) {
#if defined(_WIN32)
        clear_readonly_attributes(path);
        ec.clear();
        fs::remove_all(path, ec);
#endif
    }
    return !ec;
}

bool exists(const fs::path& path) {
    std::error_code ec;
    return fs::exists(path, ec);
}

bool is_dir(const fs::path& path) {
    std::error_code ec;
    return fs::is_directory(path, ec);
}

bool is_file(const fs::path& path) {
    std::error_code ec;
    return fs::is_regular_file(path, ec);
}

bool is_symlink(const fs::path& path) {
    std::error_code ec;
    return fs::is_symlink(fs::symlink_status(path, ec));
}

bool is_readable(const fs::path& path) {
#if defined(_WIN32)
    return _access(path.string().c_str(), 4) == 0;
#else
    return ::access(path.c_str(), R_OK) == 0;
#endif
}

bool is_writable(const fs::path& path) {
#if defined(_WIN32)
    return _access(path.string().c_str(), 2) == 0;
#else
    return ::access(path.c_str(), W_OK) == 0;
#endif
}

bool has_content(const fs::path& path) {
    std::error_code ec;
    return fs::is_regular_file(path, ec) && fs::file_size(path, ec) > 0;
}

bool copy_file(const fs::path& from, const fs::path& to) {
    std::error_code ec;
    fs::copy_file(from, to, fs::copy_options::overwrite_existing, ec);
    return !ec;
}

bool rename_path(const fs::path& from, const fs::path& to) {
    std::error_code ec;
    fs::rename(from, to, ec);
    if (!ec) return true;
    // Cross-device: fall back to copy + remove
    if (zanhole::fsx::copy_file(from, to)) return remove_file(from);
    return false;
}

std::vector<fs::path> list_dir(const fs::path& dir) {
    std::vector<fs::path> out;
    std::error_code ec;
    for (fs::directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec)) {
        out.push_back(it->path());
    }
    std::sort(out.begin(), out.end());
    return out;
}

std::optional<fs::path> which(std::string_view command) {
    if (command.empty()) return std::nullopt;
    fs::path direct(command);
    std::error_code ec;
    if (direct.has_parent_path()) {
        if (fs::is_regular_file(direct, ec)) return direct;
        return std::nullopt;
    }
    const char* path_env = std::getenv("PATH");
    if (!path_env) return std::nullopt;
#if defined(_WIN32)
    const char sep = ';';
#else
    const char sep = ':';
#endif
    for (const auto& entry : split(path_env, sep)) {
        if (entry.empty()) continue;
        fs::path candidate = fs::path(entry) / direct;
#if defined(_WIN32)
        for (const char* ext : {"", ".exe", ".cmd", ".bat"}) {
            fs::path with_ext = candidate;
            with_ext += ext;
            if (fs::is_regular_file(with_ext, ec)) return with_ext;
        }
#else
        if (fs::is_regular_file(candidate, ec) && ::access(candidate.c_str(), X_OK) == 0)
            return candidate;
#endif
    }
    return std::nullopt;
}

std::string random_token(std::size_t length) {
    static const char charset[] =
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<std::size_t> dist(0, sizeof(charset) - 2);
    std::string out;
    out.reserve(length);
    for (std::size_t i = 0; i < length; ++i) out += charset[dist(gen)];
    return out;
}

std::string temp_file(std::string_view prefix, std::string_view suffix) {
    fs::path dir = fs::temp_directory_path();
#if defined(_WIN32)
    fs::path candidate = dir / cat(prefix, random_token(12), suffix);
    std::ofstream out(candidate, std::ios::binary);
    out.close();
    return candidate.string();
#else
    std::string tmpl = (dir / cat(prefix, "XXXXXX", suffix)).string();
    std::vector<char> buf(tmpl.begin(), tmpl.end());
    buf.push_back('\0');
    int fd = ::mkstemp(buf.data());
    if (fd >= 0) {
        ::close(fd);
        return std::string(buf.data());
    }
    return (dir / cat(prefix, random_token(12), suffix)).string();
#endif
}

std::uintmax_t file_size(const fs::path& path) {
    std::error_code ec;
    auto size = fs::file_size(path, ec);
    return ec ? 0 : size;
}

bool chmod_path(const fs::path& path, unsigned mode) {
#if defined(_WIN32)
    (void)path;
    (void)mode;
    return true;
#else
    return ::chmod(path.c_str(), static_cast<mode_t>(mode)) == 0;
#endif
}

bool chown_path(const fs::path& path, std::string_view user, std::string_view group) {
#if defined(_WIN32)
    (void)path;
    (void)user;
    (void)group;
    return false;
#else
    struct passwd* pw = ::getpwnam(std::string(user).c_str());
    struct group* gr = ::getgrnam(std::string(group).c_str());
    if (!pw || !gr) return false;
    return ::lchown(path.c_str(), pw->pw_uid, gr->gr_gid) == 0;
#endif
}

bool create_symlink(const fs::path& target, const fs::path& link) {
#if defined(_WIN32)
    (void)target;
    (void)link;
    return false;
#else
    std::error_code ec;
    fs::create_symlink(target, link, ec);
    return !ec;
#endif
}

std::string expand_user(std::string_view path) {
    if (path.empty() || path[0] != '~') return std::string(path);
    std::string home;
#if defined(_WIN32)
    const char* h = std::getenv("USERPROFILE");
    if (h) home = h;
#else
    const char* h = std::getenv("HOME");
    if (h) home = h;
#endif
    if (home.empty()) return std::string(path);
    return home + std::string(path.substr(1));
}

std::string cwd() {
    std::error_code ec;
    auto p = fs::current_path(ec);
    return ec ? std::string(".") : p.string();
}

long long now_epoch() { return static_cast<long long>(std::time(nullptr)); }

std::string format_local(long long epoch, const char* fmt) {
    std::time_t t = static_cast<std::time_t>(epoch);
    std::tm tm{};
#if defined(_WIN32)
    localtime_s(&tm, &t);
#else
    localtime_r(&t, &tm);
#endif
    char buf[256];
    std::size_t n = std::strftime(buf, sizeof(buf), fmt, &tm);
    return std::string(buf, n);
}

std::string format_utc(long long epoch, const char* fmt) {
    std::time_t t = static_cast<std::time_t>(epoch);
    std::tm tm{};
#if defined(_WIN32)
    gmtime_s(&tm, &t);
#else
    gmtime_r(&t, &tm);
#endif
    char buf[256];
    std::size_t n = std::strftime(buf, sizeof(buf), fmt, &tm);
    return std::string(buf, n);
}

std::string format_now(const char* fmt) { return format_local(now_epoch(), fmt); }

std::string epoch_human(long long epoch) {
    return format_local(epoch, "%Y-%m-%d %H:%M:%S %Z");
}

std::string file_mtime_human(const fs::path& path) {
#if defined(_WIN32)
    (void)path;
    return format_now("%Y-%m-%d %H:%M:%S %Z");
#else
    struct stat st{};
    if (::stat(path.c_str(), &st) != 0) return "";
    return epoch_human(static_cast<long long>(st.st_mtime));
#endif
}

}  // namespace fsx

// ===========================================================================
// Subprocesses
// ===========================================================================
std::string Proc::combined() const {
    if (err.empty()) return out;
    if (out.empty()) return err;
    return out + err;
}

#if defined(_WIN32)
namespace {
// _isatty() calls NUL (what /dev/null maps to) a character device, so a script
// that redirects its input looked interactive and the CLI waited for a prompt
// nobody could answer. Only a real console has a mode.
bool is_console(HANDLE handle) {
    DWORD mode = 0;
    return handle != nullptr && handle != INVALID_HANDLE_VALUE && GetConsoleMode(handle, &mode) != 0;
}
}  // namespace

bool stdin_is_tty() { return is_console(GetStdHandle(STD_INPUT_HANDLE)); }

bool stdout_is_tty() { return is_console(GetStdHandle(STD_OUTPUT_HANDLE)); }
#else
bool stdin_is_tty() { return ::isatty(STDIN_FILENO) != 0; }

bool stdout_is_tty() { return ::isatty(STDOUT_FILENO) != 0; }
#endif

namespace {

[[maybe_unused]] std::string read_all(FILE* f) {
    if (!f) return {};
    std::fflush(f);
    std::fseek(f, 0, SEEK_END);
    long size = std::ftell(f);
    if (size < 0) return {};
    std::fseek(f, 0, SEEK_SET);
    std::string out(static_cast<std::size_t>(size), '\0');
    std::size_t read = std::fread(out.data(), 1, out.size(), f);
    out.resize(read);
    return out;
}

#if defined(_WIN32)
std::string win_quote(std::string_view arg) {
    if (arg.empty()) return "\"\"";
    if (arg.find_first_of(" \t\n\v\"") == std::string_view::npos) return std::string(arg);
    std::string out = "\"";
    for (auto it = arg.begin();; ++it) {
        int backslashes = 0;
        while (it != arg.end() && *it == '\\') {
            ++it;
            ++backslashes;
        }
        if (it == arg.end()) {
            out.append(backslashes * 2, '\\');
            break;
        }
        if (*it == '"') {
            out.append(backslashes * 2 + 1, '\\');
            out += '"';
        } else {
            out.append(backslashes, '\\');
            out += *it;
        }
    }
    out += '"';
    return out;
}
#endif

}  // namespace

Proc run(const std::vector<std::string>& argv, std::string_view input, bool merge_stderr,
         int timeout_seconds) {
    Proc result;
    if (argv.empty()) {
        result.status = 127;
        result.err = "empty command";
        return result;
    }

#if defined(_WIN32)
    std::string cmdline;
    for (const auto& a : argv) {
        if (!cmdline.empty()) cmdline += ' ';
        cmdline += win_quote(a);
    }
    std::string out_path = fsx::temp_file("zanhole-out-", ".tmp");
    std::string err_path = merge_stderr ? out_path : fsx::temp_file("zanhole-err-", ".tmp");
    std::string in_path;
    if (!input.empty()) {
        in_path = fsx::temp_file("zanhole-in-", ".tmp");
        std::ofstream(in_path, std::ios::binary) << input;
    }

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    HANDLE hOut = CreateFileA(out_path.c_str(), GENERIC_READ | GENERIC_WRITE,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_TEMPORARY, nullptr);
    HANDLE hErr = merge_stderr ? hOut
                               : CreateFileA(err_path.c_str(), GENERIC_READ | GENERIC_WRITE,
                                             FILE_SHARE_READ | FILE_SHARE_WRITE, &sa,
                                             CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, nullptr);
    HANDLE hIn = nullptr;
    if (!in_path.empty()) {
        hIn = CreateFileA(in_path.c_str(), GENERIC_READ, FILE_SHARE_READ, &sa, OPEN_EXISTING,
                          FILE_ATTRIBUTE_TEMPORARY, nullptr);
    } else {
        hIn = CreateFileA("NUL", GENERIC_READ, FILE_SHARE_READ, &sa, OPEN_EXISTING, 0, nullptr);
    }

    STARTUPINFOA si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = hIn;
    si.hStdOutput = hOut;
    si.hStdError = hErr;
    PROCESS_INFORMATION pi{};

    std::string mutable_cmd = cmdline;
    BOOL created = CreateProcessA(nullptr, mutable_cmd.data(), nullptr, nullptr, TRUE,
                                  CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    if (!created) {
        result.status = 127;
        result.err = "failed to start process";
    } else {
        DWORD wait_ms = timeout_seconds > 0 ? static_cast<DWORD>(timeout_seconds) * 1000
                                            : INFINITE;
        DWORD waited = WaitForSingleObject(pi.hProcess, wait_ms);
        if (waited == WAIT_TIMEOUT) {
            TerminateProcess(pi.hProcess, 124);
            result.timed_out = true;
        }
        DWORD code = 0;
        GetExitCodeProcess(pi.hProcess, &code);
        result.status = static_cast<int>(code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    if (hIn) CloseHandle(hIn);
    CloseHandle(hOut);
    if (!merge_stderr && hErr) CloseHandle(hErr);

    if (auto data = fsx::read_file(out_path)) result.out = *data;
    if (!merge_stderr) {
        if (auto data = fsx::read_file(err_path)) result.err = *data;
    }
    DeleteFileA(out_path.c_str());
    if (!merge_stderr) DeleteFileA(err_path.c_str());
    if (!in_path.empty()) DeleteFileA(in_path.c_str());
    return result;

#else  // POSIX
    FILE* out_file = std::tmpfile();
    FILE* err_file = merge_stderr ? nullptr : std::tmpfile();
    FILE* in_file = nullptr;
    if (!input.empty()) {
        in_file = std::tmpfile();
        if (in_file) {
            std::fwrite(input.data(), 1, input.size(), in_file);
            std::fflush(in_file);
            std::rewind(in_file);
        }
    }
    if (!out_file) {
        result.status = 127;
        result.err = "unable to create capture file";
        return result;
    }

    pid_t pid = ::fork();
    if (pid < 0) {
        result.status = 127;
        result.err = "fork failed";
        std::fclose(out_file);
        if (err_file) std::fclose(err_file);
        if (in_file) std::fclose(in_file);
        return result;
    }
    if (pid == 0) {
        int devnull = ::open("/dev/null", O_RDONLY);
        if (in_file) {
            ::dup2(::fileno(in_file), STDIN_FILENO);
        } else if (devnull >= 0) {
            ::dup2(devnull, STDIN_FILENO);
        }
        ::dup2(::fileno(out_file), STDOUT_FILENO);
        ::dup2(merge_stderr ? ::fileno(out_file) : ::fileno(err_file), STDERR_FILENO);

        std::vector<char*> cargs;
        cargs.reserve(argv.size() + 1);
        for (const auto& a : argv) cargs.push_back(const_cast<char*>(a.c_str()));
        cargs.push_back(nullptr);
        ::execvp(cargs[0], cargs.data());
        _exit(127);
    }

    int status = 0;
    if (timeout_seconds > 0) {
        auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(timeout_seconds);
        while (true) {
            pid_t r = ::waitpid(pid, &status, WNOHANG);
            if (r == pid) break;
            if (r < 0 && errno != EINTR) break;
            if (std::chrono::steady_clock::now() >= deadline) {
                ::kill(pid, SIGKILL);
                ::waitpid(pid, &status, 0);
                result.timed_out = true;
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
    } else {
        while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {
        }
    }

    if (WIFEXITED(status)) {
        result.status = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        result.status = 128 + WTERMSIG(status);
    } else {
        result.status = -1;
    }

    result.out = read_all(out_file);
    if (err_file) result.err = read_all(err_file);
    std::fclose(out_file);
    if (err_file) std::fclose(err_file);
    if (in_file) std::fclose(in_file);
    return result;
#endif
}

Proc run_merged(const std::vector<std::string>& argv, std::string_view input,
                int timeout_seconds) {
    return run(argv, input, true, timeout_seconds);
}

int run_stream(const std::vector<std::string>& argv,
               const std::function<bool(const std::string&)>& on_line) {
    if (argv.empty() || !on_line) return 127;

#if defined(_WIN32)
    std::string cmdline;
    for (const auto& a : argv) {
        if (!cmdline.empty()) cmdline += ' ';
        cmdline += win_quote(a);
    }
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    HANDLE read_end = nullptr;
    HANDLE write_end = nullptr;
    if (!CreatePipe(&read_end, &write_end, &sa, 0)) return 127;
    SetHandleInformation(read_end, HANDLE_FLAG_INHERIT, 0);
    HANDLE null_input = CreateFileA("NUL", GENERIC_READ, FILE_SHARE_READ, &sa, OPEN_EXISTING, 0,
                                    nullptr);

    STARTUPINFOEXA si{};
    si.StartupInfo.cb = sizeof(si);
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = null_input;
    si.StartupInfo.hStdOutput = write_end;
    si.StartupInfo.hStdError = write_end;

    // Hand only the capture pipe to the child.  Inheriting every handle would
    // also hand it the sockets this server owns, and a socket stays open as
    // long as any process holds it: a page that disconnects would then never
    // look gone, so its update would keep running instead of being stopped.
    std::vector<HANDLE> carry{write_end};
    if (null_input) carry.push_back(null_input);
    SIZE_T attribute_bytes = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &attribute_bytes);
    std::vector<char> attribute_storage(attribute_bytes);
    auto* attributes = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attribute_storage.data());
    bool restricted = attribute_bytes > 0 &&
                      InitializeProcThreadAttributeList(attributes, 1, 0, &attribute_bytes) != FALSE;
    if (restricted) {
        restricted = UpdateProcThreadAttribute(attributes, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                               carry.data(), carry.size() * sizeof(HANDLE),
                                               nullptr, nullptr) != FALSE;
    }
    // Without this the list stays unused and CreateProcess inherits everything.
    if (restricted) si.lpAttributeList = attributes;

    PROCESS_INFORMATION pi{};
    std::string mutable_cmd = cmdline;
    DWORD flags = CREATE_NO_WINDOW;
    if (restricted) flags |= EXTENDED_STARTUPINFO_PRESENT;
    const BOOL created = CreateProcessA(nullptr, mutable_cmd.data(), nullptr, nullptr, TRUE, flags,
                                        nullptr, nullptr, &si.StartupInfo, &pi);
    if (attribute_bytes > 0) DeleteProcThreadAttributeList(attributes);
    // The child owns the write end now; keeping it open here would hide the EOF.
    CloseHandle(write_end);
    if (null_input) CloseHandle(null_input);
    if (!created) {
        CloseHandle(read_end);
        return 127;
    }

    std::string pending;
    bool stopped = false;
    char buffer[4096];
    DWORD got = 0;
    // ReadFile returns 0 at EOF, which happens when the child exits.
    while (!stopped && ReadFile(read_end, buffer, sizeof(buffer), &got, nullptr) && got > 0) {
        pending.append(buffer, got);
        std::size_t at = 0;
        while ((at = pending.find('\n')) != std::string::npos) {
            std::string line = pending.substr(0, at);
            pending.erase(0, at + 1);
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (!on_line(line + "\n")) {
                stopped = true;
                break;
            }
        }
    }
    if (!stopped && !pending.empty()) {
        if (pending.back() == '\r') pending.pop_back();
        if (!on_line(pending + "\n")) stopped = true;
    }
    CloseHandle(read_end);
    if (stopped) TerminateProcess(pi.hProcess, 130);
    DWORD code = 0;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return stopped ? 130 : static_cast<int>(code);

#else  // POSIX
    int fds[2];
    if (::pipe(fds) != 0) return 127;
    const pid_t pid = ::fork();
    if (pid < 0) {
        ::close(fds[0]);
        ::close(fds[1]);
        return 127;
    }
    if (pid == 0) {
        ::close(fds[0]);
        ::dup2(fds[1], STDOUT_FILENO);
        ::dup2(fds[1], STDERR_FILENO);
        ::close(fds[1]);
        const int devnull = ::open("/dev/null", O_RDONLY);
        if (devnull >= 0) ::dup2(devnull, STDIN_FILENO);
        std::vector<char*> cargs;
        cargs.reserve(argv.size() + 1);
        for (const auto& a : argv) cargs.push_back(const_cast<char*>(a.c_str()));
        cargs.push_back(nullptr);
        ::execvp(cargs[0], cargs.data());
        _exit(127);
    }
    ::close(fds[1]);

    std::string pending;
    bool stopped = false;
    char buffer[4096];
    ssize_t got = 0;
    while (!stopped && (got = ::read(fds[0], buffer, sizeof(buffer))) > 0) {
        pending.append(buffer, static_cast<std::size_t>(got));
        std::size_t at = 0;
        while ((at = pending.find('\n')) != std::string::npos) {
            std::string line = pending.substr(0, at);
            pending.erase(0, at + 1);
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (!on_line(line + "\n")) {
                stopped = true;
                break;
            }
        }
    }
    if (!stopped && !pending.empty()) {
        if (pending.back() == '\r') pending.pop_back();
        if (!on_line(pending + "\n")) stopped = true;
    }
    ::close(fds[0]);
    if (stopped) ::kill(pid, SIGKILL);
    int status = 0;
    while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    if (stopped) return 130;
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return -1;
#endif
}

int run_inherit(const std::vector<std::string>& argv) {
    if (argv.empty()) return 127;
#if defined(_WIN32)
    std::string cmdline;
    for (const auto& a : argv) {
        if (!cmdline.empty()) cmdline += ' ';
        cmdline += win_quote(a);
    }
    STARTUPINFOA si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    std::string mutable_cmd = cmdline;
    if (!CreateProcessA(nullptr, mutable_cmd.data(), nullptr, nullptr, TRUE, 0, nullptr, nullptr,
                        &si, &pi))
        return 127;
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 0;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return static_cast<int>(code);
#else
    pid_t pid = ::fork();
    if (pid < 0) return 127;
    if (pid == 0) {
        std::vector<char*> cargs;
        cargs.reserve(argv.size() + 1);
        for (const auto& a : argv) cargs.push_back(const_cast<char*>(a.c_str()));
        cargs.push_back(nullptr);
        ::execvp(cargs[0], cargs.data());
        _exit(127);
    }
    int status = 0;
    while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return -1;
#endif
}

bool has_command(std::string_view command) { return fsx::which(command).has_value(); }

bool is_root() { return platform::is_admin(); }

std::string current_user() {
#if defined(_WIN32)
    const char* u = std::getenv("USERNAME");
    if (u && *u) return u;
    const char* user = std::getenv("USER");
    if (user && *user) return user;
#else
    const char* user = std::getenv("USER");
    if (user && *user) return user;
    struct passwd* pw = ::getpwuid(::geteuid());
    if (pw && pw->pw_name) return pw->pw_name;
#endif
    return "unknown";
}

int exec_replace(const std::vector<std::string>& argv) {
    if (argv.empty()) return 127;
#if defined(_WIN32)
    return run_inherit(argv);
#else
    std::vector<char*> cargs;
    cargs.reserve(argv.size() + 1);
    for (const auto& a : argv) cargs.push_back(const_cast<char*>(a.c_str()));
    cargs.push_back(nullptr);
    ::execvp(cargs[0], cargs.data());
    return 127;
#endif
}

std::string read_password(std::string_view prompt) {
    std::fputs(std::string(prompt).c_str(), stderr);
    std::fflush(stderr);
#if defined(_WIN32)
    std::string out;
    while (true) {
        int c = _getch();
        if (c == '\r' || c == '\n') break;
        if (c == 3) {
            std::fputc('\n', stderr);
            std::exit(1);
        }
        if (c == 8) {
            if (!out.empty()) {
                out.pop_back();
                std::fputs("\b \b", stderr);
            }
            continue;
        }
        out += static_cast<char>(c);
        std::fputc('*', stderr);
    }
    std::fputc('\n', stderr);
    return out;
#else
    if (!::isatty(STDIN_FILENO)) {
        std::string line;
        std::getline(std::cin, line);
        return line;
    }
    struct termios old_settings {};
    if (::tcgetattr(STDIN_FILENO, &old_settings) != 0) {
        std::string line;
        std::getline(std::cin, line);
        return line;
    }
    struct termios new_settings = old_settings;
    new_settings.c_lflag &= ~static_cast<tcflag_t>(ECHO | ICANON);
    new_settings.c_cc[VMIN] = 1;
    new_settings.c_cc[VTIME] = 0;
    ::tcsetattr(STDIN_FILENO, TCSANOW, &new_settings);

    std::string out;
    while (true) {
        char c = 0;
        ssize_t n = ::read(STDIN_FILENO, &c, 1);
        if (n <= 0) break;
        if (c == '\n' || c == '\r') break;
        if (c == 127 || c == 8) {
            if (!out.empty()) {
                out.pop_back();
                std::fputs("\b \b", stderr);
                std::fflush(stderr);
            }
            continue;
        }
        if (c == 3) {
            ::tcsetattr(STDIN_FILENO, TCSANOW, &old_settings);
            std::fputc('\n', stderr);
            std::exit(130);
        }
        out += c;
        std::fputc('*', stderr);
        std::fflush(stderr);
    }
    ::tcsetattr(STDIN_FILENO, TCSANOW, &old_settings);
    std::fputc('\n', stderr);
    return out;
#endif
}

// ===========================================================================
// SHA-1
// ===========================================================================
namespace {
inline std::uint32_t rotl(std::uint32_t v, unsigned bits) {
    return (v << bits) | (v >> (32 - bits));
}
}  // namespace

Sha1::Sha1() : length_(0), buffer_len_(0) {
    h_[0] = 0x67452301;
    h_[1] = 0xEFCDAB89;
    h_[2] = 0x98BADCFE;
    h_[3] = 0x10325476;
    h_[4] = 0xC3D2E1F0;
    std::memset(buffer_, 0, sizeof(buffer_));
}

void Sha1::process_block(const unsigned char* block) {
    std::uint32_t w[80];
    for (int i = 0; i < 16; ++i) {
        w[i] = (static_cast<std::uint32_t>(block[i * 4]) << 24) |
               (static_cast<std::uint32_t>(block[i * 4 + 1]) << 16) |
               (static_cast<std::uint32_t>(block[i * 4 + 2]) << 8) |
               static_cast<std::uint32_t>(block[i * 4 + 3]);
    }
    for (int i = 16; i < 80; ++i) w[i] = rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);

    std::uint32_t a = h_[0], b = h_[1], c = h_[2], d = h_[3], e = h_[4];
    for (int i = 0; i < 80; ++i) {
        std::uint32_t f, k;
        if (i < 20) {
            f = (b & c) | ((~b) & d);
            k = 0x5A827999;
        } else if (i < 40) {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1;
        } else if (i < 60) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8F1BBCDC;
        } else {
            f = b ^ c ^ d;
            k = 0xCA62C1D6;
        }
        std::uint32_t temp = rotl(a, 5) + f + e + k + w[i];
        e = d;
        d = c;
        c = rotl(b, 30);
        b = a;
        a = temp;
    }
    h_[0] += a;
    h_[1] += b;
    h_[2] += c;
    h_[3] += d;
    h_[4] += e;
}

void Sha1::update(const void* data, std::size_t len) {
    const unsigned char* p = static_cast<const unsigned char*>(data);
    length_ += len;
    while (len > 0) {
        std::size_t space = 64 - buffer_len_;
        std::size_t take = std::min(space, len);
        std::memcpy(buffer_ + buffer_len_, p, take);
        buffer_len_ += take;
        p += take;
        len -= take;
        if (buffer_len_ == 64) {
            process_block(buffer_);
            buffer_len_ = 0;
        }
    }
}

std::string Sha1::hex_digest() {
    std::uint64_t bit_len = length_ * 8;
    unsigned char pad = 0x80;
    update(&pad, 1);
    unsigned char zero = 0;
    while (buffer_len_ != 56) update(&zero, 1);
    unsigned char len_bytes[8];
    for (int i = 0; i < 8; ++i)
        len_bytes[i] = static_cast<unsigned char>((bit_len >> (56 - 8 * i)) & 0xFF);
    update(len_bytes, 8);

    static const char* hex_digits = "0123456789abcdef";
    std::string out;
    out.reserve(40);
    for (int i = 0; i < 5; ++i) {
        for (int shift = 28; shift >= 0; shift -= 4) {
            out += hex_digits[(h_[i] >> shift) & 0xF];
        }
    }
    return out;
}

std::string Sha1::hex(std::string_view data) {
    Sha1 sha;
    sha.update(data);
    return sha.hex_digest();
}

}  // namespace zanhole
