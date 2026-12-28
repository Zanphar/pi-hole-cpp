// Zan-hole C++ core utilities
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#pragma once

#include <array>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace zanhole {

// The blocklist subscriptions the distribution ships with. A fresh installation
// enables them in the default group, and the web interface's "reset lists"
// action restores them after the subscriptions have been changed.
constexpr const char* kDefaultBlocklistAddress =
    "https://raw.githubusercontent.com/r0xd4n3t/pihole-adblock-lists/refs/heads/main/"
    "pihole_adlists.txt";
// Ad networks used inside Android and iOS apps, which a domain list built from
// the web does not cover.
constexpr const char* kMobileAdsBlocklistAddress =
    "https://raw.githubusercontent.com/x-o-r-r-o/Pi-Hole-Block-Lists/refs/heads/master/"
    "mobile-ads.txt";
constexpr std::array<const char*, 2> kDefaultBlocklistAddresses{kDefaultBlocklistAddress,
                                                               kMobileAdsBlocklistAddress};

// ---------------------------------------------------------------------------
// String helpers
// ---------------------------------------------------------------------------
std::string trim(std::string_view s);
std::string ltrim(std::string_view s);
std::string rtrim(std::string_view s);
std::string lower(std::string_view s);
std::string upper(std::string_view s);
bool starts_with(std::string_view s, std::string_view prefix);
bool ends_with(std::string_view s, std::string_view suffix);
bool iequals(std::string_view a, std::string_view b);
bool contains(std::string_view haystack, std::string_view needle);
std::vector<std::string> split(std::string_view s, char delim);
std::vector<std::string> split_ws(std::string_view s);
std::string join(const std::vector<std::string>& parts, std::string_view sep);
// PATH handling for the installer. Entries are matched without regard to case
// or a trailing separator, adding is idempotent and keeps the existing order,
// and removing drops every copy of the directory.
bool path_entry_contains(std::string_view path, std::string_view dir);
std::string path_entry_add(std::string_view path, std::string_view dir);
std::string path_entry_remove(std::string_view path, std::string_view dir);
std::string replace_all(std::string s, std::string_view from, std::string_view to);
bool parse_ll(std::string_view s, long long& out);
bool parse_ull(std::string_view s, unsigned long long& out);
std::string to_str(long long v);
std::string to_str(unsigned long long v);
std::string to_str(int v);
std::string quote_shell(std::string_view s);
// One line of `netstat -ano` output. True when the line is a local socket on
// exactly `port`, with `udp` and `ipv6` describing that socket. Only the local
// address column counts, so ":5353" and a remote ":53" are not the DNS port,
// and a TCP entry only counts while its state is LISTENING: an established
// connection to the port is not the port being served.
bool netstat_local_socket(std::string_view line, int port, bool& udp, bool& ipv6);

// Variadic string concatenation without <format> (keeps GCC 12 supported)
template <typename... Args>
std::string cat(const Args&... args) {
    std::ostringstream os;
    (os << ... << args);
    return os.str();
}

// ---------------------------------------------------------------------------
// Terminal colours / status symbols (advanced/Scripts/COL_TABLE)
// ---------------------------------------------------------------------------
namespace col {
void init(bool force = false);
bool enabled();
std::string nc();
std::string bold();
std::string gray();
std::string red();
std::string green();
std::string yellow();
std::string blue();
std::string purple();
std::string cyan();
std::string paint(bool use_colour, std::string_view code, std::string_view text);
std::string tick();
std::string cross();
std::string info();
std::string qst();
std::string over();
}  // namespace col

// ---------------------------------------------------------------------------
// Filesystem helpers
// ---------------------------------------------------------------------------
namespace fsx {
namespace fs = std::filesystem;

std::optional<std::string> read_file(const fs::path& path);
bool write_file(const fs::path& path, std::string_view data, unsigned mode = 0644);
// Replaces a file through a sibling temporary file that is flushed to disk and
// renamed into place, so a power cut leaves either the old or the new contents
// and never a half-written file.
bool write_file_atomic(const fs::path& path, std::string_view data, unsigned mode = 0644);
bool flush_file(const fs::path& path);
bool append_file(const fs::path& path, std::string_view data);
bool mkdir_p(const fs::path& path, unsigned mode = 0755);
bool remove_file(const fs::path& path);
bool remove_all(const fs::path& path);
bool exists(const fs::path& path);
bool is_dir(const fs::path& path);
bool is_file(const fs::path& path);
bool is_symlink(const fs::path& path);
bool is_readable(const fs::path& path);
bool is_writable(const fs::path& path);
bool has_content(const fs::path& path);
bool copy_file(const fs::path& from, const fs::path& to);
bool rename_path(const fs::path& from, const fs::path& to);
std::vector<fs::path> list_dir(const fs::path& dir);
std::optional<fs::path> which(std::string_view command);
std::string temp_file(std::string_view prefix, std::string_view suffix = "");
std::string random_token(std::size_t length);
std::uintmax_t file_size(const fs::path& path);
bool chmod_path(const fs::path& path, unsigned mode);
// Changes ownership of the path itself, without following a symbolic link.
bool chown_path(const fs::path& path, std::string_view user, std::string_view group);
// Creates a symbolic link at `link` that points to `target` (POSIX only).
bool create_symlink(const fs::path& target, const fs::path& link);
std::string expand_user(std::string_view path);
std::string cwd();

long long now_epoch();
std::string format_local(long long epoch, const char* fmt);
std::string format_utc(long long epoch, const char* fmt);
std::string format_now(const char* fmt);
std::string epoch_human(long long epoch);
std::string file_mtime_human(const fs::path& path);
}  // namespace fsx

// ---------------------------------------------------------------------------
// Subprocess execution (no shell involved)
// ---------------------------------------------------------------------------
struct Proc {
    int status = -1;  // exit status, or 128+signal, or 127 when not executable
    std::string out;
    std::string err;
    bool timed_out = false;

    bool ok() const { return status == 0; }
    std::string combined() const;  // stdout followed by stderr
};

// Runs argv[0] with the given arguments. stdin receives `input`, both output
// streams are captured. timeout_seconds <= 0 means "wait forever".
Proc run(const std::vector<std::string>& argv, std::string_view input = {},
         bool merge_stderr = false, int timeout_seconds = 0);
Proc run_merged(const std::vector<std::string>& argv, std::string_view input = {},
                int timeout_seconds = 0);
// Runs argv[0] with stdout and stderr merged, passing every complete line to
// `on_line` as soon as it is written. Returning false from the callback stops
// the process. Returns the exit status (130 when the callback stopped it, 127
// when the process could not be started).
int run_stream(const std::vector<std::string>& argv,
               const std::function<bool(const std::string&)>& on_line);
// Runs with inherited standard streams (for tail, dialogs, package managers).
int run_inherit(const std::vector<std::string>& argv);
bool has_command(std::string_view command);
bool is_root();
std::string current_user();
// Replaces this process image (POSIX). Returns the status if exec fails.
int exec_replace(const std::vector<std::string>& argv);

// Reads a password without echoing. Returns an empty string on EOF.
std::string read_password(std::string_view prompt);
bool stdin_is_tty();
bool stdout_is_tty();

// ---------------------------------------------------------------------------
// SHA-1 (used for blocklist change detection)
// ---------------------------------------------------------------------------
class Sha1 {
  public:
    Sha1();
    void update(const void* data, std::size_t len);
    void update(std::string_view data) { update(data.data(), data.size()); }
    std::string hex_digest();  // finalises; call once

    static std::string hex(std::string_view data);

  private:
    void process_block(const unsigned char* block);
    std::uint32_t h_[5];
    std::uint64_t length_;
    unsigned char buffer_[64];
    std::size_t buffer_len_;
};

}  // namespace zanhole
