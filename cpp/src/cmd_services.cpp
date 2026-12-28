// FTL service hooks (replace advanced/Templates/zanhole-FTL-prestart.sh and
// zanhole-FTL-poststop.sh).
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/commands.hpp"
#include "zanhole/config.hpp"
#include "zanhole/core.hpp"
#include "zanhole/installer.hpp"
#include "zanhole/platform.hpp"

#include <filesystem>
#include <system_error>

#if !defined(_WIN32)
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace zanhole {

namespace {

namespace fs = std::filesystem;

// Recursively changes ownership without following symbolic links, so a user
// who controls a file below these directories cannot redirect root's chown.
void chown_tree(const fs::path& root) {
    if (platform::is_windows() || !fsx::is_dir(root)) return;
    fsx::chown_path(root, "zanhole", "zanhole");

    std::error_code ec;
    fs::recursive_directory_iterator it(root, fs::directory_options::skip_permission_denied, ec);
    fs::recursive_directory_iterator end;
    for (; !ec && it != end; it.increment(ec)) {
        if (it->is_symlink(ec)) {
            it.disable_recursion_pending();
            continue;
        }
        fsx::chown_path(it->path(), "zanhole", "zanhole");
    }
}

// Directory 0755, regular files 0640, private keys 0600. Symbolic links are
// skipped and never followed.
void chmod_tree(const fs::path& root) {
    if (platform::is_windows() || !fsx::is_dir(root)) return;
    fsx::chmod_path(root, 0755);

    std::error_code ec;
    fs::recursive_directory_iterator it(root, fs::directory_options::skip_permission_denied, ec);
    fs::recursive_directory_iterator end;
    for (; !ec && it != end; it.increment(ec)) {
        if (it->is_symlink(ec)) {
            it.disable_recursion_pending();
            continue;
        }
        if (it->is_directory(ec)) {
            fsx::chmod_path(it->path(), 0755);
            continue;
        }
        std::string name = it->path().filename().string();
        bool private_key = ends_with(name, ".pem") || ends_with(name, ".crt");
        fsx::chmod_path(it->path(), private_key ? 0600 : 0640);
    }
}

void ensure_owned_file(const fs::path& path, unsigned mode) {
#if defined(_WIN32)
    if (!fsx::exists(path)) fsx::write_file(path, "", mode);
    fsx::chmod_path(path, mode);
    fsx::chown_path(path, "zanhole", "zanhole");
#else
    // /etc/zanhole is owned by zanhole, so a symlink can be planted at this
    // path. Open without following links and apply ownership and mode to the
    // open regular file, so a swap cannot redirect root to another file.
    struct passwd* pw = ::getpwnam("zanhole");
    struct group* gr = ::getgrnam("zanhole");
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK,
                          static_cast<mode_t>(mode));
    if (fd < 0) return;
    struct stat st {};
    if (::fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
        if (pw && gr) ::fchown(fd, pw->pw_uid, gr->gr_gid);
        ::fchmod(fd, static_cast<mode_t>(mode));
    }
    ::close(fd);
#endif
}

}  // namespace

int cmd_prestart() {
    const std::string log_dir = paths::log_dir();
    if (!install::ensure_ftl_compat_paths()) return 1;

    for (const auto& dir : {std::string(paths::config_dir()), log_dir}) {
        chown_tree(dir);
        chmod_tree(dir);
    }

    ensure_owned_file(paths::config_dir() + "/versions", 0644);
    ensure_owned_file(paths::config_dir() + "/dhcp.leases", 0644);
    ensure_owned_file(paths::pid_file(), 0644);
    const std::string pid_link = "/run/pihole-FTL.pid";
    if (!fsx::exists(pid_link) && !fsx::is_symlink(pid_link))
        fsx::create_symlink(paths::pid_file(), pid_link);
    return 0;
}

int cmd_poststop() {
    fsx::remove_file(paths::run_dir() + "/zanhole/FTL.sock");
    fsx::remove_file(paths::pid_file());
    fsx::remove_file("/run/pihole-FTL.pid");
    if (fsx::is_dir("/dev/shm")) {
        for (const auto& entry : fsx::list_dir("/dev/shm")) {
            if (starts_with(entry.filename().string(), "FTL-")) fsx::remove_file(entry);
        }
    }
    return 0;
}

}  // namespace zanhole
