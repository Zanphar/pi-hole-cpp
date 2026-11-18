// Replacing an installed binary without ever leaving the installation with none.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/image_swap.hpp"

#include "zanhole/core.hpp"

namespace zanhole {
namespace image {

namespace {

// Byte equality of two files. The caller rejects an empty source before this,
// so equal empty files never pass as a verified install.
bool same_content(const std::string& first, const std::string& second) {
    const auto left = fsx::read_file(first);
    const auto right = fsx::read_file(second);
    if (!left || !right) return false;
    return *left == *right;
}

// `target` with the suffix a swap uses for the image it displaced. Numbered so
// an earlier leftover is never overwritten; it is the only copy of an image.
std::string backup_name(const std::string& target, int suffix) {
    return target + (suffix == 1 ? ".old" : ".old" + to_str(suffix));
}

}  // namespace

SwapResult replace_image(const std::string& source, const std::string& target,
                         const CopyFn& copy_in) {
    SwapResult result;

    // A swap killed between its two renames leaves the previous image under a
    // `.old` name and nothing at the path the service starts. Put it back before
    // anything else: the machine has no other image, and one that can start is
    // worth more than one that is a step closer to the new version.
    if (!fsx::is_file(target)) {
        for (int suffix = 1; suffix <= 9; ++suffix) {
            const std::string backup = backup_name(target, suffix);
            if (!fsx::is_file(backup)) continue;
            if (fsx::rename_path(backup, target)) result.restored = true;
            break;
        }
    }

    if (!fsx::is_file(source)) {
        result.error = "the new image " + source + " does not exist";
        return result;
    }
    if (fsx::file_size(source) == 0) {
        result.error = "the new image " + source + " is empty";
        return result;
    }
    if (iequals(source, target)) {
        // Nothing to swap: the served path is already the new image.
        result.installed = fsx::is_file(target);
        if (!result.installed) result.error = target + " is missing";
        return result;
    }

    const CopyFn copy = copy_in ? copy_in
                                : CopyFn([](const std::string& from, const std::string& to) {
                                      return fsx::copy_file(from, to);
                                  });

    // Never write into the path the service starts: a copy that is interrupted
    // (a stopped deploy, a full disk, a scanner holding the file) must not be
    // able to leave a truncated image where a working one used to be.
    const std::string staged = target + ".new";
    fsx::remove_file(staged);
    if (!copy(source, staged) || !same_content(source, staged)) {
        fsx::remove_file(staged);
        result.error = "the new image could not be staged as " + staged;
        return result;
    }

    // Displace the installed image. Windows refuses to rename over an image a
    // running process has open, so the staged file cannot take its place in one
    // move; the recovery at the top of this function is what repairs a swap
    // interrupted between these two renames.
    std::string aside;
    bool had_image = fsx::is_file(target);
    if (had_image) {
        for (int suffix = 1; suffix <= 9 && aside.empty(); ++suffix) {
            const std::string candidate = backup_name(target, suffix);
            if (fsx::exists(candidate)) continue;
            if (fsx::rename_path(target, candidate)) aside = candidate;
        }
        if (aside.empty()) {
            fsx::remove_file(staged);
            result.error = "the installed image " + target + " could not be moved aside";
            return result;
        }
    }

    if (!fsx::rename_path(staged, target) || !same_content(source, target)) {
        // A half-written file at the served path is not startable either, so it
        // goes before the previous image is put back.
        fsx::remove_file(target);
        result.error = "the new image could not be moved into " + target;
        if (!aside.empty()) {
            if (fsx::rename_path(aside, target) && fsx::is_file(target)) {
                result.restored = true;
                result.error += "; the previous image was put back";
            } else {
                result.leftover = aside;
                result.error += "; the previous image is still at " + aside;
            }
        }
        fsx::remove_file(staged);
        return result;
    }

    result.installed = true;
    // Only now, with a verified image in the served path, may the previous one
    // go. A locked image is handed back so the caller can remove it once the
    // service has restarted -- never before, or a reboot would delete the only
    // copy this installation had.
    if (!aside.empty() && !fsx::remove_file(aside)) result.leftover = aside;
    return result;
}

}  // namespace image
}  // namespace zanhole
