// Replacing an installed binary without ever leaving the installation with none.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#pragma once

#include <functional>
#include <string>

namespace zanhole {
namespace image {

// How a swap ended, and what it left on disk.
struct SwapResult {
    // True only when `target` holds a byte-identical copy of the new image.
    bool installed = false;
    // True when the previous image had to be put back (or was recovered from an
    // earlier interrupted swap) before this call could report its failure.
    bool restored = false;
    // The previous image that is still on disk because it could not be removed
    // (a running image stays locked until its service restarts), or empty.
    // Nothing else may be deleted: whoever finishes the job must schedule this
    // one, and only now, when a verified image is in the served path.
    std::string leftover;
    std::string error;
};

// The copy step, injectable so a test can interrupt it exactly where a stopped
// deploy would. Empty means "copy the file".
using CopyFn = std::function<bool(const std::string& from, const std::string& to)>;

// Replaces `target` with `source` as one verifiable step:
//
//   * an image a previous swap left under `<target>.old` while `target` is
//     missing is put back first, so a machine interrupted between the two
//     renames below can still start;
//   * the new image is staged as `<target>.new` and compared byte for byte with
//     `source`, so a copy that died half-way never reaches the served path;
//   * only then is the installed image moved aside and the staged one renamed
//     into place (Windows refuses to rename over a running image, so this cannot
//     be one atomic move);
//   * if the rename into place fails, the previous image is put back and
//     verified, because an installation that can start matters more than one
//     that is closer to the new version;
//   * the previous image is deleted only after `target` verifies, and reported
//     as `leftover` when it is still locked.
//
// `target` therefore always names a runnable image or does not exist at all --
// never a truncated one.
SwapResult replace_image(const std::string& source, const std::string& target,
                         const CopyFn& copy = {});

}  // namespace image
}  // namespace zanhole
