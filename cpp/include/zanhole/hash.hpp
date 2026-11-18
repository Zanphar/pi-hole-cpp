// SHA-256, HMAC and the app-password hash used by the web API.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#pragma once

#include <cstddef>
#include <filesystem>
#include <string>
#include <string_view>

namespace zanhole {

// Lower-case hex SHA-256 of the input.
std::string sha256_hex(std::string_view data);

// Lower-case hex SHA-256 of a file's contents, read in chunks so a 60 MiB
// engine image is never held in memory as one string. Empty on error, with
// `error` set when a reason is asked for: a file that cannot be read in full
// must not pass for a hashed one.
std::string sha256_file_hex(const std::filesystem::path& path, std::string* error = nullptr);

// PBKDF2-HMAC-SHA256, returned as lower-case hex. The salt is hex too so the
// stored string stays printable.
std::string pbkdf2_sha256_hex(std::string_view password, std::string_view salt_hex,
                             int iterations);

// Cryptographically random bytes, hex encoded. Used for salts and secrets.
std::string random_hex(std::size_t bytes);

// A fresh application password (32 characters, base32 alphabet) and the value
// stored for it: sha256$<iterations>$<salt>$<hash>.
std::string random_app_password();
std::string app_password_hash(std::string_view password);
bool app_password_matches(std::string_view password, std::string_view stored);

}  // namespace zanhole
