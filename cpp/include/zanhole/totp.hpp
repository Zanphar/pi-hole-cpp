// Time-based one-time passwords for the web interface's second factor.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace zanhole {

// RFC 4648 base32. Decoding ignores spaces, '-' and trailing '=' and accepts
// lower case; text that is not valid base32 makes the call return false.
bool base32_decode(std::string_view text, std::vector<std::uint8_t>& bytes);

// Encodes bytes as upper-case base32 without padding, e.g. 20 bytes of key
// material become the 32 characters an authenticator app expects.
std::string base32_encode(const std::uint8_t* bytes, std::size_t size);

// A secret is accepted when it is base32 for at least 80 and at most 512 bits.
// The empty string is not a secret; callers use it to mean "no second factor".
bool totp_secret_valid(const std::string& secret);

// 160 random bits, base32 encoded (32 characters).
std::string new_totp_secret();

// RFC 4226 one-time password for a counter.
std::uint32_t hotp_code(const std::vector<std::uint8_t>& key, std::uint64_t counter,
                        int digits = 6);

// RFC 6238 code for a Unix timestamp. Returns 0 when the secret is not usable.
std::uint32_t totp_code(const std::string& secret, long long unix_time, int period = 30,
                        int digits = 6);

// Codes for the step containing unix_time and `window` steps either side. The
// web interface shows these while a secret is being enrolled so the code can be
// checked before the secret is saved.
std::vector<long long> totp_codes(const std::string& secret, long long unix_time,
                                  int window = 1, int period = 30, int digits = 6);

// True when code is one of the codes accepted at unix_time. The window
// tolerates clock drift and the time spent typing the code.
bool totp_matches(const std::string& secret, long long code, long long unix_time,
                  int window = 1, int period = 30);

}  // namespace zanhole
