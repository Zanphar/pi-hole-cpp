// Time-based one-time passwords: SHA-1, HMAC-SHA-1 and RFC 4226/6238 codes.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE
//
// The project links no crypto library on the platforms it runs on, so the two
// primitives TOTP needs are implemented here. They are only ever used on a
// 20-byte secret and a handful of bytes, never on network input.

#include "zanhole/totp.hpp"

#include <algorithm>
#include <array>
#include <random>

namespace zanhole {
namespace {

constexpr char kBase32Alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

std::uint32_t rotate_left(std::uint32_t value, int bits) {
    return (value << bits) | (value >> (32 - bits));
}

void sha1_block(std::uint32_t state[5], const std::uint8_t* block) {
    std::uint32_t words[80];
    for (int i = 0; i < 16; ++i) {
        words[i] = (static_cast<std::uint32_t>(block[i * 4]) << 24) |
                   (static_cast<std::uint32_t>(block[i * 4 + 1]) << 16) |
                   (static_cast<std::uint32_t>(block[i * 4 + 2]) << 8) |
                   static_cast<std::uint32_t>(block[i * 4 + 3]);
    }
    for (int i = 16; i < 80; ++i)
        words[i] = rotate_left(words[i - 3] ^ words[i - 8] ^ words[i - 14] ^ words[i - 16], 1);

    std::uint32_t a = state[0];
    std::uint32_t b = state[1];
    std::uint32_t c = state[2];
    std::uint32_t d = state[3];
    std::uint32_t e = state[4];
    for (int i = 0; i < 80; ++i) {
        std::uint32_t f = 0;
        std::uint32_t k = 0;
        if (i < 20) {
            f = (b & c) | (~b & d);
            k = 0x5A827999u;
        } else if (i < 40) {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1u;
        } else if (i < 60) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8F1BBCDCu;
        } else {
            f = b ^ c ^ d;
            k = 0xCA62C1D6u;
        }
        const std::uint32_t temp = rotate_left(a, 5) + f + e + k + words[i];
        e = d;
        d = c;
        c = rotate_left(b, 30);
        b = a;
        a = temp;
    }
    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
}

void sha1(const std::uint8_t* data, std::size_t size, std::uint8_t digest[20]) {
    std::uint32_t state[5] = {0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u,
                              0xC3D2E1F0u};
    std::vector<std::uint8_t> buffer;
    buffer.reserve(size + 72);
    if (size > 0) buffer.assign(data, data + size);
    const std::uint64_t bits = static_cast<std::uint64_t>(size) * 8u;
    buffer.push_back(0x80);
    while (buffer.size() % 64 != 56) buffer.push_back(0);
    for (int shift = 56; shift >= 0; shift -= 8)
        buffer.push_back(static_cast<std::uint8_t>(bits >> shift));

    for (std::size_t at = 0; at < buffer.size(); at += 64) sha1_block(state, buffer.data() + at);
    for (int i = 0; i < 5; ++i) {
        digest[i * 4] = static_cast<std::uint8_t>(state[i] >> 24);
        digest[i * 4 + 1] = static_cast<std::uint8_t>(state[i] >> 16);
        digest[i * 4 + 2] = static_cast<std::uint8_t>(state[i] >> 8);
        digest[i * 4 + 3] = static_cast<std::uint8_t>(state[i]);
    }
}

std::array<std::uint8_t, 20> hmac_sha1(const std::vector<std::uint8_t>& key,
                                       const std::uint8_t* message, std::size_t size) {
    constexpr std::size_t kBlockSize = 64;
    std::array<std::uint8_t, 20> result{};

    std::vector<std::uint8_t> padded(kBlockSize, 0);
    if (key.size() > kBlockSize) {
        std::uint8_t hashed[20];
        sha1(key.data(), key.size(), hashed);
        std::copy(hashed, hashed + 20, padded.begin());
    } else {
        std::copy(key.begin(), key.end(), padded.begin());
    }

    std::vector<std::uint8_t> inner(kBlockSize + size);
    for (std::size_t i = 0; i < kBlockSize; ++i) inner[i] = padded[i] ^ 0x36;
    if (size > 0) std::copy(message, message + size, inner.begin() + kBlockSize);
    std::uint8_t inner_digest[20];
    sha1(inner.data(), inner.size(), inner_digest);

    std::vector<std::uint8_t> outer(kBlockSize + 20);
    for (std::size_t i = 0; i < kBlockSize; ++i) outer[i] = padded[i] ^ 0x5c;
    std::copy(inner_digest, inner_digest + 20, outer.begin() + kBlockSize);
    std::uint8_t outer_digest[20];
    sha1(outer.data(), outer.size(), outer_digest);

    std::copy(outer_digest, outer_digest + 20, result.begin());
    return result;
}

std::uint32_t keyed_code(const std::vector<std::uint8_t>& key, std::uint64_t counter,
                         int digits) {
    std::uint8_t message[8];
    for (int i = 0; i < 8; ++i)
        message[i] = static_cast<std::uint8_t>(counter >> (56 - i * 8));

    const std::array<std::uint8_t, 20> digest = hmac_sha1(key, message, sizeof(message));
    const std::size_t offset = digest[19] & 0x0Fu;
    const std::uint32_t binary = ((static_cast<std::uint32_t>(digest[offset]) & 0x7Fu) << 24) |
                                 (static_cast<std::uint32_t>(digest[offset + 1]) << 16) |
                                 (static_cast<std::uint32_t>(digest[offset + 2]) << 8) |
                                 static_cast<std::uint32_t>(digest[offset + 3]);

    std::uint32_t modulus = 1;
    for (int i = 0; i < digits; ++i) modulus *= 10;
    return binary % modulus;
}

}  // namespace

bool base32_decode(std::string_view text, std::vector<std::uint8_t>& bytes) {
    bytes.clear();
    std::uint32_t buffer = 0;
    int bits = 0;
    bool seen = false;
    for (const char c : text) {
        if (c == ' ' || c == '\t' || c == '-' || c == '\n' || c == '\r') continue;
        if (c == '=') break;
        int value = 0;
        if (c >= 'A' && c <= 'Z')
            value = c - 'A';
        else if (c >= 'a' && c <= 'z')
            value = c - 'a';
        else if (c >= '2' && c <= '7')
            value = c - '2' + 26;
        else
            return false;
        seen = true;
        buffer = (buffer << 5) | static_cast<std::uint32_t>(value);
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            bytes.push_back(static_cast<std::uint8_t>((buffer >> bits) & 0xFFu));
        }
    }
    return seen;
}

std::string base32_encode(const std::uint8_t* bytes, std::size_t size) {
    std::string out;
    out.reserve((size * 8 + 4) / 5);
    std::uint32_t buffer = 0;
    int bits = 0;
    for (std::size_t i = 0; i < size; ++i) {
        buffer = (buffer << 8) | bytes[i];
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            out += kBase32Alphabet[(buffer >> bits) & 0x1Fu];
        }
    }
    if (bits > 0) out += kBase32Alphabet[(buffer << (5 - bits)) & 0x1Fu];
    return out;
}

bool totp_secret_valid(const std::string& secret) {
    std::vector<std::uint8_t> key;
    if (!base32_decode(secret, key)) return false;
    return key.size() >= 10 && key.size() <= 64;
}

std::string new_totp_secret() {
    std::random_device device;
    std::array<std::uint8_t, 20> bytes{};
    for (auto& byte : bytes) byte = static_cast<std::uint8_t>(device() & 0xFFu);
    return base32_encode(bytes.data(), bytes.size());
}

std::uint32_t hotp_code(const std::vector<std::uint8_t>& key, std::uint64_t counter,
                        int digits) {
    if (key.empty()) return 0;
    if (digits < 6) digits = 6;
    if (digits > 10) digits = 10;
    return keyed_code(key, counter, digits);
}

std::uint32_t totp_code(const std::string& secret, long long unix_time, int period,
                        int digits) {
    if (period <= 0) period = 30;
    std::vector<std::uint8_t> key;
    if (!base32_decode(secret, key) || key.empty()) return 0;
    const long long step = unix_time / period;
    if (step < 0) return 0;
    return hotp_code(key, static_cast<std::uint64_t>(step), digits);
}

std::vector<long long> totp_codes(const std::string& secret, long long unix_time, int window,
                                  int period, int digits) {
    std::vector<long long> codes;
    std::vector<std::uint8_t> key;
    if (!base32_decode(secret, key) || key.empty()) return codes;
    if (period <= 0) period = 30;
    if (window < 0) window = 0;
    if (window > 10) window = 10;
    const long long step = unix_time / period;
    for (long long offset = -window; offset <= window; ++offset) {
        const long long current = step + offset;
        if (current < 0) continue;
        codes.push_back(static_cast<long long>(
            hotp_code(key, static_cast<std::uint64_t>(current), digits)));
    }
    return codes;
}

bool totp_matches(const std::string& secret, long long code, long long unix_time, int window,
                  int period) {
    if (code <= 0) return false;
    for (const long long candidate : totp_codes(secret, unix_time, window, period))
        if (candidate == code) return true;
    return false;
}

}  // namespace zanhole
