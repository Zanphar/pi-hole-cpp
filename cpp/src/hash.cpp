// SHA-256, HMAC, the app-password hash used by the web API and the file hashes
// the installer records for the installed binaries.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/hash.hpp"

#include "zanhole/core.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <vector>

#if defined(_WIN32)
#include <windows.h>
// advapi32 exports the system RNG as SystemFunction036 (RtlGenRandom).
extern "C" __declspec(dllimport) unsigned char NTAPI SystemFunction036(void* buffer,
                                                                      unsigned long length);
#endif

namespace zanhole {
namespace {

constexpr std::uint32_t kRoundConstants[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
    0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
    0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
    0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
    0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
    0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
    0xc67178f2};

inline std::uint32_t rotate_right(std::uint32_t value, int bits) {
    return (value >> bits) | (value << (32 - bits));
}

// One compression step over a 64-byte block. Split out of the state below so the
// message does not have to be in memory all at once: a 60 MiB engine image is
// hashed a chunk at a time.
void compress_block(std::array<std::uint32_t, 8>& state, const std::uint8_t* block) {
    std::uint32_t words[64] = {0};
    for (int i = 0; i < 16; ++i) {
        words[i] = (static_cast<std::uint32_t>(block[i * 4]) << 24) |
                   (static_cast<std::uint32_t>(block[i * 4 + 1]) << 16) |
                   (static_cast<std::uint32_t>(block[i * 4 + 2]) << 8) |
                   static_cast<std::uint32_t>(block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        const std::uint32_t s0 =
            rotate_right(words[i - 15], 7) ^ rotate_right(words[i - 15], 18) ^ (words[i - 15] >> 3);
        const std::uint32_t s1 =
            rotate_right(words[i - 2], 17) ^ rotate_right(words[i - 2], 19) ^ (words[i - 2] >> 10);
        words[i] = words[i - 16] + s0 + words[i - 7] + s1;
    }

    std::uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    std::uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
    for (int i = 0; i < 64; ++i) {
        const std::uint32_t s1 = rotate_right(e, 6) ^ rotate_right(e, 11) ^ rotate_right(e, 25);
        const std::uint32_t choice = (e & f) ^ (~e & g);
        const std::uint32_t temp1 = h + s1 + choice + kRoundConstants[i] + words[i];
        const std::uint32_t s0 = rotate_right(a, 2) ^ rotate_right(a, 13) ^ rotate_right(a, 22);
        const std::uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
        const std::uint32_t temp2 = s0 + majority;
        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }
    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
}

// SHA-256 over input that arrives in pieces.
struct Sha256State {
    std::array<std::uint32_t, 8> state = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                          0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    std::uint8_t pending[64] = {};
    std::size_t pending_size = 0;
    std::uint64_t length = 0;  // bytes absorbed

    void update(const std::uint8_t* data, std::size_t size) {
        length += size;
        if (pending_size > 0) {
            const std::size_t take = std::min(size, 64 - pending_size);
            std::memcpy(pending + pending_size, data, take);
            pending_size += take;
            data += take;
            size -= take;
            if (pending_size < 64) return;
            compress_block(state, pending);
            pending_size = 0;
        }
        while (size >= 64) {
            compress_block(state, data);
            data += 64;
            size -= 64;
        }
        if (size > 0) {
            std::memcpy(pending, data, size);
            pending_size = size;
        }
    }

    std::array<std::uint8_t, 32> finalise() {
        // Pad with 0x80, zeros, then the message length in bits as a big-endian
        // 64-bit value. The length is read before padding, which itself counts
        // towards `length`.
        const std::uint64_t bit_length = length * 8;
        std::uint8_t padding[72] = {};
        padding[0] = 0x80;
        const std::size_t zeros = pending_size < 56 ? 56 - pending_size : 120 - pending_size;
        for (int shift = 0; shift < 8; ++shift)
            padding[zeros + shift] =
                static_cast<std::uint8_t>(bit_length >> (56 - shift * 8));
        update(padding, zeros + 8);

        std::array<std::uint8_t, 32> digest{};
        for (int i = 0; i < 8; ++i) {
            digest[i * 4] = static_cast<std::uint8_t>(state[i] >> 24);
            digest[i * 4 + 1] = static_cast<std::uint8_t>(state[i] >> 16);
            digest[i * 4 + 2] = static_cast<std::uint8_t>(state[i] >> 8);
            digest[i * 4 + 3] = static_cast<std::uint8_t>(state[i]);
        }
        return digest;
    }
};

std::array<std::uint8_t, 32> sha256_digest(std::string_view data) {
    Sha256State hash;
    hash.update(reinterpret_cast<const std::uint8_t*>(data.data()), data.size());
    return hash.finalise();
}

std::array<std::uint8_t, 32> hmac_sha256(std::string_view key, std::string_view data) {
    constexpr std::size_t kBlockSize = 64;
    std::array<std::uint8_t, kBlockSize> block{};
    if (key.size() > kBlockSize) {
        const auto digest = sha256_digest(key);
        std::memcpy(block.data(), digest.data(), digest.size());
    } else {
        std::memcpy(block.data(), key.data(), key.size());
    }
    std::string inner(kBlockSize, '\0');
    std::string outer(kBlockSize, '\0');
    for (std::size_t i = 0; i < kBlockSize; ++i) {
        inner[i] = static_cast<char>(block[i] ^ 0x36);
        outer[i] = static_cast<char>(block[i] ^ 0x5c);
    }
    inner.append(data);
    outer.append(reinterpret_cast<const char*>(sha256_digest(inner).data()), 32);
    return sha256_digest(outer);
}

int hex_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

std::string hex_encode(const std::uint8_t* data, std::size_t size) {
    static const char digits[] = "0123456789abcdef";
    std::string out;
    out.reserve(size * 2);
    for (std::size_t i = 0; i < size; ++i) {
        out += digits[data[i] >> 4];
        out += digits[data[i] & 0x0f];
    }
    return out;
}

}  // namespace

std::string sha256_hex(std::string_view data) {
    const auto digest = sha256_digest(data);
    return hex_encode(digest.data(), digest.size());
}

std::string sha256_file_hex(const std::filesystem::path& path, std::string* error) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        if (error) *error = "cannot open " + path.string();
        return {};
    }
    Sha256State hash;
    std::vector<char> buffer(64 * 1024);
    while (in) {
        in.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        const std::streamsize got = in.gcount();
        if (got > 0)
            hash.update(reinterpret_cast<const std::uint8_t*>(buffer.data()),
                        static_cast<std::size_t>(got));
    }
    // A short read is a failed hash, not a hash of the bytes that arrived: a
    // file that cannot be read in full cannot be compared with a recorded
    // digest.
    if (in.bad()) {
        if (error) *error = "cannot read " + path.string();
        return {};
    }
    const auto digest = hash.finalise();
    return hex_encode(digest.data(), digest.size());
}

std::string pbkdf2_sha256_hex(std::string_view password, std::string_view salt_hex,
                             int iterations) {
    std::string salt;
    salt.reserve(salt_hex.size() / 2);
    for (std::size_t i = 0; i + 1 < salt_hex.size(); i += 2) {
        const int high = hex_value(salt_hex[i]);
        const int low = hex_value(salt_hex[i + 1]);
        if (high < 0 || low < 0) return std::string();
        salt.push_back(static_cast<char>((high << 4) | low));
    }
    if (iterations < 1) return std::string();

    // PBKDF2 with SHA-256 produces exactly one block for a 32-byte output.
    std::string block_salt = salt;
    block_salt.append("\x00\x00\x00\x01", 4);
    auto previous = hmac_sha256(password, block_salt);
    std::array<std::uint8_t, 32> accumulated = previous;
    for (int round = 1; round < iterations; ++round) {
        previous = hmac_sha256(
            password, std::string_view(reinterpret_cast<const char*>(previous.data()), 32));
        for (std::size_t i = 0; i < accumulated.size(); ++i)
            accumulated[i] ^= previous[i];
    }
    return hex_encode(accumulated.data(), accumulated.size());
}

std::string random_hex(std::size_t bytes) {
    std::vector<std::uint8_t> buffer(bytes);
    if (bytes > 0) {
#if defined(_WIN32)
        if (!SystemFunction036(buffer.data(), static_cast<unsigned long>(bytes)))
            std::fill(buffer.begin(), buffer.end(), static_cast<std::uint8_t>(0));
#else
        std::ifstream random("/dev/urandom", std::ios::binary);
        random.read(reinterpret_cast<char*>(buffer.data()),
                    static_cast<std::streamsize>(bytes));
#endif
    }
    return hex_encode(buffer.data(), buffer.size());
}

std::string random_app_password() {
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    const std::string bytes = random_hex(32);
    std::string password;
    password.reserve(32);
    for (std::size_t i = 0; i < 32 && i * 2 + 1 < bytes.size(); ++i) {
        const int value = hex_value(bytes[i * 2]) * 16 + hex_value(bytes[i * 2 + 1]);
        password += alphabet[value % 32];
    }
    return password;
}

std::string app_password_hash(std::string_view password) {
    constexpr int kIterations = 120000;
    const std::string salt = random_hex(16);
    return "sha256$" + to_str(kIterations) + "$" + salt + "$" +
           pbkdf2_sha256_hex(password, salt, kIterations);
}

bool app_password_matches(std::string_view password, std::string_view stored) {
    const auto parts = split(stored, '$');
    if (parts.size() != 4 || parts[0] != "sha256") return false;
    long long iterations = 0;
    if (!parse_ll(parts[1], iterations) || iterations < 1000 || iterations > 10000000) return false;
    const std::string computed =
        pbkdf2_sha256_hex(password, parts[2], static_cast<int>(iterations));
    // Constant-time comparison: a mismatch should not reveal how many leading
    // characters were right.
    if (computed.size() != parts[3].size()) return false;
    unsigned char difference = 0;
    for (std::size_t i = 0; i < computed.size(); ++i)
        difference |= static_cast<unsigned char>(computed[i] ^ parts[3][i]);
    return difference == 0;
}

}  // namespace zanhole
