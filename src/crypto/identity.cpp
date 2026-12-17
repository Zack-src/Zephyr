#include "zephyr/crypto/identity.hpp"

#include <cstdlib>

#include "monocypher.h"

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#ifdef _MSC_VER
#pragma comment(lib, "bcrypt.lib")
#endif
#elif defined(__linux__)
#include <sys/random.h>
#include <cerrno>
#else
#include <stdlib.h>
#endif

namespace zephyr {

void random_bytes(MutableBufferView out) {
#if defined(_WIN32)
    if (BCryptGenRandom(nullptr, out.data(), static_cast<ULONG>(out.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        std::abort();
    }
#elif defined(__linux__)
    std::size_t done = 0;
    while (done < out.size()) {
        const auto n = getrandom(out.data() + done, out.size() - done, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            std::abort();
        }
        done += static_cast<std::size_t>(n);
    }
#else
    arc4random_buf(out.data(), out.size());
#endif
}

Identity::Identity() {
    random_bytes(seed_);
    Seed scratch = seed_;
    crypto_eddsa_key_pair(secret_.data(), public_.data(), scratch.data());
}

Identity::Identity(const Seed& seed) : seed_(seed) {
    Seed scratch = seed_;
    crypto_eddsa_key_pair(secret_.data(), public_.data(), scratch.data());
}

Identity::~Identity() {
    crypto_wipe(seed_.data(), seed_.size());
    crypto_wipe(secret_.data(), secret_.size());
}

Signature Identity::sign(BufferView message) const {
    Signature signature;
    crypto_eddsa_sign(signature.data(), secret_.data(), message.data(), message.size());
    return signature;
}

std::array<Byte, 32> x25519_public_key(const std::array<Byte, 32>& secret) noexcept {
    std::array<Byte, 32> scalar{};
    crypto_eddsa_trim_scalar(scalar.data(), secret.data());
    std::array<Byte, 32> point{};
    crypto_eddsa_scalarbase(point.data(), scalar.data());
    std::array<Byte, 32> out{};
    crypto_eddsa_to_x25519(out.data(), point.data());
    crypto_wipe(scalar.data(), scalar.size());
    return out;
}

bool verify_signature(const PublicKey& key, BufferView message, const Signature& signature) noexcept {
    return crypto_eddsa_check(signature.data(), key.data(), message.data(), message.size()) == 0;
}

std::string to_hex(BufferView bytes) {
    static constexpr char digits[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (const Byte b : bytes) {
        out.push_back(digits[b >> 4]);
        out.push_back(digits[b & 0x0F]);
    }
    return out;
}

Result<PublicKey> public_key_from_hex(std::string_view hex) {
    if (hex.size() != 64) return Error::InvalidArgument;
    const auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    PublicKey key{};
    for (std::size_t i = 0; i < key.size(); ++i) {
        const int hi = nibble(hex[2 * i]);
        const int lo = nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return Error::InvalidArgument;
        key[i] = static_cast<Byte>((hi << 4) | lo);
    }
    return key;
}

}  // namespace zephyr
