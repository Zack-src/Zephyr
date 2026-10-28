#pragma once

#include <cstddef>
#include <cstdint>

#include "zephyr/core/types.hpp"

// AES-256-GCM on the hardware AES (AES-NI + PCLMULQDQ) only. There is deliberately no software fallback: a table-based
// AES or GHASH leaks through cache timing, so callers must check available() and use ChaCha20-Poly1305 otherwise.
namespace zephyr::aes_gcm {

// Expanded round keys (15 x 16 bytes) followed by the powers H^1..H^4 of the hash key (4 x 16 bytes).
inline constexpr std::size_t kContextSize = 15 * 16 + 4 * 16;
inline constexpr std::size_t kNonceSize = 12;

bool available() noexcept;

// Requires available().
void init(Byte* context, const Byte* key) noexcept;

// plain and cipher may be the same buffer.
void seal(const Byte* context, const Byte* nonce, const Byte* aad, std::size_t aad_size, const Byte* plain,
          std::size_t size, Byte* cipher, Byte* tag) noexcept;

// Checks the tag in constant time before any plaintext is written. plain and cipher may be the same buffer.
bool open(const Byte* context, const Byte* nonce, const Byte* aad, std::size_t aad_size, const Byte* cipher,
          std::size_t size, const Byte* tag, Byte* plain) noexcept;

}  // namespace zephyr::aes_gcm
