#pragma once

#include <array>
#include <cstdint>

#include "zephyr/core/types.hpp"

namespace zephyr {

inline constexpr std::size_t kTagSize = 16;

// Ids go on the wire (as bit id - 1 of the offer mask in the handshake). ChaCha20-Poly1305 is always available and is
// the fallback; AES-256-GCM needs hardware AES and is never emulated in software.
enum class CipherSuite : std::uint8_t {
    ChaCha20Poly1305 = 1,
    Aes256Gcm = 2,
};

inline constexpr std::uint8_t suite_bit(CipherSuite suite) noexcept {
    return static_cast<std::uint8_t>(1U << (static_cast<unsigned>(suite) - 1));
}

bool suite_available(CipherSuite suite) noexcept;

// Mask of the suites this machine can run; with allow_aes_gcm false, ChaCha20-Poly1305 only.
std::uint8_t supported_suites(bool allow_aes_gcm = true) noexcept;

class CipherState {
public:
    CipherState() = default;
    CipherState(const CipherState&) = delete;
    CipherState& operator=(const CipherState&) = delete;
    ~CipherState();

    // Expands the key once; every seal and open of the session reuses it. A suite that is not available leaves the
    // state not ready.
    void init(const std::array<Byte, 32>& key, CipherSuite suite = CipherSuite::ChaCha20Poly1305) noexcept;
    bool ready() const noexcept { return ready_; }
    CipherSuite suite() const noexcept { return suite_; }

    // Packets sealed under one key are capped (see kAesGcmPacketLimit); past it the session must be closed.
    bool exhausted() const noexcept;
    std::uint64_t next_sequence() noexcept { return counter_++; }

    void seal(std::uint64_t sequence, BufferView associated, const Byte* plain, std::size_t size, Byte* cipher,
              Byte* tag) const noexcept;
    bool open(std::uint64_t sequence, BufferView associated, const Byte* cipher, std::size_t size, const Byte* tag,
              Byte* plain) const noexcept;

    static constexpr std::uint64_t kAesGcmPacketLimit = std::uint64_t{1} << 32;

private:
    std::array<Byte, 32> key_{};
    alignas(16) std::array<Byte, 304> aes_{};
    CipherSuite suite_ = CipherSuite::ChaCha20Poly1305;
    std::uint64_t counter_ = 0;
    bool ready_ = false;
};

class ReplayWindow {
public:
    static constexpr std::uint64_t kSize = 512;

    bool accepts(std::uint64_t sequence) const noexcept;
    void commit(std::uint64_t sequence) noexcept;

private:
    bool test(std::uint64_t sequence) const noexcept;
    void set(std::uint64_t sequence, bool value) noexcept;

    std::array<std::uint64_t, kSize / 64> bits_{};
    std::uint64_t highest_ = 0;
    bool any_ = false;
};

}  // namespace zephyr
