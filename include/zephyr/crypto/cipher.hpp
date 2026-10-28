#pragma once

#include <array>
#include <cstdint>

#include "zephyr/core/types.hpp"

namespace zephyr {

inline constexpr std::size_t kTagSize = 16;

class CipherState {
public:
    CipherState() = default;
    CipherState(const CipherState&) = delete;
    CipherState& operator=(const CipherState&) = delete;
    ~CipherState();

    void init(const std::array<Byte, 32>& key) noexcept;
    bool ready() const noexcept { return ready_; }

    std::uint64_t next_sequence() noexcept { return counter_++; }

    void seal(std::uint64_t sequence, BufferView associated, const Byte* plain, std::size_t size, Byte* cipher,
              Byte* tag) const noexcept;
    bool open(std::uint64_t sequence, BufferView associated, const Byte* cipher, std::size_t size, const Byte* tag,
              Byte* plain) const noexcept;

private:
    std::array<Byte, 32> key_{};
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
