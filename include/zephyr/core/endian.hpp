#pragma once

#include <cstdint>

#include "zephyr/core/types.hpp"

namespace zephyr {

inline void store_le16(Byte* out, std::uint16_t v) noexcept {
    out[0] = static_cast<Byte>(v);
    out[1] = static_cast<Byte>(v >> 8);
}

inline void store_le32(Byte* out, std::uint32_t v) noexcept {
    for (int i = 0; i < 4; ++i) out[i] = static_cast<Byte>(v >> (8 * i));
}

inline void store_le64(Byte* out, std::uint64_t v) noexcept {
    for (int i = 0; i < 8; ++i) out[i] = static_cast<Byte>(v >> (8 * i));
}

inline std::uint16_t load_le16(const Byte* in) noexcept {
    return static_cast<std::uint16_t>(in[0] | (in[1] << 8));
}

inline std::uint32_t load_le32(const Byte* in) noexcept {
    std::uint32_t v = 0;
    for (int i = 0; i < 4; ++i) v |= static_cast<std::uint32_t>(in[i]) << (8 * i);
    return v;
}

inline std::uint64_t load_le64(const Byte* in) noexcept {
    std::uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<std::uint64_t>(in[i]) << (8 * i);
    return v;
}

}  // namespace zephyr
