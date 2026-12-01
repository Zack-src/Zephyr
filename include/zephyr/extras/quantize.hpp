#pragma once

// Quantization of game state for the wire (header only, pure functions, no dependency on Node).
//
// A float in a known range becomes an unsigned integer of `bits` bits: quantize() / dequantize(). The error is at most
// half a step, (max - min) / (2^bits - 1) / 2; bits_for() picks the smallest width that meets a precision. Out of
// range values are clamped and NaN maps to `min`, so a hostile or broken value never produces garbage bits.
//
// Positions: quantize_vec3() applies the same to three axes with their own ranges.
//
// Rotations: "smallest three". A unit quaternion has one component of largest magnitude; the sender drops it, makes it
// positive (q and -q are the same rotation) and sends its index (2 bits) and the three others, each in
// [-1/sqrt(2), 1/sqrt(2)], with `bits` bits. The receiver rebuilds the dropped one from the unit length. 10 bits per
// component (32 bits in all) gives an angular error of at most 0.12 degree (0.075 at the 99th percentile); each extra
// bit halves it. The packed value uses 2 + 3 * bits bits.
//
// BitWriter / BitReader pack values of any width (1 to 64 bits) back to back, least significant bit first. The reader
// fails (returns std::nullopt) instead of reading past the end, so it can face untrusted input.

#include <algorithm>
#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <utility>
#include <vector>

#include "zephyr/core/types.hpp"
#include "zephyr/extras/interpolation.hpp"  // Quat

namespace zephyr::extras {

// --- Scalars -------------------------------------------------------------------------------------------------------

namespace detail {
constexpr std::uint64_t quant_steps(unsigned bits) noexcept {
    return bits >= 64 ? ~std::uint64_t{0} : (std::uint64_t{1} << bits) - 1;
}
}  // namespace detail

// bits: 1 to 32. min < max.
inline std::uint32_t quantize(double value, double min, double max, unsigned bits) noexcept {
    bits = std::clamp(bits, 1u, 32u);
    const auto steps = static_cast<double>(detail::quant_steps(bits));
    if (!(value > min)) return 0;  // also NaN
    if (value >= max) return static_cast<std::uint32_t>(steps);
    const double t = (value - min) / (max - min);
    return static_cast<std::uint32_t>(std::min(std::floor(t * steps + 0.5), steps));
}

inline double dequantize(std::uint32_t q, double min, double max, unsigned bits) noexcept {
    bits = std::clamp(bits, 1u, 32u);
    const auto steps = detail::quant_steps(bits);
    const std::uint64_t clamped = std::min<std::uint64_t>(q, steps);
    return min + (max - min) * (static_cast<double>(clamped) / static_cast<double>(steps));
}

// Largest error of quantize() then dequantize() over [min, max] with `bits` bits.
inline double quantization_error(double min, double max, unsigned bits) noexcept {
    bits = std::clamp(bits, 1u, 32u);
    return (max - min) / static_cast<double>(detail::quant_steps(bits)) / 2;
}

// Smallest number of bits (1 to 32) whose error over [min, max] is at most `precision`; 32 when none is enough.
inline unsigned bits_for(double min, double max, double precision) noexcept {
    for (unsigned bits = 1; bits < 32; ++bits) {
        if (quantization_error(min, max, bits) <= precision) return bits;
    }
    return 32;
}

// --- Positions -----------------------------------------------------------------------------------------------------

struct Vec3 {
    float x = 0, y = 0, z = 0;
};

struct Bounds3 {
    Vec3 min;
    Vec3 max;
};

inline std::array<std::uint32_t, 3> quantize_vec3(const Vec3& v, const Bounds3& bounds, unsigned bits) noexcept {
    return {quantize(v.x, bounds.min.x, bounds.max.x, bits), quantize(v.y, bounds.min.y, bounds.max.y, bits),
            quantize(v.z, bounds.min.z, bounds.max.z, bits)};
}

inline Vec3 dequantize_vec3(const std::array<std::uint32_t, 3>& q, const Bounds3& bounds, unsigned bits) noexcept {
    return {static_cast<float>(dequantize(q[0], bounds.min.x, bounds.max.x, bits)),
            static_cast<float>(dequantize(q[1], bounds.min.y, bounds.max.y, bits)),
            static_cast<float>(dequantize(q[2], bounds.min.z, bounds.max.z, bits))};
}

// --- Rotations (smallest three) ------------------------------------------------------------------------------------

inline constexpr double kSmallestThreeLimit = 0.70710678118654752440;  // 1 / sqrt(2)

// bits per component: 2 to 20 (the result then fits in 2 + 3 * bits <= 62 bits).
inline std::uint64_t quantize_quat(const Quat& rotation, unsigned bits = 10) noexcept {
    bits = std::clamp(bits, 2u, 20u);
    double c[4] = {rotation.x, rotation.y, rotation.z, rotation.w};
    double length = 0;
    for (double value : c) length += value * value;
    length = std::sqrt(length);
    if (!(length > 0) || !std::isfinite(length)) {  // not a rotation: send the identity
        c[0] = c[1] = c[2] = 0;
        c[3] = 1;
        length = 1;
    }
    unsigned largest = 0;
    for (unsigned i = 1; i < 4; ++i) {
        if (std::abs(c[i]) > std::abs(c[largest])) largest = i;
    }
    const double sign = c[largest] < 0 ? -1.0 : 1.0;
    std::uint64_t packed = largest;
    unsigned shift = 2;
    for (unsigned i = 0; i < 4; ++i) {
        if (i == largest) continue;
        const double value = sign * c[i] / length;
        packed |= static_cast<std::uint64_t>(quantize(value, -kSmallestThreeLimit, kSmallestThreeLimit, bits)) << shift;
        shift += bits;
    }
    return packed;
}

// Always returns a unit quaternion, whatever the input bits.
inline Quat dequantize_quat(std::uint64_t packed, unsigned bits = 10) noexcept {
    bits = std::clamp(bits, 2u, 20u);
    const auto largest = static_cast<unsigned>(packed & 3);
    const std::uint64_t mask = detail::quant_steps(bits);
    double c[4] = {};
    double sum = 0;
    unsigned shift = 2;
    for (unsigned i = 0; i < 4; ++i) {
        if (i == largest) continue;
        const auto q = static_cast<std::uint32_t>((packed >> shift) & mask);
        c[i] = dequantize(q, -kSmallestThreeLimit, kSmallestThreeLimit, bits);
        sum += c[i] * c[i];
        shift += bits;
    }
    c[largest] = std::sqrt(std::max(0.0, 1.0 - sum));
    // Forged input can make the three small ones longer than 1; normalize so the result stays a rotation.
    double length = std::sqrt(sum + c[largest] * c[largest]);
    if (!(length > 0)) return {};
    return {static_cast<float>(c[0] / length), static_cast<float>(c[1] / length), static_cast<float>(c[2] / length),
            static_cast<float>(c[3] / length)};
}

// Angle in radians between two rotations (0 to pi), treating q and -q as equal.
// Uses 2 atan2(|a - b|, |a + b|) rather than acos of the dot product, which loses all precision for small angles.
inline double quat_angle(const Quat& a, const Quat& b) noexcept {
    const double dot = static_cast<double>(a.x) * b.x + static_cast<double>(a.y) * b.y +
                       static_cast<double>(a.z) * b.z + static_cast<double>(a.w) * b.w;
    const double s = dot < 0 ? -1.0 : 1.0;
    const double dx = a.x - s * b.x, dy = a.y - s * b.y, dz = a.z - s * b.z, dw = a.w - s * b.w;
    const double px = a.x + s * b.x, py = a.y + s * b.y, pz = a.z + s * b.z, pw = a.w + s * b.w;
    return 2 * std::atan2(std::sqrt(dx * dx + dy * dy + dz * dz + dw * dw),
                          std::sqrt(px * px + py * py + pz * pz + pw * pw));
}

// --- Bit packing ---------------------------------------------------------------------------------------------------

class BitWriter {
public:
    // bits: 1 to 64; the bits of `value` above `bits` are ignored.
    void write(std::uint64_t value, unsigned bits) {
        bits = std::clamp(bits, 1u, 64u);
        if (bits < 64) value &= (std::uint64_t{1} << bits) - 1;
        while (bits > 0) {
            const unsigned used = static_cast<unsigned>(bit_count_ % 8);
            if (used == 0) bytes_.push_back(0);
            const unsigned take = std::min(bits, 8 - used);
            bytes_.back() = static_cast<Byte>(bytes_.back() | ((value & ((1u << take) - 1)) << used));
            value >>= take;
            bits -= take;
            bit_count_ += take;
        }
    }

    void write_bool(bool value) { write(value ? 1 : 0, 1); }

    std::size_t bit_count() const noexcept { return bit_count_; }
    const std::vector<Byte>& bytes() const noexcept { return bytes_; }
    std::vector<Byte> take() noexcept {
        bit_count_ = 0;
        return std::move(bytes_);
    }

private:
    std::vector<Byte> bytes_;
    std::size_t bit_count_ = 0;
};

class BitReader {
public:
    explicit BitReader(std::span<const Byte> bytes) noexcept : bytes_(bytes) {}

    std::optional<std::uint64_t> read(unsigned bits) noexcept {
        bits = std::clamp(bits, 1u, 64u);
        if (bits > remaining()) return std::nullopt;
        std::uint64_t value = 0;
        unsigned filled = 0;
        while (filled < bits) {
            const unsigned used = static_cast<unsigned>(position_ % 8);
            const unsigned take = std::min(bits - filled, 8 - used);
            const std::uint64_t chunk = (static_cast<unsigned>(bytes_[position_ / 8]) >> used) & ((1u << take) - 1);
            value |= chunk << filled;
            filled += take;
            position_ += take;
        }
        return value;
    }

    std::optional<bool> read_bool() noexcept {
        const auto value = read(1);
        if (!value) return std::nullopt;
        return *value != 0;
    }

    std::size_t remaining() const noexcept { return bytes_.size() * 8 - position_; }

private:
    std::span<const Byte> bytes_;
    std::size_t position_ = 0;
};

}  // namespace zephyr::extras
