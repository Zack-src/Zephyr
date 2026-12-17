#pragma once

// The handful of SSE/AES-NI/PCLMULQDQ intrinsics aes_gcm.cpp is written with, on the ARMv8 Cryptography Extensions.
// Same semantics on little-endian AArch64, so the GCM code exists once. Included by aes_gcm.cpp only, inside its
// namespace; <arm_neon.h> is included before.

using __m128i = uint8x16_t;

#if defined(_MSC_VER)
#define ZEPHYR_NEON_INLINE __forceinline
#else
#define ZEPHYR_NEON_INLINE ZEPHYR_AES_TARGET inline __attribute__((always_inline))
#endif

ZEPHYR_NEON_INLINE __m128i _mm_setzero_si128() { return vdupq_n_u8(0); }
ZEPHYR_NEON_INLINE __m128i _mm_xor_si128(__m128i a, __m128i b) { return veorq_u8(a, b); }
ZEPHYR_NEON_INLINE __m128i _mm_and_si128(__m128i a, __m128i b) { return vandq_u8(a, b); }
ZEPHYR_NEON_INLINE __m128i _mm_or_si128(__m128i a, __m128i b) { return vorrq_u8(a, b); }
ZEPHYR_NEON_INLINE __m128i _mm_loadu_si128(const __m128i* p) { return vld1q_u8(reinterpret_cast<const std::uint8_t*>(p)); }
ZEPHYR_NEON_INLINE void _mm_storeu_si128(__m128i* p, __m128i v) { vst1q_u8(reinterpret_cast<std::uint8_t*>(p), v); }
ZEPHYR_NEON_INLINE __m128i _mm_shuffle_epi8(__m128i a, __m128i mask) { return vqtbl1q_u8(a, mask); }
ZEPHYR_NEON_INLINE __m128i _mm_add_epi32(__m128i a, __m128i b) {
    return vreinterpretq_u8_u32(vaddq_u32(vreinterpretq_u32_u8(a), vreinterpretq_u32_u8(b)));
}
ZEPHYR_NEON_INLINE __m128i _mm_set_epi32(int e3, int e2, int e1, int e0) {
    const std::uint32_t lanes[4] = {static_cast<std::uint32_t>(e0), static_cast<std::uint32_t>(e1),
                                    static_cast<std::uint32_t>(e2), static_cast<std::uint32_t>(e3)};
    return vreinterpretq_u8_u32(vld1q_u32(lanes));
}
ZEPHYR_NEON_INLINE __m128i _mm_set_epi64x(long long high, long long low) {
    return vreinterpretq_u8_u64(vcombine_u64(vcreate_u64(static_cast<std::uint64_t>(low)),
                                             vcreate_u64(static_cast<std::uint64_t>(high))));
}
ZEPHYR_NEON_INLINE __m128i _mm_set_epi8(char e15, char e14, char e13, char e12, char e11, char e10, char e9, char e8,
                                        char e7, char e6, char e5, char e4, char e3, char e2, char e1, char e0) {
    const std::uint8_t bytes[16] = {
        static_cast<std::uint8_t>(e0),  static_cast<std::uint8_t>(e1),  static_cast<std::uint8_t>(e2),
        static_cast<std::uint8_t>(e3),  static_cast<std::uint8_t>(e4),  static_cast<std::uint8_t>(e5),
        static_cast<std::uint8_t>(e6),  static_cast<std::uint8_t>(e7),  static_cast<std::uint8_t>(e8),
        static_cast<std::uint8_t>(e9),  static_cast<std::uint8_t>(e10), static_cast<std::uint8_t>(e11),
        static_cast<std::uint8_t>(e12), static_cast<std::uint8_t>(e13), static_cast<std::uint8_t>(e14),
        static_cast<std::uint8_t>(e15)};
    return vld1q_u8(bytes);
}

template <int N>
ZEPHYR_NEON_INLINE __m128i neon_slli_bytes(__m128i a) { return vextq_u8(vdupq_n_u8(0), a, 16 - N); }
template <int N>
ZEPHYR_NEON_INLINE __m128i neon_srli_bytes(__m128i a) { return vextq_u8(a, vdupq_n_u8(0), N); }
template <int N>
ZEPHYR_NEON_INLINE __m128i neon_slli32(__m128i a) { return vreinterpretq_u8_u32(vshlq_n_u32(vreinterpretq_u32_u8(a), N)); }
template <int N>
ZEPHYR_NEON_INLINE __m128i neon_srli32(__m128i a) { return vreinterpretq_u8_u32(vshrq_n_u32(vreinterpretq_u32_u8(a), N)); }
template <int Lane>
ZEPHYR_NEON_INLINE __m128i neon_broadcast32(__m128i a) {
    return vreinterpretq_u8_u32(vdupq_laneq_u32(vreinterpretq_u32_u8(a), Lane));
}
template <int Selector>
ZEPHYR_NEON_INLINE __m128i neon_clmul(__m128i a, __m128i b) {
    const std::uint64_t x = vgetq_lane_u64(vreinterpretq_u64_u8(a), Selector & 1);
    const std::uint64_t y = vgetq_lane_u64(vreinterpretq_u64_u8(b), (Selector >> 4) & 1);
#if defined(_MSC_VER)
    return vmull_p64(vcreate_u64(x), vcreate_u64(y));  // MSVC has one type for all 128-bit vectors
#else
    return vreinterpretq_u8_p128(vmull_p64(static_cast<poly64_t>(x), static_cast<poly64_t>(y)));
#endif
}

#define _mm_slli_si128(a, n) neon_slli_bytes<(n)>(a)
#define _mm_srli_si128(a, n) neon_srli_bytes<(n)>(a)
#define _mm_slli_epi32(a, n) neon_slli32<(n)>(a)
#define _mm_srli_epi32(a, n) neon_srli32<(n)>(a)
// Only the two broadcasts the key schedule uses.
#define _mm_shuffle_epi32(a, imm) neon_broadcast32<(imm) & 3>(a)
#define _mm_clmulepi64_si128(a, b, imm) neon_clmul<(imm)>(a, b)

// AESE xors the key in before SubBytes and ShiftRows, AESENC after MixColumns: run it with a zero key.
ZEPHYR_NEON_INLINE __m128i _mm_aesenc_si128(__m128i a, __m128i key) {
    return veorq_u8(vaesmcq_u8(vaeseq_u8(a, vdupq_n_u8(0))), key);
}
ZEPHYR_NEON_INLINE __m128i _mm_aesenclast_si128(__m128i a, __m128i key) {
    return veorq_u8(vaeseq_u8(a, vdupq_n_u8(0)), key);
}
ZEPHYR_NEON_INLINE __m128i _mm_aeskeygenassist_si128(__m128i a, int rcon) {
    // AESE gives ShiftRows(SubBytes(a)); the table undoes ShiftRows and picks SubWord and RotWord of words 1 and 3.
    const std::uint8_t pick[16] = {4, 1, 14, 11, 1, 14, 11, 4, 12, 9, 6, 3, 9, 6, 3, 12};
    const __m128i words = vqtbl1q_u8(vaeseq_u8(a, vdupq_n_u8(0)), vld1q_u8(pick));
    return veorq_u8(words, _mm_set_epi32(rcon, 0, rcon, 0));
}

// Only used together, to compare two tags: 0xFFFF when all 16 bytes are equal.
ZEPHYR_NEON_INLINE __m128i _mm_cmpeq_epi8(__m128i a, __m128i b) { return vceqq_u8(a, b); }
ZEPHYR_NEON_INLINE int _mm_movemask_epi8(__m128i equal) { return vminvq_u8(equal) == 0xFF ? 0xFFFF : 0; }
