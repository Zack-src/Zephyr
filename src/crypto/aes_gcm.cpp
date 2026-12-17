#include "aes_gcm.hpp"

#include <algorithm>
#include <atomic>
#include <cstring>

#include "monocypher.h"

#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)
#define ZEPHYR_AES_X86 1
#include <immintrin.h>
#if defined(_MSC_VER)
#include <intrin.h>
#else
#include <cpuid.h>
#endif
#elif defined(_M_ARM64) && defined(_MSC_VER) && !defined(__clang__)
#define ZEPHYR_AES_ARM 1
#include <arm64_neon.h>
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#elif defined(__aarch64__) && !defined(_MSC_VER) && defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__ && \
    (defined(__linux__) || defined(__APPLE__))
#define ZEPHYR_AES_ARM 1
#include <arm_neon.h>
#if defined(__linux__)
#include <asm/hwcap.h>
#include <sys/auxv.h>
#endif
#endif

namespace zephyr::aes_gcm {

#if !defined(ZEPHYR_AES_X86) && !defined(ZEPHYR_AES_ARM)

bool available() noexcept { return false; }
bool set_wide(bool) noexcept { return false; }
void aegis_seal(const Byte*, const Byte*, const Byte*, std::size_t, const Byte*, std::size_t, Byte*, Byte*) noexcept {}
bool aegis_open(const Byte*, const Byte*, const Byte*, std::size_t, const Byte*, std::size_t, const Byte*,
                Byte*) noexcept {
    return false;
}
void init(Byte*, const Byte*) noexcept {}
void seal(const Byte*, const Byte*, const Byte*, std::size_t, const Byte*, std::size_t, Byte*, Byte*) noexcept {}
bool open(const Byte*, const Byte*, const Byte*, std::size_t, const Byte*, std::size_t, const Byte*, Byte*) noexcept {
    return false;
}

#else

// Only these functions are compiled for the AES instructions, so the rest of the library stays runnable on any CPU.
#if defined(_MSC_VER)
#define ZEPHYR_AES_TARGET
#elif defined(ZEPHYR_AES_X86)
#define ZEPHYR_AES_TARGET __attribute__((target("aes,pclmul,ssse3,sse4.1")))
#elif defined(__clang__)
#define ZEPHYR_AES_TARGET __attribute__((target("aes")))
#else
#define ZEPHYR_AES_TARGET __attribute__((target("+crypto")))
#endif

namespace {

#ifdef ZEPHYR_AES_ARM
#include "aes_gcm_neon.hpp"
#endif

struct Context {
    __m128i round_key[15];
    __m128i power[8];  // H^1..H^8, byte-reversed
};

static_assert(sizeof(Context) == kContextSize);

ZEPHYR_AES_TARGET inline __m128i reverse(__m128i value) {
    const __m128i mask = _mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
    return _mm_shuffle_epi8(value, mask);
}

ZEPHYR_AES_TARGET inline __m128i encrypt_block(const Context& context, __m128i block) {
    block = _mm_xor_si128(block, context.round_key[0]);
    for (int round = 1; round < 14; ++round) block = _mm_aesenc_si128(block, context.round_key[round]);
    return _mm_aesenclast_si128(block, context.round_key[14]);
}

ZEPHYR_AES_TARGET inline void expand_step_a(__m128i& key, __m128i assist) {
    assist = _mm_shuffle_epi32(assist, 0xff);
    __m128i shifted = _mm_slli_si128(key, 4);
    key = _mm_xor_si128(key, shifted);
    shifted = _mm_slli_si128(shifted, 4);
    key = _mm_xor_si128(key, shifted);
    shifted = _mm_slli_si128(shifted, 4);
    key = _mm_xor_si128(key, shifted);
    key = _mm_xor_si128(key, assist);
}

ZEPHYR_AES_TARGET inline void expand_step_b(const __m128i& previous, __m128i& key) {
    const __m128i assist = _mm_shuffle_epi32(_mm_aeskeygenassist_si128(previous, 0), 0xaa);
    __m128i shifted = _mm_slli_si128(key, 4);
    key = _mm_xor_si128(key, shifted);
    shifted = _mm_slli_si128(shifted, 4);
    key = _mm_xor_si128(key, shifted);
    shifted = _mm_slli_si128(shifted, 4);
    key = _mm_xor_si128(key, shifted);
    key = _mm_xor_si128(key, assist);
}

// 128 x 128 -> 256 carry-less product, not reduced. Sums of such products can be reduced once.
ZEPHYR_AES_TARGET inline void multiply(__m128i a, __m128i b, __m128i& low, __m128i& high) {
    const __m128i p0 = _mm_clmulepi64_si128(a, b, 0x00);
    __m128i middle = _mm_xor_si128(_mm_clmulepi64_si128(a, b, 0x10), _mm_clmulepi64_si128(a, b, 0x01));
    const __m128i p3 = _mm_clmulepi64_si128(a, b, 0x11);
    low = _mm_xor_si128(p0, _mm_slli_si128(middle, 8));
    high = _mm_xor_si128(p3, _mm_srli_si128(middle, 8));
}

// Shifts the product left by one bit (GCM bit order) and reduces it modulo x^128 + x^7 + x^2 + x + 1.
ZEPHYR_AES_TARGET inline __m128i reduce(__m128i low, __m128i high) {
    const __m128i carry_low = _mm_srli_epi32(low, 31);
    const __m128i carry_high = _mm_srli_epi32(high, 31);
    low = _mm_slli_epi32(low, 1);
    high = _mm_slli_epi32(high, 1);
    const __m128i cross = _mm_srli_si128(carry_low, 12);
    low = _mm_or_si128(low, _mm_slli_si128(carry_low, 4));
    high = _mm_or_si128(high, _mm_slli_si128(carry_high, 4));
    high = _mm_or_si128(high, cross);

    __m128i fold = _mm_xor_si128(_mm_xor_si128(_mm_slli_epi32(low, 31), _mm_slli_epi32(low, 30)),
                                 _mm_slli_epi32(low, 25));
    const __m128i spill = _mm_srli_si128(fold, 4);
    low = _mm_xor_si128(low, _mm_slli_si128(fold, 12));
    __m128i result = _mm_xor_si128(_mm_xor_si128(_mm_srli_epi32(low, 1), _mm_srli_epi32(low, 2)),
                                   _mm_srli_epi32(low, 7));
    result = _mm_xor_si128(result, spill);
    low = _mm_xor_si128(low, result);
    return _mm_xor_si128(high, low);
}

ZEPHYR_AES_TARGET inline __m128i multiply_reduce(__m128i a, __m128i b) {
    __m128i low;
    __m128i high;
    multiply(a, b, low, high);
    return reduce(low, high);
}

ZEPHYR_AES_TARGET inline __m128i load(const Byte* source) {
    return _mm_loadu_si128(reinterpret_cast<const __m128i*>(source));
}

ZEPHYR_AES_TARGET inline void store(Byte* target, __m128i value) {
    _mm_storeu_si128(reinterpret_cast<__m128i*>(target), value);
}

#ifdef ZEPHYR_AES_X86
// 256-bit path: two blocks per register with VAES and VPCLMULQDQ, eight blocks per iteration.
#if defined(_MSC_VER)
#define ZEPHYR_VAES_TARGET
#else
#define ZEPHYR_VAES_TARGET __attribute__((target("avx2,vaes,vpclmulqdq,aes,pclmul,ssse3,sse4.1")))
#endif

// Below this many bytes the setup of the wide loops costs more than they save.
constexpr std::size_t kWideMinimum = 256;

bool detect_wide() {
    unsigned ecx1 = 0;
    unsigned ebx7 = 0;
    unsigned ecx7 = 0;
#if defined(_MSC_VER)
    int regs[4];
    __cpuid(regs, 0);
    if (regs[0] < 7) return false;
    __cpuid(regs, 1);
    ecx1 = static_cast<unsigned>(regs[2]);
    __cpuidex(regs, 7, 0);
    ebx7 = static_cast<unsigned>(regs[1]);
    ecx7 = static_cast<unsigned>(regs[2]);
#else
    unsigned eax = 0;
    unsigned ebx = 0;
    unsigned edx = 0;
    if (!__get_cpuid(1, &eax, &ebx, &ecx1, &edx)) return false;
    unsigned ecx = 0;
    if (!__get_cpuid_count(7, 0, &eax, &ebx7, &ecx7, &edx)) return false;
    (void)ebx;
    (void)ecx;
#endif
    constexpr unsigned kOsxsave = 1U << 27;
    constexpr unsigned kAvx = 1U << 28;
    if ((ecx1 & (kOsxsave | kAvx)) != (kOsxsave | kAvx)) return false;
    // The system must save the upper halves of the registers across context switches.
#if defined(_MSC_VER)
    const unsigned long long xcr0 = _xgetbv(0);
#else
    unsigned xcr0_low = 0;
    unsigned xcr0_high = 0;
    __asm__ volatile("xgetbv" : "=a"(xcr0_low), "=d"(xcr0_high) : "c"(0));
    const unsigned long long xcr0 = xcr0_low;
#endif
    if ((xcr0 & 6) != 6) return false;
    constexpr unsigned kAvx2 = 1U << 5;
    constexpr unsigned kVaes = 1U << 9;
    constexpr unsigned kVpclmul = 1U << 10;
    return (ebx7 & kAvx2) != 0 && (ecx7 & (kVaes | kVpclmul)) == (kVaes | kVpclmul);
}

bool wide_supported() {
    static const bool supported = detect_wide();
    return supported;
}

std::atomic<bool> g_wide_enabled{true};

inline bool use_wide() { return wide_supported() && g_wide_enabled.load(std::memory_order_relaxed); }

ZEPHYR_VAES_TARGET inline __m256i reverse2(__m256i value) {
    const __m256i mask = _mm256_broadcastsi128_si256(_mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15));
    return _mm256_shuffle_epi8(value, mask);
}

ZEPHYR_VAES_TARGET inline __m256i load2(const Byte* source) {
    return _mm256_loadu_si256(reinterpret_cast<const __m256i*>(source));
}

ZEPHYR_VAES_TARGET inline void store2(Byte* target, __m256i value) {
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(target), value);
}

ZEPHYR_VAES_TARGET inline __m128i fold_lanes(__m256i value) {
    return _mm_xor_si128(_mm256_castsi256_si128(value), _mm256_extracti128_si256(value, 1));
}

// Absorbs `groups` runs of 128 bytes, one reduction per run.
ZEPHYR_VAES_TARGET __m128i absorb_wide(const Context& context, __m128i state, const Byte* data, std::size_t groups) {
    const __m256i h0 = _mm256_set_m128i(context.power[6], context.power[7]);
    const __m256i h1 = _mm256_set_m128i(context.power[4], context.power[5]);
    const __m256i h2 = _mm256_set_m128i(context.power[2], context.power[3]);
    const __m256i h3 = _mm256_set_m128i(context.power[0], context.power[1]);
    for (; groups != 0; --groups, data += 128) {
        const __m256i d0 = _mm256_xor_si256(reverse2(load2(data)), _mm256_set_m128i(_mm_setzero_si128(), state));
        const __m256i d1 = reverse2(load2(data + 32));
        const __m256i d2 = reverse2(load2(data + 64));
        const __m256i d3 = reverse2(load2(data + 96));
#define ZEPHYR_CLMUL_SUM(selector)                                                                    \
    _mm256_xor_si256(_mm256_xor_si256(_mm256_clmulepi64_epi128(d0, h0, selector),                     \
                                      _mm256_clmulepi64_epi128(d1, h1, selector)),                    \
                     _mm256_xor_si256(_mm256_clmulepi64_epi128(d2, h2, selector),                     \
                                      _mm256_clmulepi64_epi128(d3, h3, selector)))
        const __m128i p0 = fold_lanes(ZEPHYR_CLMUL_SUM(0x00));
        const __m128i p3 = fold_lanes(ZEPHYR_CLMUL_SUM(0x11));
        const __m128i middle = fold_lanes(_mm256_xor_si256(ZEPHYR_CLMUL_SUM(0x10), ZEPHYR_CLMUL_SUM(0x01)));
#undef ZEPHYR_CLMUL_SUM
        state = reduce(_mm_xor_si128(p0, _mm_slli_si128(middle, 8)), _mm_xor_si128(p3, _mm_srli_si128(middle, 8)));
    }
    _mm256_zeroupper();
    return state;
}

// Counter mode over `groups` runs of 128 bytes; returns the counter of the block after them.
ZEPHYR_VAES_TARGET __m128i keystream_wide(const Context& context, __m128i counter, const Byte* in, std::size_t groups,
                                          Byte* out) {
    const __m256i two = _mm256_set_epi32(0, 0, 0, 2, 0, 0, 0, 2);
    __m256i counters = _mm256_set_m128i(_mm_add_epi32(counter, _mm_set_epi32(0, 0, 0, 1)), counter);
    for (; groups != 0; --groups, in += 128, out += 128) {
        __m256i b0 = reverse2(counters);
        counters = _mm256_add_epi32(counters, two);
        __m256i b1 = reverse2(counters);
        counters = _mm256_add_epi32(counters, two);
        __m256i b2 = reverse2(counters);
        counters = _mm256_add_epi32(counters, two);
        __m256i b3 = reverse2(counters);
        counters = _mm256_add_epi32(counters, two);
        __m256i key = _mm256_broadcastsi128_si256(context.round_key[0]);
        b0 = _mm256_xor_si256(b0, key);
        b1 = _mm256_xor_si256(b1, key);
        b2 = _mm256_xor_si256(b2, key);
        b3 = _mm256_xor_si256(b3, key);
        for (int round = 1; round < 14; ++round) {
            key = _mm256_broadcastsi128_si256(context.round_key[round]);
            b0 = _mm256_aesenc_epi128(b0, key);
            b1 = _mm256_aesenc_epi128(b1, key);
            b2 = _mm256_aesenc_epi128(b2, key);
            b3 = _mm256_aesenc_epi128(b3, key);
        }
        key = _mm256_broadcastsi128_si256(context.round_key[14]);
        b0 = _mm256_aesenclast_epi128(b0, key);
        b1 = _mm256_aesenclast_epi128(b1, key);
        b2 = _mm256_aesenclast_epi128(b2, key);
        b3 = _mm256_aesenclast_epi128(b3, key);
        store2(out, _mm256_xor_si256(b0, load2(in)));
        store2(out + 32, _mm256_xor_si256(b1, load2(in + 32)));
        store2(out + 64, _mm256_xor_si256(b2, load2(in + 64)));
        store2(out + 96, _mm256_xor_si256(b3, load2(in + 96)));
    }
    counter = _mm256_castsi256_si128(counters);
    _mm256_zeroupper();
    return counter;
}
#ifdef ZEPHYR_AES_AVX512
// 512-bit path: four blocks per register. Compiled in only with ZEPHYR_AES_AVX512 (CMake: -DZEPHYR_AVX512=ON), and used
// only where the CPU and the system support it. Same output as the other two paths; shorter runs and tails go to them.
#if defined(_MSC_VER)
#define ZEPHYR_AVX512_TARGET
#else
#define ZEPHYR_AVX512_TARGET __attribute__((target("avx512f,avx512bw,avx2,vaes,vpclmulqdq,aes,pclmul,ssse3,sse4.1")))
#endif

constexpr std::size_t k512Minimum = 512;

bool detect_512() {
    if (!wide_supported()) return false;
    unsigned ebx7 = 0;
#if defined(_MSC_VER)
    int regs[4];
    __cpuidex(regs, 7, 0);
    ebx7 = static_cast<unsigned>(regs[1]);
    const unsigned long long xcr0 = _xgetbv(0);
#else
    unsigned eax = 0;
    unsigned ecx = 0;
    unsigned edx = 0;
    if (!__get_cpuid_count(7, 0, &eax, &ebx7, &ecx, &edx)) return false;
    unsigned xcr0_low = 0;
    unsigned xcr0_high = 0;
    __asm__ volatile("xgetbv" : "=a"(xcr0_low), "=d"(xcr0_high) : "c"(0));
    const unsigned long long xcr0 = xcr0_low;
#endif
    // The system must also save the mask registers and all of the 512-bit state.
    if ((xcr0 & 0xE6) != 0xE6) return false;
    constexpr unsigned kAvx512f = 1U << 16;
    constexpr unsigned kAvx512bw = 1U << 30;
    return (ebx7 & (kAvx512f | kAvx512bw)) == (kAvx512f | kAvx512bw);
}

inline bool use_512() {
    static const bool supported = detect_512();
    return supported && use_wide();
}

ZEPHYR_AVX512_TARGET inline __m512i reverse4(__m512i value) {
    const __m512i mask = _mm512_broadcast_i32x4(_mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15));
    return _mm512_shuffle_epi8(value, mask);
}

ZEPHYR_AVX512_TARGET inline __m128i fold_four(__m512i value) {
    const __m256i halves = _mm256_xor_si256(_mm512_castsi512_si256(value), _mm512_extracti64x4_epi64(value, 1));
    return _mm_xor_si128(_mm256_castsi256_si128(halves), _mm256_extracti128_si256(halves, 1));
}

// `groups` runs of 128 bytes, one reduction per run.
ZEPHYR_AVX512_TARGET __m128i absorb_512(const Context& context, __m128i state, const Byte* data, std::size_t groups) {
    __m512i h0 = _mm512_loadu_si512(&context.power[4]);
    __m512i h1 = _mm512_loadu_si512(&context.power[0]);
    h0 = _mm512_shuffle_i64x2(h0, h0, 0x1B);  // H^8, H^7, H^6, H^5
    h1 = _mm512_shuffle_i64x2(h1, h1, 0x1B);  // H^4, H^3, H^2, H^1
    for (; groups != 0; --groups, data += 128) {
        const __m512i first = _mm512_inserti32x4(_mm512_setzero_si512(), state, 0);
        const __m512i d0 = _mm512_xor_si512(reverse4(_mm512_loadu_si512(data)), first);
        const __m512i d1 = reverse4(_mm512_loadu_si512(data + 64));
#define ZEPHYR_CLMUL_512(selector) \
    fold_four(_mm512_xor_si512(_mm512_clmulepi64_epi128(d0, h0, selector), _mm512_clmulepi64_epi128(d1, h1, selector)))
        const __m128i p0 = ZEPHYR_CLMUL_512(0x00);
        const __m128i p3 = ZEPHYR_CLMUL_512(0x11);
        const __m128i middle = _mm_xor_si128(ZEPHYR_CLMUL_512(0x10), ZEPHYR_CLMUL_512(0x01));
#undef ZEPHYR_CLMUL_512
        state = reduce(_mm_xor_si128(p0, _mm_slli_si128(middle, 8)), _mm_xor_si128(p3, _mm_srli_si128(middle, 8)));
    }
    _mm256_zeroupper();
    return state;
}

// Counter mode over `groups` runs of 256 bytes; returns the counter of the block after them.
ZEPHYR_AVX512_TARGET __m128i keystream_512(const Context& context, __m128i counter, const Byte* in, std::size_t groups,
                                           Byte* out) {
    const __m512i four = _mm512_broadcast_i32x4(_mm_set_epi32(0, 0, 0, 4));
    __m512i counters = _mm512_add_epi32(_mm512_broadcast_i32x4(counter),
                                        _mm512_set_epi32(0, 0, 0, 3, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 0));
    for (; groups != 0; --groups, in += 256, out += 256) {
        __m512i b0 = reverse4(counters);
        counters = _mm512_add_epi32(counters, four);
        __m512i b1 = reverse4(counters);
        counters = _mm512_add_epi32(counters, four);
        __m512i b2 = reverse4(counters);
        counters = _mm512_add_epi32(counters, four);
        __m512i b3 = reverse4(counters);
        counters = _mm512_add_epi32(counters, four);
        __m512i key = _mm512_broadcast_i32x4(context.round_key[0]);
        b0 = _mm512_xor_si512(b0, key);
        b1 = _mm512_xor_si512(b1, key);
        b2 = _mm512_xor_si512(b2, key);
        b3 = _mm512_xor_si512(b3, key);
        for (int round = 1; round < 14; ++round) {
            key = _mm512_broadcast_i32x4(context.round_key[round]);
            b0 = _mm512_aesenc_epi128(b0, key);
            b1 = _mm512_aesenc_epi128(b1, key);
            b2 = _mm512_aesenc_epi128(b2, key);
            b3 = _mm512_aesenc_epi128(b3, key);
        }
        key = _mm512_broadcast_i32x4(context.round_key[14]);
        b0 = _mm512_aesenclast_epi128(b0, key);
        b1 = _mm512_aesenclast_epi128(b1, key);
        b2 = _mm512_aesenclast_epi128(b2, key);
        b3 = _mm512_aesenclast_epi128(b3, key);
        _mm512_storeu_si512(out, _mm512_xor_si512(b0, _mm512_loadu_si512(in)));
        _mm512_storeu_si512(out + 64, _mm512_xor_si512(b1, _mm512_loadu_si512(in + 64)));
        _mm512_storeu_si512(out + 128, _mm512_xor_si512(b2, _mm512_loadu_si512(in + 128)));
        _mm512_storeu_si512(out + 192, _mm512_xor_si512(b3, _mm512_loadu_si512(in + 192)));
    }
    counter = _mm512_castsi512_si128(counters);
    _mm256_zeroupper();
    return counter;
}
#endif  // ZEPHYR_AES_AVX512
#endif  // ZEPHYR_AES_X86

// Absorbs size bytes, zero-padding the last block; four blocks share one reduction.
ZEPHYR_AES_TARGET __m128i absorb(const Context& context, __m128i state, const Byte* data, std::size_t size) {
#ifdef ZEPHYR_AES_X86
#ifdef ZEPHYR_AES_AVX512
    if (size >= k512Minimum && use_512()) {
        state = absorb_512(context, state, data, size / 128);
        data += size & ~std::size_t{127};
        size &= 127;
    }
#endif
    if (size >= kWideMinimum && use_wide()) {
        state = absorb_wide(context, state, data, size / 128);
        data += size & ~std::size_t{127};
        size &= 127;
    }
#endif
    while (size >= 64) {
        __m128i low;
        __m128i high;
        __m128i part_low;
        __m128i part_high;
        multiply(_mm_xor_si128(state, reverse(load(data))), context.power[3], low, high);
        multiply(reverse(load(data + 16)), context.power[2], part_low, part_high);
        low = _mm_xor_si128(low, part_low);
        high = _mm_xor_si128(high, part_high);
        multiply(reverse(load(data + 32)), context.power[1], part_low, part_high);
        low = _mm_xor_si128(low, part_low);
        high = _mm_xor_si128(high, part_high);
        multiply(reverse(load(data + 48)), context.power[0], part_low, part_high);
        low = _mm_xor_si128(low, part_low);
        high = _mm_xor_si128(high, part_high);
        state = reduce(low, high);
        data += 64;
        size -= 64;
    }
    while (size >= 16) {
        state = multiply_reduce(_mm_xor_si128(state, reverse(load(data))), context.power[0]);
        data += 16;
        size -= 16;
    }
    if (size != 0) {
        alignas(16) Byte last[16] = {};
        std::memcpy(last, data, size);
        state = multiply_reduce(_mm_xor_si128(state, reverse(load(last))), context.power[0]);
    }
    return state;
}

// Counter mode with the 32-bit big-endian block counter kept little-endian in lane 0.
ZEPHYR_AES_TARGET void apply_keystream(const Context& context, __m128i counter, const Byte* in, std::size_t size,
                                       Byte* out) {
    const __m128i one = _mm_set_epi32(0, 0, 0, 1);
#ifdef ZEPHYR_AES_X86
#ifdef ZEPHYR_AES_AVX512
    if (size >= k512Minimum && use_512()) {
        counter = keystream_512(context, counter, in, size / 256, out);
        in += size & ~std::size_t{255};
        out += size & ~std::size_t{255};
        size &= 255;
    }
#endif
    if (size >= kWideMinimum && use_wide()) {
        counter = keystream_wide(context, counter, in, size / 128, out);
        in += size & ~std::size_t{127};
        out += size & ~std::size_t{127};
        size &= 127;
    }
#endif
    while (size >= 64) {
        __m128i block0 = reverse(counter);
        counter = _mm_add_epi32(counter, one);
        __m128i block1 = reverse(counter);
        counter = _mm_add_epi32(counter, one);
        __m128i block2 = reverse(counter);
        counter = _mm_add_epi32(counter, one);
        __m128i block3 = reverse(counter);
        counter = _mm_add_epi32(counter, one);

        block0 = _mm_xor_si128(block0, context.round_key[0]);
        block1 = _mm_xor_si128(block1, context.round_key[0]);
        block2 = _mm_xor_si128(block2, context.round_key[0]);
        block3 = _mm_xor_si128(block3, context.round_key[0]);
        for (int round = 1; round < 14; ++round) {
            block0 = _mm_aesenc_si128(block0, context.round_key[round]);
            block1 = _mm_aesenc_si128(block1, context.round_key[round]);
            block2 = _mm_aesenc_si128(block2, context.round_key[round]);
            block3 = _mm_aesenc_si128(block3, context.round_key[round]);
        }
        block0 = _mm_aesenclast_si128(block0, context.round_key[14]);
        block1 = _mm_aesenclast_si128(block1, context.round_key[14]);
        block2 = _mm_aesenclast_si128(block2, context.round_key[14]);
        block3 = _mm_aesenclast_si128(block3, context.round_key[14]);

        store(out, _mm_xor_si128(block0, load(in)));
        store(out + 16, _mm_xor_si128(block1, load(in + 16)));
        store(out + 32, _mm_xor_si128(block2, load(in + 32)));
        store(out + 48, _mm_xor_si128(block3, load(in + 48)));
        in += 64;
        out += 64;
        size -= 64;
    }
    while (size >= 16) {
        store(out, _mm_xor_si128(encrypt_block(context, reverse(counter)), load(in)));
        counter = _mm_add_epi32(counter, one);
        in += 16;
        out += 16;
        size -= 16;
    }
    if (size != 0) {
        alignas(16) Byte stream[16];
        store(stream, encrypt_block(context, reverse(counter)));
        for (std::size_t i = 0; i < size; ++i) out[i] = static_cast<Byte>(in[i] ^ stream[i]);
    }
}

struct Nonce {
    __m128i first_counter;  // little-endian counter lane, already at block 2 (block 1 masks the tag)
    __m128i tag_block;      // J0 as sent to AES
};

ZEPHYR_AES_TARGET inline Nonce make_counters(const Byte* nonce) {
    alignas(16) Byte j0[16];
    std::memcpy(j0, nonce, kNonceSize);
    j0[12] = 0;
    j0[13] = 0;
    j0[14] = 0;
    j0[15] = 1;
    const __m128i block = load(j0);
    return {_mm_add_epi32(reverse(block), _mm_set_epi32(0, 0, 0, 1)), block};
}

ZEPHYR_AES_TARGET __m128i compute_tag(const Context& context, const Nonce& nonce, const Byte* aad,
                                      std::size_t aad_size, const Byte* cipher, std::size_t size) {
    __m128i state = absorb(context, _mm_setzero_si128(), aad, aad_size);
    state = absorb(context, state, cipher, size);
    const __m128i lengths = _mm_set_epi64x(static_cast<long long>(aad_size) * 8, static_cast<long long>(size) * 8);
    state = multiply_reduce(_mm_xor_si128(state, lengths), context.power[0]);
    return _mm_xor_si128(reverse(state), encrypt_block(context, nonce.tag_block));
}

#ifdef ZEPHYR_AES_ARM
bool detect() {
#if defined(_MSC_VER)
    return IsProcessorFeaturePresent(PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE) != 0;
#elif defined(__APPLE__)
    return true;  // every 64-bit Apple CPU has AES and PMULL
#else
    const unsigned long caps = getauxval(AT_HWCAP);
    return (caps & (HWCAP_AES | HWCAP_PMULL)) == (HWCAP_AES | HWCAP_PMULL);
#endif
}
#else
ZEPHYR_AES_TARGET bool detect() {
#if defined(_MSC_VER)
    int regs[4];
    __cpuid(regs, 1);
    const unsigned ecx = static_cast<unsigned>(regs[2]);
#else
    unsigned eax = 0;
    unsigned ebx = 0;
    unsigned ecx = 0;
    unsigned edx = 0;
    if (!__get_cpuid(1, &eax, &ebx, &ecx, &edx)) return false;
#endif
    constexpr unsigned kPclmul = 1U << 1;
    constexpr unsigned kSsse3 = 1U << 9;
    constexpr unsigned kSse41 = 1U << 19;
    constexpr unsigned kAes = 1U << 25;
    constexpr unsigned kWanted = kPclmul | kSsse3 | kSse41 | kAes;
    return (ecx & kWanted) == kWanted;
}
#endif

// The context lives in a 16-byte aligned buffer owned by the caller (CipherState::aes_), laid out as Context: read it
// in place instead of copying its 368 bytes on every call.
const Context& load_context(const Byte* raw) { return *reinterpret_cast<const Context*>(raw); }

// Messages of up to three blocks: the mask of the tag (J0) and the keystream blocks go through AES together, four
// blocks in one pass, instead of the keystream first and the tag mask after it.
constexpr std::size_t kSmallMessage = 48;
constexpr std::size_t kSmallAad = 32;

// Writes in `stream` the keystream blocks for `size` bytes (at most kSmallMessage) and returns the tag mask E(J0).
ZEPHYR_AES_TARGET inline __m128i small_keystream(const Context& context, const Nonce& nonce, std::size_t size,
                                                 __m128i stream[3]) {
    const __m128i one = _mm_set_epi32(0, 0, 0, 1);
    __m128i counter = nonce.first_counter;
    __m128i b0 = nonce.tag_block;
    __m128i b1 = reverse(counter);
    counter = _mm_add_epi32(counter, one);
    __m128i b2 = reverse(counter);
    counter = _mm_add_epi32(counter, one);
    __m128i b3 = reverse(counter);
    b0 = _mm_xor_si128(b0, context.round_key[0]);
    b1 = _mm_xor_si128(b1, context.round_key[0]);
    b2 = _mm_xor_si128(b2, context.round_key[0]);
    b3 = _mm_xor_si128(b3, context.round_key[0]);
    for (int round = 1; round < 14; ++round) {
        b0 = _mm_aesenc_si128(b0, context.round_key[round]);
        b1 = _mm_aesenc_si128(b1, context.round_key[round]);
        b2 = _mm_aesenc_si128(b2, context.round_key[round]);
        b3 = _mm_aesenc_si128(b3, context.round_key[round]);
    }
    (void)size;
    stream[0] = _mm_aesenclast_si128(b1, context.round_key[14]);
    stream[1] = _mm_aesenclast_si128(b2, context.round_key[14]);
    stream[2] = _mm_aesenclast_si128(b3, context.round_key[14]);
    return _mm_aesenclast_si128(b0, context.round_key[14]);
}

// XORs `size` (at most 48) bytes of `in` with the keystream into `out`; the last block may be partial.
ZEPHYR_AES_TARGET inline void small_xor(const __m128i stream[3], const Byte* in, std::size_t size, Byte* out) {
    std::size_t block = 0;
    while (size >= 16) {
        store(out, _mm_xor_si128(stream[block], load(in)));
        in += 16;
        out += 16;
        size -= 16;
        ++block;
    }
    if (size != 0) {
        alignas(16) Byte keystream[16];
        store(keystream, stream[block]);
        for (std::size_t i = 0; i < size; ++i) out[i] = static_cast<Byte>(in[i] ^ keystream[i]);
    }
}

// GHASH of up to four blocks with a single reduction: (state ^ b0) * H^n + b1 * H^(n-1) + ... + b(n-1) * H.
ZEPHYR_AES_TARGET inline __m128i aggregate(const Context& context, __m128i state, const __m128i* blocks,
                                           std::size_t count) {
    __m128i low;
    __m128i high;
    multiply(_mm_xor_si128(state, blocks[0]), context.power[count - 1], low, high);
    for (std::size_t i = 1; i < count; ++i) {
        __m128i part_low;
        __m128i part_high;
        multiply(blocks[i], context.power[count - 1 - i], part_low, part_high);
        low = _mm_xor_si128(low, part_low);
        high = _mm_xor_si128(high, part_high);
    }
    return reduce(low, high);
}

ZEPHYR_AES_TARGET inline __m128i padded_block(const Byte* data, std::size_t size) {
    if (size >= 16) return reverse(load(data));
    alignas(16) Byte last[16] = {};
    std::memcpy(last, data, size);
    return reverse(load(last));
}

// Tag of a small message. The blocks of aad, cipher text and lengths are collected (at most 2 + 3 + 1) and hashed in
// groups of four with one reduction each, instead of one reduction per block. Needs aad_size <= 32.
ZEPHYR_AES_TARGET inline __m128i small_tag(const Context& context, const __m128i mask, const Byte* aad,
                                           std::size_t aad_size, const Byte* cipher, std::size_t size) {
    __m128i blocks[6];
    std::size_t count = 0;
    for (std::size_t offset = 0; offset < aad_size; offset += 16) {
        blocks[count++] = padded_block(aad + offset, aad_size - offset);
    }
    for (std::size_t offset = 0; offset < size; offset += 16) {
        blocks[count++] = padded_block(cipher + offset, size - offset);
    }
    // Already in the byte-reversed domain of the other blocks: bit counts as little-endian lanes.
    blocks[count++] = _mm_set_epi64x(static_cast<long long>(aad_size) * 8, static_cast<long long>(size) * 8);
    __m128i state = _mm_setzero_si128();
    for (std::size_t done = 0; done < count;) {
        const std::size_t group = std::min<std::size_t>(count - done, 4);
        state = aggregate(context, state, blocks + done, group);
        done += group;
    }
    return _mm_xor_si128(reverse(state), mask);
}

}  // namespace

bool available() noexcept {
    static const bool supported = detect();
    return supported;
}

bool set_wide([[maybe_unused]] bool enabled) noexcept {
#ifdef ZEPHYR_AES_X86
    g_wide_enabled.store(enabled, std::memory_order_relaxed);
    return available() && use_wide();
#else
    return false;
#endif
}

ZEPHYR_AES_TARGET void init(Byte* raw, const Byte* key) noexcept {
    Context context;
    context.round_key[0] = load(key);
    context.round_key[1] = load(key + 16);
    __m128i a = context.round_key[0];
    __m128i b = context.round_key[1];

#define ZEPHYR_AES_ROUND_A(rcon, first)                                     \
    expand_step_a(a, _mm_aeskeygenassist_si128(b, rcon));                   \
    context.round_key[first] = a;
#define ZEPHYR_AES_ROUND_AB(rcon, first)                                    \
    ZEPHYR_AES_ROUND_A(rcon, first)                                         \
    expand_step_b(a, b);                                                    \
    context.round_key[(first) + 1] = b;
    ZEPHYR_AES_ROUND_AB(0x01, 2)
    ZEPHYR_AES_ROUND_AB(0x02, 4)
    ZEPHYR_AES_ROUND_AB(0x04, 6)
    ZEPHYR_AES_ROUND_AB(0x08, 8)
    ZEPHYR_AES_ROUND_AB(0x10, 10)
    ZEPHYR_AES_ROUND_AB(0x20, 12)
    ZEPHYR_AES_ROUND_A(0x40, 14)
#undef ZEPHYR_AES_ROUND_AB
#undef ZEPHYR_AES_ROUND_A

    const __m128i hash_key = reverse(encrypt_block(context, _mm_setzero_si128()));
    context.power[0] = hash_key;
    context.power[1] = multiply_reduce(hash_key, hash_key);
    context.power[2] = multiply_reduce(context.power[1], hash_key);
    for (int i = 3; i < 8; ++i) context.power[i] = multiply_reduce(context.power[i - 1], hash_key);
    std::memcpy(raw, &context, sizeof(context));
}

ZEPHYR_AES_TARGET void seal(const Byte* raw, const Byte* nonce, const Byte* aad, std::size_t aad_size,
                            const Byte* plain, std::size_t size, Byte* cipher, Byte* tag) noexcept {
    const Context& context = load_context(raw);
    const Nonce counters = make_counters(nonce);
    if (size <= kSmallMessage && aad_size <= kSmallAad) {
        __m128i stream[3];
        const __m128i mask = small_keystream(context, counters, size, stream);
        small_xor(stream, plain, size, cipher);
        store(tag, small_tag(context, mask, aad, aad_size, cipher, size));
        return;
    }
    apply_keystream(context, counters.first_counter, plain, size, cipher);
    store(tag, compute_tag(context, counters, aad, aad_size, cipher, size));
}

ZEPHYR_AES_TARGET bool open(const Byte* raw, const Byte* nonce, const Byte* aad, std::size_t aad_size,
                            const Byte* cipher, std::size_t size, const Byte* tag, Byte* plain) noexcept {
    const Context& context = load_context(raw);
    const Nonce counters = make_counters(nonce);
    if (size <= kSmallMessage && aad_size <= kSmallAad) {
        __m128i stream[3];
        const __m128i mask = small_keystream(context, counters, size, stream);
        const __m128i expected = small_tag(context, mask, aad, aad_size, cipher, size);
        if (_mm_movemask_epi8(_mm_cmpeq_epi8(expected, load(tag))) != 0xFFFF) return false;
        small_xor(stream, cipher, size, plain);
        return true;
    }
    const __m128i expected = compute_tag(context, counters, aad, aad_size, cipher, size);
    if (_mm_movemask_epi8(_mm_cmpeq_epi8(expected, load(tag))) != 0xFFFF) return false;
    apply_keystream(context, counters.first_counter, cipher, size, plain);
    return true;
}

namespace {

struct Aegis {
    __m128i s[8];
};

ZEPHYR_AES_TARGET inline void aegis_update(Aegis& a, __m128i m0, __m128i m1) {
    const __m128i last = a.s[7];
    a.s[7] = _mm_aesenc_si128(a.s[6], a.s[7]);
    a.s[6] = _mm_aesenc_si128(a.s[5], a.s[6]);
    a.s[5] = _mm_aesenc_si128(a.s[4], a.s[5]);
    a.s[4] = _mm_aesenc_si128(a.s[3], _mm_xor_si128(a.s[4], m1));
    a.s[3] = _mm_aesenc_si128(a.s[2], a.s[3]);
    a.s[2] = _mm_aesenc_si128(a.s[1], a.s[2]);
    a.s[1] = _mm_aesenc_si128(a.s[0], a.s[1]);
    a.s[0] = _mm_aesenc_si128(last, _mm_xor_si128(a.s[0], m0));
}

ZEPHYR_AES_TARGET void aegis_start(Aegis& a, const Byte* key_bytes, const Byte* nonce_bytes, const Byte* aad,
                                   std::size_t aad_size) {
    alignas(16) static constexpr Byte kC0[16] = {0x00, 0x01, 0x01, 0x02, 0x03, 0x05, 0x08, 0x0d,
                                                 0x15, 0x22, 0x37, 0x59, 0x90, 0xe9, 0x79, 0x62};
    alignas(16) static constexpr Byte kC1[16] = {0xdb, 0x3d, 0x18, 0x55, 0x6d, 0xc2, 0x2f, 0xf1,
                                                 0x20, 0x11, 0x31, 0x42, 0x73, 0xb5, 0x28, 0xdd};
    const __m128i c0 = load(kC0);
    const __m128i c1 = load(kC1);
    const __m128i key = load(key_bytes);
    const __m128i nonce = load(nonce_bytes);
    a.s[0] = _mm_xor_si128(key, nonce);
    a.s[1] = c1;
    a.s[2] = c0;
    a.s[3] = c1;
    a.s[4] = a.s[0];
    a.s[5] = _mm_xor_si128(key, c0);
    a.s[6] = _mm_xor_si128(key, c1);
    a.s[7] = _mm_xor_si128(key, c0);
    for (int i = 0; i < 10; ++i) aegis_update(a, nonce, key);
    for (; aad_size >= 32; aad += 32, aad_size -= 32) aegis_update(a, load(aad), load(aad + 16));
    if (aad_size != 0) {
        alignas(16) Byte last[32] = {};
        std::memcpy(last, aad, aad_size);
        aegis_update(a, load(last), load(last + 16));
    }
}

ZEPHYR_AES_TARGET inline void aegis_keystream(const Aegis& a, __m128i& z0, __m128i& z1) {
    z0 = _mm_xor_si128(_mm_xor_si128(a.s[1], a.s[6]), _mm_and_si128(a.s[2], a.s[3]));
    z1 = _mm_xor_si128(_mm_xor_si128(a.s[2], a.s[5]), _mm_and_si128(a.s[6], a.s[7]));
}

ZEPHYR_AES_TARGET void aegis_encrypt(Aegis& a, const Byte* in, std::size_t size, Byte* out) {
    __m128i z0;
    __m128i z1;
    for (; size >= 32; in += 32, out += 32, size -= 32) {
        aegis_keystream(a, z0, z1);
        const __m128i m0 = load(in);
        const __m128i m1 = load(in + 16);
        store(out, _mm_xor_si128(m0, z0));
        store(out + 16, _mm_xor_si128(m1, z1));
        aegis_update(a, m0, m1);
    }
    if (size != 0) {
        alignas(16) Byte block[32] = {};
        std::memcpy(block, in, size);
        aegis_keystream(a, z0, z1);
        const __m128i m0 = load(block);
        const __m128i m1 = load(block + 16);
        store(block, _mm_xor_si128(m0, z0));
        store(block + 16, _mm_xor_si128(m1, z1));
        std::memcpy(out, block, size);
        aegis_update(a, m0, m1);
    }
}

// out null: only the state advances (to compute the tag) and no plaintext leaves the registers.
ZEPHYR_AES_TARGET void aegis_decrypt(Aegis& a, const Byte* in, std::size_t size, Byte* out) {
    __m128i z0;
    __m128i z1;
    for (; size >= 32; in += 32, size -= 32) {
        aegis_keystream(a, z0, z1);
        const __m128i m0 = _mm_xor_si128(load(in), z0);
        const __m128i m1 = _mm_xor_si128(load(in + 16), z1);
        if (out != nullptr) {
            store(out, m0);
            store(out + 16, m1);
            out += 32;
        }
        aegis_update(a, m0, m1);
    }
    if (size != 0) {
        alignas(16) Byte block[32] = {};
        std::memcpy(block, in, size);
        aegis_keystream(a, z0, z1);
        store(block, _mm_xor_si128(load(block), z0));
        store(block + 16, _mm_xor_si128(load(block + 16), z1));
        std::memset(block + size, 0, 32 - size);
        if (out != nullptr) std::memcpy(out, block, size);
        aegis_update(a, load(block), load(block + 16));
    }
}

ZEPHYR_AES_TARGET __m128i aegis_tag(Aegis& a, std::size_t aad_size, std::size_t size) {
    const __m128i t = _mm_xor_si128(
        a.s[2], _mm_set_epi64x(static_cast<long long>(size) * 8, static_cast<long long>(aad_size) * 8));
    for (int i = 0; i < 7; ++i) aegis_update(a, t, t);
    __m128i tag = a.s[0];
    for (int i = 1; i < 7; ++i) tag = _mm_xor_si128(tag, a.s[i]);
    return tag;
}

// Up to this size a message is decrypted once, into a buffer on the stack that is copied out if the tag is right. A
// larger one is read twice: once for the tag, once more to write it.
constexpr std::size_t kAegisOnePass = 4096;

}  // namespace

ZEPHYR_AES_TARGET void aegis_seal(const Byte* key, const Byte* nonce, const Byte* aad, std::size_t aad_size,
                                  const Byte* plain, std::size_t size, Byte* cipher, Byte* tag) noexcept {
    Aegis state;
    aegis_start(state, key, nonce, aad, aad_size);
    aegis_encrypt(state, plain, size, cipher);
    store(tag, aegis_tag(state, aad_size, size));
    crypto_wipe(&state, sizeof(state));
}

ZEPHYR_AES_TARGET bool aegis_open(const Byte* key, const Byte* nonce, const Byte* aad, std::size_t aad_size,
                                  const Byte* cipher, std::size_t size, const Byte* tag, Byte* plain) noexcept {
    Aegis state;
    aegis_start(state, key, nonce, aad, aad_size);
    bool authentic;
    if (size <= kAegisOnePass) {
        alignas(16) Byte held[kAegisOnePass];
        aegis_decrypt(state, cipher, size, held);
        const __m128i expected = aegis_tag(state, aad_size, size);
        authentic = _mm_movemask_epi8(_mm_cmpeq_epi8(expected, load(tag))) == 0xFFFF;
        if (authentic && size != 0) std::memcpy(plain, held, size);
        crypto_wipe(held, size);
    } else {
        Aegis again = state;
        aegis_decrypt(state, cipher, size, nullptr);
        const __m128i expected = aegis_tag(state, aad_size, size);
        authentic = _mm_movemask_epi8(_mm_cmpeq_epi8(expected, load(tag))) == 0xFFFF;
        if (authentic) aegis_decrypt(again, cipher, size, plain);
        crypto_wipe(&again, sizeof(again));
    }
    crypto_wipe(&state, sizeof(state));
    return authentic;
}

#endif  // ZEPHYR_AES_X86 || ZEPHYR_AES_ARM

}  // namespace zephyr::aes_gcm
