#include "aes_gcm.hpp"

#include <algorithm>
#include <cstring>

#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)
#define ZEPHYR_AES_X86 1
#include <immintrin.h>
#if defined(_MSC_VER)
#include <intrin.h>
#else
#include <cpuid.h>
#endif
#endif

namespace zephyr::aes_gcm {

#ifndef ZEPHYR_AES_X86

bool available() noexcept { return false; }
void init(Byte*, const Byte*) noexcept {}
void seal(const Byte*, const Byte*, const Byte*, std::size_t, const Byte*, std::size_t, Byte*, Byte*) noexcept {}
bool open(const Byte*, const Byte*, const Byte*, std::size_t, const Byte*, std::size_t, const Byte*, Byte*) noexcept {
    return false;
}

#else

// Only these functions are compiled for the AES instructions, so the rest of the library stays runnable on any CPU.
#if defined(_MSC_VER)
#define ZEPHYR_AES_TARGET
#else
#define ZEPHYR_AES_TARGET __attribute__((target("aes,pclmul,ssse3,sse4.1")))
#endif

namespace {

struct Context {
    __m128i round_key[15];
    __m128i power[4];  // H^1..H^4, byte-reversed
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

// Absorbs size bytes, zero-padding the last block; four blocks share one reduction.
ZEPHYR_AES_TARGET __m128i absorb(const Context& context, __m128i state, const Byte* data, std::size_t size) {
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

// The context lives in a 16-byte aligned buffer owned by the caller (CipherState::aes_), laid out as Context: read it
// in place instead of copying its 304 bytes on every call.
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
    context.power[3] = multiply_reduce(context.power[2], hash_key);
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

#endif  // ZEPHYR_AES_X86

}  // namespace zephyr::aes_gcm
