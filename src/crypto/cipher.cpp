#include "zephyr/crypto/cipher.hpp"

#include <algorithm>
#include <atomic>
#include <cstring>

#include "aes_gcm.hpp"
#include "monocypher.h"
#include "zephyr/core/endian.hpp"

namespace zephyr {

namespace {

constexpr char kRekeyLabel[] = "zephyr/ku";
constexpr char kMessageLabel[] = "zephyr/mk";

std::atomic<unsigned> g_rekey_shift{0};
std::atomic<std::uint64_t> g_integrity_limit{0};

std::array<Byte, 12> make_nonce(std::uint64_t sequence) noexcept {
    std::array<Byte, 12> nonce{};
    store_le64(nonce.data() + 4, sequence);
    return nonce;
}

// AEGIS-128L takes a 128-bit nonce: the same sequence, behind eight zero bytes.
std::array<Byte, 16> make_wide_nonce(std::uint64_t sequence) noexcept {
    std::array<Byte, 16> nonce{};
    store_le64(nonce.data() + 8, sequence);
    return nonce;
}

}  // namespace

bool suite_available(CipherSuite suite) noexcept {
    switch (suite) {
        case CipherSuite::ChaCha20Poly1305:
            return true;
        case CipherSuite::Aes256Gcm:
        case CipherSuite::Aegis128L:
            return aes_gcm::available();
        case CipherSuite::AuthOnly:
        case CipherSuite::None:
            return true;
    }
    return false;
}

std::uint8_t suites_for(Protection protection, bool allow_aes_gcm, bool allow_aegis) noexcept {
    switch (protection) {
        case Protection::Encrypted: return supported_suites(allow_aes_gcm, allow_aegis);
        case Protection::Authenticated: return suite_bit(CipherSuite::AuthOnly);
        case Protection::None: return suite_bit(CipherSuite::None);
    }
    return 0;
}

std::uint8_t supported_suites(bool allow_aes_gcm, bool allow_aegis) noexcept {
    std::uint8_t mask = suite_bit(CipherSuite::ChaCha20Poly1305);
    if (allow_aes_gcm && suite_available(CipherSuite::Aes256Gcm)) mask |= suite_bit(CipherSuite::Aes256Gcm);
    if (allow_aegis && suite_available(CipherSuite::Aegis128L)) mask |= suite_bit(CipherSuite::Aegis128L);
    return mask;
}

std::uint64_t integrity_limit(CipherSuite suite) noexcept {
    if (const std::uint64_t forced = g_integrity_limit.load(std::memory_order_relaxed); forced != 0) return forced;
    if (suite == CipherSuite::None) return ~std::uint64_t{0};  // nothing to forge: any tag is accepted
    return suite == CipherSuite::Aes256Gcm ? std::uint64_t{1} << 52 : std::uint64_t{1} << 36;
}

namespace testing {

void set_rekey_shift(unsigned shift) noexcept {
    if (shift != 0) shift = std::clamp(shift, kMinRekeyShift, 62U);
    g_rekey_shift.store(shift, std::memory_order_relaxed);
}

void set_integrity_limit(std::uint64_t limit) noexcept { g_integrity_limit.store(limit, std::memory_order_relaxed); }

bool set_wide_aes(bool enabled) noexcept { return aes_gcm::set_wide(enabled); }

}  // namespace testing

unsigned rekey_shift() noexcept {
    const unsigned forced = g_rekey_shift.load(std::memory_order_relaxed);
    return forced != 0 ? forced : kRekeyShift;
}

CipherState::~CipherState() { wipe(); }

void CipherState::wipe() noexcept {
    crypto_wipe(key_.data(), key_.size());
    crypto_wipe(aes_.data(), aes_.size());
    ready_ = false;
}

void CipherState::init(const std::array<Byte, 32>& key, CipherSuite suite, unsigned shift, bool per_message,
                       std::uint64_t first_sequence) noexcept {
    ready_ = false;
    if (!suite_available(suite)) return;
    key_ = key;
    suite_ = suite;
    if (suite == CipherSuite::Aes256Gcm) aes_gcm::init(aes_.data(), key_.data());
    epoch_ = first_sequence >> shift;
    start_ = first_sequence;
    shift_ = shift;
    per_message_ = per_message;
    ready_ = true;
}

void CipherState::derive(const CipherState& previous) noexcept {
    std::array<Byte, sizeof(kRekeyLabel) - 1 + 9> input{};
    std::memcpy(input.data(), kRekeyLabel, sizeof(kRekeyLabel) - 1);
    store_le64(input.data() + sizeof(kRekeyLabel) - 1, previous.epoch_ + 1);
    input.back() = static_cast<Byte>(previous.suite_);
    std::array<Byte, 32> key{};
    crypto_blake2b_keyed(key.data(), key.size(), previous.key_.data(), previous.key_.size(), input.data(),
                         input.size());
    init(key, previous.suite_, previous.shift_, previous.per_message_);
    epoch_ = previous.epoch_ + 1;
    start_ = epoch_ << shift_;
    ready_ = ready_ && previous.ready_;
    crypto_wipe(key.data(), key.size());
}

// The tag of CipherSuite::AuthOnly: BLAKE2b keyed with the session key over nonce, associated data and data, 16 bytes.
// The associated data is the packet header, so the header is covered as well.
static void mac_tag(const std::array<Byte, 32>& key, const std::array<Byte, 12>& nonce, BufferView associated,
                    const Byte* data, std::size_t size, Byte* tag) noexcept {
    crypto_blake2b_ctx context;
    crypto_blake2b_keyed_init(&context, kTagSize, key.data(), key.size());
    crypto_blake2b_update(&context, nonce.data(), nonce.size());
    crypto_blake2b_update(&context, associated.data(), associated.size());
    crypto_blake2b_update(&context, data, size);
    crypto_blake2b_final(&context, tag);
    crypto_wipe(&context, sizeof(context));
}

// The key of one packet (KeyPolicy::per_message): one-way from the epoch key and the sequence, so it says nothing about
// the epoch key or any other packet's key.
static void message_key(const std::array<Byte, 32>& key, std::uint64_t sequence, std::array<Byte, 32>& out) noexcept {
    std::array<Byte, sizeof(kMessageLabel) - 1 + 8> input{};
    std::memcpy(input.data(), kMessageLabel, sizeof(kMessageLabel) - 1);
    store_le64(input.data() + sizeof(kMessageLabel) - 1, sequence);
    crypto_blake2b_keyed(out.data(), out.size(), key.data(), key.size(), input.data(), input.size());
}

void CipherState::seal(std::uint64_t sequence, BufferView associated, const Byte* plain, std::size_t size,
                       Byte* cipher, Byte* tag) const noexcept {
    if (per_message_ && suite_ != CipherSuite::None) {
        std::array<Byte, 32> key{};
        message_key(key_, sequence, key);
        CipherState one;
        one.init(key, suite_, shift_, false);
        crypto_wipe(key.data(), key.size());
        one.seal(sequence, associated, plain, size, cipher, tag);
        return;
    }
    const auto nonce = make_nonce(sequence);
    if (suite_ == CipherSuite::None || suite_ == CipherSuite::AuthOnly) {
        if (cipher != plain && size > 0) std::memmove(cipher, plain, size);
        if (suite_ == CipherSuite::None) {
            std::memset(tag, 0, kTagSize);
        } else {
            mac_tag(key_, nonce, associated, cipher, size, tag);
        }
        return;
    }
    if (suite_ == CipherSuite::Aes256Gcm) {
        aes_gcm::seal(aes_.data(), nonce.data(), associated.data(), associated.size(), plain, size, cipher, tag);
        return;
    }
    if (suite_ == CipherSuite::Aegis128L) {
        // The first half of the 32-byte session key, which is the output of a PRF.
        aes_gcm::aegis_seal(key_.data(), make_wide_nonce(sequence).data(), associated.data(), associated.size(), plain,
                            size, cipher, tag);
        return;
    }
    crypto_aead_ctx context;
    crypto_aead_init_ietf(&context, key_.data(), nonce.data());
    crypto_aead_write(&context, cipher, tag, associated.data(), associated.size(), plain, size);
    crypto_wipe(&context, sizeof(context));
}

bool CipherState::open(std::uint64_t sequence, BufferView associated, const Byte* cipher, std::size_t size,
                       const Byte* tag, Byte* plain) const noexcept {
    if (per_message_ && suite_ != CipherSuite::None) {
        std::array<Byte, 32> key{};
        message_key(key_, sequence, key);
        CipherState one;
        one.init(key, suite_, shift_, false);
        crypto_wipe(key.data(), key.size());
        return one.open(sequence, associated, cipher, size, tag, plain);
    }
    const auto nonce = make_nonce(sequence);
    if (suite_ == CipherSuite::None || suite_ == CipherSuite::AuthOnly) {
        if (suite_ == CipherSuite::AuthOnly) {
            Byte expected[kTagSize];
            mac_tag(key_, nonce, associated, cipher, size, expected);
            const bool authentic = crypto_verify16(expected, tag) == 0;
            crypto_wipe(expected, sizeof(expected));
            if (!authentic) return false;
        }
        if (plain != cipher && size > 0) std::memmove(plain, cipher, size);
        return true;
    }
    if (suite_ == CipherSuite::Aes256Gcm) {
        return aes_gcm::open(aes_.data(), nonce.data(), associated.data(), associated.size(), cipher, size, tag,
                             plain);
    }
    if (suite_ == CipherSuite::Aegis128L) {
        return aes_gcm::aegis_open(key_.data(), make_wide_nonce(sequence).data(), associated.data(), associated.size(),
                                   cipher, size, tag, plain);
    }
    crypto_aead_ctx context;
    crypto_aead_init_ietf(&context, key_.data(), nonce.data());
    const bool authentic =
        crypto_aead_read(&context, plain, tag, associated.data(), associated.size(), cipher, size) == 0;
    crypto_wipe(&context, sizeof(context));
    return authentic;
}

void SendKeys::init(const std::array<Byte, 32>& key, CipherSuite suite, const KeyPolicy& policy) {
    auto state = std::make_shared<CipherState>();
    state->init(key, suite, policy.shift.value_or(rekey_shift()), policy.per_message);
    next_epoch_at_ = std::uint64_t{1} << state->shift();
    current_ = std::move(state);
    previous_.reset();
    counter_ = 0;
}

void SendKeys::renew(const std::array<Byte, 32>& key, std::uint64_t from) {
    const CipherState& old = *current_;
    auto state = std::make_shared<CipherState>();
    state->init(key, old.suite(), old.shift(), old.per_message(), from);
    previous_ = std::move(current_);
    current_ = std::move(state);
    counter_ = (std::max)(counter_, from);
    next_epoch_at_ = (current_->epoch() + 1) << current_->shift();
}

// Moves to the epoch of sequence, which may be several epochs ahead after a large stream frame. The key of the epoch
// the last reserved frame used becomes the previous one; older keys are dropped here, and wiped by the last holder.
void SendKeys::ratchet(std::uint64_t sequence) {
    const unsigned shift = current_->shift();
    const std::uint64_t target = sequence >> shift;
    std::shared_ptr<const CipherState> last = current_;
    std::shared_ptr<const CipherState> state = current_;
    while (state->epoch() < target) {
        auto next = std::make_shared<CipherState>();
        next->derive(*state);
        state = std::move(next);
    }
    previous_ = std::move(last);
    current_ = std::move(state);
    next_epoch_at_ = (target + 1) << shift;
}

void ReceiveKeys::wipe() noexcept {
    for (CipherState& state : slots_) state.wipe();
    previous_ = false;
}

void ReceiveKeys::init(const std::array<Byte, 32>& key, CipherSuite suite, const KeyPolicy& policy,
                       std::uint64_t first_sequence) {
    wipe();
    shift_ = policy.shift.value_or(rekey_shift());
    per_message_ = policy.per_message;
    epoch_ = first_sequence >> shift_;
    slot(epoch_).init(key, suite, shift_, per_message_, first_sequence);
    for (std::uint64_t e = 1; e <= kLookahead; ++e) slot(epoch_ + e).derive(slot(epoch_ + e - 1));
}

// The next epoch becomes the current one, the current one the previous one, and the slot of the epoch two back takes
// the key kLookahead epochs after the new current one.
void ReceiveKeys::advance() noexcept {
    ++epoch_;
    slot(epoch_ + kLookahead).derive(slot(epoch_ + kLookahead - 1));
    previous_ = true;
}

void ReceiveKeys::drop_previous() noexcept {
    slot(epoch_ + kSlots - 1).wipe();  // epoch_ - 1
    previous_ = false;
}

bool ReceiveKeys::open(std::uint64_t sequence, BufferView associated, const Byte* cipher, std::size_t size,
                       const Byte* tag, Byte* plain, bool stream) noexcept {
    const std::uint64_t epoch = sequence >> shift_;
    if (epoch == epoch_) [[likely]] {
        return current().open(sequence, associated, cipher, size, tag, plain);
    }
    if (stream) {
        // The sequence is the expected one, so the epochs in between were skipped by a large frame, never forged.
        if (epoch < epoch_) return false;
        while (epoch_ < epoch) advance();
        return current().open(sequence, associated, cipher, size, tag, plain);
    }
    if (epoch > epoch_ && epoch - epoch_ <= kLookahead) {
        // Usually the next epoch; further when whole epochs were lost. The key was derived in advance, so a forged
        // datagram costs the same tag check as any other, and only an authentic one moves the ratchet.
        if (!slot(epoch).open(sequence, associated, cipher, size, tag, plain)) return false;
        while (epoch_ < epoch) advance();
        return true;
    }
    if (previous_ && epoch + 1 == epoch_) {
        return slot(epoch).open(sequence, associated, cipher, size, tag, plain);
    }
    return false;
}

bool ReplayWindow::test(std::uint64_t sequence) const noexcept {
    const std::uint64_t slot = sequence % kSize;
    return (bits_[slot / 64] >> (slot % 64)) & 1U;
}

void ReplayWindow::set(std::uint64_t sequence, bool value) noexcept {
    const std::uint64_t slot = sequence % kSize;
    const std::uint64_t mask = std::uint64_t{1} << (slot % 64);
    if (value) {
        bits_[slot / 64] |= mask;
    } else {
        bits_[slot / 64] &= ~mask;
    }
}

bool ReplayWindow::accepts(std::uint64_t sequence) const noexcept {
    if (!any_ || sequence > highest_) return true;
    if (highest_ - sequence >= kSize) return false;
    return !test(sequence);
}

void ReplayWindow::commit(std::uint64_t sequence) noexcept {
    if (!any_ || sequence > highest_) {
        if (!any_ || sequence - highest_ >= kSize) {
            bits_.fill(0);
        } else {
            for (std::uint64_t s = highest_ + 1; s < sequence; ++s) set(s, false);
        }
        any_ = true;
        highest_ = sequence;
    }
    set(sequence, true);
}

}  // namespace zephyr
