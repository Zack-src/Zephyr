#include "zephyr/crypto/cipher.hpp"

#include "monocypher.h"
#include "zephyr/core/endian.hpp"

namespace zephyr {

namespace {

std::array<Byte, 12> make_nonce(std::uint64_t sequence) noexcept {
    std::array<Byte, 12> nonce{};
    store_le64(nonce.data() + 4, sequence);
    return nonce;
}

}  // namespace

CipherState::~CipherState() { crypto_wipe(key_.data(), key_.size()); }

void CipherState::init(const std::array<Byte, 32>& key) noexcept {
    key_ = key;
    counter_ = 0;
    ready_ = true;
}

void CipherState::seal(std::uint64_t sequence, BufferView associated, const Byte* plain, std::size_t size,
                       Byte* cipher, Byte* tag) const noexcept {
    const auto nonce = make_nonce(sequence);
    crypto_aead_ctx context;
    crypto_aead_init_ietf(&context, key_.data(), nonce.data());
    crypto_aead_write(&context, cipher, tag, associated.data(), associated.size(), plain, size);
    crypto_wipe(&context, sizeof(context));
}

bool CipherState::open(std::uint64_t sequence, BufferView associated, const Byte* cipher, std::size_t size,
                       const Byte* tag, Byte* plain) const noexcept {
    const auto nonce = make_nonce(sequence);
    crypto_aead_ctx context;
    crypto_aead_init_ietf(&context, key_.data(), nonce.data());
    const bool authentic =
        crypto_aead_read(&context, plain, tag, associated.data(), associated.size(), cipher, size) == 0;
    crypto_wipe(&context, sizeof(context));
    return authentic;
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
