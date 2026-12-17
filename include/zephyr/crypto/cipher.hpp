#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <memory>
#include <optional>

#include "zephyr/core/types.hpp"

namespace zephyr {

inline constexpr std::size_t kTagSize = 16;

// Ids go on the wire (as bit id - 1 of the offer mask in the handshake). ChaCha20-Poly1305 is always available and is
// the fallback; AES-256-GCM needs hardware AES and is never emulated in software.
enum class CipherSuite : std::uint8_t {
    ChaCha20Poly1305 = 1,
    Aes256Gcm = 2,
    // No encryption. AuthOnly seals with a keyed BLAKE2b MAC (the 16-byte tag), the data stays readable. None sends the
    // data as is and a zero tag, and accepts any tag: nothing protects it. Chosen only by an explicit Protection.
    AuthOnly = 3,
    None = 4,
    // AEGIS-128L (draft-irtf-cfrg-aegis-aead-18), on hardware AES only. Still a draft, so it is offered only when asked
    // for (NodeConfig::enable_aegis).
    Aegis128L = 5,
};

inline constexpr std::uint8_t suite_bit(CipherSuite suite) noexcept {
    return static_cast<std::uint8_t>(1U << (static_cast<unsigned>(suite) - 1));
}

bool suite_available(CipherSuite suite) noexcept;

// Mask of the suites this machine can run; with allow_aes_gcm false, ChaCha20-Poly1305 only. The two suites without
// encryption are never in it: add them with plaintext_suites.
std::uint8_t supported_suites(bool allow_aes_gcm = true, bool allow_aegis = false) noexcept;
// The suite bits of a protection level, offered by a connection that asks for it.
std::uint8_t suites_for(Protection protection, bool allow_aes_gcm = true, bool allow_aegis = false) noexcept;

// How a session derives and renews its keys, asked for by the initiator and agreed in the handshake (signed, so it
// cannot be changed on the way).
//  - shift: epochs of 2^shift sequence units (nullopt: kRekeyShift). Each new epoch's key comes from the previous one by
//    a one-way function, and the old key is wiped. UDP needs at least kMinRekeyShift (the replay window); a stream
//    (TCP) may go down to 0: a new key for every packet.
//  - per_message: every packet is sealed with a key of its own, MK(n) = BLAKE2b(key = epoch key, "zephyr/mk" || n),
//    never used twice and independent of the epoch key and of the other messages. Learning one message key (by breaking
//    that one message) reveals that message only. It costs one BLAKE2b and one key setup per packet, and works for
//    UDP as it is: nothing depends on the order packets arrive in.
struct KeyPolicy {
    std::optional<unsigned> shift;
    bool per_message = false;

    friend bool operator==(const KeyPolicy&, const KeyPolicy&) = default;
};

// Key update (A8). Each direction's sequence space is cut into epochs of 2^kRekeyShift sequence units, and epoch e is
// sealed with its own key: K(e + 1) = BLAKE2b(key = K(e), "zephyr/ku" || e + 1 || suite), a one-way ratchet, so the
// epoch of a packet is implied by its (authenticated) sequence number and no message announces a key update. A frame
// takes 1 + length / 64 KiB sequence units, so one key protects at most about 2^22 packets and 2^38 bytes: below the
// AES-GCM limits of RFC 9001 (2^23 packets) and draft-irtf-cfrg-aead-limits (2^-57 advantage).
inline constexpr unsigned kRekeyShift = 22;
// The smallest epoch is the replay window, so a packet the window accepts is never older than the previous epoch.
inline constexpr unsigned kMinRekeyShift = 9;
// A session that reaches this many sequence units is closed rather than wrapped. It is never reached in practice.
inline constexpr std::uint64_t kSequenceLimit = std::uint64_t{1} << 62;

inline constexpr std::uint64_t sequence_units(std::uint64_t frame_length) noexcept { return 1 + (frame_length >> 16); }

// Failed authentications tolerated over a session's lifetime, across all keys (RFC 9001, section 6.6): past it the
// session is closed.
std::uint64_t integrity_limit(CipherSuite suite) noexcept;

namespace testing {
// Test hooks, so tests reach a key update or the integrity limit without sending 2^22 packets. The epoch length is
// read when a session installs its keys, and both ends must use the same value, which holds in one process. Never
// change them in production. A shift is clamped to [kMinRekeyShift, 62]; 0 restores kRekeyShift. A limit of 0
// restores the suite's own limit.
void set_rekey_shift(unsigned shift) noexcept;
void set_integrity_limit(std::uint64_t limit) noexcept;
// false keeps AES-256-GCM on its 128-bit path even when the CPU has VAES, so tests can compare the two. Returns whether
// the wide path is in use after the call.
bool set_wide_aes(bool enabled) noexcept;
}  // namespace testing

unsigned rekey_shift() noexcept;

#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4324)  // padding after the aligned AES context: intended
#endif

// The key of one epoch of one direction. Immutable once initialized, so a sealer outside the node lock can use it.
class CipherState {
public:
    CipherState() = default;
    CipherState(const CipherState&) = delete;
    CipherState& operator=(const CipherState&) = delete;
    ~CipherState();

    // Expands the key once; every seal and open of the epoch reuses it. A suite that is not available leaves the
    // state not ready. The state belongs to epoch 0 of a schedule with epochs of 2^shift sequence units.
    // first_sequence: where the key starts. 0, or the start of an epoch, for a key of the ratchet; any sequence for the
    // first key after a fresh key exchange (its epoch is the one that sequence falls in).
    void init(const std::array<Byte, 32>& key, CipherSuite suite = CipherSuite::ChaCha20Poly1305,
              unsigned shift = kRekeyShift, bool per_message = false, std::uint64_t first_sequence = 0) noexcept;
    // The key of the epoch after previous's.
    void derive(const CipherState& previous) noexcept;
    void wipe() noexcept;

    bool ready() const noexcept { return ready_; }
    CipherSuite suite() const noexcept { return suite_; }
    std::uint64_t epoch() const noexcept { return epoch_; }
    unsigned shift() const noexcept { return shift_; }
    bool per_message() const noexcept { return per_message_; }
    std::uint64_t first_sequence() const noexcept { return start_; }

    void seal(std::uint64_t sequence, BufferView associated, const Byte* plain, std::size_t size, Byte* cipher,
              Byte* tag) const noexcept;
    bool open(std::uint64_t sequence, BufferView associated, const Byte* cipher, std::size_t size, const Byte* tag,
              Byte* plain) const noexcept;

private:
    std::array<Byte, 32> key_{};
    alignas(16) std::array<Byte, 368> aes_{};
    CipherSuite suite_ = CipherSuite::ChaCha20Poly1305;
    std::uint64_t epoch_ = 0;
    std::uint64_t start_ = 0;
    unsigned shift_ = kRekeyShift;
    bool per_message_ = false;
    bool ready_ = false;
};

// The keys a sealer needs for the frames reserved so far: the current epoch's and, when one of the frames still
// belongs to it, the previous epoch's. Holding them keeps them alive after the sending side ratcheted further.
struct SealKeys {
    std::shared_ptr<const CipherState> current;
    std::shared_ptr<const CipherState> previous;

    const CipherState& for_sequence(std::uint64_t sequence) const noexcept {
        return previous && sequence < current->first_sequence() ? *previous : *current;
    }
    void seal(std::uint64_t sequence, BufferView associated, const Byte* plain, std::size_t size, Byte* cipher,
              Byte* tag) const noexcept {
        for_sequence(sequence).seal(sequence, associated, plain, size, cipher, tag);
    }
};

// Sending side of a session. Sequence numbers are reserved under the owner's lock; the ratchet moves when a frame
// starts a new epoch, and the old key is wiped once no SealKeys refers to it any more.
class SendKeys {
public:
    void init(const std::array<Byte, 32>& key, CipherSuite suite, const KeyPolicy& policy = {});
    bool ready() const noexcept { return current_ && current_->ready(); }
    CipherSuite suite() const noexcept { return current_->suite(); }
    std::uint64_t epoch() const noexcept { return current_ ? current_->epoch() : 0; }
    bool exhausted() const noexcept { return counter_ >= kSequenceLimit; }
    std::uint64_t counter() const noexcept { return counter_; }
    KeyPolicy policy() const noexcept { return {current_->shift(), current_->per_message()}; }

    // A fresh key exchange: the frames from sequence `from` on are sealed with the new key (the numbers in between, if
    // the counter is below it, are skipped), and the epochs go on from there by the same ratchet. The key in use becomes
    // the previous one, for the frames reserved before the switch and not sealed yet. A counter already past `from`
    // keeps going: the ratchet then moves to its epoch, as the receiver's does.
    void renew(const std::array<Byte, 32>& key, std::uint64_t from);

    // Rotation by time: the next sequence reserved starts the next epoch (the numbers in between are skipped, which the
    // receiver accepts: it follows the sequence, not a count). false when nothing was sent with the current key.
    bool rotate() noexcept {
        if (!current_ || counter_ <= current_->first_sequence()) return false;
        counter_ = (std::max)(counter_, next_epoch_at_);
        return true;
    }

    // Reserves the sequence of a frame of the given units. Never reused: a retransmission takes a new one.
    std::uint64_t next_sequence(std::uint64_t units = 1) {
        const std::uint64_t sequence = counter_;
        if (sequence >= next_epoch_at_) [[unlikely]] ratchet(sequence);
        counter_ = sequence + units;
        return sequence;
    }

    // Keys for frames reserved from oldest on (all of them older than the next reservation).
    SealKeys keys_for(std::uint64_t oldest) const {
        return {current_, previous_ && oldest < current_->first_sequence() ? previous_ : nullptr};
    }
    void seal(std::uint64_t sequence, BufferView associated, const Byte* plain, std::size_t size, Byte* cipher,
              Byte* tag) const noexcept {
        const CipherState& state = previous_ && sequence < current_->first_sequence() ? *previous_ : *current_;
        state.seal(sequence, associated, plain, size, cipher, tag);
    }

private:
    void ratchet(std::uint64_t sequence);

    std::shared_ptr<const CipherState> current_;
    std::shared_ptr<const CipherState> previous_;
    std::uint64_t counter_ = 0;
    std::uint64_t next_epoch_at_ = ~std::uint64_t{0};
};

// Receiving side of a session, used by the network thread only. It holds the current epoch's key, the keys of the
// kLookahead epochs after it (derived in advance, when the ratchet moves) and, until the replay window has moved past
// the start of the current epoch, the previous one for late datagrams. A datagram of any epoch held is checked with
// that epoch's key, and the ratchet moves forward, by several epochs if need be, only when its tag authenticates: a
// receiver that lost up to kLookahead - 1 whole epochs in a row catches up (A8). A forged datagram costs one tag check
// whatever epoch it claims, since nothing is derived on its behalf, cannot make the ratchet move, and it never moves
// back. Holding future keys costs no secrecy: they follow from the current key anyway.
class ReceiveKeys {
public:
    static constexpr unsigned kLookahead = 3;

    // first_sequence: where the schedule starts (0, or the switch point of a fresh key exchange).
    void init(const std::array<Byte, 32>& key, CipherSuite suite, const KeyPolicy& policy = {},
              std::uint64_t first_sequence = 0);
    void wipe() noexcept;
    bool ready() const noexcept { return current().ready(); }
    CipherSuite suite() const noexcept { return current().suite(); }
    std::uint64_t epoch() const noexcept { return epoch_; }
    unsigned shift() const noexcept { return shift_; }
    bool has_previous() const noexcept { return previous_; }

    // Checks the tag before any plaintext is written. On a stream (in order, sequence already checked against the
    // expected one) a large frame may have skipped whole epochs: they are derived on the way.
    bool open(std::uint64_t sequence, BufferView associated, const Byte* cipher, std::size_t size, const Byte* tag,
              Byte* plain, bool stream) noexcept;
    // Wipes the previous epoch's key once the lowest sequence still acceptable is past the start of the current epoch.
    void retire(std::uint64_t lowest_acceptable) noexcept {
        if (previous_ && lowest_acceptable >= current().first_sequence()) [[unlikely]] drop_previous();
    }

private:
    // Ring of the epochs epoch_ - 1 (while previous_) to epoch_ + kLookahead.
    static constexpr unsigned kSlots = kLookahead + 2;
    CipherState& slot(std::uint64_t epoch) noexcept { return slots_[epoch % kSlots]; }
    const CipherState& current() const noexcept { return slots_[epoch_ % kSlots]; }
    void advance() noexcept;
    void drop_previous() noexcept;

    std::array<CipherState, kSlots> slots_;
    std::uint64_t epoch_ = 0;
    unsigned shift_ = kRekeyShift;
    bool per_message_ = false;
    bool previous_ = false;
};

#if defined(_MSC_VER)
#pragma warning(pop)
#endif

class ReplayWindow {
public:
    static constexpr std::uint64_t kSize = 512;

    bool accepts(std::uint64_t sequence) const noexcept;
    void commit(std::uint64_t sequence) noexcept;
    // Sequences below this one are refused.
    std::uint64_t lowest_acceptable() const noexcept { return any_ && highest_ >= kSize ? highest_ - kSize + 1 : 0; }

private:
    bool test(std::uint64_t sequence) const noexcept;
    void set(std::uint64_t sequence, bool value) noexcept;

    std::array<std::uint64_t, kSize / 64> bits_{};
    std::uint64_t highest_ = 0;
    bool any_ = false;
};

static_assert((std::uint64_t{1} << kMinRekeyShift) >= ReplayWindow::kSize);

}  // namespace zephyr
