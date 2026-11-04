#pragma once

// Delta compression of snapshots against a baseline both sides hold (header only, no dependency on Node).
//
// delta_encode() turns a snapshot into the runs that differ from a baseline of any length; delta_decode() applies them.
// SnapshotEncoder / SnapshotDecoder add the bookkeeping of game-style state replication: the sender encodes against the
// newest snapshot the receiver acknowledged and falls back to a full snapshot when there is none (or when the delta is
// not smaller); the receiver keeps the last snapshots it decoded so it can answer which ones it has.
//
// Wire format of a delta: varint new size, then runs until the new size is reached: varint "same" (bytes copied from
// the baseline at the same offset), varint "literal" (bytes that follow). The varints are QUIC's.
// Wire format of a snapshot packet: u8 kind (0 full, 1 delta), u32 id, [u32 baseline id], payload; little endian.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <optional>
#include <span>
#include <vector>

#include "zephyr/core/endian.hpp"
#include "zephyr/core/result.hpp"
#include "zephyr/core/types.hpp"
#include "zephyr/pipeline/frames.hpp"

namespace zephyr::extras {

// Runs of at most this many equal bytes between two differences are cheaper to send as literals than as a skip.
inline constexpr std::size_t kDeltaMinSkip = 4;

inline std::vector<Byte> delta_encode(BufferView baseline, BufferView current) {
    std::vector<Byte> out;
    out.reserve(current.size() / 4 + 16);
    const auto put = [&out](std::uint64_t value) {
        Byte scratch[8];
        const Byte* end = frames::put_varint(scratch, value);
        (void)end;
        out.insert(out.end(), static_cast<const Byte*>(scratch), end);
    };
    put(current.size());

    const std::size_t common = std::min(baseline.size(), current.size());
    std::size_t position = 0;
    while (position < current.size()) {
        std::size_t same = 0;
        while (position + same < common && baseline[position + same] == current[position + same]) ++same;
        // Literal: until the next stretch of equal bytes long enough to be worth a skip.
        std::size_t literal_end = position + same;
        while (literal_end < current.size()) {
            if (literal_end < common && baseline[literal_end] == current[literal_end]) {
                std::size_t run = 0;
                while (literal_end + run < common && baseline[literal_end + run] == current[literal_end + run]) ++run;
                if (run > kDeltaMinSkip || literal_end + run == current.size()) break;
                literal_end += run;
            } else {
                ++literal_end;
            }
        }
        put(same);
        put(literal_end - (position + same));
        out.insert(out.end(), current.begin() + static_cast<std::ptrdiff_t>(position + same),
                   current.begin() + static_cast<std::ptrdiff_t>(literal_end));
        position = literal_end;
    }
    return out;
}

// max_size bounds the decoded snapshot, so a corrupt or hostile delta cannot ask for gigabytes.
inline Result<std::vector<Byte>> delta_decode(BufferView baseline, BufferView delta,
                                              std::size_t max_size = 16 * 1024 * 1024) {
    const Byte* cursor = delta.data();
    const Byte* end = cursor + delta.size();
    std::uint64_t size = 0;
    if (!frames::get_varint(cursor, end, size) || size > max_size) return Error::ProtocolViolation;
    std::vector<Byte> out;
    out.reserve(static_cast<std::size_t>(size));
    while (out.size() < size) {
        std::uint64_t same = 0;
        std::uint64_t literal = 0;
        if (!frames::get_varint(cursor, end, same) || !frames::get_varint(cursor, end, literal)) {
            return Error::ProtocolViolation;
        }
        if (same > size - out.size() || out.size() + same > baseline.size()) return Error::ProtocolViolation;
        out.insert(out.end(), baseline.begin() + static_cast<std::ptrdiff_t>(out.size()),
                   baseline.begin() + static_cast<std::ptrdiff_t>(out.size() + same));
        if (literal > size - out.size() || literal > static_cast<std::uint64_t>(end - cursor)) {
            return Error::ProtocolViolation;
        }
        out.insert(out.end(), cursor, cursor + literal);
        cursor += literal;
        if (same == 0 && literal == 0) return Error::ProtocolViolation;  // no progress
    }
    if (cursor != end) return Error::ProtocolViolation;
    return out;
}

// One sender per receiver. Keeps the last `history` snapshots it sent, so any of them can serve as a baseline.
class SnapshotEncoder {
public:
    explicit SnapshotEncoder(std::size_t history = 32) : history_(std::max<std::size_t>(history, 1)) {}

    // Encodes snapshot number `id` (strictly increasing) and remembers it. Returns the packet to send.
    std::vector<Byte> encode(std::uint32_t id, BufferView snapshot) {
        std::vector<Byte> packet;
        const Stored* baseline = acked_ ? find(*acked_) : nullptr;
        if (baseline != nullptr) {
            std::vector<Byte> delta = delta_encode(baseline->data, snapshot);
            if (delta.size() + 4 < snapshot.size()) {
                packet.resize(9);
                packet[0] = 1;
                store_le32(packet.data() + 1, id);
                store_le32(packet.data() + 5, baseline->id);
                packet.insert(packet.end(), delta.begin(), delta.end());
            }
        }
        if (packet.empty()) {
            packet.resize(5);
            packet[0] = 0;
            store_le32(packet.data() + 1, id);
            packet.insert(packet.end(), snapshot.begin(), snapshot.end());
        }
        sent_.push_back({id, std::vector<Byte>(snapshot.begin(), snapshot.end())});
        while (sent_.size() > history_) sent_.pop_front();
        return packet;
    }

    // The receiver confirms it holds snapshot `id`. Older or unknown ids are ignored.
    void acknowledge(std::uint32_t id) {
        if (find(id) == nullptr) return;
        if (!acked_ || static_cast<std::int32_t>(id - *acked_) > 0) acked_ = id;
    }

    std::optional<std::uint32_t> baseline() const noexcept { return acked_; }

private:
    struct Stored {
        std::uint32_t id;
        std::vector<Byte> data;
    };
    const Stored* find(std::uint32_t id) const {
        for (const Stored& s : sent_) {
            if (s.id == id) return &s;
        }
        return nullptr;
    }

    std::size_t history_;
    std::deque<Stored> sent_;
    std::optional<std::uint32_t> acked_;
};

class SnapshotDecoder {
public:
    struct Decoded {
        std::uint32_t id = 0;
        std::vector<Byte> snapshot;
    };

    explicit SnapshotDecoder(std::size_t history = 32, std::size_t max_size = 16 * 1024 * 1024)
        : history_(std::max<std::size_t>(history, 1)), max_size_(max_size) {}

    // Fails when the packet is malformed or its baseline is no longer (or was never) held. The caller then asks for
    // a full snapshot, simply by not acknowledging: the sender keeps encoding against the last acknowledged one.
    Result<Decoded> decode(BufferView packet) {
        if (packet.size() < 5) return Error::ProtocolViolation;
        Decoded out;
        out.id = load_le32(packet.data() + 1);
        if (packet[0] == 0) {
            if (packet.size() - 5 > max_size_) return Error::ProtocolViolation;
            out.snapshot.assign(packet.begin() + 5, packet.end());
        } else if (packet[0] == 1) {
            if (packet.size() < 9) return Error::ProtocolViolation;
            const std::uint32_t baseline_id = load_le32(packet.data() + 5);
            const std::vector<Byte>* baseline = find(baseline_id);
            if (baseline == nullptr) return Error::ProtocolViolation;
            auto decoded = delta_decode(*baseline, packet.subspan(9), max_size_);
            if (!decoded) return decoded.error();
            out.snapshot = std::move(decoded.value());
        } else {
            return Error::ProtocolViolation;
        }
        held_.push_back({out.id, out.snapshot});
        while (held_.size() > history_) held_.pop_front();
        return out;
    }

private:
    struct Stored {
        std::uint32_t id;
        std::vector<Byte> data;
    };
    const std::vector<Byte>* find(std::uint32_t id) const {
        for (const Stored& s : held_) {
            if (s.id == id) return &s.data;
        }
        return nullptr;
    }

    std::size_t history_;
    std::size_t max_size_;
    std::deque<Stored> held_;
};

}  // namespace zephyr::extras
