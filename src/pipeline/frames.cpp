#include "zephyr/pipeline/frames.hpp"

#include "zephyr/core/endian.hpp"

namespace zephyr::frames {

Byte* put_varint(Byte* out, std::uint64_t value) noexcept {
    const std::size_t size = varint_size(value);
    const unsigned prefix = size == 1 ? 0 : size == 2 ? 1 : size == 4 ? 2 : 3;
    for (std::size_t i = 0; i < size; ++i) out[i] = static_cast<Byte>(value >> (8 * (size - 1 - i)));
    out[0] = static_cast<Byte>((out[0] & 0x3F) | (prefix << 6));
    return out + size;
}

bool get_varint(const Byte*& in, const Byte* end, std::uint64_t& value) noexcept {
    if (in >= end) return false;
    const std::size_t size = std::size_t{1} << (in[0] >> 6);
    if (static_cast<std::size_t>(end - in) < size) return false;
    std::uint64_t v = in[0] & 0x3F;
    for (std::size_t i = 1; i < size; ++i) v = (v << 8) | in[i];
    value = v;
    in += size;
    return true;
}

Byte* write_message(Byte* out, const Message& message) noexcept {
    *out++ = static_cast<Byte>(kMessage | message.flags);
    *out++ = message.channel;
    if (has_id(message.flags)) {
        store_le32(out, message.id);
        out += 4;
    }
    if (message.flags & flags::kFragment) {
        store_le16(out, message.index);
        store_le16(out + 2, message.count);
        store_le32(out + 4, message.offset);
        out += 8;
    }
    if (message.flags & flags::kToEnd) return out;
    return put_varint(out, message.length);
}

std::size_t ack_size(const AckRange* ranges, std::size_t count, std::uint64_t delay_us) noexcept {
    std::size_t size = 1 + varint_size(ranges[0].high) + varint_size(delay_us) + varint_size(count - 1) +
                       varint_size(ranges[0].high - ranges[0].low);
    for (std::size_t i = 1; i < count; ++i) {
        size += varint_size(ranges[i - 1].low - ranges[i].high - 2) + varint_size(ranges[i].high - ranges[i].low);
    }
    return size;
}

Byte* write_ack(Byte* out, const AckRange* ranges, std::size_t count, std::uint64_t delay_us) noexcept {
    *out++ = kAck;
    out = put_varint(out, ranges[0].high);
    out = put_varint(out, delay_us);
    out = put_varint(out, count - 1);
    out = put_varint(out, ranges[0].high - ranges[0].low);
    for (std::size_t i = 1; i < count; ++i) {
        out = put_varint(out, ranges[i - 1].low - ranges[i].high - 2);
        out = put_varint(out, ranges[i].high - ranges[i].low);
    }
    return out;
}

bool Reader::next() noexcept {
    if (failed_ || cursor_ == end_) return false;
    const std::uint8_t type = *cursor_++;
    bool ok = false;
    if (type == kAck) {
        ok = read_ack();
    } else if ((type & kTypeMask) == kMessage) {
        ok = read_message(type);
    }
    if (!ok) failed_ = true;
    return ok;
}

bool Reader::read_message(std::uint8_t type) noexcept {
    Message& m = message_;
    m = Message{};
    m.flags = type & static_cast<std::uint8_t>(~kTypeMask);
    if (m.flags & ~flags::kKnown) return false;
    const bool reliable = (m.flags & flags::kReliable) != 0;
    if ((m.flags & flags::kUnordered) && !reliable) return false;
    if ((m.flags & flags::kSequenced) && reliable) return false;

    const std::size_t fixed = 1 + (has_id(m.flags) ? 4 : 0) + ((m.flags & flags::kFragment) ? 8 : 0);
    if (static_cast<std::size_t>(end_ - cursor_) < fixed) return false;
    m.channel = *cursor_++;
    if (has_id(m.flags)) {
        m.id = load_le32(cursor_);
        cursor_ += 4;
    }
    if (m.flags & flags::kFragment) {
        m.index = load_le16(cursor_);
        m.count = load_le16(cursor_ + 2);
        m.offset = load_le32(cursor_ + 4);
        cursor_ += 8;
        if (m.count == 0 || m.count > kMaxPieces || m.index >= m.count) return false;
    }
    std::uint64_t length = static_cast<std::uint64_t>(end_ - cursor_);
    if (!(m.flags & flags::kToEnd) &&
        (!get_varint(cursor_, end_, length) || length > static_cast<std::uint64_t>(end_ - cursor_))) {
        return false;
    }
    m.length = static_cast<std::uint32_t>(length);
    m.data = cursor_;
    cursor_ += length;
    kind_ = Kind::Message;
    return true;
}

bool Reader::read_ack() noexcept {
    Ack& a = ack_;
    std::uint64_t largest = 0;
    std::uint64_t extra = 0;
    std::uint64_t first = 0;
    if (!get_varint(cursor_, end_, largest) || !get_varint(cursor_, end_, a.delay_us) ||
        !get_varint(cursor_, end_, extra) || !get_varint(cursor_, end_, first)) {
        return false;
    }
    if (extra >= kMaxAckRanges || first > largest) return false;
    a.count = static_cast<std::size_t>(extra) + 1;
    a.ranges[0] = {largest - first, largest};
    for (std::size_t i = 1; i < a.count; ++i) {
        std::uint64_t gap = 0;
        std::uint64_t range = 0;
        if (!get_varint(cursor_, end_, gap) || !get_varint(cursor_, end_, range)) return false;
        const std::uint64_t below = a.ranges[i - 1].low;
        if (below < gap + 2) return false;
        const std::uint64_t high = below - gap - 2;
        if (range > high) return false;
        a.ranges[i] = {high - range, high};
    }
    kind_ = Kind::Ack;
    return true;
}

}  // namespace zephyr::frames
