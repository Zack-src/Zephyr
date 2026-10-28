#pragma once

// Wire protocol shared by zephyr_probe (tester) and zephyr_probe_server (remote endpoint).
//
// Zephyr keeps message boundaries on both transports, so the payload after this 16-byte header is delivered as one
// block. Control messages travel on channel 1 and are always reliable; stream data travels on channel 0.
//
// All integers are little-endian.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "zephyr/core/endian.hpp"
#include "zephyr/core/types.hpp"
#include "zephyr/node.hpp"

namespace probe {

using zephyr::Byte;
using zephyr::load_le16;
using zephyr::load_le32;
using zephyr::load_le64;
using zephyr::store_le16;
using zephyr::store_le32;
using zephyr::store_le64;

inline constexpr std::uint32_t kMagic = 0x3150425Au;  // "ZPB1"
inline constexpr std::uint16_t kVersion = 2;
inline constexpr std::size_t kHeaderSize = 16;
inline constexpr std::uint8_t kControlChannel = 1;
inline constexpr std::uint8_t kDataChannel = 0;
inline constexpr std::size_t kStreamPrefix = 12;  // message index (u32) + FNV-1a of the data (u64)
inline constexpr std::size_t kStreamSpecSize = 24;
inline constexpr std::size_t kStreamReportSize = 96;
inline constexpr std::size_t kMaxName = 128;

// Features advertised in Hello / HelloAck.
inline constexpr std::uint32_t kFeatureReverse = 1u << 0;

enum class Type : std::uint8_t {
    Hello = 1,
    HelloAck = 2,
    Ping = 3,
    Pong = 4,
    Echo = 5,
    EchoReply = 6,
    StreamBegin = 7,
    StreamData = 8,
    StreamEnd = 9,
    StreamReady = 10,
    Report = 11,
    ReverseBegin = 12,
    Bye = 13,
    ProbeError = 14,
    SceneBegin = 15,
    SceneReady = 16,
    SceneState = 17,
    SceneEnd = 18,
    SceneReport = 19,
};

struct Header {
    Type type = Type::Hello;
    std::uint8_t flags = 0;
    std::uint32_t test = 0;
    std::uint32_t length = 0;
};

inline void write_header(Byte* out, Type type, std::uint8_t flags, std::uint32_t test, std::uint32_t length) noexcept {
    store_le32(out, kMagic);
    out[4] = static_cast<Byte>(type);
    out[5] = flags;
    out[6] = 0;
    out[7] = 0;
    store_le32(out + 8, test);
    store_le32(out + 12, length);
}

inline std::vector<Byte> frame(Type type, std::uint8_t flags, std::uint32_t test, std::span<const Byte> payload) {
    std::vector<Byte> out(kHeaderSize + payload.size());
    write_header(out.data(), type, flags, test, static_cast<std::uint32_t>(payload.size()));
    if (!payload.empty()) std::memcpy(out.data() + kHeaderSize, payload.data(), payload.size());
    return out;
}

inline bool unframe(std::span<const Byte> message, Header& header) noexcept {
    if (message.size() < kHeaderSize) return false;
    if (load_le32(message.data()) != kMagic) return false;
    const std::uint32_t length = load_le32(message.data() + 12);
    if (length != message.size() - kHeaderSize) return false;
    header.type = static_cast<Type>(message[4]);
    header.flags = message[5];
    header.test = load_le32(message.data() + 8);
    header.length = length;
    return true;
}

class Writer {
public:
    explicit Writer(std::size_t reserve = 0) { data_.reserve(reserve); }

    void u8(std::uint8_t value) { data_.push_back(static_cast<Byte>(value)); }
    void u16(std::uint16_t value) {
        Byte scratch[2];
        store_le16(scratch, value);
        data_.insert(data_.end(), scratch, scratch + 2);
    }
    void u32(std::uint32_t value) {
        Byte scratch[4];
        store_le32(scratch, value);
        data_.insert(data_.end(), scratch, scratch + 4);
    }
    void u64(std::uint64_t value) {
        Byte scratch[8];
        store_le64(scratch, value);
        data_.insert(data_.end(), scratch, scratch + 8);
    }
    void bytes(std::span<const Byte> value) { data_.insert(data_.end(), value.begin(), value.end()); }
    void text(std::string_view value) {
        bytes(std::span<const Byte>(reinterpret_cast<const Byte*>(value.data()), value.size()));
    }

    std::span<const Byte> view() const { return data_; }
    std::vector<Byte> take() { return std::move(data_); }

private:
    std::vector<Byte> data_;
};

class Reader {
public:
    explicit Reader(std::span<const Byte> data) : data_(data) {}

    bool u8(std::uint8_t& value) {
        if (left() < 1) return false;
        value = data_[at_++];
        return true;
    }
    bool u16(std::uint16_t& value) {
        if (left() < 2) return false;
        value = load_le16(data_.data() + at_);
        at_ += 2;
        return true;
    }
    bool u32(std::uint32_t& value) {
        if (left() < 4) return false;
        value = load_le32(data_.data() + at_);
        at_ += 4;
        return true;
    }
    bool u64(std::uint64_t& value) {
        if (left() < 8) return false;
        value = load_le64(data_.data() + at_);
        at_ += 8;
        return true;
    }
    bool bytes(std::span<Byte> out) {
        if (left() < out.size()) return false;
        if (!out.empty()) std::memcpy(out.data(), data_.data() + at_, out.size());
        at_ += out.size();
        return true;
    }
    bool skip(std::size_t count) {
        if (left() < count) return false;
        at_ += count;
        return true;
    }
    bool text(std::string& out, std::size_t count) {
        if (left() < count) return false;
        out.assign(reinterpret_cast<const char*>(data_.data() + at_), count);
        at_ += count;
        return true;
    }

    std::span<const Byte> rest() const { return data_.subspan(at_); }
    std::size_t left() const { return data_.size() - at_; }
    std::size_t position() const { return at_; }

private:
    std::span<const Byte> data_;
    std::size_t at_ = 0;
};

inline std::uint64_t fnv1a(std::span<const Byte> data) noexcept {
    std::uint64_t hash = 1469598103934665603ull;
    for (const Byte value : data) {
        hash ^= value;
        hash *= 1099511628211ull;
    }
    return hash;
}

// pattern 0 = incompressible (xorshift), 1 = text-like, 2 = zeros.
//
// Pattern 1 mimics log lines rather than a repeating string: a 78-byte loop compresses 200:1 with LZ4, which turns
// every 256 KiB read from the wire into tens of megabytes of delivered messages and makes the throughput tests
// measure the allocator instead of the link. Mixing words and numbers keeps the ratio around 2:1, like real text.
inline void fill_pattern(std::span<Byte> out, std::uint8_t pattern, std::uint32_t seed) {
    switch (pattern) {
        case 1: {
            static constexpr const char* kWords[] = {
                "peer",  "stream", "probe",  "socket", "packet", "window",   "latency",   "report",
                "check", "buffer", "session", "chan",  "ack",    "retrans",  "payload",   "measure",
            };
            static constexpr const char* kSeparators[] = {": ", "=", " | ", ", ", " -> "};
            constexpr std::uint32_t kWordsCount = sizeof(kWords) / sizeof(kWords[0]);
            constexpr std::uint32_t kSeparatorsCount = sizeof(kSeparators) / sizeof(kSeparators[0]);
            std::uint32_t x = (seed | 1u) ^ 0x9E3779B9u;
            std::uint8_t line[96];
            std::size_t at = 0;
            while (at < out.size()) {
                auto next = [&x] {
                    x ^= x << 13;
                    x ^= x >> 17;
                    x ^= x << 5;
                    return x;
                };
                const std::uint32_t a = next();
                const std::uint32_t b = next();
                const std::uint32_t c = next();
                const int length = std::snprintf(
                    reinterpret_cast<char*>(line), sizeof(line), "%s%s%s%u %s%u\n", kWords[a % kWordsCount],
                    kSeparators[b % kSeparatorsCount], kWords[c % kWordsCount], (b >> 8) % 100000u,
                    kSeparators[(c >> 4) % kSeparatorsCount], (c >> 16) % 1000u);
                const std::size_t take = std::min(static_cast<std::size_t>(length), out.size() - at);
                std::memcpy(out.data() + at, line, take);
                at += take;
            }
            break;
        }
        case 2:
            std::fill(out.begin(), out.end(), Byte{0});
            break;
        default: {
            std::uint32_t x = (seed | 1u) ^ 0x9E3779B9u;
            for (Byte& value : out) {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                value = static_cast<Byte>(x);
            }
            break;
        }
    }
}

struct StreamSpec {
    // Forward streams: exact message count, or 0 to send for duration_ms. Reverse streams: optional message cap,
    // applied together with duration_ms (first limit reached stops the stream).
    std::uint32_t count = 0;
    std::uint32_t size = 0;         // payload bytes per message
    std::uint32_t duration_ms = 0;  // time limit for the stream
    std::uint32_t flags = 0;        // SendFlags used by the sender (informational)
    std::uint8_t pattern = 0;
    std::uint8_t verify = 0;  // checksum every message and detect duplicates / reordering
    std::uint16_t reserved = 0;

    void write(Byte* out) const noexcept {
        store_le32(out, count);
        store_le32(out + 4, size);
        store_le32(out + 8, duration_ms);
        store_le32(out + 12, flags);
        out[16] = pattern;
        out[17] = verify;
        store_le16(out + 18, reserved);
        store_le32(out + 20, 0);
    }

    static bool read(const Byte* in, std::size_t size, StreamSpec& out) noexcept {
        if (size < kStreamSpecSize) return false;
        out.count = load_le32(in);
        out.size = load_le32(in + 4);
        out.duration_ms = load_le32(in + 8);
        out.flags = load_le32(in + 12);
        out.pattern = in[16];
        out.verify = in[17];
        out.reserved = load_le16(in + 18);
        return true;
    }
};

struct StreamReport {
    std::uint32_t expected = 0;
    std::uint32_t arrivals = 0;
    std::uint32_t unique = 0;
    std::uint32_t duplicates = 0;
    std::uint32_t out_of_order = 0;
    std::uint32_t corrupt = 0;
    std::uint32_t compressed = 0;
    std::uint32_t reserved = 0;
    std::uint64_t bytes = 0;
    std::uint64_t span_ns = 0;
    std::uint64_t datagrams_received = 0;
    std::uint64_t retransmissions = 0;
    std::uint64_t fast_retransmissions = 0;
    std::uint64_t tail_probes = 0;
    std::uint64_t acks_sent = 0;
    std::uint64_t messages_delivered = 0;

    void write(Byte* out) const noexcept {
        store_le32(out, expected);
        store_le32(out + 4, arrivals);
        store_le32(out + 8, unique);
        store_le32(out + 12, duplicates);
        store_le32(out + 16, out_of_order);
        store_le32(out + 20, corrupt);
        store_le32(out + 24, compressed);
        store_le32(out + 28, reserved);
        store_le64(out + 32, bytes);
        store_le64(out + 40, span_ns);
        store_le64(out + 48, datagrams_received);
        store_le64(out + 56, retransmissions);
        store_le64(out + 64, fast_retransmissions);
        store_le64(out + 72, tail_probes);
        store_le64(out + 80, acks_sent);
        store_le64(out + 88, messages_delivered);
    }

    static bool read(const Byte* in, std::size_t size, StreamReport& out) noexcept {
        if (size < kStreamReportSize) return false;
        out.expected = load_le32(in);
        out.arrivals = load_le32(in + 4);
        out.unique = load_le32(in + 8);
        out.duplicates = load_le32(in + 12);
        out.out_of_order = load_le32(in + 16);
        out.corrupt = load_le32(in + 20);
        out.compressed = load_le32(in + 24);
        out.reserved = load_le32(in + 28);
        out.bytes = load_le64(in + 32);
        out.span_ns = load_le64(in + 40);
        out.datagrams_received = load_le64(in + 48);
        out.retransmissions = load_le64(in + 56);
        out.fast_retransmissions = load_le64(in + 64);
        out.tail_probes = load_le64(in + 72);
        out.acks_sent = load_le64(in + 80);
        out.messages_delivered = load_le64(in + 88);
        return true;
    }
};

inline StreamReport make_report(const StreamReport& counters, const zephyr::NodeStats& before,
                                const zephyr::NodeStats& after) {
    StreamReport out = counters;
    out.datagrams_received = after.datagrams_received - before.datagrams_received;
    out.retransmissions = after.retransmissions - before.retransmissions;
    out.fast_retransmissions = after.fast_retransmissions - before.fast_retransmissions;
    out.tail_probes = after.tail_probes - before.tail_probes;
    out.acks_sent = after.acks_sent - before.acks_sent;
    out.messages_delivered = after.messages_delivered - before.messages_delivered;
    return out;
}

// Counters for one stream, updated from the receiving side's message callback.
struct StreamState {
    StreamSpec spec{};
    std::uint32_t arrivals = 0;
    std::uint32_t unique = 0;
    std::uint32_t duplicates = 0;
    std::uint32_t out_of_order = 0;
    std::uint32_t corrupt = 0;
    std::uint32_t compressed = 0;
    std::uint64_t bytes = 0;
    std::uint64_t first_ns = 0;
    std::uint64_t last_ns = 0;
    std::uint32_t last_index = 0;
    bool started = false;
    bool has_last = false;

    void begin(const StreamSpec& next) {
        spec = next;
        arrivals = 0;
        unique = 0;
        duplicates = 0;
        out_of_order = 0;
        corrupt = 0;
        compressed = 0;
        bytes = 0;
        first_ns = 0;
        last_ns = 0;
        last_index = 0;
        started = false;
        has_last = false;
    }

    void on_data(std::uint32_t index, std::uint64_t checksum, std::span<const Byte> data, bool was_compressed,
                 std::uint64_t now_ns) {
        if (spec.count != 0 && index >= spec.count) {
            ++corrupt;
            return;
        }
        ++arrivals;
        if (was_compressed) ++compressed;
        if (!started) {
            started = true;
            first_ns = now_ns;
        }

        bool fresh = true;
        if (spec.verify) {
            if (has_last) {
                if (index <= last_index) {
                    ++duplicates;
                    fresh = false;
                } else if (index != last_index + 1) {
                    ++out_of_order;
                }
            }
            if (checksum != fnv1a(data)) ++corrupt;
        }

        if (fresh) {
            ++unique;
            bytes += data.size();
            if (spec.verify) {
                last_index = index;
                has_last = true;
            }
        }
        last_ns = now_ns;
    }

    void on_end() {
        if (!started) last_ns = first_ns;
    }

    StreamReport counters() const {
        StreamReport out;
        out.expected = spec.count;
        out.arrivals = arrivals;
        out.unique = unique;
        out.duplicates = duplicates;
        out.out_of_order = out_of_order;
        out.corrupt = corrupt;
        out.compressed = compressed;
        out.bytes = bytes;
        out.span_ns = last_ns > first_ns ? last_ns - first_ns : 0;
        return out;
    }
};

// Hello: version (u16), name length (u16), features (u32), name. HelloAck adds the server's Ed25519 key (32 bytes).
struct Hello {
    std::uint16_t version = 0;
    std::uint32_t features = 0;
    std::string name;
    zephyr::PublicKey key{};
    bool has_key = false;

    static std::vector<Byte> encode(const Hello& hello) {
        Writer writer(kHeaderSize + kMaxName);
        writer.u16(hello.version);
        writer.u16(static_cast<std::uint16_t>(hello.name.size()));
        writer.u32(hello.features);
        if (hello.has_key) writer.bytes(hello.key);
        writer.text(hello.name);
        return writer.take();
    }

    static bool decode(std::span<const Byte> payload, bool with_key, Hello& out) {
        Reader reader(payload);
        std::uint16_t name_length = 0;
        if (!reader.u16(out.version) || !reader.u16(name_length) || !reader.u32(out.features)) return false;
        out.has_key = with_key;
        if (with_key) {
            if (!reader.bytes(out.key)) return false;
        }
        if (name_length > kMaxName || reader.left() < name_length) return false;
        return reader.text(out.name, name_length);
    }
};

inline std::vector<Byte> encode_error(std::uint32_t code, std::string_view text) {
    Writer writer(text.size() + 8);
    writer.u32(code);
    writer.u16(static_cast<std::uint16_t>(text.size()));
    writer.u16(0);
    writer.text(text);
    return writer.take();
}

}  // namespace probe
