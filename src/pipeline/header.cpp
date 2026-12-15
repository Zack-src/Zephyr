#include "zephyr/pipeline/header.hpp"

#include "zephyr/core/endian.hpp"

namespace zephyr {

void encode_header(const PacketHeader& header, Byte* out) noexcept {
    store_le16(out, kMagic);
    out[2] = kProtocolVersion;
    out[3] = static_cast<Byte>(header.kind);
    out[4] = header.flags;
    out[5] = header.channel;
    store_le32(out + 6, header.length);
    store_le64(out + 10, header.sequence);
}

Result<PacketHeader> decode_header(BufferView bytes) noexcept {
    if (bytes.size() < kHeaderSize) return Error::ProtocolViolation;
    const Byte* in = bytes.data();
    if (load_le16(in) != kMagic || in[2] != kProtocolVersion) return Error::ProtocolViolation;
    if (in[3] < static_cast<Byte>(PacketKind::HandshakeInit) || in[3] > static_cast<Byte>(PacketKind::RekeyCommitAck)) {
        return Error::ProtocolViolation;
    }
    PacketHeader header;
    header.kind = static_cast<PacketKind>(in[3]);
    header.flags = in[4];
    header.channel = in[5];
    header.length = load_le32(in + 6);
    header.sequence = load_le64(in + 10);
    return header;
}

}  // namespace zephyr
