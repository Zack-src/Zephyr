#include "zephyr/invitation.hpp"

#include <algorithm>
#include <cstring>

namespace zephyr {

namespace {

constexpr Byte kMagic[4] = {'Z', 'I', 'V', 1};

void put64(std::vector<Byte>& out, std::uint64_t value) {
    for (int shift = 56; shift >= 0; shift -= 8) out.push_back(static_cast<Byte>(value >> shift));
}

std::uint64_t get64(const Byte* data) {
    std::uint64_t value = 0;
    for (int i = 0; i < 8; ++i) value = (value << 8) | data[i];
    return value;
}

bool is_zero(const PublicKey& key) {
    return std::all_of(key.begin(), key.end(), [](Byte b) { return b == 0; });
}

// Everything the signature covers.
std::vector<Byte> signed_part(const Invitation& invitation) {
    std::vector<Byte> out;
    out.reserve(Invitation::kMaxSize);
    out.insert(out.end(), std::begin(kMagic), std::end(kMagic));
    out.insert(out.end(), invitation.holder.begin(), invitation.holder.end());
    out.insert(out.end(), invitation.audience.begin(), invitation.audience.end());
    put64(out, invitation.id);
    put64(out, invitation.not_before);
    put64(out, invitation.expires);
    out.insert(out.end(), invitation.issuer.begin(), invitation.issuer.end());
    out.push_back(static_cast<Byte>(invitation.room.size()));
    out.insert(out.end(), invitation.room.begin(), invitation.room.end());
    return out;
}

}  // namespace

std::uint64_t unix_now() {
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count());
}

Invitation Invitation::issue(const Identity& issuer, const InvitationRequest& request, std::uint64_t now) {
    if (now == 0) now = unix_now();
    Invitation out;
    out.holder = request.holder;
    out.audience = request.audience;
    out.room = request.room.substr(0, kMaxRoom);
    out.not_before = request.not_before != 0 ? request.not_before : now;
    out.expires = out.not_before + static_cast<std::uint64_t>(std::max<long long>(1, request.valid_for.count()));
    out.issuer = issuer.public_key();
    std::array<Byte, 8> id{};
    random_bytes(id);
    out.id = get64(id.data());
    const auto part = signed_part(out);
    out.signature = issuer.sign(BufferView(part.data(), part.size()));
    return out;
}

std::vector<Byte> Invitation::encode() const {
    auto out = signed_part(*this);
    out.insert(out.end(), signature.begin(), signature.end());
    return out;
}

std::string Invitation::to_hex() const {
    const auto bytes = encode();
    return zephyr::to_hex(BufferView(bytes.data(), bytes.size()));
}

Result<Invitation> Invitation::decode(BufferView bytes) {
    constexpr std::size_t kFixed = 4 + 32 + 32 + 8 + 8 + 8 + 32 + 1;
    if (bytes.size() < kFixed + 64 || bytes.size() > kMaxSize) return Error::InvalidArgument;
    const Byte* p = bytes.data();
    if (std::memcmp(p, kMagic, sizeof(kMagic)) != 0) return Error::InvalidArgument;
    Invitation out;
    p += 4;
    std::memcpy(out.holder.data(), p, 32);
    p += 32;
    std::memcpy(out.audience.data(), p, 32);
    p += 32;
    out.id = get64(p);
    p += 8;
    out.not_before = get64(p);
    p += 8;
    out.expires = get64(p);
    p += 8;
    std::memcpy(out.issuer.data(), p, 32);
    p += 32;
    const std::size_t room = *p++;
    if (room > kMaxRoom || bytes.size() != kFixed + room + 64) return Error::InvalidArgument;
    out.room.assign(reinterpret_cast<const char*>(p), room);
    p += room;
    std::memcpy(out.signature.data(), p, 64);
    return out;
}

Result<Invitation> Invitation::from_hex(std::string_view hex) {
    if (hex.size() % 2 != 0 || hex.size() > 2 * kMaxSize) return Error::InvalidArgument;
    std::vector<Byte> bytes;
    bytes.reserve(hex.size() / 2);
    const auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        const int high = nibble(hex[i]);
        const int low = nibble(hex[i + 1]);
        if (high < 0 || low < 0) return Error::InvalidArgument;
        bytes.push_back(static_cast<Byte>(high * 16 + low));
    }
    return decode(BufferView(bytes.data(), bytes.size()));
}

bool Invitation::allows(const PublicKey& peer) const { return is_zero(audience) || audience == peer; }

InvitationStatus Invitation::check(std::span<const PublicKey> trusted_issuers, const PublicKey& holder_key,
                                   std::uint64_t now, std::string_view requested_room, const PublicKey* peer) const {
    if (now == 0) now = unix_now();
    if (std::find(trusted_issuers.begin(), trusted_issuers.end(), issuer) == trusted_issuers.end()) {
        return InvitationStatus::UntrustedIssuer;
    }
    const auto part = signed_part(*this);
    if (!verify_signature(issuer, BufferView(part.data(), part.size()), signature)) return InvitationStatus::BadSignature;
    if (holder != holder_key) return InvitationStatus::WrongHolder;
    if (now < not_before) return InvitationStatus::NotYetValid;
    if (now >= expires) return InvitationStatus::Expired;
    if (!room.empty() && !requested_room.empty() && room != requested_room) return InvitationStatus::WrongRoom;
    if (!room.empty() && requested_room.empty()) return InvitationStatus::WrongRoom;
    if (peer != nullptr && !allows(*peer)) return InvitationStatus::WrongPeer;
    return InvitationStatus::Valid;
}

}  // namespace zephyr
