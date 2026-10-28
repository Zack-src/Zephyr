#include <algorithm>
#include <array>
#include <numeric>
#include <string>
#include <vector>

#include "test.hpp"
#include "zephyr/core/buffer_pool.hpp"
#include "zephyr/crypto/cipher.hpp"
#include "zephyr/crypto/handshake.hpp"
#include "zephyr/crypto/identity.hpp"
#include "zephyr/pipeline/compression.hpp"
#include "zephyr/pipeline/frames.hpp"
#include "zephyr/pipeline/header.hpp"
#include "zephyr/transport/endpoint.hpp"

using namespace zephyr;

ZTEST(buffer_pool_recycles_blocks) {
    BufferPool pool(1024, 2);
    ZCHECK_EQ(pool.cached(), 2u);
    {
        PooledBuffer a = pool.acquire();
        PooledBuffer b = pool.acquire(512);
        ZCHECK(a && b);
        ZCHECK_EQ(a.capacity(), 1024u);
        ZCHECK_EQ(pool.cached(), 0u);
    }
    ZCHECK_EQ(pool.cached(), 2u);
}

ZTEST(buffer_pool_oversized_blocks_bypass_the_pool) {
    BufferPool pool(256);
    {
        PooledBuffer big = pool.acquire(4096);
        ZCHECK_EQ(big.capacity(), 4096u);
    }
    ZCHECK_EQ(pool.cached(), 0u);
}

ZTEST(result_carries_value_or_error) {
    Result<int> good = 7;
    Result<int> bad = Error::Timeout;
    ZCHECK(good && good.value() == 7);
    ZCHECK(!bad && bad.error() == Error::Timeout);
    Result<void> ok;
    Result<void> failure = Error::Closed;
    ZCHECK(ok && !failure);
}

ZTEST(header_round_trips) {
    PacketHeader header;
    header.kind = PacketKind::Ack;
    header.flags = header_flags::kReliable;
    header.length = 1234;
    header.sequence = 0x1122334455667788ULL;

    std::array<Byte, kHeaderSize> bytes{};
    encode_header(header, bytes.data());
    const auto decoded = decode_header(bytes);
    ZCHECK(decoded);
    ZCHECK(decoded->kind == PacketKind::Ack);
    ZCHECK_EQ(decoded->flags, header_flags::kReliable);
    ZCHECK_EQ(decoded->length, 1234u);
    ZCHECK_EQ(decoded->sequence, 0x1122334455667788ULL);
}

ZTEST(header_rejects_bad_magic_and_kind) {
    PacketHeader header;
    std::array<Byte, kHeaderSize> bytes{};
    encode_header(header, bytes.data());
    bytes[0] ^= 0xFF;
    ZCHECK(!decode_header(bytes));
    encode_header(header, bytes.data());
    bytes[3] = 0xEE;
    ZCHECK(!decode_header(bytes));
    ZCHECK(!decode_header(BufferView(bytes.data(), 4)));
}

ZTEST(replay_window_rejects_duplicates_and_stale_packets) {
    ReplayWindow window;
    ZCHECK(window.accepts(5));
    window.commit(5);
    ZCHECK(!window.accepts(5));
    ZCHECK(window.accepts(3));
    window.commit(3);
    ZCHECK(!window.accepts(3));
    window.commit(200);
    ZCHECK(!window.accepts(5));
    ZCHECK(window.accepts(199));
    ZCHECK(!window.accepts(200));
}

ZTEST(cipher_detects_tampering_and_wrong_sequence) {
    std::array<Byte, 32> key{};
    random_bytes(key);
    CipherState sender;
    CipherState receiver;
    sender.init(key);
    receiver.init(key);

    std::vector<Byte> message(100);
    std::iota(message.begin(), message.end(), Byte{1});
    const std::array<Byte, 4> associated{1, 2, 3, 4};

    std::vector<Byte> cipher(message.size());
    std::array<Byte, kTagSize> tag{};
    sender.seal(9, associated, message.data(), message.size(), cipher.data(), tag.data());
    ZCHECK(cipher != message);

    std::vector<Byte> plain(message.size());
    ZCHECK(receiver.open(9, associated, cipher.data(), cipher.size(), tag.data(), plain.data()));
    ZCHECK(plain == message);

    ZCHECK(!receiver.open(10, associated, cipher.data(), cipher.size(), tag.data(), plain.data()));
    cipher[3] ^= 1;
    ZCHECK(!receiver.open(9, associated, cipher.data(), cipher.size(), tag.data(), plain.data()));
    cipher[3] ^= 1;
    const std::array<Byte, 4> other{9, 9, 9, 9};
    ZCHECK(!receiver.open(9, other, cipher.data(), cipher.size(), tag.data(), plain.data()));
}

ZTEST(handshake_derives_matching_directional_keys) {
    const Identity alice;
    const Identity bob;
    Handshake initiator(Handshake::Role::Initiator, alice);
    Handshake responder(Handshake::Role::Responder, bob);

    const auto response = responder.respond(initiator.init());
    ZCHECK(response);
    const auto finish = initiator.finish_initiator(response.value());
    ZCHECK(finish);
    ZCHECK(responder.finish_responder(finish.value()));

    ZCHECK(initiator.peer_identity() == bob.public_key());
    ZCHECK(responder.peer_identity() == alice.public_key());
    ZCHECK(initiator.keys().send == responder.keys().receive);
    ZCHECK(initiator.keys().receive == responder.keys().send);
    ZCHECK(initiator.keys().send != initiator.keys().receive);
}

ZTEST(handshake_rejects_forged_signatures) {
    const Identity alice;
    const Identity bob;
    Handshake initiator(Handshake::Role::Initiator, alice);
    Handshake responder(Handshake::Role::Responder, bob);

    auto response = responder.respond(initiator.init());
    ZCHECK(response);
    auto forged = response.value();
    forged[100] ^= 0x01;
    ZCHECK(initiator.finish_initiator(forged).error() == Error::AuthenticationFailed);

    Handshake second(Handshake::Role::Initiator, alice);
    Handshake other_responder(Handshake::Role::Responder, bob);
    const auto genuine = other_responder.respond(second.init());
    ZCHECK(genuine);
    const auto finish = second.finish_initiator(genuine.value());
    ZCHECK(finish);
    auto bad_finish = finish.value();
    bad_finish[40] ^= 0x01;
    ZCHECK(other_responder.finish_responder(bad_finish).error() == Error::AuthenticationFailed);
}

ZTEST(handshake_rejects_replayed_response_from_another_session) {
    const Identity alice;
    const Identity bob;
    Handshake first(Handshake::Role::Initiator, alice);
    Handshake responder(Handshake::Role::Responder, bob);
    const auto response = responder.respond(first.init());
    ZCHECK(response);

    Handshake second(Handshake::Role::Initiator, alice);
    ZCHECK(second.finish_initiator(response.value()).error() == Error::AuthenticationFailed);
}

ZTEST(compression_round_trips_and_rejects_garbage) {
    std::vector<Byte> input(10000);
    for (std::size_t i = 0; i < input.size(); ++i) input[i] = static_cast<Byte>(i % 7);

    std::vector<Byte> packed(input.size());
    const auto size = compression::compress(input, packed);
    ZCHECK(size);
    ZCHECK(size.value() < input.size() / 4);

    std::vector<Byte> restored(input.size());
    const auto restored_size = compression::decompress(BufferView(packed.data(), size.value()), restored);
    ZCHECK(restored_size && restored_size.value() == input.size());
    ZCHECK(restored == input);

    std::vector<Byte> garbage(64, 0xFF);
    ZCHECK(!compression::decompress(garbage, restored));
}

ZTEST(compression_reports_incompressible_data) {
    std::vector<Byte> noise(512);
    random_bytes(noise);
    std::vector<Byte> out(noise.size() - 5);
    ZCHECK(!compression::compress(noise, out));
}

ZTEST(identity_signatures_and_hex) {
    const Identity identity;
    const std::array<Byte, 5> message{1, 2, 3, 4, 5};
    const auto signature = identity.sign(message);
    ZCHECK(verify_signature(identity.public_key(), message, signature));
    const std::array<Byte, 5> other{1, 2, 3, 4, 6};
    ZCHECK(!verify_signature(identity.public_key(), other, signature));

    const auto hex = to_hex(identity.public_key());
    ZCHECK_EQ(hex.size(), 64u);
    const auto parsed = public_key_from_hex(hex);
    ZCHECK(parsed && parsed.value() == identity.public_key());
    ZCHECK(!public_key_from_hex("zz"));

    const Identity restored(identity.seed());
    ZCHECK(restored.public_key() == identity.public_key());
}

ZTEST(endpoint_parses_numeric_addresses) {
    const auto endpoint = Endpoint::parse("127.0.0.1:4242");
    ZCHECK(endpoint);
    ZCHECK_EQ(endpoint->port, 4242);
    ZCHECK_EQ(endpoint->to_string(), "127.0.0.1:4242");
    ZCHECK(!Endpoint::parse("127.0.0.1"));
    ZCHECK(!Endpoint::parse("127.0.0.1:99999"));
    ZCHECK(!Endpoint::parse(":80"));
}

namespace {

struct AesVector {
    std::size_t size;
    const char* tag;
    const char* first_block;
};

// Generated with OpenSSL (AES-256-GCM): key[i] = 3i + 1, nonce = 4 zero bytes + little-endian sequence,
// aad[i] = 0x40 + i (18 bytes), plain[i] = 7i + 3.
constexpr AesVector kAesVectors[] = {
    {0, "6148f502862f9c8dfe01e6b45a657a52", ""},
    {1, "ec09c7734ae2efcb4df154395c4c1e9e", "a0"},
    {15, "22acfee5696f4e52590a6ec3f64c1f69", "a06b1c7d97a16e294108f77d3840a5"},
    {16, "e52064143decd47232ca10ad4413a668", "a06b1c7d97a16e294108f77d3840a55c"},
    {17, "cab33c53476722a010deb0f13e515598", "a06b1c7d97a16e294108f77d3840a55c"},
    {63, "0af308a361f85a8dc398abbea83a3925", "a06b1c7d97a16e294108f77d3840a55c"},
    {64, "892fffc4e25eb531f198746091eb5ebc", "a06b1c7d97a16e294108f77d3840a55c"},
    {65, "7b919d4474a4d2b909b5255fa0f2c54a", "a06b1c7d97a16e294108f77d3840a55c"},
    {100, "243f1757eed1f04db22ad118abbd8044", "a06b1c7d97a16e294108f77d3840a55c"},
    {1400, "e370bbe9f65dbae0ecf0c650ed858490", "a06b1c7d97a16e294108f77d3840a55c"},
    {4096, "a60857934d0ed3a97215c7443a76426b", "a06b1c7d97a16e294108f77d3840a55c"},
};

std::string to_hex(const Byte* data, std::size_t size) {
    static constexpr char digits[] = "0123456789abcdef";
    std::string out;
    for (std::size_t i = 0; i < size; ++i) {
        out += digits[data[i] >> 4];
        out += digits[data[i] & 15];
    }
    return out;
}

}  // namespace

ZTEST(aes_gcm_matches_openssl_vectors_and_rejects_tampering) {
    if (!suite_available(CipherSuite::Aes256Gcm)) return;  // no hardware AES: ChaCha20-Poly1305 is used instead

    std::array<Byte, 32> key{};
    for (std::size_t i = 0; i < key.size(); ++i) key[i] = static_cast<Byte>(i * 3 + 1);
    std::array<Byte, 18> associated{};
    for (std::size_t i = 0; i < associated.size(); ++i) associated[i] = static_cast<Byte>(0x40 + i);
    constexpr std::uint64_t kSequence = 0x0102030405060708ULL;

    CipherState sender;
    CipherState receiver;
    sender.init(key, CipherSuite::Aes256Gcm);
    receiver.init(key, CipherSuite::Aes256Gcm);
    ZCHECK(sender.ready() && sender.suite() == CipherSuite::Aes256Gcm);

    for (const AesVector& vector : kAesVectors) {
        std::vector<Byte> plain(vector.size);
        for (std::size_t i = 0; i < plain.size(); ++i) plain[i] = static_cast<Byte>(i * 7 + 3);

        std::vector<Byte> cipher(plain.size());
        std::array<Byte, kTagSize> tag{};
        sender.seal(kSequence, associated, plain.data(), plain.size(), cipher.data(), tag.data());
        ZCHECK_EQ(to_hex(tag.data(), tag.size()), std::string(vector.tag));
        const std::string head = to_hex(cipher.data(), std::min<std::size_t>(cipher.size(), 16));
        ZCHECK_EQ(head, std::string(vector.first_block).substr(0, head.size()));

        std::vector<Byte> opened(plain.size());
        ZCHECK(receiver.open(kSequence, associated, cipher.data(), cipher.size(), tag.data(), opened.data()));
        ZCHECK(opened == plain);

        // In place, both ways.
        std::vector<Byte> buffer = plain;
        std::array<Byte, kTagSize> in_place_tag{};
        sender.seal(kSequence, associated, buffer.data(), buffer.size(), buffer.data(), in_place_tag.data());
        ZCHECK(buffer == cipher && in_place_tag == tag);
        ZCHECK(receiver.open(kSequence, associated, buffer.data(), buffer.size(), tag.data(), buffer.data()));
        ZCHECK(buffer == plain);

        // A forged packet is refused and no plaintext is written.
        std::vector<Byte> untouched(plain.size(), 0xEE);
        auto bad_tag = tag;
        bad_tag[kTagSize - 1] ^= 1;
        ZCHECK(!receiver.open(kSequence, associated, cipher.data(), cipher.size(), bad_tag.data(), untouched.data()));
        ZCHECK(std::all_of(untouched.begin(), untouched.end(), [](Byte b) { return b == 0xEE; }));
        ZCHECK(!receiver.open(kSequence + 1, associated, cipher.data(), cipher.size(), tag.data(), untouched.data()));
        if (!cipher.empty()) {
            cipher[cipher.size() / 2] ^= 0x80;
            ZCHECK(!receiver.open(kSequence, associated, cipher.data(), cipher.size(), tag.data(), untouched.data()));
        }
        const std::array<Byte, 18> other{};
        ZCHECK(!receiver.open(kSequence, other, plain.data(), plain.size(), tag.data(), untouched.data()));
    }
}

ZTEST(cipher_suites_are_independent_and_chacha_is_always_available) {
    ZCHECK(suite_available(CipherSuite::ChaCha20Poly1305));
    ZCHECK((supported_suites() & suite_bit(CipherSuite::ChaCha20Poly1305)) != 0);
    ZCHECK_EQ(static_cast<int>(supported_suites(false)), static_cast<int>(suite_bit(CipherSuite::ChaCha20Poly1305)));

    std::array<Byte, 32> key{};
    random_bytes(key);
    CipherState chacha;
    chacha.init(key, CipherSuite::ChaCha20Poly1305);
    ZCHECK(chacha.ready());
    ZCHECK(chacha.epoch() == 0);
    if (!suite_available(CipherSuite::Aes256Gcm)) return;

    CipherState aes;
    aes.init(key, CipherSuite::Aes256Gcm);
    const std::array<Byte, 4> associated{1, 2, 3, 4};
    const std::array<Byte, 40> message{};
    std::array<Byte, 40> a{};
    std::array<Byte, 40> b{};
    std::array<Byte, kTagSize> tag_a{};
    std::array<Byte, kTagSize> tag_b{};
    chacha.seal(1, associated, message.data(), message.size(), a.data(), tag_a.data());
    aes.seal(1, associated, message.data(), message.size(), b.data(), tag_b.data());
    ZCHECK(a != b && tag_a != tag_b);
    ZCHECK(!aes.open(1, associated, a.data(), a.size(), tag_a.data(), b.data()));
    ZCHECK(!chacha.open(1, associated, b.data(), b.size(), tag_b.data(), a.data()));
}

ZTEST(handshake_negotiates_the_strongest_common_suite) {
    const Identity alice;
    const Identity bob;
    const auto both = suite_bit(CipherSuite::ChaCha20Poly1305) | suite_bit(CipherSuite::Aes256Gcm);
    const auto chacha_only = suite_bit(CipherSuite::ChaCha20Poly1305);

    const auto run = [&](std::uint8_t initiator_offer, std::uint8_t responder_offer) {
        Handshake initiator(Handshake::Role::Initiator, alice, initiator_offer);
        Handshake responder(Handshake::Role::Responder, bob, responder_offer);
        const auto response = responder.respond(initiator.init());
        ZCHECK(response);
        const auto finish = initiator.finish_initiator(response.value());
        ZCHECK(finish);
        ZCHECK(responder.finish_responder(finish.value()));
        ZCHECK(initiator.suite() == responder.suite());
        ZCHECK(initiator.keys().send == responder.keys().receive);
        return initiator.suite();
    };

    ZCHECK(run(chacha_only, both) == CipherSuite::ChaCha20Poly1305);
    ZCHECK(run(both, chacha_only) == CipherSuite::ChaCha20Poly1305);
    ZCHECK(run(chacha_only, chacha_only) == CipherSuite::ChaCha20Poly1305);
    ZCHECK(run(both, both) == CipherSuite::Aes256Gcm);
}

ZTEST(handshake_refuses_suite_downgrades_and_bad_offers) {
    const Identity alice;
    const Identity bob;
    const auto both = suite_bit(CipherSuite::ChaCha20Poly1305) | suite_bit(CipherSuite::Aes256Gcm);

    {  // A man in the middle strips AES from the offer: the responder signs what it received, the initiator notices.
        Handshake initiator(Handshake::Role::Initiator, alice, both);
        Handshake responder(Handshake::Role::Responder, bob, both);
        auto init = initiator.init();
        init[32] = suite_bit(CipherSuite::ChaCha20Poly1305);
        const auto response = responder.respond(init);
        ZCHECK(response);
        ZCHECK(responder.suite() == CipherSuite::ChaCha20Poly1305);
        ZCHECK(initiator.finish_initiator(response.value()).error() == Error::AuthenticationFailed);
    }
    {  // The chosen suite is rewritten in the response.
        Handshake initiator(Handshake::Role::Initiator, alice, both);
        Handshake responder(Handshake::Role::Responder, bob, both);
        auto response = responder.respond(initiator.init());
        ZCHECK(response);
        auto forged = response.value();
        forged[32] = static_cast<Byte>(forged[32] == 2 ? 1 : 2);
        ZCHECK(!initiator.finish_initiator(forged));
    }
    {  // A suite the initiator never offered, or an unknown one.
        Handshake initiator(Handshake::Role::Initiator, alice, suite_bit(CipherSuite::ChaCha20Poly1305));
        Handshake responder(Handshake::Role::Responder, bob, both);
        auto response = responder.respond(initiator.init());
        ZCHECK(response);
        auto forged = response.value();
        forged[32] = 2;
        ZCHECK(initiator.finish_initiator(forged).error() == Error::HandshakeFailed);
        forged[32] = 0x7F;
        ZCHECK(initiator.finish_initiator(forged).error() == Error::HandshakeFailed);
    }
    {  // An offer without the mandatory suite, or with nothing in common.
        Handshake initiator(Handshake::Role::Initiator, alice, suite_bit(CipherSuite::Aes256Gcm));
        Handshake responder(Handshake::Role::Responder, bob, both);
        ZCHECK(responder.respond(initiator.init()).error() == Error::HandshakeFailed);
    }
}

// --- Frames of protocol 5 (B1) ---------------------------------------------------------------------------------------

namespace {

std::vector<Byte> frame_of(const frames::Message& message, const std::vector<Byte>& payload) {
    std::vector<Byte> out(frames::message_overhead(message.flags, payload.size()) + payload.size());
    Byte* at = frames::write_message(out.data(), message);
    std::copy(payload.begin(), payload.end(), at);
    return out;
}

bool reads_whole(const std::vector<Byte>& bytes) {
    frames::Reader reader(bytes.data(), bytes.size());
    while (reader.next()) {
    }
    return !reader.failed();
}

}  // namespace

ZTEST(frame_varints_round_trip_at_every_length_boundary) {
    for (const std::uint64_t value : {std::uint64_t{0}, std::uint64_t{63}, std::uint64_t{64}, std::uint64_t{16383},
                                      std::uint64_t{16384}, (std::uint64_t{1} << 30) - 1, std::uint64_t{1} << 30,
                                      frames::kMaxVarint}) {
        std::array<Byte, 8> bytes{};
        const Byte* end = frames::put_varint(bytes.data(), value);
        ZCHECK_EQ(static_cast<std::size_t>(end - bytes.data()), frames::varint_size(value));
        const Byte* cursor = bytes.data();
        std::uint64_t read = 0;
        ZCHECK(frames::get_varint(cursor, end, read));
        ZCHECK_EQ(read, value);
        ZCHECK(cursor == end);
        cursor = bytes.data();
        ZCHECK(!frames::get_varint(cursor, end - 1, read));  // truncated
    }
}

ZTEST(message_and_ack_frames_round_trip_in_one_packet) {
    std::vector<Byte> packet;
    std::vector<frames::Message> sent;
    std::vector<std::vector<Byte>> payloads;
    for (const std::uint8_t flags :
         {std::uint8_t{0}, frames::flags::kSequenced, frames::flags::kReliable,
          static_cast<std::uint8_t>(frames::flags::kReliable | frames::flags::kUnordered | frames::flags::kCompressed),
          static_cast<std::uint8_t>(frames::flags::kReliable | frames::flags::kFragment),
          static_cast<std::uint8_t>(frames::flags::kFragment | frames::flags::kSequenced)}) {
        frames::Message message;
        message.flags = flags;
        message.channel = static_cast<std::uint8_t>(sent.size() * 37);
        message.id = 0xA1B2C3D4u + static_cast<std::uint32_t>(sent.size());
        if (flags & frames::flags::kFragment) {
            message.index = 3;
            message.count = 7;
            message.offset = 123456;
        }
        std::vector<Byte> payload(sent.size() * 50 + 1, static_cast<Byte>(sent.size()));
        message.length = static_cast<std::uint32_t>(payload.size());
        const auto bytes = frame_of(message, payload);
        packet.insert(packet.end(), bytes.begin(), bytes.end());
        sent.push_back(message);
        payloads.push_back(payload);
    }
    const std::array<frames::AckRange, 4> ranges{{{900, 1000}, {500, 897}, {497, 497}, {0, 10}}};
    std::vector<Byte> ack(frames::ack_size(ranges.data(), ranges.size(), 250));
    ZCHECK(frames::write_ack(ack.data(), ranges.data(), ranges.size(), 250) == ack.data() + ack.size());
    packet.insert(packet.end(), ack.begin(), ack.end());

    frames::Reader reader(packet.data(), packet.size());
    for (std::size_t i = 0; i < sent.size(); ++i) {
        ZCHECK(reader.next());
        ZCHECK(reader.kind() == frames::Kind::Message);
        const frames::Message& got = reader.message();
        ZCHECK_EQ(got.flags, sent[i].flags);
        ZCHECK_EQ(got.channel, sent[i].channel);
        if (frames::has_id(sent[i].flags)) ZCHECK_EQ(got.id, sent[i].id);
        if (sent[i].flags & frames::flags::kFragment) {
            ZCHECK(got.index == 3 && got.count == 7 && got.offset == 123456);
        }
        ZCHECK(std::equal(got.data, got.data + got.length, payloads[i].begin(), payloads[i].end()));
    }
    ZCHECK(reader.next());
    ZCHECK(reader.kind() == frames::Kind::Ack);
    ZCHECK_EQ(reader.ack().delay_us, 250u);
    ZCHECK_EQ(reader.ack().count, ranges.size());
    for (std::size_t i = 0; i < ranges.size(); ++i) {
        ZCHECK(reader.ack().ranges[i].low == ranges[i].low && reader.ack().ranges[i].high == ranges[i].high);
    }
    ZCHECK(!reader.next());
    ZCHECK(!reader.failed());
}

ZTEST(a_frame_without_length_runs_to_the_end_of_the_packet) {
    frames::Message first;
    first.flags = frames::flags::kReliable;
    first.id = 7;
    first.length = 2;
    const auto head = frame_of(first, {1, 2});
    frames::Message last;
    last.flags = frames::flags::kReliable | frames::flags::kToEnd;
    last.id = 8;
    last.length = 5;
    std::vector<Byte> packet = head;
    const auto tail = frame_of(last, {3, 4, 5, 6, 7});
    ZCHECK_EQ(tail.size(), 6u + 5u);  // type, channel, id: no length field
    packet.insert(packet.end(), tail.begin(), tail.end());

    frames::Reader reader(packet.data(), packet.size());
    ZCHECK(reader.next());
    ZCHECK(reader.message().id == 7 && reader.message().length == 2);
    ZCHECK(reader.next());
    ZCHECK(reader.message().id == 8 && reader.message().length == 5);
    ZCHECK(reader.message().data[0] == 3 && reader.message().data[4] == 7);
    ZCHECK(!reader.next());
    ZCHECK(!reader.failed());
    // Whatever follows such a frame belongs to its payload.
    packet.push_back(9);
    frames::Reader longer(packet.data(), packet.size());
    ZCHECK(longer.next() && longer.next());
    ZCHECK_EQ(longer.message().length, 6u);
}

ZTEST(malformed_frames_are_refused) {
    frames::Message reliable;
    reliable.flags = frames::flags::kReliable;
    reliable.length = 4;
    const auto good = frame_of(reliable, {1, 2, 3, 4});
    ZCHECK(reads_whole(good));

    // Truncated anywhere, or a payload longer than what is left.
    for (std::size_t cut = 1; cut < good.size(); ++cut) {
        ZCHECK(!reads_whole(std::vector<Byte>(good.begin(), good.begin() + static_cast<std::ptrdiff_t>(cut))));
    }
    // Unknown frame types and flags.
    ZCHECK(!reads_whole({0x00}));
    ZCHECK(!reads_whole({0xC0, 0, 0}));
    ZCHECK(!reads_whole({0x41, 0, 0, 0, 0}));
    // Unordered without reliable, sequenced with reliable.
    ZCHECK(!reads_whole({static_cast<Byte>(frames::kMessage | frames::flags::kUnordered), 0, 0}));
    ZCHECK(!reads_whole({static_cast<Byte>(frames::kMessage | frames::flags::kReliable | frames::flags::kSequenced),
                         0, 0, 0, 0, 0, 0}));
    // Fragments: no pieces, too many, or an index past the count.
    for (const auto& [index, count] : {std::pair<int, int>{0, 0}, std::pair<int, int>{0, frames::kMaxPieces + 1},
                                       std::pair<int, int>{4, 4}}) {
        frames::Message piece;
        piece.flags = frames::flags::kReliable | frames::flags::kFragment;
        piece.index = static_cast<std::uint16_t>(index);
        piece.count = static_cast<std::uint16_t>(count);
        piece.length = 1;
        ZCHECK(!reads_whole(frame_of(piece, {9})));
    }
    // Acks: a first range below zero, a gap below zero, too many ranges.
    ZCHECK(!reads_whole({frames::kAck, 5, 0, 0, 6}));
    ZCHECK(!reads_whole({frames::kAck, 5, 0, 1, 2, 2, 0}));
    std::vector<Byte> crowded{frames::kAck, 0x40, 200, 0, static_cast<Byte>(frames::kMaxAckRanges), 0};
    for (std::size_t i = 0; i < frames::kMaxAckRanges; ++i) crowded.insert(crowded.end(), {0, 0});
    ZCHECK(!reads_whole(crowded));
    // Nothing after a bad frame is read.
    std::vector<Byte> mixed{0x00};
    mixed.insert(mixed.end(), good.begin(), good.end());
    frames::Reader reader(mixed.data(), mixed.size());
    ZCHECK(!reader.next());
    ZCHECK(reader.failed());
}
