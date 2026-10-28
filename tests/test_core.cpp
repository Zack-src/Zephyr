#include <array>
#include <numeric>
#include <vector>

#include "test.hpp"
#include "zephyr/core/buffer_pool.hpp"
#include "zephyr/crypto/cipher.hpp"
#include "zephyr/crypto/handshake.hpp"
#include "zephyr/crypto/identity.hpp"
#include "zephyr/pipeline/compression.hpp"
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
