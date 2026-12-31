// Fuzzing the parsers (roadmap, quality): every target of fuzz/targets.hpp is fed mutations of valid inputs and random
// bytes, on every build and under the sanitizers. The same targets run under libFuzzer for coverage-guided runs
// (fuzz/, -DZEPHYR_BUILD_FUZZERS=ON with clang).
//
// ZEPHYR_FUZZ_ITERATIONS (default 300 per target and seed) and ZEPHYR_FUZZ_SEED (default 1) change the run: a long
// one before a release, a different seed after a failure to look elsewhere.

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <random>
#include <string_view>
#include <thread>
#include <vector>

#include "../fuzz/targets.hpp"
#include "platform/net.hpp"
#include "test.hpp"
#include "zephyr/lan_discovery.hpp"
#include "zephyr/zephyr.hpp"

using namespace zephyr;
using namespace std::chrono_literals;

namespace {

long long env_number(const char* name) {
#ifdef _WIN32
    char* text = nullptr;
    std::size_t length = 0;
    if (_dupenv_s(&text, &length, name) != 0 || text == nullptr) return 0;
    const long long value = std::atoll(text);
    std::free(text);
    return value;
#else
    const char* text = std::getenv(name);
    return text != nullptr ? std::atoll(text) : 0;
#endif
}

std::size_t iterations() {
    const long long value = env_number("ZEPHYR_FUZZ_ITERATIONS");
    return value > 0 ? static_cast<std::size_t>(value) : 300;
}

std::uint64_t seed() {
    const long long value = env_number("ZEPHYR_FUZZ_SEED");
    return value > 0 ? static_cast<std::uint64_t>(value) : 1;
}

std::vector<std::uint8_t> from_text(const std::string& text) {
    std::vector<std::uint8_t> out;
    for (const char c : text) out.push_back(static_cast<std::uint8_t>(c));
    return out;
}

using Input = std::vector<std::uint8_t>;

// One of several kinds of damage to a valid input.
Input mutate(const Input& base, const std::vector<Input>& corpus, std::mt19937_64& rng) {
    Input out = base;
    const auto pick = [&](std::size_t n) { return n == 0 ? std::size_t{0} : static_cast<std::size_t>(rng() % n); };
    const int rounds = 1 + static_cast<int>(rng() % 4);
    for (int round = 0; round < rounds; ++round) {
        switch (rng() % 8) {
            case 0:  // flip a bit
                if (!out.empty()) out[pick(out.size())] ^= static_cast<std::uint8_t>(1u << (rng() % 8));
                break;
            case 1:  // a random byte
                if (!out.empty()) out[pick(out.size())] = static_cast<std::uint8_t>(rng());
                break;
            case 2:  // an extreme byte
                if (!out.empty()) out[pick(out.size())] = std::array<std::uint8_t, 4>{0x00, 0xFF, 0x7F, 0x80}[rng() % 4];
                break;
            case 3:  // truncate
                out.resize(pick(out.size() + 1));
                break;
            case 4: {  // extend with noise
                const std::size_t extra = 1 + pick(64);
                for (std::size_t i = 0; i < extra; ++i) out.push_back(static_cast<std::uint8_t>(rng()));
                break;
            }
            case 5: {  // splice with another input
                const Input& other = corpus[pick(corpus.size())];
                if (!other.empty()) {
                    out.resize(pick(out.size() + 1));
                    const std::size_t from = pick(other.size());
                    out.insert(out.end(), other.begin() + static_cast<std::ptrdiff_t>(from), other.end());
                }
                break;
            }
            case 6:  // duplicate a slice
                if (out.size() > 2) {
                    const std::size_t at = pick(out.size() - 1);
                    const std::size_t length = 1 + pick(std::min<std::size_t>(16, out.size() - at));
                    const Input slice(out.begin() + static_cast<std::ptrdiff_t>(at),
                                      out.begin() + static_cast<std::ptrdiff_t>(at + length));
                    out.insert(out.begin() + static_cast<std::ptrdiff_t>(at), slice.begin(), slice.end());
                }
                break;
            default:  // a varint-looking run of 0xFF in the middle
                if (out.size() > 8) {
                    const std::size_t at = pick(out.size() - 8);
                    for (std::size_t i = 0; i < 4; ++i) out[at + i] = 0xFF;
                }
                break;
        }
        if (out.size() > 4096) out.resize(4096);
    }
    return out;
}

Input random_input(std::mt19937_64& rng) {
    Input out(rng() % 300);
    for (auto& b : out) b = static_cast<std::uint8_t>(rng());
    return out;
}

void run_target(const fuzz::Target& target, const std::vector<Input>& corpus) {
    std::mt19937_64 rng(seed() * 7919 + std::hash<std::string_view>{}(target.name));
    const std::size_t rounds = iterations();
    for (const Input& valid : corpus) target.run(valid.data(), valid.size());  // the valid inputs themselves
    for (std::size_t i = 0; i < rounds; ++i) {
        const Input input = (rng() % 8 == 0) ? random_input(rng) : mutate(corpus[rng() % corpus.size()], corpus, rng);
        target.run(input.data(), input.size());
    }
    target.run(nullptr, 0);
    const std::uint8_t one = 0;
    target.run(&one, 1);
}

Input to_input(const std::vector<Byte>& bytes) { return Input(bytes.begin(), bytes.end()); }

// --- Corpora: valid inputs of every kind ----------------------------------------------------------------------------

std::vector<Input> header_corpus() {
    std::vector<Input> out;
    for (const PacketKind kind : {PacketKind::Data, PacketKind::Ack, PacketKind::Ping, PacketKind::MtuProbe,
                                  PacketKind::PathChallenge, PacketKind::HandshakeInit}) {
        PacketHeader fields;
        fields.kind = kind;
        fields.flags = 3;
        fields.channel = 5;
        fields.length = 200;
        fields.sequence = 123456789;
        Input bytes(kHeaderSize);
        encode_header(fields, bytes.data());
        out.push_back(bytes);
    }
    return out;
}

std::vector<Input> frames_corpus() {
    std::vector<Input> out;
    for (const std::uint8_t flags :
         {std::uint8_t{0}, frames::flags::kReliable, static_cast<std::uint8_t>(frames::flags::kReliable | frames::flags::kFragment),
          frames::flags::kSequenced, frames::flags::kCompressed}) {
        Input body(400, 0);
        frames::Message message;
        message.flags = flags;
        message.channel = 2;
        message.id = 77;
        message.count = (flags & frames::flags::kFragment) ? 3 : 1;
        message.index = 1;
        message.offset = 1000;
        message.length = 100;
        Byte* payload = frames::write_message(body.data(), message);
        std::fill(payload, payload + 100, static_cast<Byte>(0xAB));
        Byte* end = payload + 100;
        const frames::AckRange ranges[3] = {{90, 100}, {50, 70}, {10, 20}};
        end = frames::write_ack(end, ranges, 3, 1500);
        body.resize(static_cast<std::size_t>(end - body.data()));
        out.push_back(body);
    }
    return out;
}

std::vector<Input> handshake_corpus() {
    Handshake initiator(Handshake::Role::Initiator, fuzz::fixed_identity(1));
    Handshake responder(Handshake::Role::Responder, fuzz::fixed_identity(0));
    std::vector<Input> out;
    const auto init = initiator.init();
    out.push_back(Input(init.begin(), init.end()));
    const auto response = responder.respond(BufferView(init.data(), init.size()));
    if (response) {
        out.push_back(Input(response->begin(), response->end()));
        const auto finish = initiator.finish_initiator(BufferView(response->data(), response->size()));
        if (finish) out.push_back(Input(finish->begin(), finish->end()));
    }
    return out;
}

std::vector<Input> rendezvous_corpus() {
    namespace wire = rendezvous_wire;
    const Identity& alice = fuzz::fixed_identity(0);
    const PublicKey expect = fuzz::fixed_identity(1).public_key();
    InvitationRequest request;
    request.holder = alice.public_key();
    const Invitation invitation = Invitation::issue(alice, request, 1'800'000'000);
    std::vector<Input> out;
    wire::Nonce nonce{};
    nonce.fill(7);
    out.push_back(to_input(wire::encode_register(alice, nonce, wire::Cookie{}, "room")));
    out.push_back(to_input(wire::encode_register(alice, nonce, wire::Cookie{}, "room", expect)));
    out.push_back(to_input(wire::encode_register(alice, nonce, wire::Cookie{}, "room", expect, fuzz::fuzz_address(5, 1234),
                                                 Endpoint::from_ipv6({}, 77), invitation.encode())));
    wire::Writer probe(wire::Type::Probe);
    probe.bytes(nonce);
    Input padded = to_input(probe.data());
    padded.resize(64, 0);
    out.push_back(padded);
    return out;
}

std::vector<Input> relay_corpus() {
    namespace wire = relay_wire;
    const Identity& alice = fuzz::fixed_identity(0);
    std::vector<Input> out;
    out.push_back(to_input(wire::encode_register(alice, wire::Cookie{})));
    const std::vector<Byte> payload(100, 9);
    out.push_back(to_input(wire::encode_data(alice.public_key(), payload.data(), payload.size())));
    out.push_back(to_input(wire::encode_data(fuzz::fixed_identity(1).public_key(), payload.data(), 1)));
    return out;
}

std::vector<Input> stun_corpus() {
    Input request(20, 0);
    request[1] = 0x01;
    request[4] = 0x21;
    request[5] = 0x12;
    request[6] = 0xA4;
    request[7] = 0x42;
    for (std::size_t i = 8; i < 20; ++i) request[i] = static_cast<std::uint8_t>(i);
    Input with_attribute = request;
    with_attribute[3] = 8;
    for (int i = 0; i < 8; ++i) with_attribute.push_back(static_cast<std::uint8_t>(0x80 + i));
    return {request, with_attribute};
}

std::vector<Input> invitation_corpus() {
    InvitationRequest request;
    request.holder = fuzz::fixed_identity(1).public_key();
    request.room = "room";
    request.audience = fuzz::fixed_identity(0).public_key();
    std::vector<Input> out;
    out.push_back(to_input(Invitation::issue(fuzz::fixed_identity(0), request, 1'800'000'000).encode()));
    request.room.clear();
    out.push_back(to_input(Invitation::issue(fuzz::fixed_identity(0), request, 1'800'000'000).encode()));
    const std::string hex = Invitation::issue(fuzz::fixed_identity(0), request, 1'800'000'000).to_hex();
    out.push_back(from_text(hex));
    return out;
}

std::vector<Input> endpoint_corpus() {
    std::vector<Input> out;
    for (const std::string text : {"127.0.0.1:9000", "[::1]:80", "[2001:db8::1]:65535", "10.0.0.1:1", "[fe80::1]:443"}) {
        out.push_back(from_text(text));
    }
    return out;
}

// Messages of the helpers of zephyr/extras, each behind its length (fuzz::each_message).
Input message_list(const std::vector<Input>& messages) {
    Input out;
    for (const Input& m : messages) {
        out.push_back(static_cast<std::uint8_t>(m.size()));
        out.insert(out.end(), m.begin(), m.end());
    }
    return out;
}

std::vector<Input> transfer_corpus() {
    const auto offer = [](std::uint8_t id, std::uint8_t size, const std::string& name) {
        Input m{0xF7, 0, id, 0, 0, 0, size, 0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0};
        m.insert(m.end(), name.begin(), name.end());
        return m;
    };
    const Input chunk{0xF7, 3, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 'x', 'y'};
    Input finish{0xF7, 5, 1, 0, 0, 0};
    const std::uint64_t hash = extras::FileTransfer::hash_bytes(BufferView(chunk.data() + 14, 2));
    for (int i = 0; i < 8; ++i) finish.push_back(static_cast<std::uint8_t>(hash >> (8 * i)));
    return {message_list({offer(1, 2, "b"), chunk, finish}), message_list({offer(1, 2, "a"), chunk, finish}),
            message_list({offer(1, 2, "../a"), offer(2, 9, "a.zephyr-part"), {0xF7, 7, 2, 0, 0, 0}})};
}

std::vector<Input> helpers_corpus() {
    Input report{0xE8, 1};
    report.resize(2 + 36, 3);
    Input introduction{0xE9};
    introduction.resize(52, 1);
    return {message_list({{0xD7, 0, 1, 0, 0, 0, 1, 0, 'h', 'i'}, {0xD7, 1, 1, 0, 0, 0, 5}, {0xD7, 2, 1, 0, 0, 0, 0}}),
            message_list({report, introduction})};
}

std::vector<Input> codecs_corpus() {
    const Input base(60, 4);
    Input next = base;
    next[30] = 9;
    Input out = base;
    const auto delta = extras::delta_encode(base, next);
    out.insert(out.end(), delta.begin(), delta.end());
    return {out, message_list({{0, 1, 0, 0, 0, 'a', 'b', 'c'}, {1, 2, 0, 0, 0, 1, 0, 0, 0, 3, 3, 0}})};
}

std::vector<Input> corpus_of(const std::string& name) {
    if (name == "header") return header_corpus();
    if (name == "frames") return frames_corpus();
    if (name == "handshake") return handshake_corpus();
    if (name == "rendezvous") return rendezvous_corpus();
    if (name == "relay") return relay_corpus();
    if (name == "stun") return stun_corpus();
    if (name == "invitation") return invitation_corpus();
    if (name == "transfer") return transfer_corpus();
    if (name == "helpers") return helpers_corpus();
    if (name == "codecs") return codecs_corpus();
    return endpoint_corpus();
}

}  // namespace

ZTEST(fuzz_every_parser_survives_mutated_and_random_input) {
    for (const fuzz::Target& target : fuzz::targets()) {
        const std::vector<Input> corpus = corpus_of(target.name);
        ZCHECK(!corpus.empty());
        run_target(target, corpus);
    }
}

ZTEST(fuzz_a_live_node_keeps_working_while_it_receives_garbage) {
    NodeConfig config;
    config.bind_address = "127.0.0.1";
    Node server(config);
    Node client(config);
    ZCHECK(server.start());
    ZCHECK(client.start());

    auto opened = net::open_udp();
    ZCHECK(opened);
    net::Socket socket = std::move(opened.value());
    Endpoint target;
    target.address = {127, 0, 0, 1};
    target.port = server.port();

    std::mt19937_64 rng(seed());
    const std::vector<Input> headers = header_corpus();
    const std::vector<Input> handshakes = handshake_corpus();
    std::vector<Input> corpus = headers;
    corpus.insert(corpus.end(), handshakes.begin(), handshakes.end());
    const std::size_t rounds = std::max<std::size_t>(iterations() / 2, 500);
    for (std::size_t i = 0; i < rounds; ++i) {
        Input packet = (rng() % 4 == 0) ? random_input(rng) : mutate(corpus[rng() % corpus.size()], corpus, rng);
        // Make them look like Zephyr packets often enough to get past the first check.
        if (rng() % 2 == 0 && packet.size() >= 3) {
            packet[0] = static_cast<std::uint8_t>(kMagic & 0xFF);
            packet[1] = static_cast<std::uint8_t>(kMagic >> 8);
            packet[2] = kProtocolVersion;
        }
        (void)net::send_to(socket, packet.data(), packet.size(), target);
        if (i % 256 == 0) std::this_thread::sleep_for(1ms);
    }

    // The node still accepts a real peer and carries a message.
    ConnectOptions options;
    options.transport = Transport::Udp;
    options.expected_key = server.public_key();
    std::atomic<bool> got{false};
    server.on_message([&](PeerHandle, std::span<const Byte>, MessageInfo) { got = true; });
    ZCHECK(client.connect(target, options));
    ZCHECK(ztest::wait_until([&] { return client.peers().size() == 1 && server.peers().size() == 1; }));
    ZCHECK(client.send_to(client.peers().front(), std::vector<Byte>{1, 2, 3}, SendFlags::Reliable));
    ZCHECK(ztest::wait_until([&] { return got.load(); }));
}

ZTEST(fuzz_the_services_keep_answering_while_they_receive_garbage) {
    RendezvousService rendezvous;
    RelayService relay;
    StunService stun;
    LanDiscoveryConfig lan_config;
    lan_config.bind_address = "127.0.0.1";
    lan_config.port = 0;
    lan_config.destinations.assign(1, Endpoint::parse("127.0.0.1:9").value());  // (assign: GCC 13 flags the initializer list at -O2)
    LanDiscovery lan(fuzz::fixed_identity(0).public_key(), 7000, lan_config);
    ZCHECK(rendezvous.start(0, "127.0.0.1"));
    ZCHECK(relay.start(0, "127.0.0.1"));
    ZCHECK(stun.start(0, "127.0.0.1"));
    ZCHECK(lan.start());

    auto opened = net::open_udp();
    ZCHECK(opened);
    net::Socket socket = std::move(opened.value());
    const auto at = [](std::uint16_t port) {
        Endpoint endpoint;
        endpoint.address = {127, 0, 0, 1};
        endpoint.port = port;
        return endpoint;
    };
    std::mt19937_64 rng(seed() + 5);
    std::vector<Input> corpus = rendezvous_corpus();
    for (const auto& more : relay_corpus()) corpus.push_back(more);
    for (const auto& more : stun_corpus()) corpus.push_back(more);
    const std::uint16_t ports[4] = {rendezvous.port(), relay.port(), stun.port(), lan.port()};
    const std::size_t rounds = std::max<std::size_t>(iterations() / 2, 500);
    for (std::size_t i = 0; i < rounds; ++i) {
        const Input packet = (rng() % 4 == 0) ? random_input(rng) : mutate(corpus[rng() % corpus.size()], corpus, rng);
        (void)net::send_to(socket, packet.data(), packet.size(), at(ports[rng() % 4]));
        if (i % 128 == 0) std::this_thread::sleep_for(2ms);
    }
    std::this_thread::sleep_for(100ms);

    // Each service still does its job.
    Node node([] {
        NodeConfig c;
        c.bind_address = "127.0.0.1";
        return c;
    }());
    ZCHECK(node.start());
    ZCHECK(node.discover_public_endpoint(at(stun.port()), 2s));
    RendezvousOptions options;
    options.timeout = 400ms;
    options.retry_interval = 100ms;
    ZCHECK(node.rendezvous(at(rendezvous.port()), "after-the-storm", options).error() == Error::Timeout);  // it answered: it waited
    ZCHECK(node.relay_listen(at(relay.port())));
    ZCHECK(lan.running());
}
