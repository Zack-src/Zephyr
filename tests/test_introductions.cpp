// Introductions: A, connected to B and C, presents them to each other.

#include <atomic>
#include <chrono>
#include <mutex>
#include <cstring>
#include <functional>
#include <string>
#include <thread>
#include <vector>

#include "test.hpp"
#include "zephyr/extras/introductions.hpp"
#include "zephyr/zephyr.hpp"

using namespace zephyr;
using namespace zephyr::extras;
using namespace std::chrono_literals;

namespace {

Endpoint loopback(std::uint16_t port) {
    Endpoint endpoint;
    endpoint.address = {127, 0, 0, 1};
    endpoint.port = port;
    return endpoint;
}

IntroductionsConfig accepting_all() {
    IntroductionsConfig config;
    config.accept = [](const PublicKey&, const PublicKey&) { return true; };
    return config;
}

struct Member {
    explicit Member(IntroductionsConfig config = {}) : node(), intro(node, std::move(config)) {
        node.on_message([this](PeerHandle from, std::span<const Byte> data, MessageInfo info) {
            if (intro.handle(from, data, info)) return;
            std::lock_guard lock(mutex);
            last = std::string(data.begin(), data.end());
        });
    }
    ~Member() { node.stop(); }
    bool start() { return static_cast<bool>(node.start()); }
    std::optional<PeerHandle> peer_with(const PublicKey& key) {
        for (const PeerHandle p : node.peers()) {
            const auto id = node.peer_identity(p);
            if (id && id.value() == key) return p;
        }
        return std::nullopt;
    }
    Node node;
    Introductions intro;
    std::mutex mutex;
    std::string last;
    std::string last_message() {
        std::lock_guard lock(mutex);
        return last;
    }
};

struct Trio {
    Trio(IntroductionsConfig b_config, IntroductionsConfig c_config) : b(std::move(b_config)), c(std::move(c_config)) {}
    bool open() {
        if (!a.start() || !b.start() || !c.start()) return false;
        const auto ab = b.node.connect(loopback(a.node.port()), ConnectOptions{}.udp());
        const auto ac = c.node.connect(loopback(a.node.port()), ConnectOptions{}.udp());
        if (!ab || !ac) return false;
        return ztest::wait_until([&] {
            return a.node.peers().size() == 2 && a.peer_with(b.node.public_key()) && a.peer_with(c.node.public_key());
        });
    }
    void ticks_until(const std::function<bool()>& done) {
        ztest::wait_until([&] {
            b.intro.tick();
            c.intro.tick();
            return done();
        });
    }
    Member a, b, c;
};

}  // namespace

ZTEST(an_introduction_makes_two_peers_of_a_node_open_a_session_of_their_own) {
    Trio t(accepting_all(), accepting_all());
    ZCHECK(t.open());
    ZCHECK_EQ(t.b.intro.stats().started, 0u);  // (C, who accepted, did connect to B: that is C's to do)
    const auto ab = t.a.peer_with(t.b.node.public_key());
    const auto ac = t.a.peer_with(t.c.node.public_key());
    ZCHECK(t.a.intro.introduce(*ab, *ac));
    t.ticks_until([&] { return t.b.peer_with(t.c.node.public_key()) && t.c.peer_with(t.b.node.public_key()); });
    const auto b_to_c = t.b.peer_with(t.c.node.public_key());
    ZCHECK(b_to_c);
    // The session is B's and C's own, pinned to the introduced keys.
    ZCHECK(t.b.node.peer_identity(*b_to_c).value() == t.c.node.public_key());
    const std::string text = "hello C";
    ZCHECK(t.b.node.send_to(*b_to_c, std::span<const Byte>(reinterpret_cast<const Byte*>(text.data()), text.size()),
                            SendFlags::Reliable));
    ZCHECK(ztest::wait_until([&] { return t.c.last_message() == "hello C"; }));
    ZCHECK_EQ(t.b.intro.stats().started, 1u);
}

ZTEST(a_node_that_does_not_accept_is_not_introduced_and_the_policy_sees_both_keys) {
    std::mutex mutex;
    std::vector<std::pair<PublicKey, PublicKey>> seen;
    IntroductionsConfig picky;
    picky.accept = [&](const PublicKey& introducer, const PublicKey& who) {
        std::lock_guard lock(mutex);
        seen.emplace_back(introducer, who);
        return false;
    };
    Trio t(picky, accepting_all());
    ZCHECK(t.open());
    ZCHECK(t.a.intro.introduce(*t.a.peer_with(t.b.node.public_key()), *t.a.peer_with(t.c.node.public_key())));
    ZCHECK(ztest::wait_until([&] { return t.b.intro.stats().refused == 1u; }));
    for (int i = 0; i < 10; ++i) {
        t.b.intro.tick();
        t.c.intro.tick();
        std::this_thread::sleep_for(50ms);
    }
    ZCHECK_EQ(t.b.intro.stats().started, 0u);  // (C, who accepted, did connect to B: that is C's to do)
    {
        std::lock_guard lock(mutex);
        ZCHECK_EQ(seen.size(), 1u);
        ZCHECK(seen[0].first == t.a.node.public_key());
        ZCHECK(seen[0].second == t.c.node.public_key());
    }
    // A node with no policy at all refuses everything too.
    Trio none(IntroductionsConfig{}, IntroductionsConfig{});
    ZCHECK(none.open());
    ZCHECK(none.a.intro.introduce(*none.a.peer_with(none.b.node.public_key()), *none.a.peer_with(none.c.node.public_key())));
    ZCHECK(ztest::wait_until([&] { return none.b.intro.stats().refused == 1u && none.c.intro.stats().refused == 1u; }));
    ZCHECK_EQ(none.b.intro.stats().started, 0u);
}

ZTEST(a_lying_introducer_cannot_put_itself_between_two_peers) {
    // A tells B that C is at A's own address: the session B opens is pinned to C's key, so it cannot form.
    Trio t(accepting_all(), accepting_all());
    ZCHECK(t.open());
    const auto ab = *t.a.peer_with(t.b.node.public_key());
    const auto ac = *t.a.peer_with(t.c.node.public_key());
    // Forge the frame by hand: C's key, A's address.
    std::vector<std::uint8_t> frame(52, 0);
    frame[0] = 0xE9;
    const PublicKey ckey = t.c.node.public_key();
    std::memcpy(frame.data() + 1, ckey.data(), 32);
    frame[34] = 127;
    frame[37] = 1;
    frame[50] = static_cast<std::uint8_t>(t.a.node.port() & 0xFF);
    frame[51] = static_cast<std::uint8_t>(t.a.node.port() >> 8);
    (void)ac;
    ZCHECK(t.a.node.send_to(ab, frame, SendFlags::Reliable, 248));
    ZCHECK(ztest::wait_until([&] { return t.b.intro.stats().accepted == 1u; }));
    for (int i = 0; i < 30; ++i) {
        t.b.intro.tick();
        std::this_thread::sleep_for(50ms);
    }
    ZCHECK(!t.b.peer_with(t.c.node.public_key()));  // the session with "C" at A's address never took
}

ZTEST(hostile_introduction_frames_are_refused_without_effect) {
    Trio t(accepting_all(), accepting_all());
    ZCHECK(t.open());
    const auto ab = *t.a.peer_with(t.b.node.public_key());
    auto send = [&](std::vector<std::uint8_t> frame) { return t.a.node.send_to(ab, frame, SendFlags::Reliable, 248); };
    ZCHECK(send({0xE9}));                                    // too short
    ZCHECK(send(std::vector<std::uint8_t>(52, 0xE9)));       // junk: bad family byte
    std::vector<std::uint8_t> self(52, 0);                    // an introduction to B itself
    self[0] = 0xE9;
    const PublicKey own = t.b.node.public_key();
    std::memcpy(self.data() + 1, own.data(), 32);
    self[50] = 1;
    ZCHECK(send(self));
    std::vector<std::uint8_t> nowhere(52, 0);                 // port 0
    nowhere[0] = 0xE9;
    nowhere[1] = 7;
    ZCHECK(send(nowhere));
    ZCHECK(ztest::wait_until([&] { return t.b.intro.stats().refused == 4u; }));
    ZCHECK_EQ(t.b.intro.stats().accepted, 0u);
    ZCHECK(t.a.intro.introduce(ab, ab).error() == Error::InvalidArgument);
}
