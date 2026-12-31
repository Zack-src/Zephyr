// NodeConfig::max_peers, and Mesh: a network with a limit, whose members reach each other through one another.

#include <algorithm>
#include <chrono>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "test.hpp"
#include "zephyr/mesh.hpp"
#include "zephyr/peer_relay.hpp"

using namespace zephyr;
using namespace std::chrono_literals;

namespace {

Endpoint at(const Node& node) {
    Endpoint endpoint;
    endpoint.address = {127, 0, 0, 1};
    endpoint.port = node.port();
    return endpoint;
}

struct Plain {
    explicit Plain(std::size_t max_peers = 0, NodeConfig config = {}) : node([&] {
        config.max_peers = max_peers;
        return config;
    }()) {
        node.on_error([this](const Endpoint&, Error error) {
            std::lock_guard lock(mutex);
            errors.push_back(error);
        });
        node.on_peer_connected([this](PeerHandle) { ++connected; });
        (void)node.start();
    }
    ~Plain() { node.stop(); }
    bool saw(Error error) {
        std::lock_guard lock(mutex);
        return std::find(errors.begin(), errors.end(), error) != errors.end();
    }
    Node node;
    std::mutex mutex;
    std::vector<Error> errors;
    std::atomic<int> connected{0};
};

MeshConfig quick(std::size_t max_members = 0, std::string name = "test") {
    MeshConfig config;
    config.name = std::move(name);
    config.max_members = max_members;
    config.announce_interval = 500ms;
    config.member_timeout = 3s;
    config.connect.transport = Transport::Udp;
    return config;
}

struct Box {
    explicit Box(MeshConfig mesh_config = quick(), std::size_t max_peers = 0, NodeConfig config = {})
        : node([&] {
              config.max_peers = max_peers;
              config.idle_timeout = 2s;
              return config;
          }()),
          mesh(node, std::move(mesh_config)) {
        mesh.on_message([this](const PublicKey& from, std::span<const std::uint8_t> data, MessageInfo) {
            std::lock_guard lock(mutex);
            received[from].emplace_back(data.begin(), data.end());
        });
        mesh.on_refused([this](const Endpoint&, Error error) {
            std::lock_guard lock(mutex);
            refused.push_back(error);
        });
        mesh.on_member_joined([this](const PublicKey&) { ++joined; });
        mesh.on_member_left([this](const PublicKey&) { ++left; });
        (void)node.start();
    }
    const PublicKey& key() const { return node.public_key(); }
    bool join(Box& other) { return static_cast<bool>(mesh.join(at(other.node))); }
    bool saw(Error error) {
        std::lock_guard lock(mutex);
        return std::find(refused.begin(), refused.end(), error) != refused.end();
    }
    std::vector<std::string> from(const Box& other) {
        std::lock_guard lock(mutex);
        return received[other.key()];
    }
    std::size_t hops(const Box& other) const {
        for (const MeshMember& member : mesh.members()) {
            if (member.key == other.key()) return member.hops;
        }
        return 0;
    }
    std::size_t direct() const {
        const auto all = mesh.members();
        return static_cast<std::size_t>(std::count_if(all.begin(), all.end(), [](const auto& m) { return m.direct; }));
    }
    bool say(const Box& to, const std::string& text, SendFlags flags = SendFlags::Reliable) {
        return static_cast<bool>(mesh.send(to.key(), std::vector<Byte>(text.begin(), text.end()), flags));
    }

    std::mutex mutex;
    std::map<PublicKey, std::vector<std::string>> received;
    std::vector<Error> refused;
    std::atomic<int> joined{0};
    std::atomic<int> left{0};
    Node node;
    Mesh mesh;
};

using Boxes = std::vector<std::unique_ptr<Box>>;

bool all_see(const Boxes& boxes, std::size_t size) {
    return ztest::wait_until([&] {
        return std::all_of(boxes.begin(), boxes.end(), [&](const auto& box) {
            const auto members = box->mesh.members();
            return members.size() + 1 == size &&
                   std::all_of(members.begin(), members.end(), [](const auto& member) { return member.hops != 0; });
        });
    }, 8s);
}

bool exchange(Box& a, Box& b, const std::string& text) {
    if (!a.say(b, text) || !b.say(a, text)) return false;
    const auto has = [&](Box& to, Box& from) {
        const auto got = to.from(from);
        return std::find(got.begin(), got.end(), text) != got.end();
    };
    return ztest::wait_until([&] { return has(a, b) && has(b, a); }, 8s);
}

// a-b, a-c, b-d, c-d, c-e, d-e
Boxes five(std::size_t max_members = 5, std::size_t max_peers = 3, NodeConfig config = {}) {
    Boxes out;
    for (int i = 0; i < 5; ++i) out.push_back(std::make_unique<Box>(quick(max_members), max_peers, config));
    const std::pair<int, int> links[] = {{1, 0}, {2, 0}, {3, 1}, {3, 2}, {4, 2}, {4, 3}};
    for (const auto& [from, to] : links) {
        ZCHECK(out[from]->join(*out[to]));
        ZCHECK(ztest::wait_until([&, f = from, t = to] { return out[f]->hops(*out[t]) == 1 && out[t]->hops(*out[f]) == 1; }, 5s));
    }
    return out;
}

}  // namespace

ZTEST(max_peers_refuses_one_more_node_and_says_why) {
    for (const Transport transport : {Transport::Udp, Transport::Tcp}) {
        Plain full(2);
        Plain one, two, three;
        ConnectOptions options;
        options.transport = transport;
        ZCHECK(one.node.connect(at(full.node), options));
        ZCHECK(two.node.connect(at(full.node), options));
        ZCHECK(ztest::wait_until([&] { return full.connected == 2 && one.connected == 1 && two.connected == 1; }));
        ZCHECK(three.node.connect(at(full.node), options));
        ZCHECK(ztest::wait_until([&] { return three.saw(Error::TooManyPeers); }));
        ZCHECK_EQ(three.connected.load(), 0);
        ZCHECK_EQ(full.connected.load(), 2);
        ZCHECK(full.node.connect(at(three.node), options).error() == Error::TooManyPeers);
        // A place that frees is a place.
        one.node.stop();
        ZCHECK(ztest::wait_until([&] { return full.node.peers().size() == 1; }));
        ZCHECK(three.node.connect(at(full.node), options));
        ZCHECK(ztest::wait_until([&] { return three.connected == 1; }));
    }
}

ZTEST(max_peers_counts_nodes_so_a_known_one_may_come_back) {
    NodeConfig same;
    same.identity = Identity::generate();
    Plain full(1);
    auto first = std::make_unique<Plain>(0, same);
    Plain again(0, same);
    ZCHECK(first->node.connect(at(full.node)));
    ZCHECK(ztest::wait_until([&] { return full.connected == 1; }));
    ZCHECK(again.node.connect(at(full.node)));
    ZCHECK(ztest::wait_until([&] { return again.connected == 1; }));
    Plain third(0, same);
    ZCHECK(third.node.connect(at(full.node)));
    ZCHECK(ztest::wait_until([&] { return third.connected == 1; }));
    ZCHECK(ztest::wait_until([&] { return full.node.peers().size() <= 2; }));
}

ZTEST(max_peers_holds_when_many_nodes_come_at_once) {
    Plain full(3);
    std::vector<std::unique_ptr<Plain>> crowd;
    for (int i = 0; i < 12; ++i) crowd.push_back(std::make_unique<Plain>());
    for (auto& one : crowd) ZCHECK(one->node.connect(at(full.node)));
    ZCHECK(ztest::wait_until([&] {
        return std::count_if(crowd.begin(), crowd.end(), [](auto& one) { return one->saw(Error::TooManyPeers); }) == 9;
    }));
    ZCHECK_EQ(full.connected.load(), 3);
    ZCHECK_EQ(full.node.peers().size(), 3u);
}

ZTEST(a_signed_statement_is_bound_to_its_key_and_content) {
    Node node;
    Node other;
    const std::vector<Byte> text = {1, 2, 3};
    const Signature signature = node.sign(text);
    ZCHECK(verify_statement(node.public_key(), text, signature));
    ZCHECK(!verify_statement(other.public_key(), text, signature));
    ZCHECK(!verify_statement(node.public_key(), std::vector<Byte>{1, 2, 4}, signature));
    ZCHECK(!verify_signature(node.public_key(), text, signature));
}

ZTEST(mesh_of_five_talks_across_with_three_links_each) {
    Boxes net = five();
    ZCHECK(all_see(net, 5));
    Box &a = *net[0], &b = *net[1], &c = *net[2], &d = *net[3], &e = *net[4];
    ZCHECK_EQ(c.direct(), 3u);
    ZCHECK_EQ(d.direct(), 3u);
    // c and d have their three: neither takes nor makes another.
    ZCHECK(c.mesh.join(at(b.node)).error() == Error::TooManyPeers);
    ZCHECK(b.join(c));
    ZCHECK(ztest::wait_until([&] { return b.saw(Error::TooManyPeers); }));
    // Yet everybody reaches everybody.
    ZCHECK_EQ(c.hops(b), 2u);
    for (std::size_t i = 0; i < net.size(); ++i) {
        for (std::size_t j = i + 1; j < net.size(); ++j) ZCHECK(exchange(*net[i], *net[j], "hello " + std::to_string(i * 10 + j)));
    }
    ZCHECK_EQ(c.direct(), 3u);  // the session with b goes through the others and takes no place
    ZCHECK_EQ(c.hops(b), 2u);
    ZCHECK_EQ(a.mesh.broadcast(std::vector<Byte>{'!'}), 4u);
    for (Box* box : {&b, &c, &d, &e}) ZCHECK(ztest::wait_until([&] { return box->from(a).back() == "!"; }));
}

ZTEST(mesh_that_is_full_refuses_a_valid_newcomer_everywhere) {
    NodeConfig code;
    code.pre_shared_key.emplace().fill(7);  // everyone has the code, the newcomer too
    Boxes net = five(5, 0, code);
    ZCHECK(all_see(net, 5));
    for (auto& member : net) {
        Box sixth(quick(5), 0, code);
        ZCHECK(sixth.join(*member));
        ZCHECK(ztest::wait_until([&] { return sixth.saw(Error::NetworkFull); }));
        ZCHECK(ztest::wait_until([&] { return sixth.node.peers().empty(); }));
        ZCHECK_EQ(sixth.mesh.size(), 1u);
        ZCHECK_EQ(sixth.joined.load(), 0);
    }
    // A newcomer that sets no limit of its own is held to the network's.
    Box careless(quick(0), 0, code);
    ZCHECK(careless.join(*net[0]));
    ZCHECK(ztest::wait_until([&] { return careless.saw(Error::NetworkFull); }));
    for (auto& member : net) ZCHECK_EQ(member->mesh.size(), 5u);
    for (auto& member : net) ZCHECK_EQ(member->left.load(), 0);
}

ZTEST(mesh_carries_large_and_ordered_messages_over_several_hops) {
    Boxes line;
    for (int i = 0; i < 6; ++i) {
        line.push_back(std::make_unique<Box>(quick(), 2));
        if (i > 0) ZCHECK(line[i]->join(*line[i - 1]));
        if (i > 0) ZCHECK(ztest::wait_until([&] { return line[i]->hops(*line[i - 1]) == 1; }));
    }
    ZCHECK(all_see(line, 6));
    Box& first = *line.front();
    Box& last = *line.back();
    ZCHECK_EQ(first.hops(last), 5u);
    ZCHECK(first.mesh.send(last.key(), std::vector<Byte>(300'000)).error() == Error::MessageTooLarge);
    std::string big(Mesh::kMaxRoutedMessage, 'x');
    for (std::size_t i = 0; i < big.size(); ++i) big[i] = static_cast<char>(i * 31 >> 3);
    ZCHECK(first.say(last, big));
    for (int i = 0; i < 50; ++i) ZCHECK(first.say(last, std::to_string(i)));
    ZCHECK(ztest::wait_until([&] { return last.from(first).size() == 51; }, 20s));
    const auto got = last.from(first);
    ZCHECK(got.size() == 51 && got[0] == big);
    for (int i = 0; i < 50 && got.size() == 51; ++i) ZCHECK(got[static_cast<std::size_t>(i) + 1] == std::to_string(i));
}

ZTEST(mesh_gives_the_last_place_to_one_of_two_newcomers) {
    Boxes line;
    for (int i = 0; i < 4; ++i) {
        line.push_back(std::make_unique<Box>(quick(5)));
        if (i > 0) ZCHECK(line[i]->join(*line[i - 1]));
        if (i > 0) ZCHECK(ztest::wait_until([&] { return line[i]->hops(*line[i - 1]) == 1; }));
    }
    ZCHECK(all_see(line, 4));
    std::this_thread::sleep_for(5500ms);  // from now on their places are safe
    int before = 0;
    for (const auto& member : line) before += member->left;
    for (int round = 0; round < 5; ++round) {
        Box left(quick(5)), right(quick(5));
        ZCHECK(left.join(*line.front()));
        ZCHECK(right.join(*line.back()));
        const auto in = [&](Box& box) {
            return std::all_of(line.begin(), line.end(), [&](const auto& m) { return m->mesh.contains(box.key()); });
        };
        ZCHECK(ztest::wait_until([&] {
            const bool l = in(left), r = in(right);
            return l != r && (l ? right : left).mesh.size() == 1 && (l ? left : right).mesh.size() == 5 &&
                   std::all_of(line.begin(), line.end(), [](const auto& m) { return m->mesh.size() == 5; });
        }, 8s));
        Box& winner = in(left) ? left : right;
        Box& loser = &winner == &left ? right : left;
        ZCHECK(ztest::wait_until([&] { return loser.saw(Error::NetworkFull); }));
        for (const auto& one : line) {
            for (const auto& other : line) ZCHECK(one->mesh.contains(other->key()));
        }
        winner.mesh.leave();
        ZCHECK(all_see(line, 4));
    }
    ZCHECK_EQ(before, 0);
}

ZTEST(mesh_place_is_free_again_after_a_departure_or_a_crash) {
    Boxes net;
    for (int i = 0; i < 3; ++i) net.push_back(std::make_unique<Box>(quick(3)));
    ZCHECK(net[1]->join(*net[0]));
    ZCHECK(ztest::wait_until([&] { return net[0]->mesh.size() == 2; }));
    ZCHECK(net[2]->join(*net[1]));
    ZCHECK(all_see(net, 3));

    Box fourth(quick(3));
    ZCHECK(fourth.join(*net[0]));
    ZCHECK(ztest::wait_until([&] { return fourth.saw(Error::NetworkFull); }));
    net[2]->mesh.leave();
    ZCHECK(ztest::wait_until([&] { return net[0]->mesh.size() == 2 && net[1]->mesh.size() == 2; }, 1s));
    ZCHECK_EQ(net[2]->mesh.size(), 1u);
    ZCHECK(ztest::wait_until([&] { return fourth.node.peers().empty() && fourth.join(*net[0]); }));
    ZCHECK(ztest::wait_until([&] { return net[1]->mesh.contains(fourth.key()) && fourth.mesh.size() == 3; }));

    net[1].reset();  // gone without a word: its session ends, its place stays its own until member_timeout
    ZCHECK(ztest::wait_until([&] { return net[0]->mesh.size() == 2 && fourth.mesh.size() == 2; }, 8s));
    ZCHECK(ztest::wait_until([&] { return net[2]->node.peers().empty() && net[2]->join(*net[0]); }));
    ZCHECK(ztest::wait_until([&] { return fourth.mesh.contains(net[2]->key()) && net[2]->mesh.size() == 3; }));
}

ZTEST(mesh_member_that_restarts_keeps_its_place) {
    NodeConfig known;
    known.identity = Identity::generate();
    Box a(quick(3)), b(quick(3));
    auto c = std::make_unique<Box>(quick(3), 0, known);
    ZCHECK(b.join(a));
    ZCHECK(ztest::wait_until([&] { return a.mesh.size() == 2 && b.mesh.size() == 2; }));
    ZCHECK(c->join(a));
    ZCHECK(ztest::wait_until([&] { return b.mesh.size() == 3 && c->mesh.size() == 3; }));
    c.reset();
    c = std::make_unique<Box>(quick(3), 0, known);
    ZCHECK(c->join(b));
    ZCHECK(ztest::wait_until([&] { return c->mesh.size() == 3 && c->hops(a) == 2; }));
    ZCHECK(exchange(*c, a, "back"));
}

ZTEST(mesh_goes_around_a_link_that_ends) {
    Boxes net = five(5, 0);
    ZCHECK(all_see(net, 5));
    Box &a = *net[0], &b = *net[1];
    ZCHECK(exchange(a, b, "direct"));
    for (const PeerHandle peer : a.node.peers()) {
        const auto key = a.node.peer_identity(peer);
        if (key && key.value() == b.key()) a.node.disconnect(peer);
    }
    ZCHECK(ztest::wait_until([&] { return a.hops(b) == 3 && b.hops(a) == 3; }));  // a c d b
    ZCHECK(exchange(a, b, "around"));
    ZCHECK_EQ(a.left.load(), 0);
}

ZTEST(mesh_does_not_mix_with_another_nor_with_a_plain_node) {
    Box a, other(quick(0, "elsewhere"));
    ZCHECK(other.join(a));
    ZCHECK(ztest::wait_until([&] { return a.saw(Error::PeerNotAllowed) && other.saw(Error::PeerNotAllowed); }));
    ZCHECK_EQ(a.mesh.size(), 1u);
    Plain plain;
    ZCHECK(plain.node.connect(at(a.node)));
    ZCHECK(ztest::wait_until([&] { return plain.connected == 1; }));
    ZCHECK(ztest::wait_until([&] { return a.node.peers().empty(); }, 10s));  // it never says Hello
    ZCHECK_EQ(a.mesh.size(), 1u);
}

ZTEST(mesh_send_reports_what_it_cannot_do) {
    Box a, b, stranger;
    ZCHECK(b.join(a));
    ZCHECK(ztest::wait_until([&] { return a.mesh.size() == 2; }));
    const std::vector<Byte> data(10);
    ZCHECK(a.mesh.send(stranger.key(), data).error() == Error::PeerNotFound);
    ZCHECK(a.mesh.send(a.key(), data).error() == Error::InvalidArgument);
    ZCHECK(a.mesh.send(b.key(), data, SendFlags::Reliable, 251).error() == Error::InvalidArgument);
}

// A peer with a valid session that speaks the mesh's channel by hand.
ZTEST(mesh_survives_hostile_statements) {
    Box a(quick(4)), b(quick(4));
    ZCHECK(b.join(a));
    ZCHECK(ztest::wait_until([&] { return a.mesh.size() == 2 && b.mesh.size() == 2; }));
    Plain rogue;
    const auto peer = rogue.node.connect(at(a.node));
    ZCHECK(peer);
    ZCHECK(ztest::wait_until([&] { return rogue.connected == 1; }));
    const auto say = [&](std::vector<Byte> data) {
        (void)rogue.node.send_to(peer.value(), data, SendFlags::Reliable, 251);
    };
    std::vector<Byte> forged(5 + 43 + 64, 0);  // b "leaves", signed by nobody
    forged[0] = 2;
    std::copy(b.key().begin(), b.key().end(), forged.begin() + 5);
    std::fill(forged.begin() + 37, forged.begin() + 45, Byte{0x7F});
    forged[45] = 1;
    say(forged);
    std::vector<Byte> early(forged);
    say({});
    say({2});
    say({3});
    std::uint32_t seed = 1;
    for (int i = 0; i < 300; ++i) {
        std::vector<Byte> noise(seed % 200 + 1);
        for (Byte& byte : noise) byte = static_cast<Byte>((seed = seed * 1103515245 + 12345) >> 16);
        noise[0] = static_cast<Byte>(2 + i % 2);
        say(noise);
        (void)rogue.node.send_to(peer.value(), noise, SendFlags::Reliable, 250);
    }
    say({1, 0, 0});  // a cut Hello does not get it in
    std::vector<Byte> hello(23 + 32 * 2, 0);
    hello[0] = 1;
    hello[21] = 2;
    say(hello);  // nor one of the wrong network, under another key
    ZCHECK(exchange(a, b, "still here"));
    ZCHECK_EQ(a.mesh.size(), 2u);
    ZCHECK_EQ(b.left.load() + a.left.load(), 0);
}
