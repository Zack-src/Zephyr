#include <algorithm>
#include <array>
#include <atomic>
#include <cmath>
#include <cstring>
#include <map>
#include <mutex>
#include <optional>
#include <thread>
#include <vector>

#include "test.hpp"
#include "zephyr/core/endian.hpp"
#include "zephyr/zephyr.hpp"

using namespace zephyr;

namespace {

constexpr Byte kRegister = 'R';
constexpr Byte kPeerInfo = 'P';
constexpr Byte kFrame = 'F';
constexpr std::size_t kRegisterSize = 7;
constexpr std::size_t kPeerInfoSize = 1 + 4 + 4 + 2 + 32;
constexpr std::size_t kFrameHeaderSize = 1 + 8 + 4 + 2;
constexpr std::size_t kTransformSize = 4 + 7 * 4;
constexpr std::size_t kObjects = 32;

struct Transform {
    std::uint32_t id = 0;
    std::array<float, 3> position{};
    std::array<float, 4> rotation{};

    bool operator==(const Transform&) const = default;
};

Transform animate(std::uint32_t id, std::uint32_t frame) {
    const float t = static_cast<float>(frame) / 120.0f + static_cast<float>(id);
    const float half = t * 0.5f;
    return {id, {std::cos(t) * 10.0f, std::sin(t) * 10.0f, t * 0.1f}, {0.0f, 0.0f, std::sin(half), std::cos(half)}};
}

std::uint64_t now_ns() {
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now().time_since_epoch())
            .count());
}

std::vector<Byte> encode_frame(std::uint32_t frame) {
    std::vector<Byte> out(kFrameHeaderSize + kObjects * kTransformSize);
    out[0] = kFrame;
    store_le64(out.data() + 1, now_ns());
    store_le32(out.data() + 9, frame);
    store_le16(out.data() + 13, static_cast<std::uint16_t>(kObjects));
    Byte* cursor = out.data() + kFrameHeaderSize;
    for (std::uint32_t id = 0; id < kObjects; ++id) {
        const Transform transform = animate(id, frame);
        store_le32(cursor, transform.id);
        std::memcpy(cursor + 4, transform.position.data(), 12);
        std::memcpy(cursor + 16, transform.rotation.data(), 16);
        cursor += kTransformSize;
    }
    return out;
}

class RendezvousServer {
public:
    RendezvousServer() {
        node_.on_message([this](PeerHandle peer, std::span<const Byte> data, MessageInfo) { on_message(peer, data); });
        ZCHECK(node_.start());
    }

    // The members below node_ are destroyed first: stop its network thread, which calls on_message, before that.
    ~RendezvousServer() { node_.stop(); }
    RendezvousServer(const RendezvousServer&) = delete;
    RendezvousServer& operator=(const RendezvousServer&) = delete;

    Endpoint endpoint() const {
        Endpoint endpoint;
        endpoint.address = {127, 0, 0, 1};
        endpoint.port = node_.port();
        return endpoint;
    }

    const PublicKey& key() const { return node_.public_key(); }

    std::size_t received_messages() const {
        std::lock_guard lock(mutex_);
        return received_;
    }

private:
    struct Member {
        std::uint32_t user = 0;
        Endpoint direct;
        PublicKey key{};
        PeerHandle handle;
    };

    static std::array<Byte, kPeerInfoSize> describe(const Member& member) {
        std::array<Byte, kPeerInfoSize> out{};
        out[0] = kPeerInfo;
        store_le32(out.data() + 1, member.user);
        std::memcpy(out.data() + 5, member.direct.address.data(), 4);
        store_le16(out.data() + 9, member.direct.port);
        std::memcpy(out.data() + 11, member.key.data(), 32);
        return out;
    }

    void on_message(PeerHandle peer, std::span<const Byte> data) {
        std::lock_guard lock(mutex_);
        ++received_;
        if (data.size() != kRegisterSize || data[0] != kRegister) return;

        const auto observed = node_.remote_endpoint(peer);
        const auto key = node_.peer_identity(peer);
        if (!observed || !key) return;

        Member joined;
        joined.user = load_le32(data.data() + 1);
        joined.direct.address = observed->address;
        joined.direct.port = load_le16(data.data() + 5);
        joined.key = key.value();
        joined.handle = peer;

        for (const Member& member : members_) {
            (void)node_.send_to(member.handle, describe(joined), SendFlags::LowLatency);
            (void)node_.send_to(joined.handle, describe(member), SendFlags::LowLatency);
        }
        members_.push_back(joined);
    }

    Node node_;
    mutable std::mutex mutex_;
    std::vector<Member> members_;
    std::size_t received_ = 0;
};

class Client {
public:
    Client(std::uint32_t user, const RendezvousServer& server) : user_(user), server_key_(server.key()) {
        node_.on_peer_connected([this](PeerHandle peer) { on_connected(peer); });
        node_.on_message([this](PeerHandle peer, std::span<const Byte> data, MessageInfo) { on_message(peer, data); });
        ZCHECK(node_.start());

        ConnectOptions options;
        options.expected_key = server_key_;
        ZCHECK(node_.connect(server.endpoint(), options));
    }

    ~Client() { node_.stop(); }
    Client(const Client&) = delete;
    Client& operator=(const Client&) = delete;

    std::optional<PeerHandle> direct_peer() const {
        std::lock_guard lock(mutex_);
        if (!advertised_) return std::nullopt;
        const auto found = direct_.find(*advertised_);
        return found == direct_.end() ? std::nullopt : std::optional<PeerHandle>(found->second);
    }

    std::optional<PublicKey> direct_identity() const {
        const auto peer = direct_peer();
        if (!peer) return std::nullopt;
        const auto key = node_.peer_identity(*peer);
        return key ? std::optional<PublicKey>(key.value()) : std::nullopt;
    }

    const PublicKey& key() const { return node_.public_key(); }
    Node& node() { return node_; }

    std::size_t frames_received() const {
        std::lock_guard lock(mutex_);
        return frames_;
    }

    std::vector<double> latencies_ms() const {
        std::lock_guard lock(mutex_);
        return latencies_;
    }

    bool scene_matches(std::uint32_t frame) const {
        std::lock_guard lock(mutex_);
        for (std::uint32_t id = 0; id < kObjects; ++id) {
            if (scene_frame_[id] != frame || scene_[id] != animate(id, frame)) return false;
        }
        return true;
    }

private:
    void on_connected(PeerHandle peer) {
        const auto identity = node_.peer_identity(peer);
        if (!identity) return;
        if (identity.value() == server_key_) {
            std::array<Byte, kRegisterSize> registration{};
            registration[0] = kRegister;
            store_le32(registration.data() + 1, user_);
            store_le16(registration.data() + 5, node_.port());
            (void)node_.send_to(peer, registration, SendFlags::LowLatency);
            return;
        }
        std::lock_guard lock(mutex_);
        direct_[identity.value()] = peer;
    }

    void on_message(PeerHandle, std::span<const Byte> data) {
        if (data.size() == kPeerInfoSize && data[0] == kPeerInfo) {
            Endpoint endpoint;
            std::memcpy(endpoint.address.data(), data.data() + 5, 4);
            endpoint.port = load_le16(data.data() + 9);
            PublicKey key{};
            std::memcpy(key.data(), data.data() + 11, 32);
            {
                std::lock_guard lock(mutex_);
                advertised_ = key;
            }
            ConnectOptions options;
            options.transport = Transport::Udp;
            options.hole_punch = true;
            options.expected_key = key;
            (void)node_.connect(endpoint, options);
            return;
        }

        if (data.size() != kFrameHeaderSize + kObjects * kTransformSize || data[0] != kFrame) return;
        const std::uint64_t sent = load_le64(data.data() + 1);
        const std::uint32_t frame = load_le32(data.data() + 9);
        const std::uint64_t arrived = now_ns();

        std::lock_guard lock(mutex_);
        ++frames_;
        latencies_.push_back(static_cast<double>(arrived - sent) / 1e6);
        const Byte* cursor = data.data() + kFrameHeaderSize;
        for (std::size_t i = 0; i < kObjects; ++i, cursor += kTransformSize) {
            Transform transform;
            transform.id = load_le32(cursor);
            if (transform.id >= kObjects || scene_frame_[transform.id] >= frame) continue;
            std::memcpy(transform.position.data(), cursor + 4, 12);
            std::memcpy(transform.rotation.data(), cursor + 16, 16);
            scene_[transform.id] = transform;
            scene_frame_[transform.id] = frame;
        }
    }

    std::uint32_t user_;
    PublicKey server_key_;
    Node node_;
    mutable std::mutex mutex_;
    std::optional<PublicKey> advertised_;
    std::map<PublicKey, PeerHandle> direct_;
    std::array<Transform, kObjects> scene_{};
    std::array<std::uint32_t, kObjects> scene_frame_{};
    std::size_t frames_ = 0;
    std::vector<double> latencies_;
};

double percentile(std::vector<double> values, double fraction) {
    if (values.empty()) return 0.0;
    std::sort(values.begin(), values.end());
    const auto index = static_cast<std::size_t>(fraction * static_cast<double>(values.size() - 1));
    return values[index];
}

}  // namespace

ZTEST(rendezvous_server_brokers_direct_p2p_scene_sync) {
    RendezvousServer server;
    Client alice(1, server);
    Client bob(2, server);

    ZCHECK(ztest::wait_until([&] { return alice.direct_peer() && bob.direct_peer(); }));
    ZCHECK(alice.direct_identity() == bob.key());
    ZCHECK(bob.direct_identity() == alice.key());

    const auto remote = alice.node().remote_endpoint(*alice.direct_peer());
    ZCHECK(remote && remote->port == bob.node().port());

    constexpr std::uint32_t frames = 120;
    const auto interval = std::chrono::microseconds(1'000'000 / 120);
    auto next = std::chrono::steady_clock::now();
    for (std::uint32_t frame = 1; frame <= frames; ++frame) {
        const auto payload = encode_frame(frame);
        ZCHECK(alice.node().send_to(*alice.direct_peer(), payload));
        next += interval;
        std::this_thread::sleep_until(next);
    }
    const auto final_frame = encode_frame(frames + 1);
    ZCHECK(alice.node().send_to(*alice.direct_peer(), final_frame, SendFlags::Reliable));

    ZCHECK(ztest::wait_until([&] { return bob.scene_matches(frames + 1); }));
    ZCHECK(bob.frames_received() >= frames * 9 / 10);
    ZCHECK(percentile(bob.latencies_ms(), 0.99) < 50.0);
    ZCHECK_EQ(server.received_messages(), 2u);
}

ZTEST(scene_frame_larger_than_a_datagram_is_fragmented) {
    RendezvousServer server;
    Client alice(1, server);
    Client bob(2, server);
    ZCHECK(ztest::wait_until([&] { return alice.direct_peer() && bob.direct_peer(); }));

    std::mutex mutex;
    std::vector<std::vector<Byte>> received;
    bob.node().on_message([&](PeerHandle, std::span<const Byte> data, MessageInfo) {
        std::lock_guard lock(mutex);
        received.emplace_back(data.begin(), data.end());
    });

    std::vector<Byte> frame(kFrameHeaderSize + 1000 * kTransformSize);
    for (std::size_t i = 0; i < frame.size(); ++i) frame[i] = static_cast<Byte>(i * 7);
    ZCHECK(alice.node().send_to(*alice.direct_peer(), frame, SendFlags::Sequenced));
    ZCHECK(ztest::wait_until([&] {
        std::lock_guard lock(mutex);
        return received.size() == 1;
    }));
    std::lock_guard lock(mutex);
    ZCHECK(received[0] == frame);

    const std::vector<Byte> too_large(65 * 1024, 0);
    ZCHECK(alice.node().send_to(*alice.direct_peer(), too_large).error() == Error::MessageTooLarge);
}
