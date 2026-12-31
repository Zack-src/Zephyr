#pragma once

// A network of nodes that know each other by key and reach each other whether or not they have a session of their own.
//
//     a --- b        a, b, c, d and e are members. Nobody is connected to everybody, yet c can write to b: the session
//     |     |        between them runs through a or d, end to end encrypted, and the nodes on the way see ciphertext only.
//     c --- d
//      \   /
//        e
//
// Two limits, set by the application:
//   - MeshConfig::max_members: how many nodes the network takes. A newcomer is refused by every member once it is full,
//     whatever key, code or invitation it holds (Error::NetworkFull).
//   - NodeConfig::max_peers: how many direct sessions one node keeps. A node that has them all refuses another
//     (Error::TooManyPeers); it still talks to every member, through its peers.
//
//     NodeConfig config;
//     config.max_peers = 3;
//     config.pre_shared_key = code;                    // who may join is the node's business: a key, trusted_peers...
//     Node node(config);
//     Mesh mesh(node, {.name = "game", .max_members = 5});
//     mesh.on_message([](const PublicKey& from, std::span<const std::uint8_t> data, MessageInfo info) { ... });
//     node.start();
//     mesh.join("192.168.1.20:7000");                  // any member with room for one more
//     mesh.send(key_of_b, data);                       // direct, or through the others
//
// How it works. Every member signs a statement of who its direct peers are and passes on those of the others, so each
// one holds the list of members and the map of the network. There is no server and no chief: each member counts for itself.
//   - Two groups join when their union fits. When it does not, the smaller one is the one refused.
//   - Two newcomers may take the last place at two ends of the network at the same time. For a few seconds after an
//     arrival, all members settle such a tie the same way (the smaller key stays); the other newcomer is told
//     Error::NetworkFull. A member older than that never loses its place.
//   - A member that leaves (leave()) frees its place at once; one that vanishes, after member_timeout.
//   - Two halves of a network cut in two count separately, and join again only if they still fit together.
// The limit binds members that run this code. It is not a protection against a member that lies: such a one can announce
// members that do not exist, or let others in through itself (their traffic is then refused by the honest ones). Decide
// who may join with the node's own means.
//
// The mesh takes the callbacks of the node (connected, disconnected, message, error) and two of its channels (250 and
// 251). Make it before Node::start. Its own callbacks never run two at a time; they come from the node's callback thread,
// or from the mesh's thread for what time brings about. Destroying the mesh stops the node. Node::on_authenticate stays the
// application's; it must not call the mesh.

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "zephyr/node.hpp"

namespace zephyr {

struct MeshConfig {
    std::string name;             // networks of different names do not mix
    std::size_t max_members = 0;  // this node included. 0: no limit but kMaxMembers. The lowest limit of two nodes holds
    // Terms of the sessions this node opens (key, protection...), direct or through others. hole_punch and expected_key
    // are set by the mesh.
    ConnectOptions connect;
    // Every member repeats its statement this often, and is forgotten after member_timeout without one.
    std::chrono::milliseconds announce_interval{10'000};
    std::chrono::milliseconds member_timeout{35'000};
    // Does this node carry the traffic of others? Off, it still reaches everybody through those that do.
    bool forward = true;
    std::size_t max_forward_per_second = 5000;  // datagrams, for each direct peer
    std::size_t max_tunnels = 256;              // sessions through others
    // What send() holds for one member while the session with it is being made.
    std::size_t max_queued_bytes = 4 * 1024 * 1024;
};

struct MeshMember {
    PublicKey key{};
    bool direct = false;       // this node has a session of its own with it
    std::size_t hops = 0;      // 1: direct; 0: no path known at the moment
    std::size_t links = 0;     // direct peers it says it has
};

class Mesh {
public:
    static constexpr std::size_t kMaxMembers = 1024;
    static constexpr std::uint8_t kFirstReservedChannel = 250;
    // The largest message to a member without a direct session. Over a direct one, the limit is that of its transport.
    static constexpr std::size_t kMaxRoutedMessage = 60'000;

    using MemberCallback = std::function<void(const PublicKey&)>;
    using MessageCallback = std::function<void(const PublicKey&, std::span<const std::uint8_t>, MessageInfo)>;
    // An attempt to join, or a peer that called this node, came to nothing: Error::NetworkFull, Error::TooManyPeers,
    // Error::PeerNotAllowed (a node of another network) or what the node reports.
    using RefusedCallback = std::function<void(const Endpoint&, Error)>;

    explicit Mesh(Node& node, MeshConfig config = {});
    ~Mesh();
    Mesh(const Mesh&) = delete;
    Mesh& operator=(const Mesh&) = delete;

    void on_member_joined(MemberCallback callback);
    void on_member_left(MemberCallback callback);
    void on_message(MessageCallback callback);
    void on_refused(RefusedCallback callback);

    // Opens a direct session with a member (or with a first other node). Once in, on_member_joined tells of every member.
    Result<PeerHandle> join(const Endpoint& member);
    Result<PeerHandle> join(std::string_view address);
    // Tells the others, then ends every session. join() comes back.
    void leave();

    // To a member, over the direct session when there is one, through the others otherwise. The first message to a member
    // without a direct session opens one through the others, and waits for it. Error::PeerNotFound (not a member),
    // Error::WouldBlock (try again later), Error::MessageTooLarge (past kMaxRoutedMessage without a direct session: cut
    // it), Error::InvalidArgument (this node itself, a reserved channel). Reliable
    // messages stay in order as long as they take the same way: not across the opening or the end of a direct session.
    Result<void> send(const PublicKey& member, std::span<const std::uint8_t> data, SendFlags flags = SendFlags::Reliable,
                      std::uint8_t channel = 0);
    // To every other member; returns how many it was sent to.
    std::size_t broadcast(std::span<const std::uint8_t> data, SendFlags flags = SendFlags::Reliable, std::uint8_t channel = 0);

    std::size_t size() const;  // members, this node included
    std::vector<MeshMember> members() const;  // the others
    bool contains(const PublicKey& member) const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace zephyr
