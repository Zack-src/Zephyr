#include "zephyr/mesh.hpp"

#include <algorithm>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <thread>

#include "monocypher.h"
#include "zephyr/core/endian.hpp"
#include "zephyr/peer_relay.hpp"

namespace zephyr {

namespace {

using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

constexpr std::uint8_t kChannel = 251;

// Messages between direct peers, reliable and ordered.
//   Hello    1, network tag (16), member limit (4), count (2), the keys of every member the sender knows, itself first
//   Record   2, milliseconds since the member arrived (4), the member's statement:
//              key (32), number (8), left (1), count (2), the keys of its direct peers, signature (64)
//   Full     3: no place for the receiver, whatever it concluded itself (another newcomer took the last one)
constexpr Byte kHello = 1;
constexpr Byte kRecord = 2;
constexpr Byte kFull = 3;
constexpr std::size_t kHelloHeader = 1 + 16 + 4 + 2;
constexpr std::size_t kStatementHeader = 32 + 8 + 1 + 2;

constexpr auto kSettle = 5s;          // how long after an arrival a tie for the last place may still be settled
constexpr auto kHelloTimeout = 5s;    // a peer that says nothing of the network is not one of it
constexpr auto kTold = 1s;            // the refusing side leaves the other time to see it for itself
constexpr auto kTick = 50ms;
constexpr auto kAnnounceSpacing = 50ms;
constexpr std::size_t kMaxEarly = 256;
constexpr std::size_t kMaxGone = 4096;

using Tag = std::array<Byte, 16>;

struct Statement {
    PublicKey key{};
    std::uint64_t number = 0;
    bool left = false;
    std::vector<PublicKey> links;
};

std::optional<Statement> parse_statement(BufferView raw) {
    if (raw.size() < kStatementHeader + 64) return std::nullopt;
    Statement out;
    std::memcpy(out.key.data(), raw.data(), 32);
    out.number = load_le64(raw.data() + 32);
    if (raw[40] > 1) return std::nullopt;
    out.left = raw[40] == 1;
    const std::size_t count = load_le16(raw.data() + 41);
    if (count > Mesh::kMaxMembers || raw.size() != kStatementHeader + count * 32 + 64) return std::nullopt;
    out.links.resize(count);
    for (std::size_t i = 0; i < count; ++i) std::memcpy(out.links[i].data(), raw.data() + kStatementHeader + i * 32, 32);
    return out;
}

// What a member signs: the network it speaks of, then the statement without its signature.
std::vector<Byte> signed_part(const Tag& tag, BufferView statement) {
    static constexpr char kLabel[] = "mesh";
    constexpr std::size_t kLabelSize = sizeof(kLabel) - 1;
    std::vector<Byte> out(kLabelSize + tag.size() + statement.size());
    std::memcpy(out.data(), kLabel, kLabelSize);
    std::memcpy(out.data() + kLabelSize, tag.data(), tag.size());
    if (!statement.empty()) std::memcpy(out.data() + kLabelSize + tag.size(), statement.data(), statement.size());
    return out;
}

}  // namespace

struct Mesh::Impl {
    struct Member {
        std::uint64_t number = 0;       // of its latest statement; 0: none yet, only a session with it
        std::vector<PublicKey> links;
        std::vector<Byte> raw;
        Clock::time_point arrived{};
        Clock::time_point heard{};
    };
    struct Early {
        std::vector<Byte> data;
        MessageInfo info;
    };
    struct Link {
        PublicKey key{};
        Endpoint remote;
        bool ready = false;  // its Hello was read and it is one of us
        Clock::time_point since{};
        std::optional<Clock::time_point> close_at;
        std::vector<Early> early;  // what it sent before its Hello arrived (another channel may be faster)
    };
    struct Waiting {
        struct Item {
            std::vector<Byte> data;
            SendFlags flags;
            std::uint8_t channel;
        };
        std::deque<Item> items;
        std::size_t bytes = 0;
        PeerHandle attempt;
    };
    struct Hop {
        PeerHandle peer;
        std::size_t distance = 0;
    };
    struct Tunnel {
        PublicKey key{};
        Clock::time_point since{};
    };

    Impl(Node& n, MeshConfig c) : node(n), config(std::move(c)) {
        crypto_blake2b(tag.data(), tag.size(), reinterpret_cast<const Byte*>(config.name.data()), config.name.size());
        config.connect.expected_key.reset();
        PeerRelayConfig relayed;
        relayed.allow_forwarding = config.forward;
        relayed.accept_tunnels = true;
        relayed.max_forward_per_second = config.max_forward_per_second;
        relayed.max_tunnels = config.max_tunnels;
        relayed.max_tunnels_per_peer = config.max_tunnels;  // a source must be a member (may_forward), so they are bounded
        relayed.may_forward = [this](const PublicKey& from, const PublicKey& to) {
            std::lock_guard lock(mutex);
            return known(from) && known(to);
        };
        relayed.next_hop = [this](const PublicKey& to) -> std::optional<PeerHandle> {
            std::lock_guard lock(mutex);
            const auto hop = hops().find(to);
            return hop == hops().end() ? std::nullopt : std::optional(hop->second.peer);
        };
        relay = std::make_unique<PeerRelay>(node, std::move(relayed));
        node.on_peer_connected([this](PeerHandle p) { connected(p); });
        node.on_peer_disconnected([this](PeerHandle p, Error) { disconnected(p); });
        node.on_message([this](PeerHandle p, std::span<const std::uint8_t> d, MessageInfo i) { message(p, d, i); });
        node.on_error([this](const Endpoint& endpoint, Error error) {
            if (relay->owns(endpoint)) return;  // tried again by the tick as long as something waits for it
            {
                std::lock_guard lock(mutex);
                refuse_event(endpoint, error);
            }
            run_events();
        });
        thread = std::thread([this] { run(); });
    }

    ~Impl() {
        {
            std::lock_guard lock(mutex);
            stopping = true;
        }
        wake.notify_all();
        thread.join();
        node.stop();  // the node's callbacks lead here
        node.on_peer_connected({});
        node.on_peer_disconnected({});
        node.on_message({});
        node.on_error({});
        relay.reset();
    }

    Node& node;
    MeshConfig config;
    Tag tag{};
    std::unique_ptr<PeerRelay> relay;

    // Guards what follows. The node and the relay may be called with it held (they never call back with a lock of theirs,
    // and next_hop is asked without the relay's), the application may not.
    mutable std::mutex mutex;
    std::condition_variable wake;
    std::thread thread;
    bool stopping = false;
    bool gone = false;  // after leave(), until join()
    std::map<PublicKey, Member> members;  // the others
    std::map<PublicKey, std::pair<std::uint64_t, Clock::time_point>> departed;  // last number, forgotten at
    std::map<PeerHandle, Link> links;
    std::map<PeerHandle, Tunnel> tunnels;
    std::map<PublicKey, Waiting> waiting;
    std::uint64_t number = 0;
    bool changed = true;  // our own statement is to be made again
    Clock::time_point announced{};
    Clock::time_point arrived = Clock::now();
    std::vector<Byte> own_statement;
    mutable bool stale_hops = true;
    mutable std::map<PublicKey, Hop> hops_;

    std::recursive_mutex callback_mutex;  // one callback of the application at a time, in order
    std::deque<std::function<void()>> events;  // under mutex
    MemberCallback joined_callback, left_callback;
    MessageCallback message_callback;
    RefusedCallback refused_callback;

    // --- Callbacks ---------------------------------------------------------------------------------------------------

    void run_events() {
        std::lock_guard running(callback_mutex);
        for (;;) {
            std::function<void()> event;
            {
                std::lock_guard lock(mutex);
                if (events.empty()) return;
                event = std::move(events.front());
                events.pop_front();
            }
            event();
        }
    }
    void refuse_event(const Endpoint& endpoint, Error error) {
        if (refused_callback) events.push_back([cb = refused_callback, endpoint, error] { cb(endpoint, error); });
    }
    void member_event(const MemberCallback& callback, const PublicKey& key) {
        if (callback) events.push_back([callback, key] { callback(key); });
    }

    // --- Members -----------------------------------------------------------------------------------------------------

    const PublicKey& self() const { return node.public_key(); }
    bool known(const PublicKey& key) const { return key == self() || members.contains(key); }
    std::size_t limit() const { return config.max_members == 0 ? kMaxMembers : std::min(config.max_members, kMaxMembers); }

    void add(const PublicKey& key, Member member) {
        members.emplace(key, std::move(member));
        stale_hops = true;
        member_event(joined_callback, key);
    }

    // Forgets a member, and ends what this node has with it.
    void remove(const PublicKey& key, bool tell_first) {
        const auto found = members.find(key);
        if (found == members.end()) return;
        if (departed.size() >= kMaxGone) departed.erase(departed.begin());
        departed[key] = {found->second.number, Clock::now() + config.member_timeout};
        members.erase(found);
        waiting.erase(key);
        stale_hops = true;
        changed = true;
        for (auto& [peer, link] : links) {
            if (link.key != key || link.close_at) continue;
            link.ready = false;
            if (tell_first) (void)node.send_to(peer, std::span<const Byte>(&kFull, 1), SendFlags::Reliable, kChannel);
            link.close_at = Clock::now() + (tell_first ? Clock::duration(kTold) : Clock::duration::zero());
        }
        for (const auto& [peer, tunnel] : tunnels) {
            if (tunnel.key == key) node.disconnect(peer);
        }
        relay->forget(key);
        member_event(left_callback, key);
    }

    // This node has no place any more: it goes back to being alone.
    void expelled() {
        const Endpoint where = links.empty() ? Endpoint{} : links.begin()->second.remote;
        alone();
        refuse_event(where, Error::NetworkFull);
    }
    void alone() {
        for (auto& [peer, link] : links) {
            link.ready = false;
            link.close_at = Clock::now();
            node.disconnect(peer);
        }
        forget_members();
    }
    void forget_members() {
        for (const auto& [peer, tunnel] : tunnels) node.disconnect(peer);
        for (const auto& [key, member] : members) {
            relay->forget(key);
            member_event(left_callback, key);
        }
        members.clear();
        waiting.clear();
        stale_hops = true;
        changed = true;
    }

    // A place for `key`, which arrived `at`. False: there is none. When two arrivals compete for the last place, every
    // member that hears of both keeps the smaller key, in whatever order it hears of them.
    bool make_room(const PublicKey& key, Clock::time_point at) {
        if (members.size() + 1 < limit()) return true;
        const auto now = Clock::now();
        if (now - at > kSettle) return false;
        PublicKey last = key;
        if (now - arrived <= kSettle) last = std::max(last, self());
        for (const auto& [other, member] : members) {
            if (now - member.arrived <= kSettle) last = std::max(last, other);
        }
        if (last == key) return false;
        if (last == self()) {
            expelled();
            return false;
        }
        remove(last, true);
        return true;
    }

    // --- Messages between members --------------------------------------------------------------------------------------

    void send_hello(PeerHandle peer) {
        std::vector<Byte> out(kHelloHeader + 32 * (members.size() + 1));
        out[0] = kHello;
        std::memcpy(out.data() + 1, tag.data(), tag.size());
        store_le32(out.data() + 17, static_cast<std::uint32_t>(limit()));
        store_le16(out.data() + 21, static_cast<std::uint16_t>(members.size() + 1));
        Byte* at = out.data() + kHelloHeader;
        std::memcpy(at, self().data(), 32);
        for (const auto& [key, member] : members) std::memcpy(at += 32, key.data(), 32);
        (void)node.send_to(peer, out, SendFlags::Reliable, kChannel);
    }

    void send_record(PeerHandle peer, const std::vector<Byte>& raw, Clock::time_point since) {
        std::vector<Byte> out(5 + raw.size());
        out[0] = kRecord;
        const auto age = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - since).count();
        store_le32(out.data() + 1, static_cast<std::uint32_t>(std::clamp<long long>(age, 0, 0xFFFFFFFFll)));
        std::memcpy(out.data() + 5, raw.data(), raw.size());
        (void)node.send_to(peer, out, SendFlags::Reliable, kChannel);
    }

    void pass_on(const std::vector<Byte>& raw, Clock::time_point since, PeerHandle except = {}) {
        for (const auto& [peer, link] : links) {
            if (link.ready && peer != except) send_record(peer, raw, since);
        }
    }

    void announce(bool leaving = false) {
        std::set<PublicKey> near;
        for (const auto& [peer, link] : links) {
            if (link.ready) near.insert(link.key);
        }
        // Wall time in the number: a node that starts again goes on after its previous life.
        const auto wall = std::chrono::duration_cast<std::chrono::milliseconds>(
                              std::chrono::system_clock::now().time_since_epoch()).count();
        number = std::max<std::uint64_t>(number + 1, static_cast<std::uint64_t>(std::max<long long>(wall, 1)));
        std::vector<Byte> raw(kStatementHeader + near.size() * 32);
        std::memcpy(raw.data(), self().data(), 32);
        store_le64(raw.data() + 32, number);
        raw[40] = leaving ? 1 : 0;
        store_le16(raw.data() + 41, static_cast<std::uint16_t>(near.size()));
        Byte* at = raw.data() + kStatementHeader;
        for (const PublicKey& key : near) {
            std::memcpy(at, key.data(), 32);
            at += 32;
        }
        const Signature signature = node.sign(signed_part(tag, raw));
        raw.insert(raw.end(), signature.begin(), signature.end());
        own_statement = std::move(raw);
        changed = false;
        announced = Clock::now();
        pass_on(own_statement, arrived);
    }

    void refuse(PeerHandle peer, Link& link, Error error, bool now) {
        (void)peer;
        refuse_event(link.remote, error);
        link.ready = false;
        link.close_at = Clock::now() + (now ? Clock::duration::zero() : Clock::duration(kTold));
    }

    void on_hello(PeerHandle peer, Link& link, BufferView body) {
        if (link.ready || link.close_at || body.size() < kHelloHeader) return;
        const std::size_t count = load_le16(body.data() + 21);
        if (count == 0 || count > kMaxMembers || body.size() != kHelloHeader + count * 32 ||
            std::memcmp(body.data() + kHelloHeader, link.key.data(), 32) != 0) {
            return refuse(peer, link, Error::ProtocolViolation, true);
        }
        if (std::memcmp(body.data() + 1, tag.data(), tag.size()) != 0) {
            return refuse(peer, link, Error::PeerNotAllowed, false);
        }
        std::set<PublicKey> all{self()};
        for (const auto& [key, member] : members) all.insert(key);
        const std::size_t ours = all.size();
        for (std::size_t i = 0; i < count; ++i) {
            PublicKey key{};
            std::memcpy(key.data(), body.data() + kHelloHeader + i * 32, 32);
            all.insert(key);
        }
        const std::size_t most = std::min<std::size_t>(limit(), std::max<std::uint32_t>(load_le32(body.data() + 17), 1));
        // Both ends read the other's list and come to the same answer.
        if (all.size() > most) {
            // Unless our list changed after our Hello left: it then believes it is in, and has to be told.
            if (ours >= count) (void)node.send_to(peer, std::span<const Byte>(&kFull, 1), SendFlags::Reliable, kChannel);
            return refuse(peer, link, Error::NetworkFull, ours < count);
        }

        if (members.empty()) arrived = Clock::now();
        const auto now = Clock::now();
        link.ready = true;
        // Counted from now on, so two newcomers at this same node cannot both be given the last place.
        if (!members.contains(link.key)) add(link.key, Member{0, {}, {}, now, now});
        for (const auto& [key, member] : members) {
            if (!member.raw.empty()) send_record(peer, member.raw, member.arrived);
        }
        stale_hops = true;
        announce();
        flush(link.key);
        for (Early& early : link.early) {
            events.push_back([this, key = link.key, early = std::move(early)] { deliver(key, early.data, early.info); });
        }
        link.early.clear();
    }

    void on_full(Link& link) {
        link.ready = false;
        link.close_at = Clock::now();
        const bool others = std::any_of(links.begin(), links.end(), [](const auto& entry) { return entry.second.ready; });
        if (!others) return expelled();
        refuse_event(link.remote, Error::NetworkFull);
    }

    void on_record(PeerHandle peer, BufferView body) {
        if (body.size() < 5) return;
        const BufferView raw = body.subspan(5);
        const auto statement = parse_statement(raw);
        if (!statement) return;
        const PublicKey& key = statement->key;
        if (key == self()) {
            if (statement->number > number) {  // from a previous life, with a clock that ran ahead
                number = statement->number;
                changed = true;
            }
            return;
        }
        const auto past = departed.find(key);
        if (past != departed.end() && past->second.first >= statement->number) return;
        const auto found = members.find(key);
        if (found == members.end() ? statement->left : found->second.number >= statement->number) return;
        Signature signature{};
        std::memcpy(signature.data(), raw.data() + raw.size() - signature.size(), signature.size());
        if (!verify_statement(key, signed_part(tag, raw.first(raw.size() - signature.size())), signature)) return;

        const auto now = Clock::now();
        const auto since = now - std::chrono::milliseconds(load_le32(body.data() + 1));
        std::vector<Byte> copy(raw.begin(), raw.end());
        if (statement->left) {
            const auto was = found->second.arrived;
            found->second.number = statement->number;
            remove(key, false);
            return pass_on(copy, was, peer);
        }
        if (found == members.end()) {
            if (!make_room(key, since)) return;
            departed.erase(key);
            add(key, Member{statement->number, statement->links, copy, since, now});
            return pass_on(copy, since, peer);
        }
        Member& member = found->second;
        if (member.number == 0) member.arrived = since;
        member.number = statement->number;
        member.links = statement->links;
        member.raw = copy;
        member.heard = now;
        stale_hops = true;
        pass_on(copy, member.arrived, peer);
    }

    // --- Paths -------------------------------------------------------------------------------------------------------

    // The first step towards every member that can be reached, by the fewest hops. A link counts when both its ends
    // announce it; ours are known first hand.
    const std::map<PublicKey, Hop>& hops() const {
        if (!stale_hops) return hops_;
        stale_hops = false;
        hops_.clear();
        std::deque<PublicKey> queue;
        for (const auto& [peer, link] : links) {
            if (link.ready && hops_.insert_or_assign(link.key, Hop{peer, 1}).second) queue.push_back(link.key);
        }
        while (!queue.empty()) {
            const PublicKey at = queue.front();
            queue.pop_front();
            const Hop hop = hops_.at(at);
            const auto member = members.find(at);
            if (member == members.end()) continue;
            for (const PublicKey& next : member->second.links) {
                const auto other = members.find(next);
                if (other == members.end() || hops_.contains(next)) continue;
                const auto& back = other->second.links;
                if (std::find(back.begin(), back.end(), at) == back.end()) continue;
                hops_[next] = Hop{hop.peer, hop.distance + 1};
                queue.push_back(next);
            }
        }
        return hops_;
    }

    // The session to write to a member on, if there is one.
    std::optional<PeerHandle> session(const PublicKey& key) const {
        std::optional<PeerHandle> out;
        for (const auto& [peer, link] : links) {
            if (link.ready && link.key == key) out = peer;
        }
        if (out) return out;
        for (const auto& [peer, tunnel] : tunnels) {
            if (tunnel.key == key) out = peer;
        }
        return out;
    }

    // Sends what waits for a member, in order, as far as the session takes it.
    void flush(const PublicKey& key) {
        const auto found = waiting.find(key);
        if (found == waiting.end()) return;
        const auto to = session(key);
        if (!to) return;
        Waiting& queue = found->second;
        while (!queue.items.empty()) {
            const auto& item = queue.items.front();
            const auto sent = node.send_to(*to, item.data, item.flags, item.channel);
            if (!sent && sent.error() != Error::InvalidArgument && sent.error() != Error::MessageTooLarge) return;
            queue.bytes -= item.data.size();
            queue.items.pop_front();
        }
        waiting.erase(found);
    }

    void open_tunnel(const PublicKey& key, Waiting& queue) {
        if (queue.attempt.valid() && node.remote_endpoint(queue.attempt)) return;  // under way
        queue.attempt = {};
        if (!hops().contains(key)) return;
        if (const auto attempt = relay->connect(key, config.connect)) queue.attempt = attempt.value();
    }

    Result<void> send(const PublicKey& key, std::span<const std::uint8_t> data, SendFlags flags, std::uint8_t channel) {
        std::lock_guard lock(mutex);
        if (key == self() || channel >= kFirstReservedChannel) return Error::InvalidArgument;
        if (!members.contains(key)) return Error::PeerNotFound;
        const auto to = session(key);
        if (to && !waiting.contains(key)) {
            const auto sent = node.send_to(*to, data, flags, channel);
            // The session just ended (its event is on its way): the message waits for the next one.
            if (sent || (sent.error() != Error::PeerNotFound && sent.error() != Error::PeerNotReady)) return sent;
        }
        if (data.size() > kMaxRoutedMessage) return Error::MessageTooLarge;
        Waiting& queue = waiting[key];
        if (queue.bytes + data.size() > config.max_queued_bytes) return Error::WouldBlock;
        queue.items.push_back({std::vector<Byte>(data.begin(), data.end()), flags, channel});
        queue.bytes += data.size();
        if (!to) open_tunnel(key, queue);
        return {};
    }

    // --- Events of the node ------------------------------------------------------------------------------------------

    void connected(PeerHandle peer) {
        {
            std::lock_guard lock(mutex);
            const auto identity = node.peer_identity(peer);
            if (!identity) return;
            if (relay->is_tunneled(peer)) {
                tunnels[peer] = Tunnel{identity.value(), Clock::now()};
                flush(identity.value());
            } else if (gone) {
                node.disconnect(peer);
            } else {
                Link link;
                link.key = identity.value();
                if (const auto remote = node.remote_endpoint(peer)) link.remote = remote.value();
                link.since = Clock::now();
                links[peer] = std::move(link);
                send_hello(peer);
            }
        }
        run_events();
    }

    void disconnected(PeerHandle peer) {
        relay->peer_gone(peer);
        {
            std::lock_guard lock(mutex);
            tunnels.erase(peer);
            const auto found = links.find(peer);
            if (found != links.end()) {
                const Link link = std::move(found->second);
                links.erase(found);
                if (link.ready) {
                    changed = stale_hops = true;
                    // Never heard of beyond this session: the other end may have refused us in the end. Its place is free.
                    const auto member = members.find(link.key);
                    const bool here = std::any_of(links.begin(), links.end(), [&](const auto& entry) {
                        return entry.second.ready && entry.second.key == link.key;
                    });
                    if (!here && member != members.end() && member->second.number == 0) remove(link.key, false);
                } else if (!link.close_at) {
                    refuse_event(link.remote, Error::Closed);
                }
            }
        }
        run_events();
    }

    void deliver(const PublicKey& from, std::span<const Byte> data, MessageInfo info) {
        MessageCallback callback;
        {
            std::lock_guard lock(mutex);
            callback = message_callback;
        }
        if (callback) callback(from, data, info);
    }

    void message(PeerHandle peer, std::span<const std::uint8_t> data, MessageInfo info) {
        bool direct = false;
        PublicKey from{};
        {
            std::lock_guard lock(mutex);
            const auto found = links.find(peer);
            direct = found != links.end();
            if (direct) {
                Link& link = found->second;
                from = link.key;
                if (info.channel == kChannel) {
                    if (!data.empty() && data[0] == kHello) on_hello(peer, link, data);
                    else if (!data.empty() && data[0] == kRecord && link.ready) on_record(peer, data);
                    else if (!data.empty() && data[0] == kFull && link.ready) on_full(link);
                    direct = false;
                } else if (!link.ready) {
                    if (!link.close_at && link.early.size() < kMaxEarly && info.channel < kFirstReservedChannel) {
                        link.early.push_back({std::vector<Byte>(data.begin(), data.end()), info});
                    }
                    direct = false;
                }
                if (!direct) from = {};
            } else {
                const auto tunnel = tunnels.find(peer);
                if (tunnel == tunnels.end() || !members.contains(tunnel->second.key) ||
                    info.channel >= kFirstReservedChannel) {
                    return;
                }
                from = tunnel->second.key;
            }
        }
        if (direct && info.channel >= kFirstReservedChannel) {
            relay->handle(peer, data, info);
            return;
        }
        std::lock_guard running(callback_mutex);
        run_events();  // the arrival of a member comes before its messages
        if (from != PublicKey{}) deliver(from, data, info);
    }

    // --- What time brings ----------------------------------------------------------------------------------------------

    void tick() {
        std::lock_guard lock(mutex);
        const auto now = Clock::now();
        std::vector<PeerHandle> closing;
        for (auto& [peer, link] : links) {
            if (!link.ready && !link.close_at && now - link.since > kHelloTimeout) {
                refuse(peer, link, Error::PeerNotAllowed, true);
            }
            if (link.close_at && now >= *link.close_at) closing.push_back(peer);
        }
        for (const auto& [peer, tunnel] : tunnels) {
            // Its statement may still be on the way when the session comes up.
            if (!members.contains(tunnel.key) && now - tunnel.since > kHelloTimeout) closing.push_back(peer);
        }
        for (const PeerHandle peer : closing) node.disconnect(peer);

        std::vector<PublicKey> silent;
        for (auto& [key, member] : members) {
            if (member.number == 0) {  // no statement: the session itself vouches for it
                const bool here = std::any_of(links.begin(), links.end(), [&, &k = key](const auto& entry) {
                    return entry.second.ready && entry.second.key == k;
                });
                if (here) member.heard = now;
            }
            if (now - member.heard > config.member_timeout) silent.push_back(key);
        }
        for (const PublicKey& key : silent) remove(key, false);
        std::erase_if(departed, [&](const auto& entry) { return entry.second.second <= now; });

        if (!gone && !members.empty() &&
            ((changed && now - announced >= kAnnounceSpacing) || now - announced >= config.announce_interval)) {
            announce();
        }
        std::vector<PublicKey> pending;
        for (const auto& [key, queue] : waiting) pending.push_back(key);
        for (const PublicKey& key : pending) {
            flush(key);
            const auto left = waiting.find(key);
            if (left != waiting.end() && !session(key)) open_tunnel(key, left->second);
        }
    }

    void run() {
        std::unique_lock lock(mutex);
        while (!stopping) {
            wake.wait_for(lock, kTick, [&] { return stopping; });
            if (stopping) return;
            lock.unlock();
            tick();
            run_events();
            lock.lock();
        }
    }

    Result<PeerHandle> join(const std::function<Result<PeerHandle>(const ConnectOptions&)>& dial) {
        {
            std::lock_guard lock(mutex);
            gone = false;
        }
        return dial(config.connect);
    }

    void leave() {
        std::lock_guard lock(mutex);
        gone = true;
        announce(true);
        node.flush();
        // The sessions end once the news is out; the members are forgotten now.
        for (auto& [peer, link] : links) {
            link.ready = false;
            link.close_at = Clock::now() + 200ms;
        }
        forget_members();
    }
};

Mesh::Mesh(Node& node, MeshConfig config) : impl_(std::make_unique<Impl>(node, std::move(config))) {}
Mesh::~Mesh() = default;

void Mesh::on_member_joined(MemberCallback callback) {
    std::lock_guard lock(impl_->mutex);
    impl_->joined_callback = std::move(callback);
}
void Mesh::on_member_left(MemberCallback callback) {
    std::lock_guard lock(impl_->mutex);
    impl_->left_callback = std::move(callback);
}
void Mesh::on_message(MessageCallback callback) {
    std::lock_guard lock(impl_->mutex);
    impl_->message_callback = std::move(callback);
}
void Mesh::on_refused(RefusedCallback callback) {
    std::lock_guard lock(impl_->mutex);
    impl_->refused_callback = std::move(callback);
}

Result<PeerHandle> Mesh::join(const Endpoint& member) {
    return impl_->join([&](const ConnectOptions& options) { return impl_->node.connect(member, options); });
}
Result<PeerHandle> Mesh::join(std::string_view address) {
    return impl_->join([&](const ConnectOptions& options) { return impl_->node.connect(address, options); });
}
void Mesh::leave() { impl_->leave(); }

Result<void> Mesh::send(const PublicKey& member, std::span<const std::uint8_t> data, SendFlags flags, std::uint8_t channel) {
    return impl_->send(member, data, flags, channel);
}

std::size_t Mesh::broadcast(std::span<const std::uint8_t> data, SendFlags flags, std::uint8_t channel) {
    std::size_t sent = 0;
    for (const MeshMember& member : members()) sent += impl_->send(member.key, data, flags, channel) ? 1 : 0;
    return sent;
}

std::size_t Mesh::size() const {
    std::lock_guard lock(impl_->mutex);
    return impl_->members.size() + 1;
}

bool Mesh::contains(const PublicKey& member) const {
    std::lock_guard lock(impl_->mutex);
    return impl_->known(member);
}

std::vector<MeshMember> Mesh::members() const {
    std::lock_guard lock(impl_->mutex);
    std::vector<MeshMember> out;
    for (const auto& [key, member] : impl_->members) {
        MeshMember entry;
        entry.key = key;
        entry.links = member.links.size();
        if (const auto hop = impl_->hops().find(key); hop != impl_->hops().end()) entry.hops = hop->second.distance;
        entry.direct = entry.hops == 1;
        out.push_back(entry);
    }
    return out;
}

}  // namespace zephyr
