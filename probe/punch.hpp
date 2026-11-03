#pragma once

// Hole punching for the probes, UDP only. Two ways to learn the peer's address:
//   - manual: each side learns its public address from a STUN server, prints it as one line, and the two people carry
//     those lines to each other over any channel (a chat message);
//   - rendezvous: both sides register the same room on a zephyr_rendezvous server, which introduces them.
// Then both ends connect at the same time and the NATs open for each other.

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <functional>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include <zephyr/invitation.hpp>
#include <zephyr/zephyr.hpp>

namespace probe::punch {

// Handshake window in punch mode: the two ends must start connecting within this time of each other.
inline constexpr std::chrono::seconds kTimeout{180};

inline constexpr const char* kDefaultStun = "stun.l.google.com:19302";
// A second, different STUN server: two servers giving two different ports for one socket means a symmetric NAT.
inline constexpr const char* kCheckStun = "stun1.l.google.com:19302";

struct Peer {
    zephyr::Endpoint endpoint;
    std::optional<zephyr::PublicKey> key;
    zephyr::Endpoint local;  // the peer's address on its own network (port 0 = unknown): tried at the same time
    zephyr::Endpoint local6;  // its IPv6 address (port 0 = none): tried too when this node has IPv6
};

inline zephyr::Result<zephyr::Endpoint> discover(zephyr::Node& node, const std::string& stun) {
    const auto server = zephyr::Endpoint::parse(stun);
    if (!server) return server.error();
    return node.discover_public_endpoint(*server, std::chrono::seconds(5));
}

// Prints this side's line. `stun` is a HOST:PORT, or "none" to skip the lookup (loopback tests).
inline void announce(zephyr::Node& node, const std::string& stun) {
    const std::string key = zephyr::to_hex(node.public_key());
    std::string address = "<your-public-ip>:" + std::to_string(node.port());

    if (stun == "none") {
        std::cout << "STUN lookup skipped, local port " << node.port() << "\n";
    } else {
        const auto found = discover(node, stun);
        if (!found) {
            std::cout << "STUN lookup failed (" << zephyr::to_string(found.error()) << ") on " << stun
                      << ".\nFind your public address another way and keep the port " << node.port() << ".\n";
        } else {
            address = found->to_string();
            std::cout << "public address seen by STUN: " << address << "\n";
            // Two peers behind the same router can only meet through the public address if the router does hairpin
            // NAT. Many do not: then they must use the local address.
            const auto hairpin = node.test_hairpin(*found, std::chrono::milliseconds(800));
            const auto locals = node.local_endpoints();
            if (hairpin && *hairpin) {
                std::cout << "hairpin NAT works: a peer behind the same router can use the public address.\n";
            } else if (hairpin) {
                std::cout << "no hairpin NAT: if your peer is behind the same router, it must use the local address";
                if (!locals.empty()) std::cout << " " << locals.front().to_string();
                std::cout << " instead of the public one.\n";
            }
            const std::string other = stun == kCheckStun ? kDefaultStun : kCheckStun;
            const auto second = discover(node, other);
            if (second && second->port != found->port) {
                std::cout << "WARNING: the public port changes with the destination (" << found->port << " vs "
                          << second->port << "): symmetric NAT. Hole punching will most likely fail.\n";
            } else if (second) {
                std::cout << "NAT mapping is stable across destinations: hole punching should work.\n";
            }
        }
    }
    // The local address goes last: a peer behind the same router (or behind a double NAT) tries it as well.
    const auto locals = node.local_endpoints();
    std::string line = address + ' ' + key;
    if (!locals.empty()) line += ' ' + locals.front().to_string();
    std::cout << "key: " << key << "\n\nSend this line to your peer:\n\n    " << line << "\n\n" << std::flush;
}

inline std::vector<std::string> split(const std::string& text) {
    std::vector<std::string> out;
    std::istringstream in(text);
    for (std::string word; in >> word;) out.push_back(word);
    return out;
}

// "ADDRESS", "ADDRESS KEY" or "ADDRESS KEY LOCAL_ADDRESS", the line printed by the other side.
inline std::optional<Peer> parse_peer(const std::string& line, std::string& error) {
    const auto words = split(line);
    if (words.empty() || words.size() > 3) {
        error = "expected ADDRESS, ADDRESS KEY or ADDRESS KEY LOCAL_ADDRESS";
        return std::nullopt;
    }
    const auto endpoint = zephyr::Endpoint::parse(words[0]);
    if (!endpoint) {
        error = "invalid address '" + words[0] + "', expected HOST:PORT";
        return std::nullopt;
    }
    Peer peer;
    peer.endpoint = *endpoint;
    if (words.size() == 2) {
        const auto key = zephyr::public_key_from_hex(words[1]);
        if (!key) {
            error = "invalid key, expected 64 hexadecimal characters";
            return std::nullopt;
        }
        peer.key = *key;
    }
    if (words.size() == 3) {
        const auto local = zephyr::Endpoint::parse(words[2]);
        if (!local) {
            error = "invalid local address '" + words[2] + "', expected HOST:PORT";
            return std::nullopt;
        }
        peer.local = *local;
    }
    return peer;
}

// Reads one line from stdin without blocking the caller past `cancelled()`. A read that is still blocked when the
// caller gives up is abandoned; the process is about to exit anyway.
inline std::optional<std::string> read_line(const std::function<bool()>& cancelled) {
    struct State {
        std::mutex mutex;
        std::string line;
        bool done = false;
        bool ok = false;
    };
    auto state = std::make_shared<State>();
    std::thread([state] {
        std::string line;
        const bool ok = static_cast<bool>(std::getline(std::cin, line));
        std::lock_guard lock(state->mutex);
        state->line = std::move(line);
        state->ok = ok;
        state->done = true;
    }).detach();

    for (;;) {
        {
            std::lock_guard lock(state->mutex);
            if (state->done) return state->ok ? std::optional<std::string>(state->line) : std::nullopt;
        }
        if (cancelled()) return std::nullopt;
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
}

// The peer given on the command line, or asked for on stdin. `expect_key` (hex, may be empty) overrides a pasted key.
inline std::optional<Peer> obtain_peer(const std::string& given, const std::string& expect_key,
                                       const std::function<bool()>& cancelled) {
    std::optional<Peer> peer;
    std::string error;
    if (!given.empty()) {
        peer = parse_peer(given, error);
        if (!peer) {
            std::cerr << error << "\n";
            return std::nullopt;
        }
    } else {
        while (!peer) {
            std::cout << "Paste the line your peer sent you (ADDRESS KEY) and press Enter:\n> " << std::flush;
            const auto line = read_line(cancelled);
            if (!line) return std::nullopt;
            if (split(*line).empty()) continue;
            peer = parse_peer(*line, error);
            if (!peer) std::cout << error << "\n";
        }
    }
    if (!expect_key.empty()) {
        const auto key = zephyr::public_key_from_hex(expect_key);
        if (!key) {
            std::cerr << "invalid --expect-key: expected 64 hexadecimal characters\n";
            return std::nullopt;
        }
        peer->key = *key;
    }
    return peer;
}

// Rendezvous mode (--rendezvous HOST:PORT --room NAME): the two lines are exchanged through a zephyr_rendezvous server
// instead of by hand. The registration leaves from the node's socket, so the address the server reports is the NAT
// mapping the session will use. The peer's key comes from the server's answer and is pinned; --expect-key (a key given
// out of band) is stronger: it must match, or someone else took the room.
// With --relay, hole punching is given this long before both sides fall back to the relay.
inline constexpr std::chrono::seconds kRelayAfter{15};

inline std::optional<Peer> rendezvous(zephyr::Node& node, const std::string& server, const std::string& room,
                                      const std::string& expect_key, const std::function<bool()>& cancelled,
                                      const std::string& invitation_hex = {}) {
    const auto endpoint = zephyr::Endpoint::parse(server);
    if (!endpoint) {
        std::cerr << "invalid --rendezvous '" << server << "': " << zephyr::to_string(endpoint.error())
                  << ", expected HOST:PORT\n";
        return std::nullopt;
    }
    std::optional<zephyr::PublicKey> pinned;
    if (!expect_key.empty()) {
        const auto key = zephyr::public_key_from_hex(expect_key);
        if (!key) {
            std::cerr << "invalid --expect-key: expected 64 hexadecimal characters\n";
            return std::nullopt;
        }
        pinned = *key;
    }

    std::cout << "key: " << zephyr::to_hex(node.public_key()) << "\nwaiting in room '" << room << "' on "
              << endpoint->to_string() << " (local port " << node.port() << ") for up to " << kTimeout.count()
              << " s\n"
              << std::flush;
    zephyr::RendezvousOptions options;
    options.timeout = kTimeout;
    options.cancelled = cancelled;
    if (!invitation_hex.empty()) {
        const auto invitation = zephyr::Invitation::from_hex(invitation_hex);
        if (!invitation) {
            std::cerr << "invalid --invitation: not an invitation (zephyr_invite issue ...)\n";
            return std::nullopt;
        }
        options.invitation = invitation->encode();
    }
    options.expected_peer = pinned;
    const auto met = node.rendezvous(*endpoint, room, options);
    if (!met) {
        std::cerr << "rendezvous failed: " << zephyr::to_string(met.error());
        if (met.error() == zephyr::Error::Timeout) {
            std::cerr << " (no peer joined the room, or the server cannot be reached: UDP port filtered?)";
        } else if (met.error() == zephyr::Error::InvitationRejected) {
            std::cerr << " (this server requires an invitation issued to this key: --invitation HEX)";
        } else if (met.error() == zephyr::Error::RendezvousPeerMismatch) {
            std::cerr << " (someone else is in room '" << room << "': use another room name)";
        } else if (met.error() == zephyr::Error::InvalidArgument) {
            std::cerr << " (room names are 1 to 64 printable characters, no spaces)";
        }
        std::cerr << "\n";
        return std::nullopt;
    }
    std::cout << "public address seen by the rendezvous server: " << met->public_endpoint.to_string() << "\n"
              << "peer: " << met->peer.to_string() << ' ' << zephyr::to_hex(met->peer_key) << "\n";
    if (met->symmetric_nat) {
        if (*met->symmetric_nat) {
            std::cout << "WARNING: the public port changes with the destination (symmetric NAT or CGNAT): hole punching "
                         "will most likely fail. Use a relay or a mesh VPN (Tailscale, ZeroTier).\n";
        } else {
            std::cout << "NAT mapping is stable across destinations: hole punching should work.\n";
        }
    }
    std::cout << std::flush;
    if (pinned && *pinned != met->peer_key) {
        std::cerr << "the peer in the room does not have the --expect-key key: someone else joined room '" << room
                  << "'. Use another room name.\n";
        return std::nullopt;
    }

    // Both sides were told to start at the same moment: wait for it, so the two handshakes cross in the NATs.
    while (std::chrono::steady_clock::now() < met->start_at) {
        if (cancelled()) return std::nullopt;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    Peer peer;
    peer.endpoint = met->peer;
    peer.key = met->peer_key;
    peer.local = met->peer_local;
    peer.local6 = met->peer_local6;
    return peer;
}

// connect() with hole punching, pinning peer.key. The peer's own handshake may have completed first (it reached this
// node before this side connected): that session is the one to use, after checking its key.
inline zephyr::Result<zephyr::PeerHandle> connect_punched(zephyr::Node& node, const Peer& peer) {
    zephyr::ConnectOptions options;
    options.transport = zephyr::Transport::Udp;
    options.hole_punch = true;
    options.expected_key = peer.key;
    // The public address and, when the peer gave one, its local address: behind the same router or a double NAT the
    // public one may not work, and the first handshake to complete wins.
    std::vector<zephyr::Endpoint> candidates = {peer.endpoint};
    if (peer.local.port != 0 && peer.local != peer.endpoint) candidates.push_back(peer.local);
    const auto addresses = node.local_endpoints();
    const bool has_ipv6 = std::any_of(addresses.begin(), addresses.end(), [](const auto& e) { return e.v6; });
    if (has_ipv6 && peer.local6.port != 0 && peer.local6 != peer.endpoint) candidates.push_back(peer.local6);
    const auto handle = candidates.size() == 1 ? node.connect(peer.endpoint, options)
                                               : node.connect_candidates(candidates, options);
    if (handle || handle.error() != zephyr::Error::AlreadyConnected) return handle;
    for (const zephyr::PeerHandle existing : node.peers()) {
        const auto remote = node.remote_endpoint(existing);
        if (!remote || std::find(candidates.begin(), candidates.end(), *remote) == candidates.end()) continue;
        if (peer.key) {
            const auto identity = node.peer_identity(existing);
            if (!identity || *identity != *peer.key) {
                node.disconnect(existing);
                return zephyr::Error::AuthenticationFailed;
            }
        }
        return existing;
    }
    return handle;
}

}  // namespace probe::punch
