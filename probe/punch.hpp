#pragma once

// Manual hole punching for the probes. There is no rendezvous server: each side learns its public address from a STUN
// server, prints it as one line, and the two people carry those lines to each other over any channel (a chat message).
// Then both ends connect at the same time and the NATs open for each other. UDP only.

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
    std::cout << "key: " << key << "\n\nSend this line to your peer:\n\n    " << address << ' ' << key << "\n\n"
              << std::flush;
}

inline std::vector<std::string> split(const std::string& text) {
    std::vector<std::string> out;
    std::istringstream in(text);
    for (std::string word; in >> word;) out.push_back(word);
    return out;
}

// "ADDRESS" or "ADDRESS KEY", the line printed by the other side.
inline std::optional<Peer> parse_peer(const std::string& line, std::string& error) {
    const auto words = split(line);
    if (words.empty() || words.size() > 2) {
        error = "expected ADDRESS or ADDRESS KEY";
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

}  // namespace probe::punch
