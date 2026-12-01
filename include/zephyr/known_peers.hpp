#pragma once

// Trust on first use (roadmap F9), in the manner of SSH's known_hosts (header only).
//
// KnownPeers maps names the application chooses ("eu1.example.com:7777", a friend's nickname, a server id) to the key
// that answered the first time. The first connection to a name accepts whatever key the peer presents and pins it; from
// then on, connections to that name go out with ConnectOptions::expected_key set, and the handshake refuses any other
// key (Error::UntrustedPeer reaches on_error). It protects every connection after the first; the first one is only as
// safe as the path it took, which is the bargain of TOFU. Where a key can be given out of band (an invitation, a
// rendezvous server that checks one, a QR code), prefer that and call replace() with it. Under SecurityLevel::Strict
// the first contact, which has no expected_key yet, must still pass trusted_peers or on_authenticate.
//
//   zephyr::KnownPeers known("known_peers.txt");
//   (void)known.load();                                         // a missing file is an empty store
//   const auto options = known.connect_options("eu1.example.com:7777", {zephyr::Transport::Udp});
//   node.on_peer_connected([&](zephyr::PeerHandle peer) {
//       if (const auto key = node.peer_identity(peer)) {
//           if (known.pin("eu1.example.com:7777", *key) == zephyr::KnownPeers::Check::New) (void)known.save();
//       }
//   });
//   node.connect("eu1.example.com:7777", options);
//
// A key that changed is never replaced silently: pin() reports Mismatch and keeps the old one. Only replace() or
// forget() change a pin, and that is the application's (or its user's) decision.
//
// File: one pin per line, "name hexkey" (64 lowercase or uppercase hex digits); empty lines and lines starting with '#'
// are ignored. load() refuses the whole file on any malformed line (Error::InvalidArgument) rather than silently
// dropping a pin. save() writes a temporary file next to the target and renames it over, so a crash leaves either the
// old file or the new one. Names: 1 to 255 bytes, printable ASCII, no space.
//
// The methods lock an internal mutex: they may be called from the network thread (in on_peer_connected) while the
// application uses the store elsewhere.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <map>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include "zephyr/core/result.hpp"
#include "zephyr/crypto/identity.hpp"
#include "zephyr/node.hpp"

namespace zephyr {

class KnownPeers {
public:
    enum class Check : std::uint8_t {
        New,       // no pin for this name
        Match,     // pinned, same key
        Mismatch,  // pinned, another key
    };

    // An empty path keeps the store in memory: load() and save() then do nothing.
    explicit KnownPeers(std::filesystem::path file = {}) : file_(std::move(file)) {}

    KnownPeers(const KnownPeers&) = delete;
    KnownPeers& operator=(const KnownPeers&) = delete;

    static bool valid_name(std::string_view name) noexcept {
        if (name.empty() || name.size() > 255) return false;
        return std::all_of(name.begin(), name.end(), [](char c) { return c > ' ' && c < 127; });
    }

    // Replaces the pins held in memory with the file's. A missing file is an empty store.
    Result<void> load() {
        if (file_.empty()) return {};
        std::error_code error;
        if (!std::filesystem::exists(file_, error)) {
            if (error) return Error::InvalidArgument;
            std::lock_guard lock(mutex_);
            pins_.clear();
            return {};
        }
        std::ifstream in(file_, std::ios::binary);
        if (!in) return Error::InvalidArgument;
        std::map<std::string, PublicKey, std::less<>> loaded;
        std::string line;
        while (std::getline(in, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            const auto first = line.find_first_not_of(" \t");
            if (first == std::string::npos || line[first] == '#') continue;
            std::istringstream fields(line);
            std::string name, hex, extra;
            if (!(fields >> name >> hex) || (fields >> extra)) return Error::InvalidArgument;
            if (!valid_name(name)) return Error::InvalidArgument;
            const auto key = public_key_from_hex(hex);
            if (!key) return Error::InvalidArgument;
            const auto [it, inserted] = loaded.emplace(std::move(name), *key);
            if (!inserted && it->second != *key) return Error::InvalidArgument;  // two keys for one name
        }
        if (in.bad()) return Error::InvalidArgument;
        std::lock_guard lock(mutex_);
        pins_ = std::move(loaded);
        return {};
    }

    Result<void> save() const {
        if (file_.empty()) return {};
        std::string text = "# zephyr known peers: name key\n";
        {
            std::lock_guard lock(mutex_);
            for (const auto& [name, key] : pins_) {
                text += name;
                text += ' ';
                text += to_hex(key);
                text += '\n';
            }
        }
        std::filesystem::path temporary = file_;
        temporary += ".tmp";
        {
            std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
            if (!out) return Error::InvalidArgument;
            out.write(text.data(), static_cast<std::streamsize>(text.size()));
            out.flush();
            if (!out) return Error::InvalidArgument;
        }
        std::error_code error;
        std::filesystem::rename(temporary, file_, error);
        if (error) {
            std::filesystem::remove(temporary, error);
            return Error::InvalidArgument;
        }
        return {};
    }

    std::optional<PublicKey> find(std::string_view name) const {
        std::lock_guard lock(mutex_);
        const auto it = pins_.find(name);
        if (it == pins_.end()) return std::nullopt;
        return it->second;
    }

    Check check(std::string_view name, const PublicKey& key) const {
        std::lock_guard lock(mutex_);
        const auto it = pins_.find(name);
        if (it == pins_.end()) return Check::New;
        return it->second == key ? Check::Match : Check::Mismatch;
    }

    // Trust on first use: pins the key when the name has none (New), otherwise only compares. An invalid name is
    // never pinned and reports Mismatch.
    Check pin(std::string_view name, const PublicKey& key) {
        if (!valid_name(name)) return Check::Mismatch;
        std::lock_guard lock(mutex_);
        const auto it = pins_.find(name);
        if (it == pins_.end()) {
            pins_.emplace(std::string(name), key);
            return Check::New;
        }
        return it->second == key ? Check::Match : Check::Mismatch;
    }

    // The application decided the new key is legitimate (the server rotated it, the user confirmed).
    Result<void> replace(std::string_view name, const PublicKey& key) {
        if (!valid_name(name)) return Error::InvalidArgument;
        std::lock_guard lock(mutex_);
        pins_.insert_or_assign(std::string(name), key);
        return {};
    }

    bool forget(std::string_view name) {
        std::lock_guard lock(mutex_);
        const auto it = pins_.find(name);
        if (it == pins_.end()) return false;
        pins_.erase(it);
        return true;
    }

    std::size_t size() const {
        std::lock_guard lock(mutex_);
        return pins_.size();
    }

    // `base` with expected_key set to the pin, when there is one. A key already in `base` is kept: it came from
    // somewhere more trustworthy than a first contact.
    ConnectOptions connect_options(std::string_view name, ConnectOptions base = {}) const {
        if (!base.expected_key) base.expected_key = find(name);
        return base;
    }

private:
    std::filesystem::path file_;
    mutable std::mutex mutex_;
    std::map<std::string, PublicKey, std::less<>> pins_;
};

}  // namespace zephyr
