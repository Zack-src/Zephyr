// The C API (include/zephyr/zephyr_c.h): a thin layer over zephyr::Node. Nothing here throws across the boundary, and
// events are queued for the caller to poll, so no C++ callback ever runs a caller's function.

#define ZEPHYR_C_BUILDING 1
#include "zephyr/zephyr_c.h"

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <iterator>
#include <mutex>
#include <string>
#include <vector>

#include "zephyr/invitation.hpp"
#include "zephyr/zephyr.hpp"

namespace {

using namespace zephyr;

int32_t status_of(Error error) {
    switch (error) {
        case Error::None: return ZEPHYR_OK;
        case Error::InvalidArgument: return ZEPHYR_ERR_INVALID_ARGUMENT;
        case Error::NotRunning: return ZEPHYR_ERR_NOT_RUNNING;
        case Error::AlreadyRunning: return ZEPHYR_ERR_ALREADY_RUNNING;
        case Error::AlreadyConnected: return ZEPHYR_ERR_ALREADY_CONNECTED;
        case Error::SocketFailure: return ZEPHYR_ERR_SOCKET;
        case Error::ResolveFailed: return ZEPHYR_ERR_RESOLVE;
        case Error::ConnectFailed: return ZEPHYR_ERR_CONNECT;
        case Error::HandshakeFailed: return ZEPHYR_ERR_HANDSHAKE;
        case Error::AuthenticationFailed: return ZEPHYR_ERR_AUTHENTICATION;
        case Error::UntrustedPeer: return ZEPHYR_ERR_UNTRUSTED_PEER;
        case Error::ProtocolViolation: return ZEPHYR_ERR_PROTOCOL;
        case Error::DecryptionFailed: return ZEPHYR_ERR_DECRYPTION;
        case Error::DecompressionFailed: return ZEPHYR_ERR_DECOMPRESSION;
        case Error::MessageTooLarge: return ZEPHYR_ERR_MESSAGE_TOO_LARGE;
        case Error::PeerNotFound: return ZEPHYR_ERR_PEER_NOT_FOUND;
        case Error::PeerNotReady: return ZEPHYR_ERR_PEER_NOT_READY;
        case Error::WouldBlock: return ZEPHYR_ERR_WOULD_BLOCK;
        case Error::Timeout: return ZEPHYR_ERR_TIMEOUT;
        case Error::Closed: return ZEPHYR_ERR_CLOSED;
        case Error::StunFailed: return ZEPHYR_ERR_STUN;
        case Error::RendezvousRejected: return ZEPHYR_ERR_RENDEZVOUS_REJECTED;
        case Error::RendezvousPeerMismatch: return ZEPHYR_ERR_RENDEZVOUS_PEER_MISMATCH;
        case Error::InvitationRejected: return ZEPHYR_ERR_INVITATION_REJECTED;
        case Error::PeerNotAllowed: return ZEPHYR_ERR_PEER_NOT_ALLOWED;
        case Error::TooManyPeers: return ZEPHYR_ERR_TOO_MANY_PEERS;
        case Error::NetworkFull: return ZEPHYR_ERR_NETWORK_FULL;
    }
    return ZEPHYR_ERR_UNKNOWN;
}

struct QueuedEvent {
    uint32_t kind = ZEPHYR_EVENT_NONE;
    uint64_t peer = 0;
    int32_t status = ZEPHYR_OK;
    uint8_t channel = 0;
    uint8_t message_flags = 0;
    uint64_t sequence = 0;
    std::vector<uint8_t> data;
    std::string address;
    std::string previous;
};

void copy_text(char (&out)[64], const std::string& text) {
    std::memset(out, 0, sizeof(out));
    std::memcpy(out, text.data(), std::min(text.size(), sizeof(out) - 1));
}

PeerHandle handle_of(zephyr_peer peer) {
    PeerHandle handle;
    handle.id.value = peer;
    return handle;
}

zephyr_peer peer_of(PeerHandle handle) { return handle.id.value; }

bool read_key(const uint8_t* bytes, PublicKey& out) {
    if (bytes == nullptr) return false;
    std::memcpy(out.data(), bytes, out.size());
    return true;
}

}  // namespace

struct zephyr_node {
    explicit zephyr_node(NodeConfig config, std::size_t max_events) : node(std::move(config)), max_pending(max_events) {
        node.on_peer_connected([this](PeerHandle peer) {
            QueuedEvent event;
            event.kind = ZEPHYR_EVENT_CONNECTED;
            event.peer = peer_of(peer);
            if (const auto remote = node.remote_endpoint(peer)) event.address = remote->to_string();
            push(std::move(event));
        });
        node.on_peer_disconnected([this](PeerHandle peer, Error error) {
            QueuedEvent event;
            event.kind = ZEPHYR_EVENT_DISCONNECTED;
            event.peer = peer_of(peer);
            event.status = status_of(error);
            push(std::move(event));
        });
        node.on_error([this](const Endpoint& endpoint, Error error) {
            QueuedEvent event;
            event.kind = ZEPHYR_EVENT_ERROR;
            event.status = status_of(error);
            event.address = endpoint.to_string();
            push(std::move(event));
        });
        node.on_peer_migrated([this](PeerHandle peer, const Endpoint& previous, const Endpoint& current) {
            QueuedEvent event;
            event.kind = ZEPHYR_EVENT_MIGRATED;
            event.peer = peer_of(peer);
            event.address = current.to_string();
            event.previous = previous.to_string();
            push(std::move(event));
        });
        node.on_message([this](PeerHandle peer, std::span<const uint8_t> data, MessageInfo info) {
            QueuedEvent event;
            event.kind = ZEPHYR_EVENT_MESSAGE;
            event.peer = peer_of(peer);
            event.channel = info.channel;
            event.sequence = info.sequence;
            event.message_flags = static_cast<uint8_t>((info.reliable ? ZEPHYR_MESSAGE_RELIABLE : 0) |
                                                       (info.compressed ? ZEPHYR_MESSAGE_COMPRESSED : 0) |
                                                       (info.transport == Transport::Udp ? ZEPHYR_MESSAGE_UDP : 0));
            event.data.assign(data.begin(), data.end());
            push(std::move(event));
        });
    }

    void push(QueuedEvent&& event) {
        {
            std::lock_guard lock(mutex);
            if (events.size() >= max_pending) events.pop_front();  // the consumer is too slow: the oldest go
            events.push_back(std::move(event));
        }
        ready.notify_one();
    }

    Node node;
    std::size_t max_pending;
    std::mutex mutex;
    std::condition_variable ready;
    std::deque<QueuedEvent> events;
    QueuedEvent current;  // the event handed out last: its data stays valid until the next poll
};

namespace {

template <class Body>
int32_t guarded(Body&& body) noexcept {
    try {
        return body();
    } catch (...) {
        return ZEPHYR_ERR_UNKNOWN;
    }
}

}  // namespace

extern "C" {

uint32_t zephyr_c_abi_version(void) { return ZEPHYR_C_ABI_VERSION; }

const char* zephyr_version(void) {
    static const std::string text = std::to_string(ZEPHYR_VERSION_MAJOR) + "." + std::to_string(ZEPHYR_VERSION_MINOR) + "." +
                                    std::to_string(ZEPHYR_VERSION_PATCH);
    return text.c_str();
}

const char* zephyr_status_string(int32_t status) {
    switch (status) {
        case ZEPHYR_OK: return "ok";
        case ZEPHYR_ERR_UNKNOWN: return "unknown error";
        default: break;
    }
    if (status > ZEPHYR_OK && status <= ZEPHYR_ERR_NETWORK_FULL) {
        // The names of the C++ errors, by the same numbers as the Error enum.
        static const char* const texts[] = {"invalid argument",
                                            "node not running",
                                            "already running",
                                            "already connected",
                                            "socket failure",
                                            "name resolution failed",
                                            "connection failed",
                                            "handshake failed",
                                            "authentication failed",
                                            "untrusted peer",
                                            "protocol violation",
                                            "decryption failed",
                                            "decompression failed",
                                            "message too large",
                                            "peer not found",
                                            "peer not ready",
                                            "would block",
                                            "timeout",
                                            "closed",
                                            "stun failure",
                                            "rejected by the rendezvous server",
                                            "the room holds a different key than the expected peer's",
                                            "the server refused the invitation",
                                            "the invitation does not allow meeting that peer",
                                            "too many peers",
                                            "network full"};
        static_assert(std::size(texts) == ZEPHYR_ERR_NETWORK_FULL, "one text per status");
        return texts[static_cast<std::size_t>(status) - 1];
    }
    return "unknown status";
}

void zephyr_config_default(zephyr_config* config) {
    if (config == nullptr) return;
    std::memset(config, 0, sizeof(*config));
    config->struct_size = sizeof(zephyr_config);
    config->enable_compression = 1;
    config->mtu_discovery = 1;
    config->allow_migration = 1;
    config->idle_timeout_ms = 30'000;
    config->handshake_timeout_ms = 10'000;
    config->max_pending_events = 65'536;
}

zephyr_node* zephyr_node_create(const zephyr_config* config) {
    try {
        zephyr_config defaults;
        zephyr_config_default(&defaults);
        if (config != nullptr) {
            // An older caller knows fewer fields: copy what it has, keep the defaults for the rest.
            if (config->struct_size < offsetof(zephyr_config, bind_address)) return nullptr;
            std::memcpy(&defaults, config, std::min<std::size_t>(config->struct_size, sizeof(defaults)));
            defaults.struct_size = sizeof(zephyr_config);
        }
        NodeConfig node_config;
        node_config.port = defaults.port;
        if (defaults.bind_address != nullptr) node_config.bind_address = defaults.bind_address;
        node_config.enable_ipv6 = defaults.enable_ipv6 != 0;
        node_config.enable_compression = defaults.enable_compression != 0;
        node_config.mtu_discovery = defaults.mtu_discovery != 0;
        node_config.allow_migration = defaults.allow_migration != 0;
        node_config.lanes = defaults.enable_lanes != 0;
        if (defaults.identity_seed != nullptr) {
            Seed seed{};
            std::memcpy(seed.data(), defaults.identity_seed, seed.size());
            node_config.identity = Identity(seed);
        }
        node_config.allow_authenticated_only = defaults.allow_authenticated_only != 0;
        node_config.allow_unprotected = defaults.allow_unprotected != 0;
        if (defaults.pre_shared_key != nullptr) {
            std::array<Byte, 32> psk{};
            std::memcpy(psk.data(), defaults.pre_shared_key, psk.size());
            node_config.pre_shared_key = psk;
        }
        node_config.max_peers = defaults.max_peers;
        node_config.rekey_interval = std::chrono::milliseconds(defaults.rekey_interval_ms);
        node_config.fresh_keys_interval = std::chrono::milliseconds(defaults.fresh_keys_interval_ms);
        if (defaults.idle_timeout_ms != 0) node_config.idle_timeout = std::chrono::milliseconds(defaults.idle_timeout_ms);
        if (defaults.handshake_timeout_ms != 0) {
            node_config.handshake_timeout = std::chrono::milliseconds(defaults.handshake_timeout_ms);
        }
        const std::size_t max_events = defaults.max_pending_events != 0 ? defaults.max_pending_events : 65'536;
        return new zephyr_node(std::move(node_config), max_events);
    } catch (...) {
        return nullptr;
    }
}

void zephyr_node_destroy(zephyr_node* node) {
    if (node == nullptr) return;
    try {
        node->node.stop();
    } catch (...) {
    }
    delete node;
}

int32_t zephyr_node_start(zephyr_node* node) {
    if (node == nullptr) return ZEPHYR_ERR_INVALID_ARGUMENT;
    return guarded([&]() -> int32_t {
        const auto started = node->node.start();
        return started ? ZEPHYR_OK : status_of(started.error());
    });
}

void zephyr_node_stop(zephyr_node* node) {
    if (node == nullptr) return;
    try {
        node->node.stop();
    } catch (...) {
    }
}

uint16_t zephyr_node_port(const zephyr_node* node) { return node == nullptr ? 0 : node->node.port(); }

void zephyr_node_public_key(const zephyr_node* node, uint8_t out[32]) {
    if (out == nullptr) return;
    std::memset(out, 0, 32);
    if (node != nullptr) std::memcpy(out, node->node.public_key().data(), 32);
}

int32_t zephyr_node_poll_event(zephyr_node* node, zephyr_event* event, uint32_t timeout_ms) {
    if (node == nullptr || event == nullptr || event->struct_size < offsetof(zephyr_event, previous_address)) return 0;
    try {
        std::unique_lock lock(node->mutex);
        if (node->events.empty() && timeout_ms != 0) {
            node->ready.wait_for(lock, std::chrono::milliseconds(timeout_ms), [&] { return !node->events.empty(); });
        }
        if (node->events.empty()) return 0;
        node->current = std::move(node->events.front());
        node->events.pop_front();
        lock.unlock();

        const QueuedEvent& source = node->current;
        const uint32_t size = event->struct_size;
        std::memset(event, 0, std::min<std::size_t>(size, sizeof(zephyr_event)));
        event->struct_size = size;
        event->kind = source.kind;
        event->peer = source.peer;
        event->status = source.status;
        event->channel = source.channel;
        event->message_flags = source.message_flags;
        event->sequence = source.sequence;
        event->data = source.data.empty() ? nullptr : source.data.data();
        event->length = static_cast<uint32_t>(source.data.size());
        copy_text(event->address, source.address);
        if (size >= sizeof(zephyr_event)) copy_text(event->previous_address, source.previous);
        return 1;
    } catch (...) {
        return 0;
    }
}

int32_t zephyr_node_connect(zephyr_node* node, const char* address, int32_t transport, const uint8_t* expected_key,
                            zephyr_peer* peer) {
    if (node == nullptr || address == nullptr) return ZEPHYR_ERR_INVALID_ARGUMENT;
    if (transport != ZEPHYR_TCP && transport != ZEPHYR_UDP) return ZEPHYR_ERR_INVALID_ARGUMENT;
    return guarded([&]() -> int32_t {
        ConnectOptions options;
        options.transport = transport == ZEPHYR_UDP ? Transport::Udp : Transport::Tcp;
        PublicKey key{};
        if (read_key(expected_key, key)) options.expected_key = key;
        const auto handle = node->node.connect(std::string_view(address), options);
        if (!handle) return status_of(handle.error());
        if (peer != nullptr) *peer = peer_of(*handle);
        return ZEPHYR_OK;
    });
}

void zephyr_connect_options_default(zephyr_connect_options* options) {
    if (options == nullptr) return;
    std::memset(options, 0, sizeof(*options));
    options->struct_size = sizeof(zephyr_connect_options);
    options->transport = ZEPHYR_TCP;
}

int32_t zephyr_node_connect_ex(zephyr_node* node, const char* const* addresses, size_t count,
                               const zephyr_connect_options* given, zephyr_peer* peer) {
    if (node == nullptr || addresses == nullptr || count == 0 || count > 16 || given == nullptr ||
        given->struct_size < offsetof(zephyr_connect_options, reserved0)) {
        return ZEPHYR_ERR_INVALID_ARGUMENT;
    }
    zephyr_connect_options o;
    zephyr_connect_options_default(&o);
    std::memcpy(&o, given, std::min<std::size_t>(given->struct_size, sizeof(o)));
    if (o.transport != ZEPHYR_TCP && o.transport != ZEPHYR_UDP) return ZEPHYR_ERR_INVALID_ARGUMENT;
    if (o.protection != ZEPHYR_PROTECTION_ENCRYPTED && o.protection != ZEPHYR_PROTECTION_AUTHENTICATED &&
        o.protection != ZEPHYR_PROTECTION_NONE) {
        return ZEPHYR_ERR_INVALID_ARGUMENT;
    }
    return guarded([&]() -> int32_t {
        std::vector<Endpoint> endpoints;
        for (std::size_t i = 0; i < count; ++i) {
            if (addresses[i] == nullptr) return ZEPHYR_ERR_INVALID_ARGUMENT;
            const auto parsed = Endpoint::parse(addresses[i]);
            if (!parsed) return status_of(parsed.error());
            endpoints.push_back(*parsed);
        }
        ConnectOptions options;
        options.transport = o.transport == ZEPHYR_UDP ? Transport::Udp : Transport::Tcp;
        options.protection = o.protection == ZEPHYR_PROTECTION_NONE            ? Protection::None
                             : o.protection == ZEPHYR_PROTECTION_AUTHENTICATED ? Protection::Authenticated
                                                                               : Protection::Encrypted;
        options.hole_punch = o.hole_punch != 0;
        PublicKey key{};
        if (read_key(o.expected_key, key)) options.expected_key = key;
        if (o.pre_shared_key != nullptr) {
            std::array<Byte, 32> psk{};
            std::memcpy(psk.data(), o.pre_shared_key, psk.size());
            options.pre_shared_key = psk;
        }
        options.per_message_keys = o.per_message_keys != 0;
        options.rekey_after_packets = o.rekey_after_packets;
        options.rekey_interval = std::chrono::milliseconds(o.rekey_interval_ms);
        options.fresh_keys_interval = std::chrono::milliseconds(o.fresh_keys_interval_ms);
        auto handle = endpoints.size() == 1 ? node->node.connect(endpoints.front(), options)
                                            : node->node.connect_candidates(endpoints, options);
        if (!handle) return status_of(handle.error());
        if (peer != nullptr) *peer = peer_of(*handle);
        return ZEPHYR_OK;
    });
}

int32_t zephyr_node_rekey(zephyr_node* node, zephyr_peer peer) {
    if (node == nullptr) return ZEPHYR_ERR_INVALID_ARGUMENT;
    return guarded([&]() -> int32_t {
        const auto result = node->node.rekey(handle_of(peer));
        return result ? ZEPHYR_OK : status_of(result.error());
    });
}

int32_t zephyr_node_connect_candidates(zephyr_node* node, const char* const* addresses, size_t count, int32_t transport,
                                       int32_t hole_punch, const uint8_t* expected_key, zephyr_peer* peer) {
    if (node == nullptr || addresses == nullptr || count == 0 || count > 16) return ZEPHYR_ERR_INVALID_ARGUMENT;
    if (transport != ZEPHYR_TCP && transport != ZEPHYR_UDP) return ZEPHYR_ERR_INVALID_ARGUMENT;
    return guarded([&]() -> int32_t {
        std::vector<Endpoint> endpoints;
        for (std::size_t i = 0; i < count; ++i) {
            if (addresses[i] == nullptr) return ZEPHYR_ERR_INVALID_ARGUMENT;
            const auto parsed = Endpoint::parse(addresses[i]);
            if (!parsed) return status_of(parsed.error());
            endpoints.push_back(*parsed);
        }
        ConnectOptions options;
        options.transport = transport == ZEPHYR_UDP ? Transport::Udp : Transport::Tcp;
        options.hole_punch = hole_punch != 0;
        PublicKey key{};
        if (read_key(expected_key, key)) options.expected_key = key;
        auto handle = endpoints.size() == 1 ? node->node.connect(endpoints.front(), options)
                                            : node->node.connect_candidates(endpoints, options);
        if (!handle) return status_of(handle.error());
        if (peer != nullptr) *peer = peer_of(*handle);
        return ZEPHYR_OK;
    });
}

int32_t zephyr_node_disconnect(zephyr_node* node, zephyr_peer peer) {
    if (node == nullptr) return ZEPHYR_ERR_INVALID_ARGUMENT;
    return guarded([&]() -> int32_t {
        node->node.disconnect(handle_of(peer));
        return ZEPHYR_OK;
    });
}

int32_t zephyr_node_send(zephyr_node* node, zephyr_peer peer, const uint8_t* data, size_t length, uint32_t flags,
                         uint8_t channel) {
    if (node == nullptr || (data == nullptr && length != 0)) return ZEPHYR_ERR_INVALID_ARGUMENT;
    return guarded([&]() -> int32_t {
        const auto sent = node->node.send_to(handle_of(peer), std::span<const uint8_t>(data, length),
                                             static_cast<SendFlags>(flags & 0xFF), channel);
        return sent ? ZEPHYR_OK : status_of(sent.error());
    });
}

size_t zephyr_node_broadcast(zephyr_node* node, const uint8_t* data, size_t length, uint32_t flags, uint8_t channel) {
    if (node == nullptr || (data == nullptr && length != 0)) return 0;
    try {
        return node->node.broadcast(std::span<const uint8_t>(data, length), static_cast<SendFlags>(flags & 0xFF), channel);
    } catch (...) {
        return 0;
    }
}

void zephyr_node_flush(zephyr_node* node) {
    if (node == nullptr) return;
    try {
        node->node.flush();
    } catch (...) {
    }
}

size_t zephyr_node_peers(const zephyr_node* node, zephyr_peer* out, size_t capacity) {
    if (node == nullptr) return 0;
    try {
        const auto peers = node->node.peers();
        for (std::size_t i = 0; out != nullptr && i < peers.size() && i < capacity; ++i) out[i] = peer_of(peers[i]);
        return peers.size();
    } catch (...) {
        return 0;
    }
}

int32_t zephyr_peer_address(const zephyr_node* node, zephyr_peer peer, char* out, size_t capacity) {
    if (node == nullptr || out == nullptr || capacity == 0) return ZEPHYR_ERR_INVALID_ARGUMENT;
    return guarded([&]() -> int32_t {
        const auto remote = node->node.remote_endpoint(handle_of(peer));
        if (!remote) return status_of(remote.error());
        const std::string text = remote->to_string();
        if (text.size() + 1 > capacity) return ZEPHYR_ERR_INVALID_ARGUMENT;
        std::memcpy(out, text.c_str(), text.size() + 1);
        return ZEPHYR_OK;
    });
}

int32_t zephyr_peer_key(const zephyr_node* node, zephyr_peer peer, uint8_t out[32]) {
    if (node == nullptr || out == nullptr) return ZEPHYR_ERR_INVALID_ARGUMENT;
    return guarded([&]() -> int32_t {
        const auto key = node->node.peer_identity(handle_of(peer));
        if (!key) return status_of(key.error());
        std::memcpy(out, key->data(), 32);
        return ZEPHYR_OK;
    });
}

int32_t zephyr_peer_stats_get(const zephyr_node* node, zephyr_peer peer, zephyr_peer_stats* stats) {
    if (node == nullptr || stats == nullptr || stats->struct_size < offsetof(zephyr_peer_stats, min_rtt_us)) {
        return ZEPHYR_ERR_INVALID_ARGUMENT;
    }
    return guarded([&]() -> int32_t {
        const auto got = node->node.peer_stats(handle_of(peer));
        if (!got) return status_of(got.error());
        zephyr_peer_stats full{};
        full.struct_size = sizeof(zephyr_peer_stats);
        full.path_mtu = got->path_mtu;
        full.rtt_us = got->rtt.count();
        full.rtt_variation_us = got->rtt_variation.count();
        full.min_rtt_us = got->min_rtt.count();
        full.loss_rate = got->loss_rate;
        full.congestion_window = got->congestion_window;
        full.packets_in_flight = got->packets_in_flight;
        full.delivery_rate = got->delivery_rate;
        full.congestion_events = got->congestion_events;
        full.protection = got->protection == Protection::None            ? ZEPHYR_PROTECTION_NONE
                          : got->protection == Protection::Authenticated ? ZEPHYR_PROTECTION_AUTHENTICATED
                                                                         : ZEPHYR_PROTECTION_ENCRYPTED;
        full.key_exchanges = got->key_exchanges;
        const uint32_t size = stats->struct_size;
        std::memcpy(stats, &full, std::min<std::size_t>(size, sizeof(full)));
        stats->struct_size = size;
        return ZEPHYR_OK;
    });
}

int32_t zephyr_node_probe_path(zephyr_node* node, zephyr_peer peer, const char* address) {
    if (node == nullptr || address == nullptr) return ZEPHYR_ERR_INVALID_ARGUMENT;
    return guarded([&]() -> int32_t {
        const auto parsed = Endpoint::parse(address);
        if (!parsed) return status_of(parsed.error());
        const auto result = node->node.probe_path(handle_of(peer), *parsed);
        return result ? ZEPHYR_OK : status_of(result.error());
    });
}

int32_t zephyr_node_rendezvous(zephyr_node* node, const char* server, const char* room, uint32_t timeout_ms,
                               const uint8_t* expected_peer, const uint8_t* invitation, size_t invitation_length,
                               zephyr_rendezvous_result* result) {
    if (node == nullptr || server == nullptr || room == nullptr || result == nullptr ||
        result->struct_size < sizeof(zephyr_rendezvous_result)) {
        return ZEPHYR_ERR_INVALID_ARGUMENT;
    }
    return guarded([&]() -> int32_t {
        const auto endpoint = Endpoint::parse(server);
        if (!endpoint) return status_of(endpoint.error());
        RendezvousOptions options;
        if (timeout_ms != 0) options.timeout = std::chrono::milliseconds(timeout_ms);
        PublicKey key{};
        if (read_key(expected_peer, key)) options.expected_peer = key;
        if (invitation != nullptr && invitation_length != 0) options.invitation.assign(invitation, invitation + invitation_length);
        const auto met = node->node.rendezvous(*endpoint, room, options);
        if (!met) return status_of(met.error());
        std::memset(result, 0, sizeof(*result));
        result->struct_size = sizeof(zephyr_rendezvous_result);
        const auto wait = std::chrono::duration_cast<std::chrono::milliseconds>(met->start_at - std::chrono::steady_clock::now());
        result->start_in_ms = static_cast<uint32_t>(std::max<long long>(0, wait.count()));
        result->symmetric_nat = met->symmetric_nat ? (*met->symmetric_nat ? 1 : 0) : -1;
        std::memcpy(result->peer_key, met->peer_key.data(), 32);
        copy_text(result->public_address, met->public_endpoint.to_string());
        copy_text(result->peer_address, met->peer.to_string());
        if (met->peer_local.port != 0) copy_text(result->peer_local, met->peer_local.to_string());
        if (met->peer_local6.port != 0) copy_text(result->peer_local6, met->peer_local6.to_string());
        return ZEPHYR_OK;
    });
}

int32_t zephyr_node_relay_listen(zephyr_node* node, const char* relay) {
    if (node == nullptr || relay == nullptr) return ZEPHYR_ERR_INVALID_ARGUMENT;
    return guarded([&]() -> int32_t {
        const auto endpoint = Endpoint::parse(relay);
        if (!endpoint) return status_of(endpoint.error());
        const auto result = node->node.relay_listen(*endpoint);
        return result ? ZEPHYR_OK : status_of(result.error());
    });
}

int32_t zephyr_node_connect_via_relay(zephyr_node* node, const char* relay, const uint8_t peer_key[32], zephyr_peer* peer) {
    if (node == nullptr || relay == nullptr || peer_key == nullptr) return ZEPHYR_ERR_INVALID_ARGUMENT;
    return guarded([&]() -> int32_t {
        const auto endpoint = Endpoint::parse(relay);
        if (!endpoint) return status_of(endpoint.error());
        PublicKey key{};
        read_key(peer_key, key);
        const auto handle = node->node.connect_via_relay(*endpoint, key);
        if (!handle) return status_of(handle.error());
        if (peer != nullptr) *peer = peer_of(*handle);
        return ZEPHYR_OK;
    });
}

int32_t zephyr_invitation_issue(const uint8_t issuer_seed[32], const uint8_t holder[32], const uint8_t* audience,
                                const char* room, uint32_t valid_for_seconds, uint8_t* out, size_t capacity,
                                size_t* length) {
    if (issuer_seed == nullptr || holder == nullptr || out == nullptr || length == nullptr) {
        return ZEPHYR_ERR_INVALID_ARGUMENT;
    }
    return guarded([&]() -> int32_t {
        Seed seed{};
        std::memcpy(seed.data(), issuer_seed, seed.size());
        InvitationRequest request;
        read_key(holder, request.holder);
        read_key(audience, request.audience);
        if (room != nullptr) request.room = room;
        request.valid_for = std::chrono::seconds(valid_for_seconds != 0 ? valid_for_seconds : 600);
        const auto bytes = Invitation::issue(Identity(seed), request).encode();
        *length = bytes.size();
        if (bytes.size() > capacity) return ZEPHYR_ERR_INVALID_ARGUMENT;
        std::memcpy(out, bytes.data(), bytes.size());
        return ZEPHYR_OK;
    });
}

void zephyr_identity_public_key(const uint8_t seed[32], uint8_t out[32]) {
    if (out == nullptr) return;
    std::memset(out, 0, 32);
    if (seed == nullptr) return;
    try {
        Seed value{};
        std::memcpy(value.data(), seed, value.size());
        std::memcpy(out, Identity(value).public_key().data(), 32);
    } catch (...) {
    }
}

}  // extern "C"
