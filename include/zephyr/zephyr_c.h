#ifndef ZEPHYR_C_H
#define ZEPHYR_C_H

/*
 * Zephyr C API (roadmap F8): a stable ABI over the C++ library, for C, C#/Unity, Python, Rust and anything else that can
 * call a C function.
 *
 * Rules that keep it stable:
 *   - only C types, explicit-width integers, opaque handles and plain structs;
 *   - a struct that the caller fills starts with its size (struct_size): a newer library reads only what an older caller
 *     knew, and an older library refuses nothing it does not know;
 *   - no function takes or returns a C++ object, throws, or calls back into the caller: events are polled;
 *   - numbers of the status codes, flags and event kinds never change; new ones are added at the end;
 *   - ZEPHYR_C_ABI_VERSION changes only when something above is broken (it is not: it stays 1).
 *
 * Threads: every function may be called from any thread, except zephyr_node_poll_event, which has one consumer at a time.
 * Memory: the library never frees what the caller owns, and the caller never frees what the library returns (strings are
 * static or copied into buffers of the caller).
 *
 *   zephyr_config config;
 *   zephyr_config_default(&config);
 *   zephyr_node* node = zephyr_node_create(&config);
 *   zephyr_node_start(node);
 *   zephyr_peer peer;
 *   zephyr_node_connect(node, "example.org:9000", ZEPHYR_UDP, NULL, &peer);
 *   zephyr_event event;
 *   while (zephyr_node_poll_event(node, &event, 100)) { ... }
 *   zephyr_node_destroy(node);
 */

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32) && defined(ZEPHYR_C_SHARED)
#if defined(ZEPHYR_C_BUILDING)
#define ZEPHYR_C_API __declspec(dllexport)
#else
#define ZEPHYR_C_API __declspec(dllimport)
#endif
#elif defined(__GNUC__) && defined(ZEPHYR_C_BUILDING)
#define ZEPHYR_C_API __attribute__((visibility("default")))
#else
#define ZEPHYR_C_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define ZEPHYR_C_ABI_VERSION 1

/* Status codes, returned by every function that can fail. 0 is success. The numbers are part of the ABI. */
enum {
    ZEPHYR_OK = 0,
    ZEPHYR_ERR_INVALID_ARGUMENT = 1,
    ZEPHYR_ERR_NOT_RUNNING = 2,
    ZEPHYR_ERR_ALREADY_RUNNING = 3,
    ZEPHYR_ERR_ALREADY_CONNECTED = 4,
    ZEPHYR_ERR_SOCKET = 5,
    ZEPHYR_ERR_RESOLVE = 6,
    ZEPHYR_ERR_CONNECT = 7,
    ZEPHYR_ERR_HANDSHAKE = 8,
    ZEPHYR_ERR_AUTHENTICATION = 9,
    ZEPHYR_ERR_UNTRUSTED_PEER = 10,
    ZEPHYR_ERR_PROTOCOL = 11,
    ZEPHYR_ERR_DECRYPTION = 12,
    ZEPHYR_ERR_DECOMPRESSION = 13,
    ZEPHYR_ERR_MESSAGE_TOO_LARGE = 14,
    ZEPHYR_ERR_PEER_NOT_FOUND = 15,
    ZEPHYR_ERR_PEER_NOT_READY = 16,
    ZEPHYR_ERR_WOULD_BLOCK = 17,
    ZEPHYR_ERR_TIMEOUT = 18,
    ZEPHYR_ERR_CLOSED = 19,
    ZEPHYR_ERR_STUN = 20,
    ZEPHYR_ERR_RENDEZVOUS_REJECTED = 21,
    ZEPHYR_ERR_RENDEZVOUS_PEER_MISMATCH = 22,
    ZEPHYR_ERR_INVITATION_REJECTED = 23,
    ZEPHYR_ERR_PEER_NOT_ALLOWED = 24,
    ZEPHYR_ERR_TOO_MANY_PEERS = 25,
    ZEPHYR_ERR_NETWORK_FULL = 26,
    ZEPHYR_ERR_UNKNOWN = 255
};

/* Transports (zephyr_node_connect). */
enum { ZEPHYR_TCP = 0, ZEPHYR_UDP = 1 };

/* Send flags, combined with |. UDP only, except ZEPHYR_SEND_COMPRESS. Reliable messages arrive in order per channel
   unless ZEPHYR_SEND_UNORDERED; unreliable ones may be lost; ZEPHYR_SEND_SEQUENCED drops those that arrive late. */
enum {
    ZEPHYR_SEND_NONE = 0,
    ZEPHYR_SEND_COMPRESS = 1 << 0,
    ZEPHYR_SEND_RELIABLE = 1 << 1,
    ZEPHYR_SEND_LOW_LATENCY = 1 << 2,
    ZEPHYR_SEND_SEQUENCED = 1 << 3,
    ZEPHYR_SEND_UNORDERED = 1 << 4,
    ZEPHYR_SEND_DEFERRED = 1 << 5, /* packed with the next ones; sent by zephyr_node_flush or the loop */
    ZEPHYR_SEND_QUEUED = 1 << 6,   /* copied and sent by the network thread */
    ZEPHYR_SEND_INLINE = 1 << 7
};

/* Event kinds (zephyr_event.kind). */
enum {
    ZEPHYR_EVENT_NONE = 0,
    ZEPHYR_EVENT_CONNECTED = 1,    /* peer is ready */
    ZEPHYR_EVENT_DISCONNECTED = 2, /* peer is gone; status says why */
    ZEPHYR_EVENT_MESSAGE = 3,      /* data, length, channel, flags */
    ZEPHYR_EVENT_ERROR = 4,        /* a connection attempt or an operation failed; address and status say which */
    ZEPHYR_EVENT_MIGRATED = 5      /* the peer changed address: address is the new one, previous_address the old one */
};

/* Message flags (zephyr_event.message_flags). */
enum { ZEPHYR_MESSAGE_RELIABLE = 1 << 0, ZEPHYR_MESSAGE_COMPRESSED = 1 << 1, ZEPHYR_MESSAGE_UDP = 1 << 2 };

typedef struct zephyr_node zephyr_node;
typedef uint64_t zephyr_peer; /* 0 is never a peer */

typedef struct zephyr_config {
    uint32_t struct_size;    /* sizeof(zephyr_config); zephyr_config_default sets it */
    uint16_t port;           /* 0: any */
    uint16_t reserved0;
    const char* bind_address; /* NULL: "0.0.0.0" */
    int32_t enable_ipv6;
    int32_t enable_compression;
    int32_t mtu_discovery;
    int32_t allow_migration;
    int32_t enable_lanes;
    const uint8_t* identity_seed; /* 32 bytes: a stable identity; NULL: a new one each run */
    uint32_t idle_timeout_ms;
    uint32_t handshake_timeout_ms;
    uint32_t max_pending_events; /* queued for zephyr_node_poll_event; past it the oldest are dropped */
    uint32_t max_peers;          /* direct sessions with different nodes, at most (0: no limit); see NodeConfig::max_peers */
    /* Security (added later: a caller built against an older header leaves these at their defaults, all off). */
    int32_t allow_authenticated_only; /* accept or ask for ZEPHYR_PROTECTION_AUTHENTICATED (data readable, any change detected) */
    int32_t allow_unprotected;        /* accept or ask for ZEPHYR_PROTECTION_NONE (plain bytes, nothing checked) */
    const uint8_t* pre_shared_key;    /* 32 bytes both ends hold beforehand, mixed into the keys; NULL: none */
    uint32_t rekey_interval_ms;       /* new sending key after this long (0: off) */
    uint32_t fresh_keys_interval_ms;  /* a new key exchange inside connections this node opens, this often (0: off) */
} zephyr_config;

#define ZEPHYR_PROTECTION_ENCRYPTED 0
#define ZEPHYR_PROTECTION_AUTHENTICATED 1
#define ZEPHYR_PROTECTION_NONE 2

/* Per-connection options for zephyr_node_connect_ex; zephyr_connect_options_default sets the defaults (encrypted, no
   per-connection key policy: the node's settings apply). */
typedef struct zephyr_connect_options {
    uint32_t struct_size;
    int32_t transport;            /* ZEPHYR_TCP or ZEPHYR_UDP */
    int32_t protection;           /* ZEPHYR_PROTECTION_* (the node must allow it) */
    int32_t hole_punch;           /* UDP: the peer connects to this node at the same moment */
    const uint8_t* expected_key;  /* 32 bytes the peer must have, or NULL */
    const uint8_t* pre_shared_key; /* 32 bytes for this connection, or NULL: the node's */
    int32_t per_message_keys;     /* a key of its own for every packet */
    uint32_t reserved0;
    uint64_t rekey_after_packets; /* packets one key lives (rounded up to a power of two; UDP: 512 minimum; 0: default) */
    uint32_t rekey_interval_ms;   /* new sending key after this long (0: the node's) */
    uint32_t fresh_keys_interval_ms; /* a fresh key exchange this often (0: the node's) */
} zephyr_connect_options;

typedef struct zephyr_event {
    uint32_t struct_size; /* the caller sets sizeof(zephyr_event) before the call */
    uint32_t kind;        /* ZEPHYR_EVENT_* */
    zephyr_peer peer;
    int32_t status;     /* DISCONNECTED and ERROR: ZEPHYR_ERR_* */
    uint8_t channel;    /* MESSAGE */
    uint8_t message_flags; /* MESSAGE: ZEPHYR_MESSAGE_* */
    uint16_t reserved0;
    uint64_t sequence;  /* MESSAGE: packet number (UDP) */
    const uint8_t* data; /* MESSAGE: valid until the next call of zephyr_node_poll_event on this node */
    uint32_t length;
    uint32_t reserved1;
    char address[64];          /* "host:port", NUL-terminated: the peer, or what failed; MIGRATED: the new one */
    char previous_address[64]; /* MIGRATED */
} zephyr_event;

typedef struct zephyr_peer_stats {
    uint32_t struct_size;
    uint32_t path_mtu;          /* datagram size in use, UDP */
    int64_t rtt_us;             /* smoothed round trip, UDP */
    int64_t rtt_variation_us;
    int64_t min_rtt_us;
    double loss_rate;           /* 0 to 1 */
    uint32_t congestion_window; /* packets */
    uint32_t packets_in_flight;
    uint64_t delivery_rate;     /* bytes per second */
    uint64_t congestion_events;
    int32_t protection;         /* ZEPHYR_PROTECTION_* the session agreed on */
    uint32_t reserved0;
    uint64_t key_exchanges;     /* fresh key exchanges completed on this session */
} zephyr_peer_stats;

typedef struct zephyr_rendezvous_result {
    uint32_t struct_size;
    uint32_t start_in_ms;          /* both peers connect (hole punching) this long after the introduction */
    int32_t symmetric_nat;         /* -1 unknown, 0 stable mapping, 1 symmetric (punching will most likely fail) */
    uint32_t reserved0;
    uint8_t peer_key[32];
    char public_address[64];  /* this node, as the server saw it */
    char peer_address[64];    /* the other peer, as the server saw it */
    char peer_local[64];      /* its address on its own network, "" if unknown */
    char peer_local6[64];     /* its IPv6 address, "" if none */
} zephyr_rendezvous_result;

/* --- Library ---------------------------------------------------------------------------------------------------- */

ZEPHYR_C_API uint32_t zephyr_c_abi_version(void);
ZEPHYR_C_API const char* zephyr_version(void);                    /* "major.minor.patch" */
ZEPHYR_C_API const char* zephyr_status_string(int32_t status);    /* static text */

/* --- Node ------------------------------------------------------------------------------------------------------- */

ZEPHYR_C_API void zephyr_config_default(zephyr_config* config);
ZEPHYR_C_API zephyr_node* zephyr_node_create(const zephyr_config* config); /* NULL if the arguments are invalid */
ZEPHYR_C_API void zephyr_node_destroy(zephyr_node* node);                  /* stops it; NULL is fine */
ZEPHYR_C_API int32_t zephyr_node_start(zephyr_node* node);
ZEPHYR_C_API void zephyr_node_stop(zephyr_node* node);
ZEPHYR_C_API uint16_t zephyr_node_port(const zephyr_node* node);
ZEPHYR_C_API void zephyr_node_public_key(const zephyr_node* node, uint8_t out[32]);

/* Waits up to timeout_ms (0: do not wait) for the next event. Returns 1 and fills `event` (its struct_size must be
   set), or 0 when there is none. Events are kept in order. */
ZEPHYR_C_API int32_t zephyr_node_poll_event(zephyr_node* node, zephyr_event* event, uint32_t timeout_ms);

/* --- Peers ------------------------------------------------------------------------------------------------------ */

/* address: "host:port", "1.2.3.4:5" or "[::1]:5". A name with several addresses is tried at once (Happy Eyeballs).
   expected_key: 32 bytes the peer must have, or NULL. The result only means the attempt started: wait for
   ZEPHYR_EVENT_CONNECTED (or ZEPHYR_EVENT_ERROR). */
ZEPHYR_C_API int32_t zephyr_node_connect(zephyr_node* node, const char* address, int32_t transport,
                                         const uint8_t* expected_key, zephyr_peer* peer);
/* The same with every per-connection option: one address, or several of one peer at once (count 1 to 16). */
ZEPHYR_C_API void zephyr_connect_options_default(zephyr_connect_options* options);
ZEPHYR_C_API int32_t zephyr_node_connect_ex(zephyr_node* node, const char* const* addresses, size_t count,
                                            const zephyr_connect_options* options, zephyr_peer* peer);
/* Starts a fresh key exchange with the peer now (from either end); it completes a round trip later, see
   zephyr_peer_stats.key_exchanges. ZEPHYR_ERR_INVALID_ARGUMENT for a session without protection. */
ZEPHYR_C_API int32_t zephyr_node_rekey(zephyr_node* node, zephyr_peer peer);
/* Several addresses of one peer at once (UDP or TCP): the first handshake to complete wins. hole_punch: UDP, for a peer
   that connects to this node at the same moment (after a rendezvous). */
ZEPHYR_C_API int32_t zephyr_node_connect_candidates(zephyr_node* node, const char* const* addresses, size_t count,
                                                    int32_t transport, int32_t hole_punch, const uint8_t* expected_key,
                                                    zephyr_peer* peer);
ZEPHYR_C_API int32_t zephyr_node_disconnect(zephyr_node* node, zephyr_peer peer);
ZEPHYR_C_API int32_t zephyr_node_send(zephyr_node* node, zephyr_peer peer, const uint8_t* data, size_t length,
                                      uint32_t flags, uint8_t channel);
/* To every connected peer; returns how many it was sent to. */
ZEPHYR_C_API size_t zephyr_node_broadcast(zephyr_node* node, const uint8_t* data, size_t length, uint32_t flags,
                                          uint8_t channel);
ZEPHYR_C_API void zephyr_node_flush(zephyr_node* node);
/* The connected peers: writes up to capacity handles, returns the number of connected peers. */
ZEPHYR_C_API size_t zephyr_node_peers(const zephyr_node* node, zephyr_peer* out, size_t capacity);
ZEPHYR_C_API int32_t zephyr_peer_address(const zephyr_node* node, zephyr_peer peer, char* out, size_t capacity);
ZEPHYR_C_API int32_t zephyr_peer_key(const zephyr_node* node, zephyr_peer peer, uint8_t out[32]);
ZEPHYR_C_API int32_t zephyr_peer_stats_get(const zephyr_node* node, zephyr_peer peer, zephyr_peer_stats* stats);
/* After both peers changed address at once: the peer is believed to be at `address` now (see Node::probe_path). */
ZEPHYR_C_API int32_t zephyr_node_probe_path(zephyr_node* node, zephyr_peer peer, const char* address);

/* --- Finding a peer behind a router ----------------------------------------------------------------------------- */

/* Meets the peer that registers the same room at a rendezvous server (blocks up to timeout_ms). expected_peer: 32 bytes
   or NULL; invitation: encoded bytes or NULL (see zephyr_invitation_issue). Then connect to the result with
   zephyr_node_connect_candidates (hole_punch = 1) at about start_in_ms. */
ZEPHYR_C_API int32_t zephyr_node_rendezvous(zephyr_node* node, const char* server, const char* room, uint32_t timeout_ms,
                                            const uint8_t* expected_peer, const uint8_t* invitation,
                                            size_t invitation_length, zephyr_rendezvous_result* result);
/* A relay for peers that cannot punch through. zephyr_node_relay_listen registers this node; connect_via_relay reaches
   the peer with that key through it. */
ZEPHYR_C_API int32_t zephyr_node_relay_listen(zephyr_node* node, const char* relay);
ZEPHYR_C_API int32_t zephyr_node_connect_via_relay(zephyr_node* node, const char* relay, const uint8_t peer_key[32],
                                                   zephyr_peer* peer);

/* --- Invitations (roadmap F9), for a login server written against this API -------------------------------------------- */

/* Signs an invitation for `holder` (32-byte key) with the issuer's 32-byte seed. audience: 32 bytes or NULL; room: NUL
   terminated or NULL. Writes up to capacity bytes to out and returns their number in *length (about 253 at most). */
ZEPHYR_C_API int32_t zephyr_invitation_issue(const uint8_t issuer_seed[32], const uint8_t holder[32],
                                             const uint8_t* audience, const char* room, uint32_t valid_for_seconds,
                                             uint8_t* out, size_t capacity, size_t* length);
/* The public key of a 32-byte identity seed. */
ZEPHYR_C_API void zephyr_identity_public_key(const uint8_t seed[32], uint8_t out[32]);

#ifdef __cplusplus
}
#endif

#endif /* ZEPHYR_C_H */
