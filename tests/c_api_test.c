/* The C API from a C program: this file is C (not C++) on purpose, so that the header is checked as C too. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "zephyr/zephyr_c.h"

static int failures = 0;

#define CHECK(condition)                                                           \
    do {                                                                           \
        if (!(condition)) {                                                        \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #condition); \
            ++failures;                                                            \
        }                                                                          \
    } while (0)

/* The next event of this kind within a few seconds; others are skipped. */
static int wait_event(zephyr_node* node, uint32_t kind, zephyr_event* event) {
    int i;
    for (i = 0; i < 100; ++i) {
        memset(event, 0, sizeof(*event));
        event->struct_size = sizeof(*event);
        if (zephyr_node_poll_event(node, event, 100) && event->kind == kind) return 1;
    }
    return 0;
}

static zephyr_node* make_node(const uint8_t* seed) {
    zephyr_config config;
    zephyr_config_default(&config);
    config.bind_address = "127.0.0.1";
    config.identity_seed = seed;
    return zephyr_node_create(&config);
}

int main(void) {
    uint8_t seed_a[32];
    uint8_t seed_b[32];
    uint8_t key_a[32];
    uint8_t key_b[32];
    uint8_t key_from_node[32];
    char address[64];
    zephyr_node* a;
    zephyr_node* b;
    zephyr_peer to_b = 0;
    zephyr_peer peers[4];
    zephyr_event event;
    zephyr_peer_stats stats;
    const char message[] = "hello through the C API";
    int i;

    CHECK(zephyr_c_abi_version() == ZEPHYR_C_ABI_VERSION);
    CHECK(strlen(zephyr_version()) >= 5);
    CHECK(strcmp(zephyr_status_string(ZEPHYR_OK), "ok") == 0);
    CHECK(strcmp(zephyr_status_string(ZEPHYR_ERR_TIMEOUT), "timeout") == 0);
    CHECK(strlen(zephyr_status_string(12345)) > 0);
    for (i = ZEPHYR_ERR_INVALID_ARGUMENT; i <= ZEPHYR_ERR_NETWORK_FULL; ++i) {
        CHECK(strlen(zephyr_status_string(i)) > 3);
        CHECK(strcmp(zephyr_status_string(i), "unknown status") != 0);
    }

    for (i = 0; i < 32; ++i) {
        seed_a[i] = (uint8_t)(i + 1);
        seed_b[i] = (uint8_t)(i + 101);
    }
    zephyr_identity_public_key(seed_a, key_a);
    zephyr_identity_public_key(seed_b, key_b);
    CHECK(memcmp(key_a, key_b, 32) != 0);

    /* Bad arguments are refused, not crashed on. */
    CHECK(zephyr_node_start(NULL) == ZEPHYR_ERR_INVALID_ARGUMENT);
    CHECK(zephyr_node_connect(NULL, "127.0.0.1:1", ZEPHYR_UDP, NULL, &to_b) == ZEPHYR_ERR_INVALID_ARGUMENT);
    zephyr_node_destroy(NULL);
    CHECK(zephyr_node_port(NULL) == 0);

    a = make_node(seed_a);
    b = make_node(seed_b);
    CHECK(a != NULL && b != NULL);
    if (a == NULL || b == NULL) return 1;
    CHECK(zephyr_node_start(a) == ZEPHYR_OK);
    CHECK(zephyr_node_start(b) == ZEPHYR_OK);
    CHECK(zephyr_node_start(b) == ZEPHYR_ERR_ALREADY_RUNNING);
    CHECK(zephyr_node_port(b) != 0);
    zephyr_node_public_key(b, key_from_node);
    CHECK(memcmp(key_from_node, key_b, 32) == 0); /* the seed gives the same identity as zephyr_identity_public_key */

    /* Connect over UDP, pinning B's key. */
    snprintf(address, sizeof(address), "127.0.0.1:%u", (unsigned)zephyr_node_port(b));
    CHECK(zephyr_node_connect(a, address, ZEPHYR_UDP, key_b, &to_b) == ZEPHYR_OK);
    CHECK(to_b != 0);
    CHECK(wait_event(a, ZEPHYR_EVENT_CONNECTED, &event));
    CHECK(event.peer == to_b);
    CHECK(wait_event(b, ZEPHYR_EVENT_CONNECTED, &event));
    CHECK(zephyr_node_peers(a, peers, 4) == 1);
    CHECK(zephyr_peer_key(a, to_b, key_from_node) == ZEPHYR_OK);
    CHECK(memcmp(key_from_node, key_b, 32) == 0);
    CHECK(zephyr_peer_address(a, to_b, address, sizeof(address)) == ZEPHYR_OK);
    CHECK(strstr(address, "127.0.0.1:") == address);

    /* A reliable message on channel 7, then an unreliable one. */
    CHECK(zephyr_node_send(a, to_b, (const uint8_t*)message, sizeof(message), ZEPHYR_SEND_RELIABLE, 7) == ZEPHYR_OK);
    CHECK(wait_event(b, ZEPHYR_EVENT_MESSAGE, &event));
    CHECK(event.length == sizeof(message));
    CHECK(event.data != NULL && memcmp(event.data, message, sizeof(message)) == 0);
    CHECK(event.channel == 7);
    CHECK((event.message_flags & ZEPHYR_MESSAGE_RELIABLE) != 0);
    CHECK((event.message_flags & ZEPHYR_MESSAGE_UDP) != 0);
    CHECK(zephyr_node_send(b, event.peer, (const uint8_t*)"pong", 4, ZEPHYR_SEND_NONE, 0) == ZEPHYR_OK);
    CHECK(wait_event(a, ZEPHYR_EVENT_MESSAGE, &event));
    CHECK(event.length == 4 && memcmp(event.data, "pong", 4) == 0);
    CHECK(zephyr_node_broadcast(a, (const uint8_t*)"all", 3, ZEPHYR_SEND_RELIABLE, 1) == 1);
    CHECK(wait_event(b, ZEPHYR_EVENT_MESSAGE, &event));

    /* Statistics: the path MTU is found. */
    memset(&stats, 0, sizeof(stats));
    stats.struct_size = sizeof(stats);
    for (i = 0; i < 50 && stats.path_mtu < 1472; ++i) {
        stats.struct_size = sizeof(stats);
        CHECK(zephyr_peer_stats_get(a, to_b, &stats) == ZEPHYR_OK);
        if (stats.path_mtu < 1472) zephyr_node_poll_event(a, &event, 20);
    }
    CHECK(stats.path_mtu == 1472);

    /* A wrong pinned key is refused: the attempt reports an error and no peer appears. */
    {
        zephyr_peer wrong = 0;
        CHECK(zephyr_node_connect(a, address, ZEPHYR_TCP, key_a, &wrong) == ZEPHYR_OK);
        CHECK(wait_event(a, ZEPHYR_EVENT_ERROR, &event));
        CHECK(event.status != ZEPHYR_OK);
    }

    /* Security options: authenticated-only with a pre-shared key and per-message keys, then a fresh key exchange. */
    {
        zephyr_config config;
        zephyr_connect_options options;
        zephyr_node* c;
        zephyr_node* d;
        zephyr_peer to_d = 0;
        zephyr_peer_stats secure;
        uint8_t psk[32];
        const char* addresses[1];
        char where[64];
        memset(psk, 7, sizeof(psk));
        zephyr_config_default(&config);
        config.bind_address = "127.0.0.1";
        config.allow_authenticated_only = 1;
        config.pre_shared_key = psk;
        c = zephyr_node_create(&config);
        d = zephyr_node_create(&config);
        CHECK(c != NULL && d != NULL);
        if (c != NULL && d != NULL) {
            CHECK(zephyr_node_start(c) == ZEPHYR_OK);
            CHECK(zephyr_node_start(d) == ZEPHYR_OK);
            snprintf(where, sizeof(where), "127.0.0.1:%u", (unsigned)zephyr_node_port(d));
            addresses[0] = where;
            zephyr_connect_options_default(&options);
            options.transport = ZEPHYR_UDP;
            options.protection = ZEPHYR_PROTECTION_AUTHENTICATED;
            options.per_message_keys = 1;
            CHECK(zephyr_node_connect_ex(c, addresses, 1, &options, &to_d) == ZEPHYR_OK);
            CHECK(wait_event(c, ZEPHYR_EVENT_CONNECTED, &event));
            CHECK(wait_event(d, ZEPHYR_EVENT_CONNECTED, &event));
            CHECK(zephyr_node_send(c, to_d, (const uint8_t*)message, sizeof(message), ZEPHYR_SEND_RELIABLE, 0) == ZEPHYR_OK);
            CHECK(wait_event(d, ZEPHYR_EVENT_MESSAGE, &event));
            CHECK(event.length == sizeof(message));
            CHECK(zephyr_node_rekey(c, to_d) == ZEPHYR_OK);
            memset(&secure, 0, sizeof(secure));
            for (i = 0; i < 100 && secure.key_exchanges == 0; ++i) {
                secure.struct_size = sizeof(secure);
                CHECK(zephyr_peer_stats_get(c, to_d, &secure) == ZEPHYR_OK);
                if (secure.key_exchanges == 0) zephyr_node_poll_event(c, &event, 20);
            }
            CHECK(secure.key_exchanges == 1);
            CHECK(secure.protection == ZEPHYR_PROTECTION_AUTHENTICATED);
            CHECK(zephyr_node_send(c, to_d, (const uint8_t*)"after", 5, ZEPHYR_SEND_RELIABLE, 0) == ZEPHYR_OK);
            CHECK(wait_event(d, ZEPHYR_EVENT_MESSAGE, &event));
            CHECK(event.length == 5 && memcmp(event.data, "after", 5) == 0);

            /* A node that does not allow the level refuses to ask for it; a bad value is an argument error. */
            options.protection = ZEPHYR_PROTECTION_NONE;
            CHECK(zephyr_node_connect_ex(c, addresses, 1, &options, &to_d) == ZEPHYR_ERR_INVALID_ARGUMENT);
            options.protection = 9;
            CHECK(zephyr_node_connect_ex(c, addresses, 1, &options, &to_d) == ZEPHYR_ERR_INVALID_ARGUMENT);
            CHECK(zephyr_node_rekey(NULL, to_d) == ZEPHYR_ERR_INVALID_ARGUMENT);
            CHECK(zephyr_node_rekey(c, 424242) == ZEPHYR_ERR_PEER_NOT_FOUND);
        }
        zephyr_node_destroy(c);
        zephyr_node_destroy(d);
    }

    /* Invitations: the buffer is checked. */
    {
        uint8_t buffer[400];
        size_t length = 0;
        CHECK(zephyr_invitation_issue(seed_a, key_b, NULL, "room", 600, buffer, sizeof(buffer), &length) == ZEPHYR_OK);
        CHECK(length > 64 && length <= 253);
        CHECK(zephyr_invitation_issue(seed_a, key_b, NULL, NULL, 600, buffer, 10, &length) == ZEPHYR_ERR_INVALID_ARGUMENT);
    }

    /* Disconnect: both sides hear of it. */
    CHECK(zephyr_node_disconnect(a, to_b) == ZEPHYR_OK);
    CHECK(wait_event(b, ZEPHYR_EVENT_DISCONNECTED, &event));
    CHECK(zephyr_node_send(a, to_b, (const uint8_t*)"late", 4, ZEPHYR_SEND_RELIABLE, 0) != ZEPHYR_OK);

    zephyr_node_destroy(a);
    zephyr_node_destroy(b);
    if (failures == 0) printf("c api: all checks passed\n");
    return failures == 0 ? 0 : 1;
}
