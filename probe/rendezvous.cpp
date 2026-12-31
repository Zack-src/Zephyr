// zephyr_rendezvous: the rendezvous server of roadmap F1. Run it on a machine with a public IP and one open UDP port:
//
//   zephyr_rendezvous --port 9300
//   zephyr_probe_server --rendezvous HOST:9300 --room NAME      (first PC)
//   zephyr_probe --rendezvous HOST:9300 --room NAME              (second PC)
//
// Each side registers (room, key); the server answers with the address it saw, and once both are in the room it sends
// each the other's address and key with a start delay, then forgets the room. See include/zephyr/rendezvous.hpp for the
// protocol and the abuse limits, docs/PROTOCOL.md (section 9) and docs/TEST_REEL.md for the deployment.

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <zephyr/relay.hpp>
#include <zephyr/rendezvous.hpp>
#include <zephyr/stun_server.hpp>
#include <zephyr/zephyr.hpp>

namespace {

volatile std::sig_atomic_t g_stop = 0;

void on_signal(int) { g_stop = 1; }

struct Options {
    std::uint16_t port = 9300;
    std::string bind = "0.0.0.0";
    bool quiet = false;
    std::uint16_t relay_port = 0;  // 0 = no relay
    std::uint16_t stun_port = 0;   // 0 = no STUN server
    std::vector<std::string> public_hosts;
    zephyr::RendezvousConfig config;
    zephyr::RelayConfig relay;
};

void usage() {
    std::cout << "usage: zephyr_rendezvous [options]\n"
                 "\n"
                 "Introduces two peers that registered the same room name, so they can hole punch (UDP).\n"
                 "\n"
                 "  --port N              UDP port (default 9300)\n"
                 "  --bind ADDR           address to bind (default 0.0.0.0)\n"
                 "  --room-ttl S          a waiting room is dropped after S seconds without refresh (default 30)\n"
                 "  --room-lifetime S     and in any case S seconds after it was created (default 600)\n"
                 "  --max-rooms N         waiting rooms in total (default 10000)\n"
                 "  --max-rooms-per-ip N  waiting rooms per source IP address (default 4)\n"
                 "  --rate N              datagrams per second per source IP address (default 10)\n"
                 "  --burst N             burst allowed above the rate (default 20)\n"
                 "  --start-delay MS      introduced peers connect this long after the introduction (default 500)\n"
                 "  --stun-port N         also run a STUN server (UDP port N, 3478 is the usual one), so that the public\n"
                 "                        address can be found without a third party (zephyr_probe --stun HOST:N)\n"
                 "  --relay-port N        also run the relay (UDP port N) for peers that cannot punch through\n"
                 "  --relay-rate N        datagrams per second per source IP address on the relay (default 5000)\n"
                 "  --relay-clients N     registered nodes on the relay (default 100000)\n"
                 "  --trust-issuer HEX    require an invitation signed by this issuer key (repeat for several issuers; see\n"
                 "                        zephyr_invite); without it anyone may register\n"
                 "  --public HOST         the name or address clients reach this machine at (repeat for several: IPv4, IPv6,\n"
                 "                        local network). Registrations signed for another server are then refused, so a\n"
                 "                        hostile server cannot replay here what its clients signed. Recommended\n"
                 "  --quiet               no periodic statistics\n"
                 "  --help                show this text\n";
}

bool parse_number(std::string_view text, double& out, double min, double max) {
    if (text.empty()) return false;
    const std::string owned(text);
    char* end = nullptr;
    out = std::strtod(owned.c_str(), &end);
    return end != nullptr && *end == '\0' && out >= min && out <= max;
}

bool parse(Options& options, int argc, char** argv) {
    for (int i = 1; i < argc; ++i) {
        const std::string_view arg = argv[i];
        if (arg == "--help" || arg == "-h") {
            usage();
            std::exit(0);
        }
        if (arg == "--quiet") {
            options.quiet = true;
            continue;
        }
        if (i + 1 >= argc) {
            std::cerr << "missing value for " << arg << "\n";
            return false;
        }
        const std::string_view value = argv[++i];
        double number = 0.0;
        if (arg == "--public") {
            options.public_hosts.emplace_back(value);
            continue;
        }
        if (arg == "--trust-issuer") {
            const auto key = zephyr::public_key_from_hex(value);
            if (!key) {
                std::cerr << "--trust-issuer expects the 64 hexadecimal characters of an issuer public key\n";
                return false;
            }
            options.config.trusted_issuers.push_back(*key);
            continue;
        }
        const auto need = [&](double min, double max) {
            if (parse_number(value, number, min, max)) return true;
            std::cerr << "invalid " << arg << "\n";
            return false;
        };
        using std::chrono::milliseconds;
        if (arg == "--port") {
            if (!need(1, 65535)) return false;
            options.port = static_cast<std::uint16_t>(number);
        } else if (arg == "--bind") {
            options.bind = std::string(value);
        } else if (arg == "--room-ttl") {
            if (!need(1, 3600)) return false;
            options.config.room_ttl = milliseconds(static_cast<long long>(number * 1000));
        } else if (arg == "--room-lifetime") {
            if (!need(1, 86400)) return false;
            options.config.room_max_lifetime = milliseconds(static_cast<long long>(number * 1000));
        } else if (arg == "--max-rooms") {
            if (!need(1, 10'000'000)) return false;
            options.config.max_rooms = static_cast<std::size_t>(number);
        } else if (arg == "--max-rooms-per-ip") {
            if (!need(1, 1'000'000)) return false;
            options.config.max_rooms_per_source = static_cast<std::size_t>(number);
        } else if (arg == "--rate") {
            if (!need(0.1, 1e6)) return false;
            options.config.rate_per_second = number;
        } else if (arg == "--burst") {
            if (!need(1, 1e6)) return false;
            options.config.burst = number;
        } else if (arg == "--stun-port") {
            if (!need(1, 65535)) return false;
            options.stun_port = static_cast<std::uint16_t>(number);
        } else if (arg == "--relay-port") {
            if (!need(1, 65535)) return false;
            options.relay_port = static_cast<std::uint16_t>(number);
        } else if (arg == "--relay-rate") {
            if (!need(1, 1e7)) return false;
            options.relay.rate_per_second = number;
            options.relay.burst = number * 2;
        } else if (arg == "--relay-clients") {
            if (!need(1, 10'000'000)) return false;
            options.relay.max_clients = static_cast<std::size_t>(number);
        } else if (arg == "--start-delay") {
            if (!need(0, 60'000)) return false;
            options.config.start_delay = milliseconds(static_cast<long long>(number));
        } else {
            std::cerr << "unknown option: " << arg << "\n";
            usage();
            return false;
        }
    }
    return true;
}

}  // namespace

int main(int argc, char** argv) {
    Options options;
    if (!parse(options, argc, argv)) return 2;
    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);

    for (const std::string& host : options.public_hosts) {
        const auto known_at = zephyr::Endpoint::parse(zephyr::Endpoint::join(host, options.port));
        if (!known_at) {
            std::cerr << "cannot resolve --public " << host << "\n";
            return 2;
        }
        options.config.public_addresses.push_back(*known_at);
        options.relay.public_addresses.push_back(*known_at);
        options.relay.public_addresses.back().port = options.relay_port;
    }
    if (options.public_hosts.empty()) {
        std::cout << "note: without --public HOST, registrations signed for another server are not refused\n";
    }

    zephyr::RendezvousService service(options.config);
    if (const auto started = service.start(options.port, options.bind); !started) {
        std::cerr << "cannot listen on " << options.bind << ':' << options.port << " (UDP): "
                  << zephyr::to_string(started.error()) << "\n";
        return 1;
    }
    std::cout << "zephyr_rendezvous " << ZEPHYR_VERSION_MAJOR << '.' << ZEPHYR_VERSION_MINOR << '.'
              << ZEPHYR_VERSION_PATCH << " on " << options.bind << ':' << service.port() << " (UDP), probe port " << service.probe_port()
              << ", Ctrl-C to stop\n"
              << std::flush;

    zephyr::RelayService relay(options.relay);
    if (options.relay_port != 0) {
        if (const auto started = relay.start(options.relay_port, options.bind); !started) {
            std::cerr << "cannot start the relay on " << options.bind << ':' << options.relay_port << " (UDP): "
                      << zephyr::to_string(started.error()) << "\n";
            return 1;
        }
        std::cout << "relay on " << options.bind << ':' << relay.port() << " (UDP)\n" << std::flush;
    }

    zephyr::StunService stun;
    if (options.stun_port != 0) {
        if (const auto started = stun.start(options.stun_port, options.bind); !started) {
            std::cerr << "cannot start the STUN server on " << options.bind << ':' << options.stun_port << " (UDP): "
                      << zephyr::to_string(started.error()) << "\n";
            return 1;
        }
        std::cout << "STUN on " << options.bind << ':' << stun.port() << " (UDP)\n" << std::flush;
    }

    zephyr::RendezvousStats last;
    zephyr::RelayStats last_relay;
    auto report_at = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (g_stop == 0) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        if (options.quiet || std::chrono::steady_clock::now() < report_at) continue;
        report_at += std::chrono::seconds(10);
        if (options.relay_port != 0) {
            const auto relayed = relay.stats();
            if (relayed.received != last_relay.received) {
                last_relay = relayed;
                std::cout << "relay: nodes " << relay.clients() << " | forwarded " << relayed.forwarded << " ("
                          << relayed.forwarded_bytes << " B), registered " << relayed.registered << " | refused: rate "
                          << relayed.rate_limited << ", malformed " << relayed.malformed << ", signature "
                          << relayed.bad_signature << ", unregistered source " << relayed.unregistered_source
                          << ", unknown destination " << relayed.unknown_destination << ", caps " << relayed.rejected
                          << "\n"
                          << std::flush;
            }
        }
        const auto stats = service.stats();
        if (stats.received == last.received) continue;
        last = stats;
        std::cout << "rooms " << service.rooms() << " | received " << stats.received << ", introductions "
                  << stats.introductions << ", registered " << stats.registered << ", expired " << stats.rooms_expired
                  << " | refused: rate " << stats.rate_limited << ", malformed " << stats.malformed << ", signature "
                  << stats.bad_signature << ", replay " << stats.replays << ", caps " << stats.rejected << "\n"
                  << std::flush;
    }
    service.stop();
    relay.stop();
    stun.stop();
    const auto stats = service.stats();
    std::cout << "stopped: " << stats.introductions << " pairs introduced, " << stats.received << " datagrams\n";
    return 0;
}
