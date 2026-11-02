// zephyr_netem: a UDP link emulator for testing over a slow, long or lossy path on one machine.
//
//   zephyr_probe_server --port 9100
//   zephyr_netem --listen 9200 --to 127.0.0.1:9100 --delay 6 --rate 100 --queue 128
//   zephyr_probe 127.0.0.1:9200 --udp
//
// The client talks to the emulator, which forwards to the server through two pipes (one per direction). Each pipe has
// a one-way delay, a bottleneck rate, a finite queue that drops its tail when full (like a router), optional random
// loss and optional jitter. Nothing is shared with the library: this is plain sockets, so it measures it from outside.

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <queue>
#include <random>
#include <string>
#include <string_view>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mmsystem.h>
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "winmm.lib")
using Socket = SOCKET;
constexpr Socket kBadSocket = INVALID_SOCKET;
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
using Socket = int;
constexpr Socket kBadSocket = -1;
#endif

namespace {

using Clock = std::chrono::steady_clock;
using Nanos = std::chrono::nanoseconds;

void close_socket(Socket socket) {
#ifdef _WIN32
    closesocket(socket);
#else
    ::close(socket);
#endif
}

int poll_two(Socket a, Socket b, int timeout_ms) {
#ifdef _WIN32
    WSAPOLLFD fds[2] = {{a, POLLRDNORM, 0}, {b, POLLRDNORM, 0}};
    const int ready = WSAPoll(fds, 2, timeout_ms);
    if (ready <= 0) return 0;
    return ((fds[0].revents & (POLLRDNORM | POLLERR | POLLHUP)) ? 1 : 0) |
           ((fds[1].revents & (POLLRDNORM | POLLERR | POLLHUP)) ? 2 : 0);
#else
    pollfd fds[2] = {{a, POLLIN, 0}, {b, POLLIN, 0}};
    const int ready = ::poll(fds, 2, timeout_ms);
    if (ready <= 0) return 0;
    return ((fds[0].revents & (POLLIN | POLLERR)) ? 1 : 0) | ((fds[1].revents & (POLLIN | POLLERR)) ? 2 : 0);
#endif
}

struct Options {
    int listen_port = 0;
    std::string to;
    double delay_ms = 0.0;   // one way
    double jitter_ms = 0.0;  // uniform, added to the delay
    double rate_mbit = 0.0;  // 0 = unlimited
    double queue_kb = 128.0;
    double loss_percent = 0.0;
    double dup_percent = 0.0;
    double reorder_percent = 0.0;  // held back by reorder_delay_ms so that later packets overtake
    double reorder_delay_ms = 10.0;
    unsigned seed = 1;
};

struct Packet {
    Clock::time_point release;
    std::vector<unsigned char> data;
    bool to_server = true;
    bool operator<(const Packet& other) const { return release > other.release; }  // min-heap
};

struct Pipe {
    Clock::time_point busy_until{};
    std::uint64_t forwarded = 0;
    std::uint64_t dropped_queue = 0;
    std::uint64_t dropped_loss = 0;
};

void usage() {
    std::cout << "usage: zephyr_netem --listen PORT --to HOST:PORT [options]\n"
                 "\n"
                 "  --delay MS      one-way delay in each direction (default 0)\n"
                 "  --jitter MS     extra random delay, uniform in [0, MS] (default 0; can reorder)\n"
                 "  --rate MBIT     bottleneck rate in Mbit/s, each direction (default unlimited)\n"
                 "  --queue KB      queue of the bottleneck in KB, tail drop (default 128)\n"
                 "  --loss PCT      random loss on top (default 0)\n"
                 "  --dup PCT       percent of packets delivered twice (default 0)\n"
                 "  --reorder PCT   percent of packets held back by --reorder-delay (default 0)\n"
                 "  --reorder-delay MS  extra delay of a reordered packet (default 10)\n"
                 "  --seed N        random seed\n";
}

bool parse(Options& options, int argc, char** argv) {
    for (int i = 1; i < argc; ++i) {
        const std::string_view arg = argv[i];
        const auto next = [&]() -> const char* { return i + 1 < argc ? argv[++i] : nullptr; };
        const auto number = [&](double& out) {
            const char* text = next();
            if (text == nullptr) return false;
            char* end = nullptr;
            out = std::strtod(text, &end);
            return end != text && *end == '\0' && out >= 0.0;
        };
        if (arg == "--help" || arg == "-h") {
            usage();
            std::exit(0);
        } else if (arg == "--listen") {
            const char* text = next();
            if (text == nullptr) return false;
            options.listen_port = std::atoi(text);
        } else if (arg == "--to") {
            const char* text = next();
            if (text == nullptr) return false;
            options.to = text;
        } else if (arg == "--delay") {
            if (!number(options.delay_ms)) return false;
        } else if (arg == "--jitter") {
            if (!number(options.jitter_ms)) return false;
        } else if (arg == "--rate") {
            if (!number(options.rate_mbit)) return false;
        } else if (arg == "--queue") {
            if (!number(options.queue_kb)) return false;
        } else if (arg == "--loss") {
            if (!number(options.loss_percent)) return false;
        } else if (arg == "--dup") {
            if (!number(options.dup_percent)) return false;
        } else if (arg == "--reorder") {
            if (!number(options.reorder_percent)) return false;
        } else if (arg == "--reorder-delay") {
            if (!number(options.reorder_delay_ms)) return false;
        } else if (arg == "--seed") {
            const char* text = next();
            if (text == nullptr) return false;
            options.seed = static_cast<unsigned>(std::strtoul(text, nullptr, 10));
        } else {
            std::cerr << "unknown option: " << arg << "\n";
            return false;
        }
    }
    return options.listen_port > 0 && options.listen_port < 65536 && !options.to.empty();
}

bool parse_address(const std::string& text, sockaddr_in& out) {
    const auto colon = text.rfind(':');
    if (colon == std::string::npos) return false;
    out = {};
    out.sin_family = AF_INET;
    out.sin_port = htons(static_cast<std::uint16_t>(std::atoi(text.c_str() + colon + 1)));
    return inet_pton(AF_INET, text.substr(0, colon).c_str(), &out.sin_addr) == 1;
}

Socket open_udp() {
    const Socket socket = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (socket == kBadSocket) return socket;
    const int size = 4 * 1024 * 1024;
    setsockopt(socket, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char*>(&size), sizeof(size));
    setsockopt(socket, SOL_SOCKET, SO_SNDBUF, reinterpret_cast<const char*>(&size), sizeof(size));
#ifdef _WIN32
    // An ICMP "port unreachable" must not make the next receive fail.
    DWORD bytes = 0;
    BOOL off = FALSE;
    WSAIoctl(socket, _WSAIOW(IOC_VENDOR, 12), &off, sizeof(off), nullptr, 0, &bytes, nullptr, nullptr);
#endif
    return socket;
}

}  // namespace

int main(int argc, char** argv) {
    Options options;
    if (!parse(options, argc, argv)) {
        usage();
        return 2;
    }
    sockaddr_in server{};
    if (!parse_address(options.to, server)) {
        std::cerr << "invalid --to, expected IPV4:PORT\n";
        return 2;
    }
#ifdef _WIN32
    WSADATA data;
    if (WSAStartup(MAKEWORD(2, 2), &data) != 0) return 1;
    timeBeginPeriod(1);
#endif

    const Socket front = open_udp();  // the client's side
    const Socket back = open_udp();   // the server's side
    sockaddr_in listen_address{};
    listen_address.sin_family = AF_INET;
    listen_address.sin_addr.s_addr = htonl(INADDR_ANY);
    listen_address.sin_port = htons(static_cast<std::uint16_t>(options.listen_port));
    if (front == kBadSocket || back == kBadSocket ||
        ::bind(front, reinterpret_cast<const sockaddr*>(&listen_address), sizeof(listen_address)) != 0 ||
        ::connect(back, reinterpret_cast<const sockaddr*>(&server), sizeof(server)) != 0) {
        std::cerr << "cannot open the sockets (is the port in use?)\n";
        return 1;
    }

    std::cout << "zephyr_netem: 0.0.0.0:" << options.listen_port << " <-> " << options.to << ", delay " << options.delay_ms
              << " ms each way (RTT " << 2 * options.delay_ms << " ms), jitter " << options.jitter_ms << " ms, rate "
              << (options.rate_mbit > 0 ? std::to_string(options.rate_mbit) + " Mbit/s" : std::string("unlimited"))
              << ", queue " << options.queue_kb << " KB, loss " << options.loss_percent << " %, duplicates "
              << options.dup_percent << " %, reordered " << options.reorder_percent << " % (+" << options.reorder_delay_ms
              << " ms)\n"
              << std::flush;

    std::mt19937 random(options.seed);
    std::uniform_real_distribution<double> unit(0.0, 1.0);
    const double bytes_per_ns = options.rate_mbit * 1e6 / 8.0 / 1e9;
    const double queue_bytes = options.queue_kb * 1024.0;

    std::priority_queue<Packet> pending;
    Pipe up;    // client -> server
    Pipe down;  // server -> client
    sockaddr_in client{};
    bool have_client = false;
    std::vector<unsigned char> buffer(65536);
    auto report_at = Clock::now() + std::chrono::seconds(1);

    const auto enqueue = [&](bool to_server, const unsigned char* bytes, std::size_t size) {
        Pipe& pipe = to_server ? up : down;
        const auto now = Clock::now();
        if (options.loss_percent > 0.0 && unit(random) * 100.0 < options.loss_percent) {
            ++pipe.dropped_loss;
            return;
        }
        Clock::time_point departs = now;
        if (bytes_per_ns > 0.0) {
            const auto backlog = pipe.busy_until > now ? std::chrono::duration_cast<Nanos>(pipe.busy_until - now) : Nanos{0};
            if (static_cast<double>(backlog.count()) * bytes_per_ns + static_cast<double>(size) > queue_bytes) {
                ++pipe.dropped_queue;
                return;
            }
            const auto start = std::max(now, pipe.busy_until);
            pipe.busy_until = start + Nanos(static_cast<std::int64_t>(static_cast<double>(size) / bytes_per_ns));
            departs = pipe.busy_until;
        }
        ++pipe.forwarded;
        double extra_ms = options.delay_ms + (options.jitter_ms > 0.0 ? unit(random) * options.jitter_ms : 0.0);
        if (options.reorder_percent > 0.0 && unit(random) * 100.0 < options.reorder_percent) extra_ms += options.reorder_delay_ms;
        Packet packet;
        packet.release = departs + Nanos(static_cast<std::int64_t>(extra_ms * 1e6));
        packet.data.assign(bytes, bytes + size);
        packet.to_server = to_server;
        if (options.dup_percent > 0.0 && unit(random) * 100.0 < options.dup_percent) {
            Packet copy = packet;
            copy.release += Nanos(static_cast<std::int64_t>(unit(random) * 1e6));
            pending.push(std::move(copy));
        }
        pending.push(std::move(packet));
    };

    for (;;) {
        // Deliver what is due.
        for (auto now = Clock::now(); !pending.empty() && pending.top().release <= now;) {
            const Packet& packet = pending.top();
            if (packet.to_server) {
                (void)::send(back, reinterpret_cast<const char*>(packet.data.data()), static_cast<int>(packet.data.size()), 0);
            } else if (have_client) {
                (void)::sendto(front, reinterpret_cast<const char*>(packet.data.data()), static_cast<int>(packet.data.size()), 0,
                               reinterpret_cast<const sockaddr*>(&client), sizeof(client));
            }
            pending.pop();
        }

        // Wait for traffic, but not past the next release. Sub-millisecond waits are spun: poll() rounds to 1 ms.
        int timeout_ms = 50;
        if (!pending.empty()) {
            const auto wait = std::chrono::duration_cast<std::chrono::microseconds>(pending.top().release - Clock::now());
            timeout_ms = wait.count() <= 0 ? 0 : wait.count() < 1500 ? 0 : static_cast<int>((wait.count() - 500) / 1000);
        }
        const int ready = poll_two(front, back, timeout_ms);
        for (int round = 0; round < 64 && (ready & 1); ++round) {
            sockaddr_in from{};
#ifdef _WIN32
            int from_size = sizeof(from);
#else
            socklen_t from_size = sizeof(from);
#endif
            const int got = ::recvfrom(front, reinterpret_cast<char*>(buffer.data()), static_cast<int>(buffer.size()), 0,
                                       reinterpret_cast<sockaddr*>(&from), &from_size);
            if (got <= 0) break;
            client = from;
            have_client = true;
            enqueue(true, buffer.data(), static_cast<std::size_t>(got));
            if ((poll_two(front, back, 0) & 1) == 0) break;  // only this socket: the receive below would block
        }
        for (int round = 0; round < 64 && (ready & 2); ++round) {
            const int got = ::recv(back, reinterpret_cast<char*>(buffer.data()), static_cast<int>(buffer.size()), 0);
            if (got <= 0) break;
            enqueue(false, buffer.data(), static_cast<std::size_t>(got));
            if ((poll_two(front, back, 0) & 2) == 0) break;
        }

        if (Clock::now() >= report_at) {
            report_at += std::chrono::seconds(1);
            if (up.forwarded + down.forwarded != 0) {
                std::cout << "up: " << up.forwarded << " forwarded, " << up.dropped_queue << " queue drops, "
                          << up.dropped_loss << " random drops | down: " << down.forwarded << " forwarded, "
                          << down.dropped_queue << " queue drops, " << down.dropped_loss << " random drops\n"
                          << std::flush;
            }
        }
    }
}
