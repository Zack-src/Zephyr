#include "relay.hpp"

#include <array>
#include <random>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>

namespace cmp {

namespace {

SOCKET as_socket(std::uintptr_t value) { return static_cast<SOCKET>(value); }

SOCKET open_bound(const char* address) {
    SOCKET s = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) return s;
    sockaddr_in local{};
    local.sin_family = AF_INET;
    ::inet_pton(AF_INET, address, &local.sin_addr);
    int size = 4 * 1024 * 1024;
    ::setsockopt(s, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char*>(&size), sizeof(size));
    ::setsockopt(s, SOL_SOCKET, SO_SNDBUF, reinterpret_cast<const char*>(&size), sizeof(size));
    DWORD returned = 0;
    BOOL behaviour = FALSE;
    ::WSAIoctl(s, _WSAIOW(IOC_VENDOR, 12), &behaviour, sizeof(behaviour), nullptr, 0, &returned, nullptr, nullptr);
    u_long nonblocking = 1;
    if (::ioctlsocket(s, FIONBIO, &nonblocking) != 0 || ::bind(s, reinterpret_cast<sockaddr*>(&local), sizeof(local)) != 0) {
        ::closesocket(s);
        return INVALID_SOCKET;
    }
    return s;
}

}  // namespace

LossyRelay::LossyRelay(const std::string& target_address, std::uint16_t target_port, double loss) : loss_(loss) {
    WSADATA data;
    ::WSAStartup(MAKEWORD(2, 2), &data);
    SOCKET front = open_bound("127.0.0.1");
    SOCKET back = open_bound("0.0.0.0");
    if (front == INVALID_SOCKET || back == INVALID_SOCKET) return;
    front_ = static_cast<std::uintptr_t>(front);
    back_ = static_cast<std::uintptr_t>(back);
    sockaddr_in bound{};
    int length = sizeof(bound);
    ::getsockname(front, reinterpret_cast<sockaddr*>(&bound), &length);
    port_ = ntohs(bound.sin_port);
    retarget(target_address, target_port);
    ok_ = true;
    thread_ = std::thread([this] { run(); });
}

LossyRelay::~LossyRelay() {
    running_ = false;
    if (thread_.joinable()) thread_.join();
    if (front_ != ~std::uintptr_t{0}) ::closesocket(as_socket(front_));
    if (back_ != ~std::uintptr_t{0}) ::closesocket(as_socket(back_));
}

void LossyRelay::retarget(const std::string& address, std::uint16_t port) {
    in_addr parsed{};
    ::inet_pton(AF_INET, address.c_str(), &parsed);
    target_address_ = parsed.s_addr;
    target_port_ = port;
}

void LossyRelay::run() {
    std::mt19937 rng(std::random_device{}());
    std::uniform_real_distribution<double> dice(0.0, 1.0);
    std::array<char, 65536> buffer{};
    sockaddr_in client{};
    bool has_client = false;
    const SOCKET front = as_socket(front_);
    const SOCKET back = as_socket(back_);

    while (running_) {
        WSAPOLLFD fds[2] = {{front, POLLRDNORM, 0}, {back, POLLRDNORM, 0}};
        if (::WSAPoll(fds, 2, 20) <= 0) continue;

        if (fds[0].revents & POLLRDNORM) {
            for (int i = 0; i < 64; ++i) {
                sockaddr_in from{};
                int length = sizeof(from);
                const int n = ::recvfrom(front, buffer.data(), static_cast<int>(buffer.size()), 0,
                                         reinterpret_cast<sockaddr*>(&from), &length);
                if (n < 0) break;
                client = from;
                has_client = true;
                if (dice(rng) < loss_) continue;
                sockaddr_in to{};
                to.sin_family = AF_INET;
                to.sin_addr.s_addr = target_address_.load();
                to.sin_port = htons(target_port_.load());
                ::sendto(back, buffer.data(), n, 0, reinterpret_cast<const sockaddr*>(&to), sizeof(to));
            }
        }
        if (fds[1].revents & POLLRDNORM) {
            for (int i = 0; i < 64; ++i) {
                sockaddr_in from{};
                int length = sizeof(from);
                const int n = ::recvfrom(back, buffer.data(), static_cast<int>(buffer.size()), 0,
                                         reinterpret_cast<sockaddr*>(&from), &length);
                if (n < 0) break;
                if (!has_client || dice(rng) < loss_) continue;
                ::sendto(front, buffer.data(), n, 0, reinterpret_cast<const sockaddr*>(&client), sizeof(client));
            }
        }
    }
}

}  // namespace cmp
