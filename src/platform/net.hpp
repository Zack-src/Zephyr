#pragma once

#include <array>
#include <atomic>
#include <cstddef>
#include <span>
#include <utility>

#include "zephyr/core/result.hpp"
#include "zephyr/core/types.hpp"
#include "zephyr/transport/endpoint.hpp"

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <poll.h>
#include <sys/socket.h>
#endif

namespace zephyr::net {

#ifdef _WIN32
using NativeSocket = SOCKET;
inline constexpr NativeSocket kInvalidSocket = INVALID_SOCKET;
using PollFd = WSAPOLLFD;
#else
using NativeSocket = int;
inline constexpr NativeSocket kInvalidSocket = -1;
using PollFd = pollfd;
#endif

class Socket {
public:
    Socket() noexcept = default;
    explicit Socket(NativeSocket fd) noexcept : fd_(fd) {}
    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;
    Socket(Socket&& other) noexcept : fd_(std::exchange(other.fd_, kInvalidSocket)) {}
    Socket& operator=(Socket&& other) noexcept {
        if (this != &other) {
            reset();
            fd_ = std::exchange(other.fd_, kInvalidSocket);
        }
        return *this;
    }
    ~Socket() { reset(); }

    NativeSocket get() const noexcept { return fd_; }
    bool valid() const noexcept { return fd_ != kInvalidSocket; }
    void reset() noexcept;

private:
    NativeSocket fd_ = kInvalidSocket;
};

enum class IoStatus : std::uint8_t { Ok, WouldBlock, Closed, Failed };

struct IoResult {
    IoStatus status = IoStatus::Ok;
    std::size_t bytes = 0;
};

enum class ConnectState : std::uint8_t { Connected, InProgress };

Result<void> initialize();

Result<Socket> open_tcp();
Result<Socket> open_udp();
// The IPv4 address of the interface the system would use to reach the internet (a connected UDP socket sends
// nothing). Fails without a route.
Result<std::array<Byte, 4>> primary_local_address();
Result<void> set_nonblocking(Socket& socket);
Result<void> set_nodelay(Socket& socket);
Result<void> set_reuse_address(Socket& socket);
Result<void> set_exclusive_address(Socket& socket);
Result<void> bind(Socket& socket, const Endpoint& endpoint);
Result<void> listen(Socket& socket, int backlog);
Result<std::uint16_t> local_port(Socket& socket);

struct Accepted {
    Socket socket;
    Endpoint remote;
};

Result<Accepted> accept(Socket& listener);
Result<ConnectState> connect(Socket& socket, const Endpoint& endpoint);
int pending_error(Socket& socket);

IoResult recv(Socket& socket, Byte* data, std::size_t size);
IoResult sendv(Socket& socket, std::span<const BufferView> parts);
IoResult recv_from(Socket& socket, Byte* data, std::size_t size, Endpoint& from);
IoResult send_to(Socket& socket, const Byte* data, std::size_t size, const Endpoint& to);

// Safe to share between threads sending on the same socket.
class SegmentedSender {
public:
    IoResult send(Socket& socket, const Byte* data, std::size_t size, std::size_t segment, const Endpoint& to);
    bool offload_available() const noexcept { return offload_.load(std::memory_order_relaxed); }

private:
    std::atomic<bool> offload_{true};
};

// Timeout in microseconds. Linux waits with that precision (ppoll); WSAPoll only knows milliseconds, so it rounds up.
int poll(PollFd* fds, std::size_t count, int timeout_us);
PollFd make_poll(const Socket& socket, short events);

#ifdef _WIN32
// Windows only. A wake event is a manual-reset event handle that another thread signals to end a wait (the
// replacement for the loopback wake datagram); it is passed to the overload of poll() below.
using WakeEvent = void*;
WakeEvent create_wake_event();
void signal_wake_event(WakeEvent event);
void reset_wake_event(WakeEvent event);
void close_wake_event(WakeEvent event);

// Like poll() above, but a wait longer than zero blocks on the sockets' events, `wake` (may be null) and, when
// `high_resolution` is set, a high-resolution waitable timer (CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, about 0.5 ms
// instead of WSAPoll's rounding up to a whole millisecond). Returns the WSAPoll result of a final zero-timeout poll,
// so revents are filled in; 0 also when only `wake` fired.
int poll(PollFd* fds, std::size_t count, int timeout_us, WakeEvent wake, bool high_resolution);
#endif

}  // namespace zephyr::net
