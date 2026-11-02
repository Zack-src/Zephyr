#include "platform/net.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>

#ifdef _WIN32
#include <mstcpip.h>
#include <mswsock.h>

#ifndef SIO_UDP_CONNRESET
#define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR, 12)
#endif
#ifndef UDP_SEND_MSG_SIZE
#define UDP_SEND_MSG_SIZE 2
#endif
#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#endif
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <sys/uio.h>
#include <unistd.h>
#if defined(__linux__) && defined(UDP_SEGMENT)
#define ZEPHYR_HAS_UDP_SEGMENT 1
#ifndef SOL_UDP
#define SOL_UDP IPPROTO_UDP
#endif
#endif
#endif

namespace zephyr::net {

namespace {

#ifdef _WIN32
int last_error() { return WSAGetLastError(); }
bool is_would_block(int e) { return e == WSAEWOULDBLOCK || e == WSAEINPROGRESS || e == WSAEINTR; }
bool is_connect_pending(int e) { return e == WSAEWOULDBLOCK || e == WSAEINPROGRESS; }
bool is_connection_reset(int e) { return e == WSAECONNRESET || e == WSAENETRESET || e == WSAECONNREFUSED; }
using IoLength = int;
#else
int last_error() { return errno; }
bool is_would_block(int e) { return e == EAGAIN || e == EWOULDBLOCK || e == EINTR; }
bool is_connect_pending(int e) { return e == EINPROGRESS || e == EINTR; }
bool is_connection_reset(int e) { return e == ECONNREFUSED || e == ECONNRESET; }
using IoLength = std::size_t;
#endif

sockaddr_in to_native(const Endpoint& endpoint) {
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(endpoint.port);
    std::memcpy(&address.sin_addr, endpoint.address.data(), 4);
    return address;
}

Endpoint from_native(const sockaddr_in& address) {
    Endpoint endpoint;
    std::memcpy(endpoint.address.data(), &address.sin_addr, 4);
    endpoint.port = ntohs(address.sin_port);
    return endpoint;
}

IoResult classify(std::ptrdiff_t n, bool zero_means_closed) {
    if (n > 0 || (n == 0 && !zero_means_closed)) return {IoStatus::Ok, static_cast<std::size_t>(n)};
    if (n == 0) return {IoStatus::Closed, 0};
    return {is_would_block(last_error()) ? IoStatus::WouldBlock : IoStatus::Failed, 0};
}

template <class T>
bool set_option(Socket& socket, int level, int name, T value) {
#ifdef _WIN32
    return ::setsockopt(socket.get(), level, name, reinterpret_cast<const char*>(&value), sizeof(value)) == 0;
#else
    return ::setsockopt(socket.get(), level, name, &value, sizeof(value)) == 0;
#endif
}

Result<Socket> open_socket(int type, int protocol) {
    Socket socket(::socket(AF_INET, type, protocol));
    if (!socket.valid()) return Error::SocketFailure;
#ifdef SO_NOSIGPIPE
    if (type == SOCK_STREAM) set_option(socket, SOL_SOCKET, SO_NOSIGPIPE, 1);
#endif
    return socket;
}

}  // namespace

void Socket::reset() noexcept {
    if (fd_ == kInvalidSocket) return;
#ifdef _WIN32
    ::closesocket(fd_);
#else
    ::close(fd_);
#endif
    fd_ = kInvalidSocket;
}

Result<void> initialize() {
#ifdef _WIN32
    static const int status = [] {
        WSADATA data;
        return ::WSAStartup(MAKEWORD(2, 2), &data);
    }();
    if (status != 0) return Error::SocketFailure;
#endif
    return {};
}

Result<Socket> open_tcp() {
    if (auto r = initialize(); !r) return r.error();
    return open_socket(SOCK_STREAM, IPPROTO_TCP);
}

Result<Socket> open_udp() {
    if (auto r = initialize(); !r) return r.error();
    auto socket = open_socket(SOCK_DGRAM, IPPROTO_UDP);
    if (!socket) return socket;
#ifdef _WIN32
    DWORD returned = 0;
    BOOL behaviour = FALSE;
    ::WSAIoctl(socket.value().get(), SIO_UDP_CONNRESET, &behaviour, sizeof(behaviour), nullptr, 0, &returned, nullptr,
               nullptr);
#endif
    set_option(socket.value(), SOL_SOCKET, SO_RCVBUF, 4 * 1024 * 1024);
    set_option(socket.value(), SOL_SOCKET, SO_SNDBUF, 4 * 1024 * 1024);
    return socket;
}

Result<std::array<Byte, 4>> primary_local_address() {
    if (auto r = initialize(); !r) return r.error();
    auto socket = open_socket(SOCK_DGRAM, IPPROTO_UDP);
    if (!socket) return socket.error();
    // 192.0.2.1 is reserved for documentation: connect() on UDP only picks the route.
    Endpoint target;
    target.address = {192, 0, 2, 1};
    target.port = 9;
    const sockaddr_in remote = to_native(target);
    if (::connect(socket.value().get(), reinterpret_cast<const sockaddr*>(&remote), sizeof(remote)) != 0) {
        return Error::SocketFailure;
    }
    sockaddr_in local{};
#ifdef _WIN32
    int length = sizeof(local);
#else
    socklen_t length = sizeof(local);
#endif
    if (::getsockname(socket.value().get(), reinterpret_cast<sockaddr*>(&local), &length) != 0) {
        return Error::SocketFailure;
    }
    return from_native(local).address;
}

Result<void> set_nonblocking(Socket& socket) {
#ifdef _WIN32
    u_long enable = 1;
    if (::ioctlsocket(socket.get(), FIONBIO, &enable) != 0) return Error::SocketFailure;
#else
    const int flags = ::fcntl(socket.get(), F_GETFL, 0);
    if (flags < 0 || ::fcntl(socket.get(), F_SETFL, flags | O_NONBLOCK) < 0) return Error::SocketFailure;
#endif
    return {};
}

Result<void> set_nodelay(Socket& socket) {
    if (!set_option(socket, IPPROTO_TCP, TCP_NODELAY, 1)) return Error::SocketFailure;
    return {};
}

Result<void> set_reuse_address(Socket& socket) {
#ifdef _WIN32
    if (!set_option(socket, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, 1)) return Error::SocketFailure;
#else
    if (!set_option(socket, SOL_SOCKET, SO_REUSEADDR, 1)) return Error::SocketFailure;
#endif
    return {};
}

Result<void> set_exclusive_address(Socket& socket) {
#ifdef _WIN32
    if (!set_option(socket, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, 1)) return Error::SocketFailure;
#else
    (void)socket;
#endif
    return {};
}

Result<void> bind(Socket& socket, const Endpoint& endpoint) {
    const sockaddr_in address = to_native(endpoint);
    if (::bind(socket.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0) {
        return Error::SocketFailure;
    }
    return {};
}

Result<void> listen(Socket& socket, int backlog) {
    if (::listen(socket.get(), backlog) != 0) return Error::SocketFailure;
    return {};
}

Result<std::uint16_t> local_port(Socket& socket) {
    sockaddr_in address{};
#ifdef _WIN32
    int length = sizeof(address);
#else
    socklen_t length = sizeof(address);
#endif
    if (::getsockname(socket.get(), reinterpret_cast<sockaddr*>(&address), &length) != 0) return Error::SocketFailure;
    return static_cast<std::uint16_t>(ntohs(address.sin_port));
}

Result<Accepted> accept(Socket& listener) {
    sockaddr_in address{};
#ifdef _WIN32
    int length = sizeof(address);
#else
    socklen_t length = sizeof(address);
#endif
    Socket socket(::accept(listener.get(), reinterpret_cast<sockaddr*>(&address), &length));
    if (!socket.valid()) return is_would_block(last_error()) ? Error::WouldBlock : Error::SocketFailure;
#ifdef SO_NOSIGPIPE
    set_option(socket, SOL_SOCKET, SO_NOSIGPIPE, 1);
#endif
    return Accepted{std::move(socket), from_native(address)};
}

Result<ConnectState> connect(Socket& socket, const Endpoint& endpoint) {
    const sockaddr_in address = to_native(endpoint);
    if (::connect(socket.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0) {
        return ConnectState::Connected;
    }
    if (is_connect_pending(last_error())) return ConnectState::InProgress;
    return Error::ConnectFailed;
}

int pending_error(Socket& socket) {
    int value = 0;
#ifdef _WIN32
    int length = sizeof(value);
    if (::getsockopt(socket.get(), SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&value), &length) != 0) {
        return last_error();
    }
#else
    socklen_t length = sizeof(value);
    if (::getsockopt(socket.get(), SOL_SOCKET, SO_ERROR, &value, &length) != 0) return last_error();
#endif
    return value;
}

IoResult recv(Socket& socket, Byte* data, std::size_t size) {
    const auto n = ::recv(socket.get(), reinterpret_cast<char*>(data), static_cast<IoLength>(size), 0);
    return classify(static_cast<std::ptrdiff_t>(n), true);
}

IoResult sendv(Socket& socket, std::span<const BufferView> parts) {
#ifdef _WIN32
    std::array<WSABUF, 16> buffers{};
    const std::size_t count = std::min(parts.size(), buffers.size());
    for (std::size_t i = 0; i < count; ++i) {
        buffers[i].buf = reinterpret_cast<CHAR*>(const_cast<Byte*>(parts[i].data()));
        buffers[i].len = static_cast<ULONG>(parts[i].size());
    }
    DWORD sent = 0;
    if (::WSASend(socket.get(), buffers.data(), static_cast<DWORD>(count), &sent, 0, nullptr, nullptr) == 0) {
        return {IoStatus::Ok, sent};
    }
    return {is_would_block(last_error()) ? IoStatus::WouldBlock : IoStatus::Failed, 0};
#else
    std::array<iovec, 16> vectors{};
    const std::size_t count = std::min(parts.size(), vectors.size());
    for (std::size_t i = 0; i < count; ++i) {
        vectors[i].iov_base = const_cast<Byte*>(parts[i].data());
        vectors[i].iov_len = parts[i].size();
    }
    msghdr message{};
    message.msg_iov = vectors.data();
    message.msg_iovlen = count;
#ifdef MSG_NOSIGNAL
    constexpr int flags = MSG_NOSIGNAL;
#else
    constexpr int flags = 0;
#endif
    const auto n = ::sendmsg(socket.get(), &message, flags);
    return classify(static_cast<std::ptrdiff_t>(n), false);
#endif
}

IoResult recv_from(Socket& socket, Byte* data, std::size_t size, Endpoint& from) {
    sockaddr_in address{};
#ifdef _WIN32
    int length = sizeof(address);
#else
    socklen_t length = sizeof(address);
#endif
    const auto n = ::recvfrom(socket.get(), reinterpret_cast<char*>(data), static_cast<IoLength>(size), 0,
                              reinterpret_cast<sockaddr*>(&address), &length);
    if (n < 0 && is_connection_reset(last_error())) return {IoStatus::Ok, 0};
    if (n >= 0) from = from_native(address);
    return classify(static_cast<std::ptrdiff_t>(n), false);
}

IoResult send_to(Socket& socket, const Byte* data, std::size_t size, const Endpoint& to) {
    const sockaddr_in address = to_native(to);
    const auto n = ::sendto(socket.get(), reinterpret_cast<const char*>(data), static_cast<IoLength>(size), 0,
                            reinterpret_cast<const sockaddr*>(&address), sizeof(address));
    if (n < 0 && is_connection_reset(last_error())) return {IoStatus::Ok, 0};
    return classify(static_cast<std::ptrdiff_t>(n), false);
}

IoResult SegmentedSender::send(Socket& socket, const Byte* data, std::size_t size, std::size_t segment,
                               const Endpoint& to) {
    if (size <= segment) return send_to(socket, data, size, to);

#if defined(_WIN32) || defined(ZEPHYR_HAS_UDP_SEGMENT)
    if (offload_available()) {
        sockaddr_in address = to_native(to);
#if defined(_WIN32)
        WSABUF buffer{static_cast<ULONG>(size), reinterpret_cast<CHAR*>(const_cast<Byte*>(data))};
        std::array<char, WSA_CMSG_SPACE(sizeof(DWORD))> control{};
        WSAMSG message{};
        message.name = reinterpret_cast<sockaddr*>(&address);
        message.namelen = sizeof(address);
        message.lpBuffers = &buffer;
        message.dwBufferCount = 1;
        message.Control.buf = control.data();
        message.Control.len = static_cast<ULONG>(control.size());
        WSACMSGHDR* header = WSA_CMSG_FIRSTHDR(&message);
        header->cmsg_level = IPPROTO_UDP;
        header->cmsg_type = UDP_SEND_MSG_SIZE;
        header->cmsg_len = WSA_CMSG_LEN(sizeof(DWORD));
        const DWORD segment_size = static_cast<DWORD>(segment);
        std::memcpy(WSA_CMSG_DATA(header), &segment_size, sizeof(segment_size));
        DWORD sent = 0;
        if (::WSASendMsg(socket.get(), &message, 0, &sent, nullptr, nullptr) == 0) return {IoStatus::Ok, sent};
        const int error = last_error();
        if (is_would_block(error)) return {IoStatus::WouldBlock, 0};
        if (error != WSAEINVAL && error != WSAEOPNOTSUPP && error != WSAENOPROTOOPT) return {IoStatus::Failed, 0};
#else
        iovec vector{const_cast<Byte*>(data), size};
        std::array<char, CMSG_SPACE(sizeof(std::uint16_t))> control{};
        msghdr message{};
        message.msg_name = &address;
        message.msg_namelen = sizeof(address);
        message.msg_iov = &vector;
        message.msg_iovlen = 1;
        message.msg_control = control.data();
        message.msg_controllen = control.size();
        cmsghdr* header = CMSG_FIRSTHDR(&message);
        header->cmsg_level = SOL_UDP;
        header->cmsg_type = UDP_SEGMENT;
        header->cmsg_len = CMSG_LEN(sizeof(std::uint16_t));
        const auto segment_size = static_cast<std::uint16_t>(segment);
        std::memcpy(CMSG_DATA(header), &segment_size, sizeof(segment_size));
        const auto n = ::sendmsg(socket.get(), &message, 0);
        if (n >= 0) return {IoStatus::Ok, static_cast<std::size_t>(n)};
        if (is_would_block(errno)) return {IoStatus::WouldBlock, 0};
        if (errno != EINVAL && errno != EOPNOTSUPP && errno != EIO) return {IoStatus::Failed, 0};
#endif
        offload_.store(false, std::memory_order_relaxed);
    }
#endif

    std::size_t sent = 0;
    for (std::size_t offset = 0; offset < size; offset += segment) {
        const std::size_t length = std::min(segment, size - offset);
        const auto r = send_to(socket, data + offset, length, to);
        if (r.status != IoStatus::Ok) return sent ? IoResult{IoStatus::Ok, sent} : r;
        sent += length;
    }
    return {IoStatus::Ok, sent};
}

int poll(PollFd* fds, std::size_t count, int timeout_us) {
#ifdef _WIN32
    return ::WSAPoll(fds, static_cast<ULONG>(count), (timeout_us + 999) / 1000);
#else
    timespec limit{};
    limit.tv_sec = timeout_us / 1000000;
    limit.tv_nsec = static_cast<long>(timeout_us % 1000000) * 1000;
    return ::ppoll(fds, static_cast<nfds_t>(count), &limit, nullptr);
#endif
}

#ifdef _WIN32
WakeEvent create_wake_event() { return ::CreateEventW(nullptr, TRUE, FALSE, nullptr); }
void signal_wake_event(WakeEvent event) { ::SetEvent(event); }
void reset_wake_event(WakeEvent event) { ::ResetEvent(event); }
void close_wake_event(WakeEvent event) {
    if (event) ::CloseHandle(event);
}

namespace {

#ifndef CREATE_WAITABLE_TIMER_HIGH_RESOLUTION
#define CREATE_WAITABLE_TIMER_HIGH_RESOLUTION 0x00000002
#endif

// One event and one timer per waiting thread, created on first use.
struct WaitHandles {
    HANDLE sockets = nullptr;
    HANDLE timer = nullptr;
    bool timer_high_resolution = false;

    WaitHandles() {
        sockets = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
        timer = ::CreateWaitableTimerExW(nullptr, nullptr, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION,
                                         TIMER_ALL_ACCESS);
        timer_high_resolution = timer != nullptr;
        if (!timer) timer = ::CreateWaitableTimerW(nullptr, TRUE, nullptr);  // before Windows 10 1803
    }
    ~WaitHandles() {
        if (sockets) ::CloseHandle(sockets);
        if (timer) ::CloseHandle(timer);
    }
    WaitHandles(const WaitHandles&) = delete;
    WaitHandles& operator=(const WaitHandles&) = delete;
};

}  // namespace

int poll(PollFd* fds, std::size_t count, int timeout_us, WakeEvent wake, bool high_resolution) {
    // Something already ready (the common case under load) costs one WSAPoll and no event set-up.
    const int ready = ::WSAPoll(fds, static_cast<ULONG>(count), 0);
    if (ready != 0 || timeout_us <= 0) return ready;
    if (wake && ::WaitForSingleObject(wake, 0) == WAIT_OBJECT_0) return 0;

    thread_local WaitHandles handles;
    if (!handles.sockets) return ::WSAPoll(fds, static_cast<ULONG>(count), (timeout_us + 999) / 1000);

    ::ResetEvent(handles.sockets);
    for (std::size_t i = 0; i < count; ++i) {
        long mask = 0;
        if (fds[i].events & POLLIN) mask |= FD_READ | FD_ACCEPT | FD_CLOSE;
        if (fds[i].events & POLLOUT) mask |= FD_WRITE | FD_CONNECT | FD_CLOSE;
        // Enabling the events signals at once for data already there, so nothing is missed between the poll above
        // and the wait below.
        if (mask != 0) ::WSAEventSelect(fds[i].fd, handles.sockets, mask);
    }

    HANDLE objects[3];
    DWORD n = 0;
    objects[n++] = handles.sockets;
    if (wake) objects[n++] = wake;
    DWORD milliseconds = INFINITE;
    const bool use_timer = high_resolution && handles.timer_high_resolution;
    if (use_timer) {
        LARGE_INTEGER due;
        due.QuadPart = -static_cast<LONGLONG>(timeout_us) * 10;  // 100 ns units, negative = relative
        if (::SetWaitableTimer(handles.timer, &due, 0, nullptr, nullptr, FALSE)) {
            objects[n++] = handles.timer;
        } else {
            milliseconds = static_cast<DWORD>((timeout_us + 999) / 1000);
        }
    } else {
        milliseconds = static_cast<DWORD>((timeout_us + 999) / 1000);
    }
    ::WaitForMultipleObjects(n, objects, FALSE, milliseconds);

    if (use_timer) ::CancelWaitableTimer(handles.timer);
    // The sockets stay selected on the event: selecting again at the next wait re-arms them, so cancelling here would
    // only cost one system call per socket per sleep. The event is reset before each wait.
    return ::WSAPoll(fds, static_cast<ULONG>(count), 0);
}
#endif

PollFd make_poll(const Socket& socket, short events) {
    PollFd fd{};
    fd.fd = socket.get();
    fd.events = events;
    return fd;
}

}  // namespace zephyr::net
