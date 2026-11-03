#pragma once

// A minimal STUN server (RFC 5389 Binding requests only), so that discovering the public address does not depend on a
// third party's server: `Node::discover_public_endpoint` can ask it, and `zephyr_rendezvous --stun-port` runs it next to
// the rendezvous and relay servers. It answers a Binding request with the address and port it saw, XOR-mapped, and
// nothing else: no authentication, no other method, no attributes are read.
//
// A Binding success response (32 bytes) is larger than the smallest request (20 bytes), so the server limits each source
// IP address with a token bucket: a spoofed source can at most get `rate_per_second` small responses sent to a victim.

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "zephyr/core/result.hpp"
#include "zephyr/core/types.hpp"
#include "zephyr/transport/endpoint.hpp"

namespace zephyr {

struct StunConfig {
    // Token bucket per source IP address, in requests.
    double rate_per_second = 20.0;
    double burst = 40.0;
    std::size_t max_sources = 100'000;
};

struct StunStats {
    std::uint64_t received = 0;
    std::uint64_t answered = 0;
    std::uint64_t rate_limited = 0;
    std::uint64_t malformed = 0;
};

// The protocol logic, without sockets or clocks of its own. Not thread safe.
class StunServer {
public:
    using Clock = std::chrono::steady_clock;

    explicit StunServer(StunConfig config = {});
    ~StunServer();
    StunServer(const StunServer&) = delete;
    StunServer& operator=(const StunServer&) = delete;

    // The response to send back to `from`, or an empty vector when the datagram gets no answer.
    std::vector<Byte> handle(BufferView datagram, const Endpoint& from, Clock::time_point now);
    std::size_t state_entries() const noexcept;
    const StunStats& stats() const noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// StunServer on a UDP socket, with its own thread.
class StunService {
public:
    explicit StunService(StunConfig config = {});
    ~StunService();
    StunService(const StunService&) = delete;
    StunService& operator=(const StunService&) = delete;

    Result<void> start(std::uint16_t port, const std::string& bind_address = "0.0.0.0");
    void stop();
    std::uint16_t port() const noexcept;
    StunStats stats() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace zephyr
