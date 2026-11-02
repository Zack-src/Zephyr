#pragma once

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <mutex>
#include <queue>
#include <random>
#include <thread>
#include <vector>

#include "platform/net.hpp"
#include "zephyr/node.hpp"

namespace zephyr::detail {

// Network conditioner (NetworkConditions): holds the datagrams a node sends and releases them later, the way a bad
// link would. Thread-safe. A thread that delivers the delayed datagrams starts the first time conditions are active
// and stops with stop(). A packet is copied into the queue, so the caller's buffer is free as soon as submit() returns.
class Conditioner {
public:
    using Clock = std::chrono::steady_clock;

    Conditioner() = default;
    Conditioner(const Conditioner&) = delete;
    Conditioner& operator=(const Conditioner&) = delete;
    ~Conditioner() { stop(); }

    void set(const NetworkConditions& conditions);
    bool active() const noexcept { return active_.load(std::memory_order_relaxed); }

    // Sends through the conditions on `socket`. The socket must outlive the call to stop().
    void submit(net::Socket& socket, const Byte* data, std::size_t size, const Endpoint& to);

    // Delivers nothing more, drops what is queued and joins the thread.
    void stop();

    std::uint64_t dropped() const noexcept { return dropped_.load(std::memory_order_relaxed); }

private:
    struct Item {
        Clock::time_point due;
        std::uint64_t order = 0;
        std::vector<Byte> bytes;
        Endpoint to;
        bool operator>(const Item& other) const noexcept {
            return due != other.due ? due > other.due : order > other.order;
        }
    };

    void run();
    void enqueue(Clock::time_point due, const Byte* data, std::size_t size, const Endpoint& to);

    std::atomic<bool> active_{false};
    std::atomic<std::uint64_t> dropped_{0};
    std::mutex mutex_;
    std::condition_variable wake_;
    NetworkConditions conditions_;
    std::mt19937 rng_{std::random_device{}()};
    std::priority_queue<Item, std::vector<Item>, std::greater<Item>> queue_;
    std::uint64_t order_ = 0;
    Clock::time_point link_free_{};  // when the bottleneck has sent everything accepted so far
    Clock::time_point last_due_{};   // latest delivery time of an in-order datagram
    net::Socket* socket_ = nullptr;
    std::thread thread_;
    bool stopping_ = false;
};

}  // namespace zephyr::detail
