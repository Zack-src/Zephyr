#include "conditioner.hpp"

#include <algorithm>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <mmsystem.h>
#endif

namespace zephyr::detail {

void Conditioner::set(const NetworkConditions& conditions) {
    std::lock_guard lock(mutex_);
    conditions_ = conditions;
    conditions_.duplicate = std::clamp(conditions_.duplicate, 0.0, 1.0);
    conditions_.reorder = std::clamp(conditions_.reorder, 0.0, 1.0);
    active_.store(conditions_.active(), std::memory_order_relaxed);
}

void Conditioner::enqueue(Clock::time_point due, const Byte* data, std::size_t size, const Endpoint& to) {
    Item item;
    item.due = due;
    item.order = order_++;
    item.bytes.assign(data, data + size);
    item.to = to;
    queue_.push(std::move(item));
}

void Conditioner::submit(net::Socket& socket, const Byte* data, std::size_t size, const Endpoint& to) {
    {
        std::lock_guard lock(mutex_);
        if (stopping_) return;
        if (conditions_.active()) {
            if (conditions_.mtu > 0 && size > conditions_.mtu) {
                dropped_.fetch_add(1, std::memory_order_relaxed);  // a path that does not carry it
                return;
            }
            const Clock::time_point now = Clock::now();
            Clock::time_point depart = now;
            if (conditions_.bandwidth > 0) {
                const double rate = static_cast<double>(conditions_.bandwidth);
                const std::size_t capacity =
                    conditions_.queue_bytes != 0 ? conditions_.queue_bytes
                                                 : std::max<std::size_t>(16 * 1024, conditions_.bandwidth / 10);
                const Clock::time_point free_at = std::max(link_free_, now);
                const double backlog = std::chrono::duration<double>(free_at - now).count() * rate;
                if (backlog + static_cast<double>(size) > static_cast<double>(capacity)) {
                    dropped_.fetch_add(1, std::memory_order_relaxed);
                    return;
                }
                link_free_ = free_at + std::chrono::duration_cast<Clock::duration>(
                                           std::chrono::duration<double>(static_cast<double>(size) / rate));
                depart = link_free_;
            }

            using Micros = std::chrono::microseconds;
            std::int64_t delay = conditions_.latency.count();
            const std::int64_t jitter = conditions_.jitter.count();
            if (jitter > 0) delay += std::uniform_int_distribution<std::int64_t>(-jitter, jitter)(rng_);
            Clock::time_point due = depart + Micros(std::max<std::int64_t>(delay, 0));
            std::uniform_real_distribution<double> dice(0.0, 1.0);
            if (conditions_.reorder > 0.0 && dice(rng_) < conditions_.reorder) {
                due += conditions_.reorder_delay;  // outside the in-order line: later ones overtake it
            } else {
                due = std::max(due, last_due_);
                last_due_ = due;
            }
            enqueue(due, data, size, to);
            if (conditions_.duplicate > 0.0 && dice(rng_) < conditions_.duplicate) {
                const std::int64_t extra = std::uniform_int_distribution<std::int64_t>(0, std::max<std::int64_t>(jitter, 1000))(rng_);
                enqueue(due + Micros(extra), data, size, to);
            }

            socket_ = &socket;
            if (!thread_.joinable()) thread_ = std::thread([this] { run(); });
            wake_.notify_one();
            return;
        }
    }
    net::send_to(socket, data, size, to);
}

void Conditioner::run() {
#ifdef _WIN32
    timeBeginPeriod(1);
#endif
    std::unique_lock lock(mutex_);
    while (!stopping_) {
        if (queue_.empty()) {
            wake_.wait(lock);
            continue;
        }
        const Clock::time_point due = queue_.top().due;
        if (Clock::now() < due) {
            wake_.wait_until(lock, due);
            continue;
        }
        Item item = std::move(const_cast<Item&>(queue_.top()));
        queue_.pop();
        net::Socket* socket = socket_;
        lock.unlock();
        if (socket != nullptr) net::send_to(*socket, item.bytes.data(), item.bytes.size(), item.to);
        lock.lock();
    }
#ifdef _WIN32
    timeEndPeriod(1);
#endif
}

void Conditioner::stop() {
    {
        std::lock_guard lock(mutex_);
        stopping_ = true;
    }
    wake_.notify_all();
    if (thread_.joinable()) thread_.join();
    std::lock_guard lock(mutex_);
    queue_ = {};
    link_free_ = {};
    last_due_ = {};
    socket_ = nullptr;
    stopping_ = false;
}

}  // namespace zephyr::detail
