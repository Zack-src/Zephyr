// Lanes (channel priorities and weights, F6) and peer clock synchronization.

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdlib>
#include <mutex>
#include <thread>
#include <vector>

#include "clocksync.hpp"
#include "lanes.hpp"
#include "test.hpp"
#include "zephyr/core/endian.hpp"
#include "zephyr/zephyr.hpp"

using namespace zephyr;
using namespace std::chrono_literals;
using zephyr::detail::ClockEstimator;
using zephyr::detail::LaneScheduler;

namespace {

Endpoint loopback_to(std::uint16_t port) {
    Endpoint endpoint;
    endpoint.address = {127, 0, 0, 1};
    endpoint.port = port;
    return endpoint;
}

struct LinkPair {
    explicit LinkPair(NodeConfig config = {}, NodeConfig server_config = {}) : client(config), server(server_config) {}

    bool open(Transport transport) {
        std::atomic<bool> client_ready{false};
        std::atomic<bool> server_ready{false};
        client.on_peer_connected([&](PeerHandle) { client_ready = true; });
        server.on_peer_connected([&](PeerHandle peer) {
            to_client = peer;
            server_ready = true;
        });
        if (!server.start() || !client.start()) return false;
        ConnectOptions options;
        options.transport = transport;
        const auto handle = client.connect(loopback_to(server.port()), options);
        if (!handle) return false;
        to_server = handle.value();
        const bool ready = ztest::wait_until([&] {
            client.poll();
            server.poll();
            return client_ready && server_ready;
        }, std::chrono::seconds(20));
        client.on_peer_connected(nullptr);
        server.on_peer_connected(nullptr);
        return ready;
    }

    Node client;
    Node server;
    PeerHandle to_server;
    PeerHandle to_client;
};

LaneScheduler::Table table_of(std::initializer_list<std::pair<std::uint8_t, Lane>> lanes) {
    LaneScheduler::Table table{};
    for (const auto& [channel, lane] : lanes) table[channel] = lane;
    return table;
}

// Sends everything the scheduler holds, 100 bytes per piece, and returns the channels in the order served.
std::vector<std::uint8_t> drain(LaneScheduler& scheduler, const LaneScheduler::Table& table, std::size_t bytes = 100) {
    std::vector<std::uint8_t> order;
    while (!scheduler.empty()) {
        const std::uint8_t channel = scheduler.pick(table);
        scheduler.pop(channel, bytes, table);
        order.push_back(channel);
    }
    return order;
}

}  // namespace

// --- Scheduler ------------------------------------------------------------------------------------------------------

ZTEST(lanes_scheduler_serves_the_highest_priority_first_and_keeps_fifo_inside_a_channel) {
    const auto table = table_of({{1, {0, 1}}, {2, {5, 1}}, {3, {9, 1}}});
    LaneScheduler scheduler(0);
    for (std::uint64_t i = 0; i < 4; ++i) scheduler.push(1, 100 + i);
    for (std::uint64_t i = 0; i < 3; ++i) scheduler.push(2, 200 + i);
    scheduler.push(3, 300);

    std::vector<std::uint64_t> ids;
    while (!scheduler.empty()) {
        const std::uint8_t channel = scheduler.pick(table);
        ids.push_back(scheduler.front(channel));
        scheduler.pop(channel, 100, table);
    }
    const std::vector<std::uint64_t> expected{300, 200, 201, 202, 100, 101, 102, 103};
    ZCHECK(ids == expected);
}

ZTEST(lanes_scheduler_a_late_high_priority_piece_jumps_the_queue) {
    const auto table = table_of({{1, {0, 1}}, {2, {7, 1}}});
    LaneScheduler scheduler(0);
    for (std::uint64_t i = 0; i < 10; ++i) scheduler.push(1, i);
    for (int i = 0; i < 3; ++i) {
        const std::uint8_t channel = scheduler.pick(table);
        scheduler.pop(channel, 100, table);
    }
    scheduler.push(2, 1000);
    const std::uint8_t next = scheduler.pick(table);
    ZCHECK_EQ(next, 2);
    ZCHECK_EQ(scheduler.front(next), 1000u);
}

ZTEST(lanes_scheduler_shares_by_weight_inside_a_priority) {
    const auto table = table_of({{1, {3, 3}}, {2, {3, 1}}});
    LaneScheduler scheduler(0);
    for (std::uint64_t i = 0; i < 4000; ++i) {
        scheduler.push(1, i);
        scheduler.push(2, i);
    }
    // Look at the first 2000 pieces, while both lanes still hold some.
    int heavy = 0;
    int light = 0;
    for (int i = 0; i < 2000; ++i) {
        const std::uint8_t channel = scheduler.pick(table);
        (channel == 1 ? heavy : light)++;
        scheduler.pop(channel, 1000, table);
    }
    const double ratio = static_cast<double>(heavy) / light;
    ZCHECK(ratio > 2.9 && ratio < 3.1);
}

ZTEST(lanes_scheduler_weights_count_bytes_not_pieces) {
    const auto table = table_of({{1, {0, 1}}, {2, {0, 1}}});
    LaneScheduler scheduler(0);
    for (std::uint64_t i = 0; i < 3000; ++i) {
        scheduler.push(1, i);
        scheduler.push(2, i);
    }
    std::uint64_t big = 0;
    std::uint64_t small = 0;
    for (int i = 0; i < 1500; ++i) {
        const std::uint8_t channel = scheduler.pick(table);
        const std::size_t bytes = channel == 1 ? 1200 : 100;
        (channel == 1 ? big : small) += bytes;
        scheduler.pop(channel, bytes, table);
    }
    const double ratio = static_cast<double>(big) / static_cast<double>(small);
    ZCHECK(ratio > 0.8 && ratio < 1.35);  // same weight: about the same bytes (the fixed cost per piece skews it a bit)
}

ZTEST(lanes_scheduler_an_idle_lane_earns_no_credit) {
    const auto table = table_of({{1, {0, 1}}, {2, {0, 1}}});
    LaneScheduler scheduler(0);
    for (std::uint64_t i = 0; i < 1000; ++i) scheduler.push(1, i);
    for (int i = 0; i < 500; ++i) scheduler.pop(scheduler.pick(table), 100, table);  // lane 2 slept meanwhile
    for (std::uint64_t i = 0; i < 500; ++i) scheduler.push(2, i);
    int lane2 = 0;
    for (int i = 0; i < 100; ++i) {
        const std::uint8_t channel = scheduler.pick(table);
        if (channel == 2) ++lane2;
        scheduler.pop(channel, 100, table);
    }
    ZCHECK(lane2 >= 45 && lane2 <= 55);  // a fair share from now on, not a burst of 500
}

ZTEST(lanes_scheduler_strict_priority_starves_a_lower_lane_when_protection_is_off) {
    const auto table = table_of({{1, {0, 1}}, {2, {5, 1}}});
    LaneScheduler scheduler(0);
    for (std::uint64_t i = 0; i < 200; ++i) {
        scheduler.push(1, i);
        scheduler.push(2, i);
    }
    const auto order = drain(scheduler, table);
    for (std::size_t i = 0; i < 200; ++i) ZCHECK_EQ(order[i], 2);
}

ZTEST(lanes_scheduler_starvation_protection_gives_the_lower_lane_one_piece_in_limit_plus_one) {
    const auto table = table_of({{1, {0, 1}}, {2, {5, 1}}});
    LaneScheduler scheduler(16);
    for (std::uint64_t i = 0; i < 2000; ++i) {
        scheduler.push(1, i);
        scheduler.push(2, i);
    }
    int low = 0;
    int gap = 0;
    int longest_gap = 0;
    for (int i = 0; i < 1700; ++i) {
        const std::uint8_t channel = scheduler.pick(table);
        scheduler.pop(channel, 100, table);
        if (channel == 1) {
            ++low;
            gap = 0;
        } else {
            longest_gap = std::max(longest_gap, ++gap);
        }
    }
    ZCHECK_EQ(low, 100);          // 1700 / 17
    ZCHECK_EQ(longest_gap, 16);   // never more than the limit in a row
}

ZTEST(lanes_scheduler_protection_picks_the_best_lower_priority_and_ignores_it_when_nothing_waits_below) {
    const auto table = table_of({{1, {0, 1}}, {2, {3, 1}}, {3, {9, 1}}});
    LaneScheduler scheduler(4);
    for (std::uint64_t i = 0; i < 100; ++i) {
        scheduler.push(1, i);
        scheduler.push(2, i);
        scheduler.push(3, i);
    }
    std::vector<std::uint8_t> first;
    for (int i = 0; i < 10; ++i) {
        const std::uint8_t channel = scheduler.pick(table);
        scheduler.pop(channel, 100, table);
        first.push_back(channel);
    }
    const std::vector<std::uint8_t> expected{3, 3, 3, 3, 2, 3, 3, 3, 3, 2};  // the relief goes to priority 3, not 0
    ZCHECK(first == expected);

    LaneScheduler alone(4);
    for (std::uint64_t i = 0; i < 50; ++i) alone.push(3, i);
    for (int i = 0; i < 50; ++i) ZCHECK_EQ(alone.pick(table), 3);  // streak never builds without a lower lane
}

// --- End to end -----------------------------------------------------------------------------------------------------

namespace {

struct Arrival {
    std::mutex mutex;
    std::vector<std::uint8_t> channels;
    std::size_t bulk = 0;

    void attach(Node& node) {
        node.on_message([this](PeerHandle, std::span<const Byte>, MessageInfo info) {
            std::lock_guard lock(mutex);
            channels.push_back(info.channel);
            if (info.channel == 1) ++bulk;
        });
    }
    std::size_t size() {
        std::lock_guard lock(mutex);
        return channels.size();
    }
    std::size_t bulk_count() {
        std::lock_guard lock(mutex);
        return bulk;
    }
};

struct Congested {
    std::size_t bulk_total = 0;
    std::size_t bulk_received_at_voice = 0;
    std::size_t bulk_after_last_voice = 0;
    std::size_t voice_total = 0;
    bool complete = false;
};

// Bulk on channel 1, then a few small "voice" messages on channel 2, over a lossy (so congested) UDP path.
Congested run_congested(bool lanes) {
    NodeConfig config;
    config.udp_loss_simulation = 0.05;
    config.lanes = lanes;
    NodeConfig server_config;
    server_config.udp_loss_simulation = 0.05;
    LinkPair pair(config, server_config);
    Arrival arrival;
    arrival.attach(pair.server);
    Congested out;
    if (!pair.open(Transport::Udp)) return out;
    if (lanes) {
        if (!pair.client.set_lane(1, Lane{0, 1}) || !pair.client.set_lane(2, Lane{8, 1})) return out;
    }

    constexpr std::size_t bulk = 3000;
    constexpr std::size_t voice = 20;
    std::vector<Byte> block(1000, 0x42);
    for (std::size_t i = 0; i < bulk; ++i) {
        Result<void> sent = pair.client.send_to(pair.to_server, block, SendFlags::Reliable, 1);
        while (!sent) {
            std::this_thread::sleep_for(1ms);
            sent = pair.client.send_to(pair.to_server, block, SendFlags::Reliable, 1);
        }
    }
    out.bulk_received_at_voice = arrival.bulk_count();
    std::vector<Byte> frame(100, 0x11);
    for (std::size_t i = 0; i < voice; ++i) {
        if (!pair.client.send_to(pair.to_server, frame, SendFlags::Reliable, 2)) return out;
    }
    out.bulk_total = bulk;
    out.voice_total = voice;
    out.complete = ztest::wait_until([&] { return arrival.size() == bulk + voice; }, std::chrono::seconds(60));
    if (!out.complete) return out;

    std::lock_guard lock(arrival.mutex);
    std::size_t last_voice = 0;
    for (std::size_t i = 0; i < arrival.channels.size(); ++i) {
        if (arrival.channels[i] == 2) last_voice = i;
    }
    out.bulk_after_last_voice = arrival.channels.size() - 1 - last_voice;
    return out;
}

}  // namespace

ZTEST(udp_without_lanes_voice_waits_behind_the_whole_bulk_transfer) {
    const Congested result = run_congested(false);
    ZCHECK(result.complete);
    // FIFO: the voice messages leave behind the whole backlog. Delivery is ordered per channel, so a bulk packet lost
    // near the end of the backlog is repaired after the voice messages arrived: a few messages at most (5 % loss),
    // against at least a third of the backlog with lanes.
    const std::size_t backlog = result.bulk_total - result.bulk_received_at_voice;
    ZCHECK(backlog > 500);
    ZCHECK(result.bulk_after_last_voice * 10 <= backlog);
}

ZTEST(udp_with_lanes_voice_overtakes_a_bulk_transfer_under_congestion) {
    const Congested result = run_congested(true);
    ZCHECK(result.complete);
    // The test is only meaningful if a backlog was still waiting when the voice messages were sent.
    ZCHECK(result.bulk_received_at_voice + 500 < result.bulk_total);
    // At least a third of the backlog still arrived after the last voice message.
    ZCHECK(result.bulk_after_last_voice * 3 >= (result.bulk_total - result.bulk_received_at_voice));
}

ZTEST(udp_with_lanes_a_transfer_arrives_complete_and_in_order_on_every_channel) {
    NodeConfig config;
    config.lanes = true;
    config.lane_starvation_limit = 4;
    LinkPair pair(config);
    ZCHECK(pair.client.set_lane(1, Lane{0, 1}));
    ZCHECK(pair.client.set_lane(2, Lane{4, 2}));
    ZCHECK(pair.client.set_lane(3, Lane{4, 1}));
    std::mutex mutex;
    std::vector<std::uint32_t> got(4, 0);
    bool ordered = true;
    pair.server.on_message([&](PeerHandle, std::span<const Byte> data, MessageInfo info) {
        std::lock_guard lock(mutex);
        const std::uint32_t n = load_le32(data.data());
        if (n != got[info.channel]) ordered = false;
        ++got[info.channel];
    });
    ZCHECK(pair.open(Transport::Udp));

    constexpr std::uint32_t per_channel = 600;
    std::vector<Byte> payload(3000, 0x5A);  // fragmented: several pieces each
    for (std::uint32_t i = 0; i < per_channel; ++i) {
        for (std::uint8_t channel = 1; channel <= 3; ++channel) {
            store_le32(payload.data(), i);
            Result<void> sent = pair.client.send_to(pair.to_server, payload, SendFlags::Reliable, channel);
            while (!sent) {
                std::this_thread::sleep_for(1ms);
                sent = pair.client.send_to(pair.to_server, payload, SendFlags::Reliable, channel);
            }
        }
    }
    ZCHECK(ztest::wait_until([&] {
        std::lock_guard lock(mutex);
        return got[1] == per_channel && got[2] == per_channel && got[3] == per_channel;
    }, std::chrono::seconds(30)));
    std::lock_guard lock(mutex);
    ZCHECK(ordered);
}

ZTEST(lanes_are_off_by_default_and_set_lane_says_so) {
    Node node;
    ZCHECK(!node.set_lane(1, Lane{3, 2}));
    ZCHECK_EQ(node.lane(1).priority, 0);
    ZCHECK_EQ(node.lane(1).weight, 1);

    NodeConfig config;
    config.lanes = true;
    Node enabled(config);
    ZCHECK(enabled.set_lane(7, Lane{3, 2}));
    ZCHECK_EQ(enabled.lane(7).priority, 3);
    ZCHECK_EQ(enabled.lane(7).weight, 2);
    ZCHECK_EQ(enabled.lane(8).priority, 0);
}

ZTEST(tcp_peers_ignore_lanes_and_still_deliver) {
    NodeConfig config;
    config.lanes = true;
    LinkPair pair(config);
    Arrival arrival;
    arrival.attach(pair.server);
    ZCHECK(pair.client.set_lane(2, Lane{9, 1}));
    ZCHECK(pair.open(Transport::Tcp));
    std::vector<Byte> data(500, 1);
    for (int i = 0; i < 50; ++i) ZCHECK(pair.client.send_to(pair.to_server, data, SendFlags::Reliable, 1 + (i & 1)));
    ZCHECK(ztest::wait_until([&] { return arrival.size() == 50; }));
}

// --- Clock synchronization ------------------------------------------------------------------------------------------

namespace {

// One exchange on simulated clocks: the peer's clock runs `offset` microseconds ahead of ours, the request takes
// `forward` microseconds on the way there and the reply `back` on the way back, the peer takes `hold` to answer.
bool exchange(ClockEstimator& estimator, std::int64_t start, std::int64_t offset, std::int64_t forward,
              std::int64_t back, std::int64_t hold = 20) {
    const std::int64_t t0 = start;
    const std::int64_t t1 = t0 + forward + offset;
    const std::int64_t t2 = t1 + hold;
    const std::int64_t t3 = t0 + forward + hold + back;
    return estimator.add(t0, t1, t2, t3);
}

}  // namespace

ZTEST(clock_symmetric_delay_gives_the_exact_offset_and_the_round_trip) {
    ClockEstimator estimator;
    ZCHECK(!estimator.estimate().synchronized);
    ZCHECK(exchange(estimator, 1'000'000, 7'500'000, 3000, 3000));
    const PeerClock clock = estimator.estimate();
    ZCHECK(clock.synchronized);
    ZCHECK_EQ(clock.offset.count(), 7'500'000);
    ZCHECK_EQ(clock.rtt.count(), 6000);
    ZCHECK_EQ(clock.error_bound.count(), 3000);
    ZCHECK_EQ(clock.samples, 1u);
    ZCHECK_EQ(clock.to_local(std::chrono::microseconds(10'000'000)).count(), 2'500'000);
    ZCHECK_EQ(clock.to_peer(std::chrono::microseconds(2'500'000)).count(), 10'000'000);
}

ZTEST(clock_asymmetric_delay_costs_half_the_difference_and_stays_inside_the_bound) {
    // 1 ms out, 9 ms back (an ADSL-like path): the estimate is wrong by (1 - 9) / 2 = -4 ms, and rtt / 2 = 5 ms covers it.
    ClockEstimator estimator;
    constexpr std::int64_t truth = -3'000'000;
    ZCHECK(exchange(estimator, 5'000'000, truth, 1000, 9000, 0));
    const PeerClock clock = estimator.estimate();
    const std::int64_t error = clock.offset.count() - truth;
    ZCHECK_EQ(error, -4000);
    ZCHECK(std::llabs(error) <= clock.error_bound.count());

    // And the reverse direction flips the sign.
    ClockEstimator reverse;
    ZCHECK(exchange(reverse, 5'000'000, truth, 9000, 1000, 0));
    ZCHECK_EQ(reverse.estimate().offset.count() - truth, 4000);
}

ZTEST(clock_filter_trusts_the_exchange_with_the_smallest_round_trip) {
    constexpr std::int64_t truth = 123'456;
    ClockEstimator estimator;
    // Queueing delay in one direction only (the forward one) poisons the offset of most samples...
    const std::int64_t queue[] = {40'000, 25'000, 60'000, 0, 33'000, 12'000};
    std::int64_t at = 1'000'000;
    for (const std::int64_t extra : queue) {
        ZCHECK(exchange(estimator, at, truth, 2000 + extra, 2000));
        at += 100'000;
    }
    // ...but the clean one (no queueing, symmetric) is the one kept.
    const PeerClock clock = estimator.estimate();
    ZCHECK_EQ(clock.offset.count(), truth);
    ZCHECK_EQ(clock.rtt.count(), 4000);
    ZCHECK_EQ(clock.samples, 6u);
}

ZTEST(clock_error_stays_bounded_over_random_asymmetric_paths) {
    std::uint64_t state = 12345;
    const auto next = [&] {
        state = state * 6364136223846793005ULL + 1442695040888963407ULL;
        return static_cast<std::int64_t>(state >> 33);
    };
    for (int run = 0; run < 200; ++run) {
        ClockEstimator estimator;
        const std::int64_t truth = next() % 2'000'000'000 - 1'000'000'000;
        for (int i = 0; i < 8; ++i) {
            ZCHECK(exchange(estimator, 10'000'000LL * i, truth, 500 + next() % 30'000, 500 + next() % 30'000));
        }
        const PeerClock clock = estimator.estimate();
        ZCHECK(std::llabs(clock.offset.count() - truth) <= clock.error_bound.count() + 10);  // + the peer's hold time
    }
}

ZTEST(clock_window_forgets_old_samples) {
    ClockEstimator estimator;
    ZCHECK(exchange(estimator, 0, 1000, 100, 100));  // a very good sample, with an old clock relationship
    for (int i = 0; i < 8; ++i) ZCHECK(exchange(estimator, 1'000'000LL * (i + 1), 9000, 5000, 5000));
    ZCHECK_EQ(estimator.estimate().offset.count(), 9000);  // the first one left the window
    ZCHECK_EQ(estimator.estimate().samples, 9u);
}

ZTEST(clock_rejects_impossible_samples) {
    ClockEstimator estimator;
    ZCHECK(!estimator.add(1000, 500, 400, 1100));       // the peer answered before it received
    ZCHECK(!estimator.add(1000, 5000, 5100, 1050));     // the peer held longer than the whole round trip
    ZCHECK(!estimator.add(0, 1, 2, 60'000'000));        // a minute: not a sample of anything
    ZCHECK(!estimator.estimate().synchronized);
}

ZTEST(udp_peers_estimate_each_others_clock_on_demand) {
    LinkPair pair;
    ZCHECK(pair.open(Transport::Udp));
    const auto before = pair.client.peer_clock(pair.to_server);
    ZCHECK(before);
    ZCHECK(!before.value().synchronized);

    ZCHECK(pair.client.sync_clock(pair.to_server, 4));
    ZCHECK(ztest::wait_until([&] {
        const auto clock = pair.client.peer_clock(pair.to_server);
        return clock && clock.value().samples >= 4;
    }));
    const PeerClock clock = pair.client.peer_clock(pair.to_server).value();
    ZCHECK(clock.synchronized);
    // Both nodes share the machine's clock, so the true offset is 0.
    ZCHECK(std::llabs(clock.offset.count()) <= clock.error_bound.count() + 50);
    ZCHECK(clock.rtt.count() > 0 && clock.rtt.count() < 500'000);

    // The other direction works too, and the node's own clock is monotonic.
    ZCHECK(pair.server.sync_clock(pair.to_client, 1));
    ZCHECK(ztest::wait_until([&] { return pair.server.peer_clock(pair.to_client).value().synchronized; }));
    const auto a = pair.client.clock_now();
    const auto b = pair.client.clock_now();
    ZCHECK(b >= a);
}

ZTEST(tcp_peers_estimate_each_others_clock_too) {
    LinkPair pair;
    ZCHECK(pair.open(Transport::Tcp));
    ZCHECK(pair.client.sync_clock(pair.to_server, 2));
    ZCHECK(ztest::wait_until([&] { return pair.client.peer_clock(pair.to_server).value().samples >= 2; }));
    const PeerClock clock = pair.client.peer_clock(pair.to_server).value();
    ZCHECK(std::llabs(clock.offset.count()) <= clock.error_bound.count() + 50);
}

ZTEST(clock_sync_interval_makes_the_node_ask_by_itself) {
    NodeConfig config;
    config.clock_sync_interval = 100ms;
    LinkPair pair(config);
    ZCHECK(pair.open(Transport::Udp));
    ZCHECK(ztest::wait_until([&] { return pair.client.peer_clock(pair.to_server).value().samples >= 3; },
                             std::chrono::seconds(10)));
    // The server did not ask for anything, only answered.
    ZCHECK_EQ(pair.server.peer_clock(pair.to_client).value().samples, 0u);
}

ZTEST(clock_api_reports_unknown_peers_and_bad_arguments) {
    LinkPair pair;
    ZCHECK(pair.open(Transport::Udp));
    ZCHECK(!pair.client.sync_clock(pair.to_server, 0));
    ZCHECK(!pair.client.sync_clock(pair.to_server, 17));
    ZCHECK(!pair.client.sync_clock(PeerHandle{PeerId{9999}}, 1));
    ZCHECK(!pair.client.peer_clock(PeerHandle{PeerId{9999}}));
}

// For TSan: the table is read and written from two threads of the application.
ZTEST(lanes_are_read_while_they_are_changed) {
    zephyr::NodeConfig config;
    config.lanes = true;
    zephyr::Node node(config);
    std::thread writer([&] {
        for (int i = 0; i < 2000; ++i) (void)node.set_lane(3, {static_cast<std::uint8_t>(i % 4), 2});
    });
    for (int i = 0; i < 2000; ++i) ZCHECK(node.lane(3).priority < 4);
    writer.join();
    ZCHECK_EQ(node.lane(3).weight, 2);
}
