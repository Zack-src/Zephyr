// The congestion controller of the reliable UDP path (src/congestion.hpp), without a network.

#include <chrono>

#include "congestion.hpp"
#include "test.hpp"

using zephyr::detail::Congestion;
using namespace std::chrono_literals;

namespace {

const Congestion::Clock::time_point kNow = Congestion::Clock::time_point{} + 100s;

}  // namespace

ZTEST(congestion_slow_start_doubles_the_window_every_round) {
    Congestion cc;
    ZCHECK_EQ(cc.window(), 32u);
    cc.mark_limited();
    cc.on_acked(32, 32, kNow, 10ms);
    ZCHECK_EQ(cc.window(), 64u);
    cc.on_acked(64, 64, kNow, 10ms);
    ZCHECK_EQ(cc.window(), 128u);
    ZCHECK(cc.slow_start());
}

ZTEST(congestion_window_does_not_grow_while_the_sender_is_application_limited) {
    Congestion cc;
    cc.on_acked(10, 2, kNow, 10ms);  // 2 packets in flight of 32: the window was not the constraint
    ZCHECK_EQ(cc.window(), 32u);
}

ZTEST(congestion_a_loss_with_a_rising_delay_cuts_the_window_once_per_round_trip) {
    Congestion cc;
    cc.on_rtt(10ms, kNow, 0, 10);  // the minimum round trip of the path
    cc.mark_limited();
    cc.on_acked(32, 32, kNow, 10ms);
    ZCHECK_EQ(cc.window(), 64u);

    ZCHECK(cc.on_loss(5, 100, 20ms));  // 20 ms against a 10 ms minimum: a queue is filling
    ZCHECK_EQ(cc.window(), 44u);       // 0.7 x 64
    ZCHECK(!cc.slow_start());
    ZCHECK(!cc.on_loss(50, 120, 20ms));  // sent before the cut: the same episode
    ZCHECK_EQ(cc.window(), 44u);
    ZCHECK(cc.on_loss(100, 200, 20ms));  // sent after the cut: the path is still too full
    ZCHECK(cc.window() < 44u);
    ZCHECK_EQ(cc.events(), 2u);
}

ZTEST(congestion_light_random_loss_on_a_clear_path_does_not_cut_the_window) {
    Congestion cc;
    cc.on_rtt(10ms, kNow, 0, 10);
    for (int i = 0; i < 10; ++i) {
        cc.mark_limited();
        cc.on_acked(100, 100, kNow, 10ms);
    }
    const std::uint32_t before = cc.window();
    ZCHECK(before > 100u);
    ZCHECK(!cc.on_loss(5, 100, 10ms));  // the round trip did not move: not congestion
    ZCHECK_EQ(cc.window(), before);
    ZCHECK_EQ(cc.events(), 0u);
}

ZTEST(congestion_sustained_heavy_loss_cuts_the_window_even_without_a_delay_signal) {
    Congestion cc;
    cc.on_rtt(10ms, kNow, 0, 10);
    bool cut = false;
    std::uint64_t next = 100;
    for (int i = 0; i < 40 && !cut; ++i, next += 100) cut = cc.on_loss(next, next + 50, 10ms);
    ZCHECK(cut);
    ZCHECK(cc.window() < 32u);
}

ZTEST(congestion_persistent_loss_restarts_slow_start_from_the_minimum_window) {
    Congestion cc;
    cc.mark_limited();
    cc.on_acked(100, 32, kNow, 10ms);
    ZCHECK_EQ(cc.window(), 132u);
    cc.on_persistent(500);
    ZCHECK_EQ(cc.window(), 4u);
    ZCHECK(cc.slow_start());  // the threshold is left alone: the window grows back exponentially
    cc.mark_limited();
    cc.on_acked(4, 4, kNow, 10ms);
    ZCHECK_EQ(cc.window(), 8u);
}

ZTEST(congestion_off_is_the_fixed_window_of_256_packets) {
    Congestion cc(false);
    ZCHECK(!cc.enabled());
    ZCHECK_EQ(cc.window(), 256u);
    cc.mark_limited();
    cc.on_acked(256, 256, kNow, 10ms);
    ZCHECK(!cc.on_loss(0, 100, 50ms));
    cc.on_persistent(10);
    ZCHECK_EQ(cc.window(), 256u);
}

ZTEST(congestion_window_stays_within_its_bounds) {
    Congestion cc;
    cc.on_rtt(10ms, kNow, 0, 10);
    for (int i = 0; i < 100; ++i) {
        cc.mark_limited();
        cc.on_acked(1000, 1000, kNow, 10ms);
    }
    ZCHECK(cc.window() <= 2048u);
    std::uint64_t next = 10;
    for (int i = 0; i < 200; ++i, next += 10) (void)cc.on_loss(next, next + 5, 50ms);
    ZCHECK(cc.window() >= 4u);
}

ZTEST(congestion_probe_credit_lets_two_packets_past_the_window) {
    Congestion cc;
    ZCHECK(!cc.take_probe_credit());
    cc.grant_probe_credit();
    ZCHECK(cc.take_probe_credit());
    ZCHECK(cc.take_probe_credit());
    ZCHECK(!cc.take_probe_credit());
}

ZTEST(pacing_lets_a_burst_of_ten_then_spreads_packets_over_the_round_trip) {
    Congestion cc(true, true);  // window 32, slow start: 64 packets per 50 ms, one every 781 us
    int burst = 0;
    while (cc.pace(kNow, 50ms) && burst < 100) ++burst;
    ZCHECK_EQ(burst, 10);
    ZCHECK(cc.paced_until() > kNow);
    ZCHECK(cc.paced_until() <= kNow + 800us);
    ZCHECK(!cc.pace(kNow + 50us, 50ms));
    ZCHECK(cc.pace(cc.paced_until(), 50ms));
    ZCHECK(cc.paced_until() == Congestion::Clock::time_point{});
}

ZTEST(pacing_refills_the_burst_after_an_idle_period) {
    Congestion cc(true, true);
    while (cc.pace(kNow, 50ms)) {}
    int burst = 0;
    while (cc.pace(kNow + 1s, 50ms) && burst < 100) ++burst;
    ZCHECK_EQ(burst, 10);
}

ZTEST(pacing_burst_grows_with_the_rate_to_two_milliseconds_of_sending) {
    Congestion cc(true, true);
    cc.mark_limited();
    cc.on_acked(32, 32, kNow, 10ms);
    cc.on_acked(64, 64, kNow, 10ms);
    cc.on_acked(128, 128, kNow, 10ms);
    cc.on_acked(256, 256, kNow, 10ms);  // window 512, slow start: 102 400 packets/s over 10 ms
    int burst = 0;
    while (cc.pace(kNow, 10ms) && burst < 1000) ++burst;
    ZCHECK(burst >= 200 && burst <= 210);
}

ZTEST(pacing_is_off_below_one_millisecond_of_round_trip_without_a_sample_and_without_congestion_control) {
    Congestion cc(true, true);
    for (int i = 0; i < 1000; ++i) ZCHECK(cc.pace(kNow, 500us));
    for (int i = 0; i < 1000; ++i) ZCHECK(cc.pace(kNow, Congestion::Clock::duration::zero()));
    Congestion fixed(false, true);
    for (int i = 0; i < 1000; ++i) ZCHECK(fixed.pace(kNow, 50ms));
    ZCHECK(fixed.paced_until() == Congestion::Clock::time_point{});
}

ZTEST(pacing_is_off_unless_asked_for) {
    Congestion cc;
    for (int i = 0; i < 1000; ++i) ZCHECK(cc.pace(kNow, 50ms));
}

ZTEST(congestion_a_spurious_loss_gives_back_the_window_it_cost) {
    Congestion cc;
    cc.on_rtt(10ms, kNow, 0, 10);
    cc.mark_limited();
    cc.on_acked(32, 32, kNow, 10ms);
    cc.on_acked(64, 64, kNow, 10ms);
    const auto before = cc.window();
    // Sustained loss until one of them cuts the window.
    std::uint64_t cutter = 0;
    bool cut = false;
    for (std::uint64_t i = 0; i < 40 && !cut; ++i) {
        cut = cc.on_loss(i, 1000, 10ms);
        cutter = i;
    }
    ZCHECK(cut);
    ZCHECK(cc.window() < before);
    // That packet is acknowledged after all: the cut is taken back, and the loss rate gives back what it added.
    const double rate = cc.loss_rate();
    cc.on_spurious_loss(cutter);
    ZCHECK(cc.loss_rate() < rate);
    ZCHECK(cc.window() >= before);
}

ZTEST(congestion_loss_tolerance_is_configurable) {
    Congestion strict(true, false, 0.0);
    Congestion tolerant(true, false, 0.5);
    for (Congestion* cc : {&strict, &tolerant}) {
        cc->on_rtt(10ms, kNow, 0, 10);
        cc->mark_limited();
        cc->on_acked(32, 32, kNow, 10ms);
    }
    ZCHECK(strict.on_loss(10, 100, 10ms));    // a clear path, a single loss: tolerance 0 counts it
    ZCHECK(!tolerant.on_loss(10, 100, 10ms)); // tolerance 50 %: left alone
}
