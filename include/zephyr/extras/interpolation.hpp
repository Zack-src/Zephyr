#pragma once

// Snapshot interpolation for clients that render a world received at a fixed rate (header only).
//
// SnapshotBuffer<State> keeps timestamped states. The renderer asks for the state at `now - delay`: the buffer finds
// the two snapshots around that time and blends them, so movement stays smooth despite jitter and loss. When the
// requested time is past the newest snapshot, the state is held (or extrapolated, when the state type supports it and
// the caller allows a window). Times are in any unit the caller uses consistently (seconds as double, say).
//
// State needs a blend function. The default uses lerp(a, b, t) found by argument-dependent lookup, or a + (b - a) * t
// for arithmetic types; pass your own functor for anything else (quaternions: nlerp() and slerp() below).

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <deque>
#include <optional>
#include <type_traits>
#include <utility>

namespace zephyr::extras {

template <class T>
    requires std::is_arithmetic_v<T>
constexpr T lerp(T a, T b, double t) noexcept {
    return static_cast<T>(static_cast<double>(a) + (static_cast<double>(b) - static_cast<double>(a)) * t);
}

struct Quat {
    float x = 0, y = 0, z = 0, w = 1;
};

inline Quat nlerp(const Quat& a, const Quat& b, double t) noexcept {
    // Take the short way around: q and -q are the same rotation.
    const double dot = static_cast<double>(a.x) * b.x + static_cast<double>(a.y) * b.y +
                       static_cast<double>(a.z) * b.z + static_cast<double>(a.w) * b.w;
    const double sign = dot < 0 ? -1.0 : 1.0;
    double x = a.x + (sign * b.x - a.x) * t;
    double y = a.y + (sign * b.y - a.y) * t;
    double z = a.z + (sign * b.z - a.z) * t;
    double w = a.w + (sign * b.w - a.w) * t;
    const double length = std::sqrt(x * x + y * y + z * z + w * w);
    if (length == 0) return a;
    return {static_cast<float>(x / length), static_cast<float>(y / length), static_cast<float>(z / length),
            static_cast<float>(w / length)};
}

inline Quat slerp(const Quat& a, const Quat& b, double t) noexcept {
    double dot = static_cast<double>(a.x) * b.x + static_cast<double>(a.y) * b.y + static_cast<double>(a.z) * b.z +
                 static_cast<double>(a.w) * b.w;
    const double sign = dot < 0 ? -1.0 : 1.0;
    dot *= sign;
    if (dot > 0.9995) return nlerp(a, b, t);  // nearly parallel: the angle is too small for the sine formula
    const double theta = std::acos(std::min(dot, 1.0));
    const double sine = std::sin(theta);
    const double wa = std::sin((1 - t) * theta) / sine;
    const double wb = sign * std::sin(t * theta) / sine;
    return {static_cast<float>(wa * a.x + wb * b.x), static_cast<float>(wa * a.y + wb * b.y),
            static_cast<float>(wa * a.z + wb * b.z), static_cast<float>(wa * a.w + wb * b.w)};
}

struct DefaultBlend {
    template <class T>
    T operator()(const T& a, const T& b, double t) const {
        using zephyr::extras::lerp;
        return lerp(a, b, t);
    }
};

template <class State, class Blend = DefaultBlend>
class SnapshotBuffer {
public:
    explicit SnapshotBuffer(std::size_t capacity = 64, Blend blend = {})
        : capacity_(std::max<std::size_t>(capacity, 2)), blend_(std::move(blend)) {}

    // Snapshots may arrive out of order (UDP). One for a time already held replaces it; one older than everything
    // in a full buffer is dropped. Returns false when nothing was stored.
    bool push(double time, State state) {
        auto it = std::lower_bound(items_.begin(), items_.end(), time,
                                   [](const Item& item, double t) { return item.time < t; });
        if (it != items_.end() && it->time == time) {
            it->state = std::move(state);
            return true;
        }
        if (items_.size() >= capacity_ && it == items_.begin()) return false;
        items_.insert(it, Item{time, std::move(state)});
        while (items_.size() > capacity_) items_.pop_front();
        return true;
    }

    // The state at `time`, or nothing when the buffer is empty or `time` is before the oldest snapshot. After the
    // newest snapshot the newest state is held.
    std::optional<State> sample(double time) const {
        if (items_.empty() || time < items_.front().time) return std::nullopt;
        if (time >= items_.back().time) return items_.back().state;
        auto after = std::upper_bound(items_.begin(), items_.end(), time,
                                      [](double t, const Item& item) { return t < item.time; });
        const Item& b = *after;
        const Item& a = *(after - 1);
        const double span = b.time - a.time;
        return blend_(a.state, b.state, span > 0 ? (time - a.time) / span : 1.0);
    }

    // Same, but past the newest snapshot extends the motion of the last two for at most max_extrapolation time units.
    // Needs a blend that accepts t outside [0, 1] (lerp does; nlerp and slerp do not: keep the default hold for them).
    std::optional<State> sample_extrapolated(double time, double max_extrapolation) const {
        if (items_.size() < 2 || time <= items_.back().time) return sample(time);
        const Item& b = items_.back();
        const Item& a = items_[items_.size() - 2];
        const double ahead = std::min(time - b.time, max_extrapolation);
        const double span = b.time - a.time;
        return span > 0 ? blend_(a.state, b.state, 1.0 + ahead / span) : b.state;
    }

    // Drops snapshots older than the one just before `time`: they can never be sampled again once time only grows.
    void discard_before(double time) {
        while (items_.size() > 2 && items_[1].time <= time) items_.pop_front();
    }

    std::size_t size() const noexcept { return items_.size(); }
    bool empty() const noexcept { return items_.empty(); }
    std::optional<double> newest_time() const {
        return items_.empty() ? std::nullopt : std::optional<double>(items_.back().time);
    }
    void clear() { items_.clear(); }

private:
    struct Item {
        double time;
        State state;
    };
    std::size_t capacity_;
    Blend blend_;
    std::deque<Item> items_;
};

}  // namespace zephyr::extras
