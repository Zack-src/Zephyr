#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <limits>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <vector>

namespace cmp {

using Bytes = std::span<const std::uint8_t>;
using Clock = std::chrono::steady_clock;

enum class Side : std::uint8_t { Client, Server };
enum class Mode : std::uint8_t { Reliable, Unreliable };

inline Side other(Side side) { return side == Side::Client ? Side::Server : Side::Client; }

struct LinkOptions {
    double loss = 0.0;
};

class Link {
public:
    using Receiver = std::function<void(Side receiver, Bytes data, Mode mode)>;

    virtual ~Link() = default;
    virtual bool send(Side from, Bytes data, Mode mode) = 0;
    virtual std::size_t max_unreliable_payload() const { return std::numeric_limits<std::size_t>::max(); }

    void set_receiver(Receiver receiver) {
        std::lock_guard lock(receiver_mutex_);
        receiver_ = std::make_shared<Receiver>(std::move(receiver));
    }

protected:
    void deliver(Side to, Bytes data, Mode mode) {
        std::shared_ptr<Receiver> receiver;
        {
            std::lock_guard lock(receiver_mutex_);
            receiver = receiver_;
        }
        if (receiver && *receiver) (*receiver)(to, data, mode);
    }

private:
    std::mutex receiver_mutex_;
    std::shared_ptr<Receiver> receiver_;
};

struct Contender {
    std::string name;
    std::string transport;
    bool encrypted = true;
    bool unreliable = true;
    bool fragments_unreliable = true;
    std::function<std::unique_ptr<Link>(const LinkOptions&, std::string& error)> open;
};

std::unique_ptr<Link> open_zephyr_udp(const LinkOptions& options, std::string& error);
std::unique_ptr<Link> open_zephyr_tcp(const LinkOptions& options, std::string& error);
std::unique_ptr<Link> open_enet(const LinkOptions& options, std::string& error);
std::unique_ptr<Link> open_quic(const LinkOptions& options, std::string& error);
std::unique_ptr<Link> open_webrtc(const LinkOptions& options, std::string& error);
std::unique_ptr<Link> open_tls(const LinkOptions& options, std::string& error);

struct TestCertificate {
    std::string key_pem;
    std::string cert_pem;
    std::string key_path;
    std::string cert_path;
};

const TestCertificate& test_certificate();

struct HarnessOptions {
    bool quick = false;
    std::string filter;
    std::string only;
};

struct Row {
    std::string section;
    std::string contender;
    std::string name;
    std::string metric;
    double value = 0;
    std::string unit;
};

std::vector<Row> run_all(const std::vector<Contender>& contenders, const HarnessOptions& options);

bool wait_for(const std::function<bool()>& condition, std::chrono::milliseconds timeout);
std::uint64_t now_ns();

}  // namespace cmp
