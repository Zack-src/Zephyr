#pragma once

#include <atomic>
#include <cstdint>
#include <string>
#include <thread>

namespace cmp {

class LossyRelay {
public:
    LossyRelay(const std::string& target_address, std::uint16_t target_port, double loss);
    LossyRelay(const LossyRelay&) = delete;
    LossyRelay& operator=(const LossyRelay&) = delete;
    ~LossyRelay();

    bool ok() const noexcept { return ok_; }
    std::uint16_t port() const noexcept { return port_; }
    void retarget(const std::string& address, std::uint16_t port);

private:
    void run();

    std::uintptr_t front_ = ~std::uintptr_t{0};
    std::uintptr_t back_ = ~std::uintptr_t{0};
    std::atomic<bool> running_{true};
    std::atomic<std::uint32_t> target_address_{0};
    std::atomic<std::uint16_t> target_port_{0};
    double loss_ = 0;
    std::uint16_t port_ = 0;
    bool ok_ = false;
    std::thread thread_;
};

}  // namespace cmp
