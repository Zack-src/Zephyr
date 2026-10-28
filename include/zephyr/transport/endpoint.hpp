#pragma once

#include <array>
#include <compare>
#include <cstdint>
#include <string>
#include <string_view>

#include "zephyr/core/result.hpp"
#include "zephyr/core/types.hpp"

namespace zephyr {

struct Endpoint {
    std::array<Byte, 4> address{};
    std::uint16_t port = 0;

    static Result<Endpoint> resolve(const std::string& host, std::uint16_t port);
    static Result<Endpoint> parse(std::string_view text);

    std::string to_string() const;

    auto operator<=>(const Endpoint&) const = default;
};

}  // namespace zephyr
