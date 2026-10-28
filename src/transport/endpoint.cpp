#include "zephyr/transport/endpoint.hpp"

#include <charconv>
#include <cstring>

#include "platform/net.hpp"

#ifndef _WIN32
#include <netdb.h>
#endif

namespace zephyr {

Result<Endpoint> Endpoint::resolve(const std::string& host, std::uint16_t port) {
    if (auto r = net::initialize(); !r) return r.error();

    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    addrinfo* found = nullptr;
    if (::getaddrinfo(host.c_str(), nullptr, &hints, &found) != 0 || found == nullptr) return Error::ResolveFailed;

    Endpoint endpoint;
    const auto* address = reinterpret_cast<const sockaddr_in*>(found->ai_addr);
    std::memcpy(endpoint.address.data(), &address->sin_addr, 4);
    endpoint.port = port;
    ::freeaddrinfo(found);
    return endpoint;
}

Result<Endpoint> Endpoint::parse(std::string_view text) {
    const auto colon = text.rfind(':');
    if (colon == std::string_view::npos || colon == 0 || colon + 1 >= text.size()) return Error::InvalidArgument;

    unsigned port = 0;
    const auto digits = text.substr(colon + 1);
    const auto [end, ec] = std::from_chars(digits.data(), digits.data() + digits.size(), port);
    if (ec != std::errc{} || end != digits.data() + digits.size() || port > 65535) return Error::InvalidArgument;

    return resolve(std::string(text.substr(0, colon)), static_cast<std::uint16_t>(port));
}

std::string Endpoint::to_string() const {
    return std::to_string(address[0]) + '.' + 
           std::to_string(address[1]) + '.' + 
           std::to_string(address[2]) + '.' +
           std::to_string(address[3]) + ':' + 
           std::to_string(port);
}

}  // namespace zephyr
