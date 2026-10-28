#pragma once

#include <array>
#include <string>
#include <string_view>

#include "zephyr/core/result.hpp"
#include "zephyr/core/types.hpp"

namespace zephyr {

using PublicKey = std::array<Byte, 32>;
using Signature = std::array<Byte, 64>;
using Seed = std::array<Byte, 32>;

void random_bytes(MutableBufferView out);

class Identity {
public:
    Identity();
    explicit Identity(const Seed& seed);
    Identity(const Identity&) = default;
    Identity& operator=(const Identity&) = default;
    ~Identity();

    static Identity generate() { return Identity(); }

    const PublicKey& public_key() const noexcept { return public_; }
    const Seed& seed() const noexcept { return seed_; }

    Signature sign(BufferView message) const;

private:
    Seed seed_{};
    std::array<Byte, 64> secret_{};
    PublicKey public_{};
};

bool verify_signature(const PublicKey& key, BufferView message, const Signature& signature) noexcept;

std::string to_hex(BufferView bytes);
Result<PublicKey> public_key_from_hex(std::string_view hex);

}  // namespace zephyr
