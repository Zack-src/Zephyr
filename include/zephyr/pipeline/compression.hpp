#pragma once

#include "zephyr/core/result.hpp"
#include "zephyr/core/types.hpp"

namespace zephyr::compression {

Result<std::size_t> compress(BufferView input, MutableBufferView output) noexcept;
Result<std::size_t> decompress(BufferView input, MutableBufferView output) noexcept;

// LZ4 expands a block by less than 255: a larger claim is a lie, refused before any memory is taken for it.
constexpr bool plausible(std::size_t packed, std::size_t original) noexcept { return original / 255 <= packed; }

}  // namespace zephyr::compression
