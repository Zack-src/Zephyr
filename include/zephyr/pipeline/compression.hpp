#pragma once

#include "zephyr/core/result.hpp"
#include "zephyr/core/types.hpp"

namespace zephyr::compression {

Result<std::size_t> compress(BufferView input, MutableBufferView output) noexcept;
Result<std::size_t> decompress(BufferView input, MutableBufferView output) noexcept;

}  // namespace zephyr::compression
