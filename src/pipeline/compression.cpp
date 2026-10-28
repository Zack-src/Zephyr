#include "zephyr/pipeline/compression.hpp"

#include <limits>

#include "lz4.h"

namespace zephyr::compression {

Result<std::size_t> compress(BufferView input, MutableBufferView output) noexcept {
    constexpr std::size_t limit = static_cast<std::size_t>(std::numeric_limits<int>::max());
    if (input.size() > limit || output.size() > limit) return Error::InvalidArgument;
    const int written = LZ4_compress_default(reinterpret_cast<const char*>(input.data()),
                                             reinterpret_cast<char*>(output.data()), static_cast<int>(input.size()),
                                             static_cast<int>(output.size()));
    if (written <= 0) return Error::MessageTooLarge;
    return static_cast<std::size_t>(written);
}

Result<std::size_t> decompress(BufferView input, MutableBufferView output) noexcept {
    constexpr std::size_t limit = static_cast<std::size_t>(std::numeric_limits<int>::max());
    if (input.size() > limit || output.size() > limit) return Error::InvalidArgument;
    const int written = LZ4_decompress_safe(reinterpret_cast<const char*>(input.data()),
                                            reinterpret_cast<char*>(output.data()), static_cast<int>(input.size()),
                                            static_cast<int>(output.size()));
    if (written < 0) return Error::DecompressionFailed;
    return static_cast<std::size_t>(written);
}

}  // namespace zephyr::compression
