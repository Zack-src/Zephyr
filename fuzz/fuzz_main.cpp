// libFuzzer entry point. ZEPHYR_FUZZ_TARGET names the function of fuzz/targets.hpp this program runs (see
// fuzz/CMakeLists.txt, one program per target).

#include <cstddef>
#include <cstdint>

#include "targets.hpp"

#ifndef ZEPHYR_FUZZ_TARGET
#error "ZEPHYR_FUZZ_TARGET is not defined"
#endif

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    zephyr::fuzz::ZEPHYR_FUZZ_TARGET(data, size);
    return 0;
}
