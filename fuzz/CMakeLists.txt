# Coverage-guided fuzzing with libFuzzer (clang only): cmake -DZEPHYR_BUILD_FUZZERS=ON -DCMAKE_CXX_COMPILER=clang++
# One program per target of targets.hpp; run one with a corpus directory, for example
#   build/fuzz/zephyr_fuzz_frames corpus/frames -max_total_time=600
# The same targets also run, on mutations of valid inputs, in tests/test_fuzz.cpp.
if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "ZEPHYR_BUILD_FUZZERS needs clang (libFuzzer)")
endif()

set(ZEPHYR_FUZZ_TARGETS header frames_body handshake rendezvous relay stun invitation endpoint_text codecs helpers transfer mesh)
if(NOT WIN32)
    list(APPEND ZEPHYR_FUZZ_TARGETS session_frames unauthenticated tcp_session)  # they need POSIX sockets (raw_peer.hpp)
endif()
foreach(target IN LISTS ZEPHYR_FUZZ_TARGETS)
    set(name zephyr_fuzz_${target})
    add_executable(${name} fuzz_main.cpp)
    target_compile_definitions(${name} PRIVATE ZEPHYR_FUZZ_TARGET=${target})
    target_include_directories(${name} PRIVATE ${PROJECT_SOURCE_DIR}/src)
    target_link_libraries(${name} PRIVATE Zephyr::Zephyr)
    target_compile_options(${name} PRIVATE -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer -g)
    target_link_options(${name} PRIVATE -fsanitize=fuzzer,address,undefined)
endforeach()
