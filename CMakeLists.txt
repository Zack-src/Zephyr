cmake_minimum_required(VERSION 3.22)

project(Zephyr VERSION 0.2.0 DESCRIPTION "Secure, zero-copy peer-to-peer messaging" LANGUAGES C CXX)

if(PROJECT_SOURCE_DIR STREQUAL CMAKE_SOURCE_DIR)
    set(ZEPHYR_IS_TOP_LEVEL ON)
else()
    set(ZEPHYR_IS_TOP_LEVEL OFF)
endif()

option(ZEPHYR_BUILD_TESTS "Build the test suite" ${ZEPHYR_IS_TOP_LEVEL})
option(ZEPHYR_BUILD_EXAMPLES "Build the examples" ${ZEPHYR_IS_TOP_LEVEL})
option(ZEPHYR_BUILD_BENCHMARKS "Build the benchmark" ${ZEPHYR_IS_TOP_LEVEL})
option(ZEPHYR_BUILD_PROBES "Build the real-world test probe binaries" ${ZEPHYR_IS_TOP_LEVEL})
option(ZEPHYR_BUILD_C_SHARED "Build the shared library of the C API (for the bindings)" ${ZEPHYR_IS_TOP_LEVEL})
option(ZEPHYR_BUILD_FUZZERS "Build the libFuzzer programs (clang; add -DCMAKE_CXX_FLAGS=-fsanitize=fuzzer-no-link,address,undefined)" OFF)
option(ZEPHYR_AVX512 "Compile the AVX-512 path of AES-256-GCM (used only on CPUs that have it; tested under Intel SDE, not timed)" OFF)
option(ZEPHYR_WARNINGS_AS_ERRORS "Treat warnings as errors" ON)
option(ZEPHYR_INSTALL "Generate install rules" ${ZEPHYR_IS_TOP_LEVEL})

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

find_package(Threads REQUIRED)

function(zephyr_apply_warnings target)
    if(MSVC)
        target_compile_options(${target} PRIVATE /W4 /permissive- /utf-8)
        if(ZEPHYR_WARNINGS_AS_ERRORS)
            target_compile_options(${target} PRIVATE /WX)
        endif()
    else()
        target_compile_options(${target} PRIVATE -Wall -Wextra)
        if(ZEPHYR_WARNINGS_AS_ERRORS)
            target_compile_options(${target} PRIVATE -Werror)
        endif()
    endif()
endfunction()

set(ZEPHYR_THIRD_PARTY_SOURCES
    third_party/monocypher/monocypher.c
    third_party/lz4/lz4.c)

set(ZEPHYR_SOURCES
    src/core/buffer_pool.cpp
    src/crypto/aes_gcm.cpp
    src/crypto/cipher.cpp
    src/crypto/handshake.cpp
    src/crypto/identity.cpp
    src/pipeline/compression.cpp
    src/pipeline/frames.cpp
    src/pipeline/header.cpp
    src/platform/net.cpp
    src/transport/endpoint.cpp
    src/node.cpp
    src/rendezvous.cpp
    src/relay.cpp
    src/stun_server.cpp
    src/lan_discovery.cpp
    src/invitation.cpp
    src/mtu.cpp
    src/relay_client.cpp
    src/peer_relay.cpp
    src/mesh.cpp
    src/session.cpp
    src/tcp.cpp
    src/udp.cpp
    src/conditioner.cpp
    src/c_api.cpp)

add_library(zephyr STATIC ${ZEPHYR_SOURCES} ${ZEPHYR_THIRD_PARTY_SOURCES})
add_library(Zephyr::Zephyr ALIAS zephyr)

set_target_properties(zephyr PROPERTIES OUTPUT_NAME zephyr)
target_compile_features(zephyr PUBLIC cxx_std_20)
set_target_properties(zephyr PROPERTIES CXX_EXTENSIONS OFF C_STANDARD 99)

target_include_directories(zephyr
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
        ${CMAKE_CURRENT_SOURCE_DIR}/third_party/monocypher
        ${CMAKE_CURRENT_SOURCE_DIR}/third_party/lz4)

target_link_libraries(zephyr PUBLIC Threads::Threads)
if(ZEPHYR_AVX512)
    target_compile_definitions(zephyr PRIVATE ZEPHYR_AES_AVX512)
endif()
if(WIN32)
    target_link_libraries(zephyr PUBLIC ws2_32 bcrypt winmm)
endif()

zephyr_apply_warnings(zephyr)
foreach(source IN LISTS ZEPHYR_THIRD_PARTY_SOURCES)
    if(MSVC)
        set_source_files_properties(${source} PROPERTIES COMPILE_OPTIONS "/W0;/WX-")
    else()
        set_source_files_properties(${source} PROPERTIES COMPILE_OPTIONS "-w")
    endif()
endforeach()

# The C API (include/zephyr/zephyr_c.h) as a shared library: zephyr_c.dll / libzephyr_c.so / libzephyr_c.dylib. Everything
# is compiled again here with position independent code, and only the functions of the C API are exported.
if(ZEPHYR_BUILD_C_SHARED)
    add_library(zephyr_c SHARED ${ZEPHYR_SOURCES} ${ZEPHYR_THIRD_PARTY_SOURCES})
    set_target_properties(zephyr_c PROPERTIES
        CXX_EXTENSIONS OFF C_STANDARD 99 CXX_VISIBILITY_PRESET hidden C_VISIBILITY_PRESET hidden
        VISIBILITY_INLINES_HIDDEN ON POSITION_INDEPENDENT_CODE ON)
    target_compile_features(zephyr_c PUBLIC cxx_std_20)
    target_compile_definitions(zephyr_c PUBLIC ZEPHYR_C_SHARED)
    target_include_directories(zephyr_c
        PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_SOURCE_DIR}/third_party/monocypher
                ${CMAKE_CURRENT_SOURCE_DIR}/third_party/lz4)
    target_link_libraries(zephyr_c PRIVATE Threads::Threads)
    if(ZEPHYR_AVX512)
        target_compile_definitions(zephyr_c PRIVATE ZEPHYR_AES_AVX512)
    endif()
    if(WIN32)
        target_link_libraries(zephyr_c PRIVATE ws2_32 bcrypt winmm)
    endif()
    if(APPLE)
        target_link_options(zephyr_c PRIVATE -Wl,-exported_symbol,_zephyr_*)
    elseif(NOT MSVC)
        target_link_options(zephyr_c PRIVATE -Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/src/zephyr_c.map)
    endif()
    zephyr_apply_warnings(zephyr_c)
    foreach(source IN LISTS ZEPHYR_THIRD_PARTY_SOURCES)
        if(MSVC)
            set_source_files_properties(${source} PROPERTIES COMPILE_OPTIONS "/W0;/WX-")
        else()
            set_source_files_properties(${source} PROPERTIES COMPILE_OPTIONS "-w")
        endif()
    endforeach()
endif()

if(ZEPHYR_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()

if(ZEPHYR_BUILD_EXAMPLES)
    add_subdirectory(examples)
endif()

if(ZEPHYR_BUILD_BENCHMARKS)
    add_subdirectory(bench)
endif()

if(ZEPHYR_BUILD_PROBES)
    add_subdirectory(probe)
endif()

if(ZEPHYR_BUILD_FUZZERS)
    add_subdirectory(fuzz)
endif()

if(ZEPHYR_INSTALL)
    include(GNUInstallDirs)
    include(CMakePackageConfigHelpers)

    install(TARGETS zephyr EXPORT ZephyrTargets
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
        INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
    install(DIRECTORY include/zephyr DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
    install(EXPORT ZephyrTargets
        NAMESPACE Zephyr::
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/Zephyr)

    configure_package_config_file(cmake/ZephyrConfig.cmake.in
        ${CMAKE_CURRENT_BINARY_DIR}/ZephyrConfig.cmake
        INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/Zephyr)
    write_basic_package_version_file(
        ${CMAKE_CURRENT_BINARY_DIR}/ZephyrConfigVersion.cmake
        VERSION ${PROJECT_VERSION}
        COMPATIBILITY SameMajorVersion)
    install(FILES
        ${CMAKE_CURRENT_BINARY_DIR}/ZephyrConfig.cmake
        ${CMAKE_CURRENT_BINARY_DIR}/ZephyrConfigVersion.cmake
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/Zephyr)
endif()
