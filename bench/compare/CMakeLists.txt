cmake_minimum_required(VERSION 3.24)

project(ZephyrCompare LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POLICY_DEFAULT_CMP0077 NEW)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>DLL")
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)

include(FetchContent)

set(ZEPHYR_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(ZEPHYR_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(ZEPHYR_BUILD_BENCHMARKS OFF CACHE BOOL "" FORCE)
set(ZEPHYR_INSTALL OFF CACHE BOOL "" FORCE)
add_subdirectory(${CMAKE_CURRENT_SOURCE_DIR}/../.. zephyr)

FetchContent_Declare(enet
    GIT_REPOSITORY https://github.com/lsalzman/enet.git
    GIT_TAG v1.3.18
    GIT_SHALLOW TRUE)

set(ENABLE_PROGRAMS OFF CACHE BOOL "" FORCE)
set(ENABLE_TESTING OFF CACHE BOOL "" FORCE)
set(MBEDTLS_FATAL_WARNINGS OFF CACHE BOOL "" FORCE)
set(GEN_FILES OFF CACHE BOOL "" FORCE)
FetchContent_Declare(mbedtls
    GIT_REPOSITORY https://github.com/Mbed-TLS/mbedtls.git
    GIT_TAG v3.6.6
    GIT_SHALLOW TRUE
    GIT_SUBMODULES "framework")

set(USE_MBEDTLS ON CACHE BOOL "" FORCE)
set(NO_MEDIA ON CACHE BOOL "" FORCE)
set(NO_WEBSOCKET ON CACHE BOOL "" FORCE)
set(NO_EXAMPLES ON CACHE BOOL "" FORCE)
set(NO_TESTS ON CACHE BOOL "" FORCE)
FetchContent_Declare(libdatachannel
    GIT_REPOSITORY https://github.com/paullouisageneau/libdatachannel.git
    GIT_TAG v0.24.5
    GIT_SHALLOW TRUE
    GIT_SUBMODULES deps/plog deps/usrsctp deps/libjuice deps/json)

FetchContent_MakeAvailable(enet mbedtls)

foreach(target mbedcrypto mbedx509 mbedtls)
    target_compile_definitions(${target} PUBLIC "MBEDTLS_USER_CONFIG_FILE=\"${CMAKE_CURRENT_SOURCE_DIR}/mbedtls_user_config.h\"")
endforeach()

if(NOT TARGET MbedTLS::MbedTLS)
    add_library(MbedTLS::MbedTLS INTERFACE IMPORTED GLOBAL)
    set_target_properties(MbedTLS::MbedTLS PROPERTIES INTERFACE_LINK_LIBRARIES "mbedtls;mbedx509;mbedcrypto")
endif()

FetchContent_MakeAvailable(libdatachannel)

set(MSQUIC_VERSION 2.6.2)
set(MSQUIC_ROOT ${CMAKE_BINARY_DIR}/_deps/msquic)
if(NOT EXISTS ${MSQUIC_ROOT}/build/native/include/msquic.h)
    file(DOWNLOAD
        https://api.nuget.org/v3-flatcontainer/microsoft.native.quic.msquic.openssl/${MSQUIC_VERSION}/microsoft.native.quic.msquic.openssl.${MSQUIC_VERSION}.nupkg
        ${CMAKE_BINARY_DIR}/_deps/msquic.zip
        STATUS msquic_status)
    file(ARCHIVE_EXTRACT INPUT ${CMAKE_BINARY_DIR}/_deps/msquic.zip DESTINATION ${MSQUIC_ROOT})
endif()
add_library(msquic SHARED IMPORTED)
set_target_properties(msquic PROPERTIES
    IMPORTED_LOCATION ${MSQUIC_ROOT}/build/native/bin/x64/msquic.dll
    IMPORTED_IMPLIB ${MSQUIC_ROOT}/build/native/lib/x64/msquic.lib
    INTERFACE_INCLUDE_DIRECTORIES ${MSQUIC_ROOT}/build/native/include)

add_executable(zephyr_compare
    main.cpp
    harness.cpp
    relay.cpp
    link_zephyr.cpp
    link_enet.cpp
    link_quic.cpp
    link_webrtc.cpp
    link_tls.cpp)
target_link_libraries(zephyr_compare PRIVATE Zephyr::Zephyr enet datachannel-static msquic MbedTLS::MbedTLS ws2_32 winmm)
target_include_directories(zephyr_compare PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${enet_SOURCE_DIR}/include)
target_compile_definitions(zephyr_compare PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
if(MSVC)
    target_compile_options(zephyr_compare PRIVATE /W4 /permissive- /utf-8)
endif()
add_custom_command(TARGET zephyr_compare POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different ${MSQUIC_ROOT}/build/native/bin/x64/msquic.dll $<TARGET_FILE_DIR:zephyr_compare>)
