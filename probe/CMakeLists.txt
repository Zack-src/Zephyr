add_executable(zephyr_probe probe_client.cpp)
target_link_libraries(zephyr_probe PRIVATE Zephyr::Zephyr)
zephyr_apply_warnings(zephyr_probe)

add_executable(zephyr_netem netem.cpp)
target_compile_features(zephyr_netem PRIVATE cxx_std_20)
if(WIN32)
    target_link_libraries(zephyr_netem PRIVATE ws2_32 winmm)
endif()
zephyr_apply_warnings(zephyr_netem)

add_executable(zephyr_probe_server probe_server.cpp)
target_link_libraries(zephyr_probe_server PRIVATE Zephyr::Zephyr)
zephyr_apply_warnings(zephyr_probe_server)

add_executable(zephyr_rendezvous rendezvous.cpp)
target_link_libraries(zephyr_rendezvous PRIVATE Zephyr::Zephyr)
zephyr_apply_warnings(zephyr_rendezvous)

add_executable(zephyr_invite invite.cpp)
target_link_libraries(zephyr_invite PRIVATE Zephyr::Zephyr)
zephyr_apply_warnings(zephyr_invite)
