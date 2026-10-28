add_executable(zephyr_probe probe_client.cpp)
target_link_libraries(zephyr_probe PRIVATE Zephyr::Zephyr)
zephyr_apply_warnings(zephyr_probe)

add_executable(zephyr_probe_server probe_server.cpp)
target_link_libraries(zephyr_probe_server PRIVATE Zephyr::Zephyr)
zephyr_apply_warnings(zephyr_probe_server)
