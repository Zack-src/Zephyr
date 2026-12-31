add_executable(zephyr_tests main.cpp test_core.cpp test_node.cpp test_scenario.cpp test_features.cpp test_rekey.cpp test_congestion.cpp test_rendezvous.cpp test_conditioner.cpp test_lanes.cpp test_relay.cpp test_stun_server.cpp test_ipv6.cpp test_migration.cpp test_lan_discovery.cpp test_invitation.cpp test_path_probe.cpp test_relay_move.cpp test_mtu.cpp test_fuzz.cpp test_extras.cpp test_hardening.cpp test_protection.cpp test_peer_relay.cpp test_routing.cpp test_introductions.cpp test_mesh.cpp)
target_include_directories(zephyr_tests PRIVATE ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(zephyr_tests PRIVATE Zephyr::Zephyr)
zephyr_apply_warnings(zephyr_tests)
add_test(NAME zephyr_tests COMMAND zephyr_tests)
set_tests_properties(zephyr_tests PROPERTIES TIMEOUT 300)

# The C API, from a program written in C.
add_executable(zephyr_c_api_test c_api_test.c)
target_link_libraries(zephyr_c_api_test PRIVATE Zephyr::Zephyr)
add_test(NAME zephyr_c_api_test COMMAND zephyr_c_api_test)
set_tests_properties(zephyr_c_api_test PROPERTIES TIMEOUT 120)
