add_executable(zephyr_chat chat.cpp)
target_link_libraries(zephyr_chat PRIVATE Zephyr::Zephyr)
zephyr_apply_warnings(zephyr_chat)

add_executable(zephyr_filetransfer file_transfer.cpp)
target_link_libraries(zephyr_filetransfer PRIVATE Zephyr::Zephyr)
zephyr_apply_warnings(zephyr_filetransfer)
