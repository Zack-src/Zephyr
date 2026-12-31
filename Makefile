CXX      ?= c++
CC       ?= cc
AR       ?= ar
BUILD    ?= release
PREFIX   ?= /usr/local

BUILD_DIR := build/make/$(BUILD)
OBJ_DIR   := $(BUILD_DIR)/obj
BIN_DIR   := $(BUILD_DIR)/bin
LIB       := $(BUILD_DIR)/libzephyr.a

ifeq ($(BUILD),debug)
    OPT := -O0 -g
else
    OPT := -O2 -DNDEBUG
endif

ifeq ($(OS),Windows_NT)
    EXE     := .exe
    SYSLIBS := -lws2_32 -lbcrypt -lwinmm -static
    SHARED  :=
else
    EXE     :=
    SYSLIBS := -pthread
    # Position independent and hidden by default: the objects also make the shared library of the C API, which exports
    # only the functions of zephyr_c.h.
    PIC     := -fPIC -fvisibility=hidden
    ifeq ($(shell uname -s),Darwin)
        SHARED := libzephyr_c.dylib
        SHARED_FLAGS := -dynamiclib -Wl,-exported_symbol,_zephyr_*
    else
        SHARED := libzephyr_c.so
        SHARED_FLAGS := -shared -Wl,--version-script=src/zephyr_c.map
    endif
endif

WARNINGS := -Wall -Wextra -Werror
override CXXFLAGS += -std=c++20 $(OPT) $(WARNINGS) -pthread -MMD -MP $(PIC)
override CFLAGS += -std=c99 $(OPT) -w -MMD -MP $(PIC)

LIB_INCLUDES := -Iinclude -Isrc -Ithird_party/monocypher -Ithird_party/lz4
APP_INCLUDES := -Iinclude

# Tests and benchmarks only talk over loopback: do not expose their sockets on other interfaces.
LOCAL_BIND := -DZEPHYR_DEFAULT_BIND_ADDRESS='"127.0.0.1"'

LIB_CXX_SOURCES := \
    src/core/buffer_pool.cpp \
    src/crypto/aes_gcm.cpp \
    src/crypto/cipher.cpp \
    src/crypto/handshake.cpp \
    src/crypto/identity.cpp \
    src/pipeline/compression.cpp \
    src/pipeline/frames.cpp \
    src/pipeline/header.cpp \
    src/platform/net.cpp \
    src/transport/endpoint.cpp \
    src/node.cpp \
    src/rendezvous.cpp \
    src/relay.cpp \
    src/stun_server.cpp \
    src/lan_discovery.cpp \
    src/invitation.cpp \
    src/mtu.cpp \
    src/relay_client.cpp \
    src/peer_relay.cpp \
    src/mesh.cpp \
    src/session.cpp \
    src/tcp.cpp \
    src/udp.cpp \
    src/conditioner.cpp \
    src/c_api.cpp

LIB_C_SOURCES := \
    third_party/monocypher/monocypher.c \
    third_party/lz4/lz4.c

TEST_SOURCES    := tests/main.cpp tests/test_core.cpp tests/test_node.cpp tests/test_scenario.cpp tests/test_features.cpp tests/test_rekey.cpp tests/test_congestion.cpp tests/test_rendezvous.cpp tests/test_conditioner.cpp tests/test_lanes.cpp tests/test_relay.cpp tests/test_stun_server.cpp tests/test_ipv6.cpp tests/test_migration.cpp tests/test_lan_discovery.cpp tests/test_invitation.cpp tests/test_path_probe.cpp tests/test_relay_move.cpp tests/test_mtu.cpp tests/test_fuzz.cpp tests/test_extras.cpp tests/test_hardening.cpp tests/test_protection.cpp tests/test_peer_relay.cpp tests/test_routing.cpp tests/test_introductions.cpp tests/test_mesh.cpp
EXAMPLE_CHAT    := examples/chat.cpp
EXAMPLE_FILE    := examples/file_transfer.cpp
BENCH_SOURCES   := bench/zephyr_bench.cpp
PROBE_CLIENT    := probe/probe_client.cpp
PROBE_SERVER    := probe/probe_server.cpp
PROBE_NETEM     := probe/netem.cpp
RENDEZVOUS      := probe/rendezvous.cpp
INVITE          := probe/invite.cpp

LIB_OBJECTS  := $(LIB_CXX_SOURCES:%.cpp=$(OBJ_DIR)/%.o) $(LIB_C_SOURCES:%.c=$(OBJ_DIR)/%.o)
TEST_OBJECTS := $(TEST_SOURCES:%.cpp=$(OBJ_DIR)/%.o)
CHAT_OBJECTS := $(EXAMPLE_CHAT:%.cpp=$(OBJ_DIR)/%.o)
FILE_OBJECTS := $(EXAMPLE_FILE:%.cpp=$(OBJ_DIR)/%.o)
BENCH_OBJECTS := $(BENCH_SOURCES:%.cpp=$(OBJ_DIR)/%.o)
PROBE_CLIENT_OBJECTS := $(PROBE_CLIENT:%.cpp=$(OBJ_DIR)/%.o)
PROBE_SERVER_OBJECTS := $(PROBE_SERVER:%.cpp=$(OBJ_DIR)/%.o)
PROBE_NETEM_OBJECTS := $(PROBE_NETEM:%.cpp=$(OBJ_DIR)/%.o)
RENDEZVOUS_OBJECTS := $(RENDEZVOUS:%.cpp=$(OBJ_DIR)/%.o)
INVITE_OBJECTS := $(INVITE:%.cpp=$(OBJ_DIR)/%.o)

TEST_BIN := $(BIN_DIR)/zephyr_tests$(EXE)
C_TEST_BIN := $(BIN_DIR)/zephyr_c_api_test$(EXE)
C_TEST_OBJECT := $(OBJ_DIR)/tests/c_api_test.o
SHARED_LIB := $(if $(SHARED),$(BIN_DIR)/$(SHARED))
CHAT_BIN := $(BIN_DIR)/zephyr_chat$(EXE)
FILE_BIN := $(BIN_DIR)/zephyr_filetransfer$(EXE)
BENCH_BIN := $(BIN_DIR)/zephyr_bench$(EXE)
PROBE_CLIENT_BIN := $(BIN_DIR)/zephyr_probe$(EXE)
PROBE_SERVER_BIN := $(BIN_DIR)/zephyr_probe_server$(EXE)
PROBE_NETEM_BIN := $(BIN_DIR)/zephyr_netem$(EXE)
RENDEZVOUS_BIN := $(BIN_DIR)/zephyr_rendezvous$(EXE)
INVITE_BIN := $(BIN_DIR)/zephyr_invite$(EXE)

.PHONY: all lib shared tests examples bench benchmark probe rendezvous test clean install

all: lib shared tests examples bench probe

lib: $(LIB)
shared: $(SHARED_LIB)
tests: $(TEST_BIN) $(C_TEST_BIN)
examples: $(CHAT_BIN) $(FILE_BIN)
bench: $(BENCH_BIN)
probe: $(PROBE_CLIENT_BIN) $(PROBE_SERVER_BIN) $(PROBE_NETEM_BIN) $(RENDEZVOUS_BIN) $(INVITE_BIN)
rendezvous: $(RENDEZVOUS_BIN)

test: $(TEST_BIN) $(C_TEST_BIN)
	$(TEST_BIN)
	$(C_TEST_BIN)

benchmark: $(BENCH_BIN)
	$(BENCH_BIN) --csv $(BUILD_DIR)/bench.csv

$(LIB): $(LIB_OBJECTS)
	@mkdir -p $(dir $@)
	$(AR) rcs $@ $^

# The C API as a shared library, for the bindings.
$(SHARED_LIB): $(LIB_OBJECTS)
	@mkdir -p $(dir $@)
	$(CXX) $(SHARED_FLAGS) $(LIB_OBJECTS) -pthread -o $@

# The C API from a program written in C.
$(C_TEST_OBJECT): tests/c_api_test.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -Iinclude -c $< -o $@

$(C_TEST_BIN): $(C_TEST_OBJECT) $(LIB)
	@mkdir -p $(dir $@)
	$(CXX) $(C_TEST_OBJECT) $(LIB) $(SYSLIBS) -o $@

$(TEST_BIN): $(TEST_OBJECTS) $(LIB)
	@mkdir -p $(dir $@)
	$(CXX) $(TEST_OBJECTS) $(LIB) $(SYSLIBS) -o $@

$(CHAT_BIN): $(CHAT_OBJECTS) $(LIB)
	@mkdir -p $(dir $@)
	$(CXX) $(CHAT_OBJECTS) $(LIB) $(SYSLIBS) -o $@

$(FILE_BIN): $(FILE_OBJECTS) $(LIB)
	@mkdir -p $(dir $@)
	$(CXX) $(FILE_OBJECTS) $(LIB) $(SYSLIBS) -o $@

$(OBJ_DIR)/src/%.o: src/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $(LIB_INCLUDES) -c $< -o $@

$(OBJ_DIR)/tests/%.o: tests/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $(LOCAL_BIND) $(APP_INCLUDES) -Isrc -c $< -o $@

$(BENCH_BIN): $(BENCH_OBJECTS) $(LIB)
	@mkdir -p $(dir $@)
	$(CXX) $(BENCH_OBJECTS) $(LIB) $(SYSLIBS) -o $@

$(PROBE_CLIENT_BIN): $(PROBE_CLIENT_OBJECTS) $(LIB)
	@mkdir -p $(dir $@)
	$(CXX) $(PROBE_CLIENT_OBJECTS) $(LIB) $(SYSLIBS) -o $@

$(PROBE_SERVER_BIN): $(PROBE_SERVER_OBJECTS) $(LIB)
	@mkdir -p $(dir $@)
	$(CXX) $(PROBE_SERVER_OBJECTS) $(LIB) $(SYSLIBS) -o $@

$(PROBE_NETEM_BIN): $(PROBE_NETEM_OBJECTS)
	@mkdir -p $(dir $@)
	$(CXX) $(PROBE_NETEM_OBJECTS) $(SYSLIBS) -o $@

$(RENDEZVOUS_BIN): $(RENDEZVOUS_OBJECTS) $(LIB)
	@mkdir -p $(dir $@)
	$(CXX) $(RENDEZVOUS_OBJECTS) $(LIB) $(SYSLIBS) -o $@

$(INVITE_BIN): $(INVITE_OBJECTS) $(LIB)
	@mkdir -p $(dir $@)
	$(CXX) $(INVITE_OBJECTS) $(LIB) $(SYSLIBS) -o $@

$(OBJ_DIR)/bench/%.o: bench/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $(LOCAL_BIND) $(APP_INCLUDES) -Isrc -c $< -o $@

$(OBJ_DIR)/probe/%.o: probe/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $(APP_INCLUDES) -c $< -o $@

$(OBJ_DIR)/examples/%.o: examples/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $(APP_INCLUDES) -c $< -o $@

$(OBJ_DIR)/third_party/%.o: third_party/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(LIB_INCLUDES) -c $< -o $@

install: $(LIB)
	install -d $(DESTDIR)$(PREFIX)/lib $(DESTDIR)$(PREFIX)/include
	install -m 644 $(LIB) $(DESTDIR)$(PREFIX)/lib/libzephyr.a
	cp -R include/zephyr $(DESTDIR)$(PREFIX)/include/

clean:
	rm -rf build/make

-include $(LIB_OBJECTS:.o=.d) $(TEST_OBJECTS:.o=.d) $(CHAT_OBJECTS:.o=.d) $(FILE_OBJECTS:.o=.d) $(BENCH_OBJECTS:.o=.d) $(PROBE_CLIENT_OBJECTS:.o=.d) $(PROBE_SERVER_OBJECTS:.o=.d) $(PROBE_NETEM_OBJECTS:.o=.d) $(RENDEZVOUS_OBJECTS:.o=.d) $(INVITE_OBJECTS:.o=.d)
