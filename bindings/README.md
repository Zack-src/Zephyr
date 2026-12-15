# Bindings of the C API

`include/zephyr/zephyr_c.h` is the stable ABI of Zephyr (numbers of the status codes, flags and event kinds never change;
the structs start with their size; nothing throws, nothing calls back: events are polled). The bindings load its shared
library (`zephyr_c.dll`, `libzephyr_c.so`, `libzephyr_c.dylib`), built with the rest:

```
cmake -S . -B build/cmake -DCMAKE_BUILD_TYPE=Release && cmake --build build/cmake --config Release
make shared            # Linux and macOS, Makefile: build/make/release/bin/libzephyr_c.so
```

| Language | Where | How it links | Test |
| --- | --- | --- | --- |
| C | `include/zephyr/zephyr_c.h` | `zephyr_c` (shared) or `zephyr` (static, it contains the C API too) | `tests/c_api_test.c`, part of `ctest` and `make test` |
| Python 3.8+ | `bindings/python/zephyr.py` | `ctypes`, `ZEPHYR_LIBRARY` names the file or the directory | `ZEPHYR_LIBRARY=build/cmake/Release python -m unittest bindings/python/test_zephyr.py` |
| C# (netstandard2.1, Unity 2021+) | `bindings/csharp/Zephyr` | P/Invoke of `zephyr_c`, the native library next to the program | `dotnet run --project bindings/csharp/Tests -p:ZEPHYR_LIBRARY=build/cmake/Release` |
| Rust | `bindings/rust` | `build.rs` links `zephyr_c` from `ZEPHYR_LIBRARY` | `ZEPHYR_LIBRARY=build/cmake/Release cargo test --manifest-path bindings/rust/Cargo.toml` (the shared library on `PATH` / `LD_LIBRARY_PATH`) |

Each test runs a UDP session and a TCP one on loopback with the real library: messages both ways (one fragmented), the
path MTU found, a wrong pinned key refused, errors as exceptions, invitations.

What the C API covers: nodes (TCP and UDP, IPv4 and IPv6), connections (one address, several at once, hole punching,
through a relay), sends with every flag, broadcast, events, statistics, rendezvous, `probe_path`, invitations, protection levels, pre-shared key, key policy and fresh key exchanges (`zephyr_node_connect_ex`, `zephyr_node_rekey`). The Python binding wraps them (`connect_secure`, `rekey`); the C# and Rust bindings do not yet.
What it does not (yet): running the rendezvous, relay and STUN servers (`zephyr_rendezvous` does that), LAN discovery,
lanes configuration (`set_lane`), the clock synchronisation, the network conditioner.
