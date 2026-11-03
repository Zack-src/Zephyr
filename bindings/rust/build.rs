// Links the shared library of the C API. ZEPHYR_LIBRARY names the directory that holds it (zephyr_c.lib and zephyr_c.dll
// on Windows, libzephyr_c.so on Linux, libzephyr_c.dylib on macOS); without it the system's library path is used.

fn main() {
    println!("cargo:rerun-if-env-changed=ZEPHYR_LIBRARY");
    if let Ok(dir) = std::env::var("ZEPHYR_LIBRARY") {
        println!("cargo:rustc-link-search=native={}", dir);
    }
    println!("cargo:rustc-link-lib=dylib=zephyr_c");
}
