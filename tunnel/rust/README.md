# Setting up a Rust toolchain for Android

The userspace tunnel in `tunnel/rust` is compiled by `tunnel/rust/build-android.sh`,
which CMake invokes from `tunnel/tools/CMakeLists.txt` (the `libwg-go.so` target –
the APK still ships the library under that historical target name).

Unlike the previous Go build, the Rust build does **not** download its own
toolchain; install it once and the normal Gradle build picks it up.

## 1. rustup + the Android targets

```sh
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
rustup target add aarch64-linux-android armv7-linux-androideabi \
                   i686-linux-android x86_64-linux-android
```

`aws-lc`, `ring` and friends are not used on purpose: the crate has **zero
crates.io dependencies**, so CI can also build it with `--offline`.

## 2. Let Gradle find `cargo`

`build-android.sh` looks for `cargo` on `PATH` and falls back to
`AWG_RUST_CARGO`. When building from Android Studio, either add
`~/.cargo/bin` to `PATH` in your shell profile (Android Studio inherits the
login environment on macOS/Linux) or point Gradle at it:

```sh
AWG_RUST_CARGO=$HOME/.cargo/bin/cargo ./gradlew assembleDebug
```

The script derives the link target from the NDK toolchain that CMake exports
(`TARGET`, `SYSROOT`), so no extra configuration is needed.

## 3. Local checks without Android

```sh
cd tunnel/rust
cargo test                 # unit + in-process end-to-end tests
cargo build --release      # host .so/.a, useful for `ffi` smoke tests
```

The end-to-end test (`tests/loopback.rs`) brings up two independent devices in
one process and pushes an IP packet through a real Noise handshake over
loopback UDP – that is the closest thing to a device test that runs on a
workstation.

## 4. What the library exports

| symbol (C ABI)                    | JNI entry point                            |
|-----------------------------------|--------------------------------------------|
| `awg_turn_on(ifname, fd, cfg)`    | `GoBackend.awgTurnOn(String, int, String)` |
| `awg_turn_off(handle)`            | `GoBackend.awgTurnOff(int)`                |
| `awg_get_socket_v4 / _v6(handle)` | `GoBackend.awgGetSocketV4/V6(int)`         |
| `awg_get_config(handle)`          | `GoBackend.awgGetConfig(int)`              |
| `awg_version()`                   | `GoBackend.awgVersion()`                   |
| `awg_set_mark(handle, mark)`      | `GoBackend.awgProtect(int, int)`           |
| `awg_tun_name(handle, buf, len)`  | – (native helpers / tests)                 |

The JNI symbols still use the `Java_org_amnezia_awg_GoBackend_*` prefix so the
Java declarations in `tunnel/src/main/java/org/amnezia/awg/GoBackend.java` keep
working unchanged.
