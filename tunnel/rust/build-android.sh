#!/system/bin/sh

# ---------------------------------------------------------------------------
# Builds the Rust userspace tunnel (tunnel/rust) for one Android ABI and
# installs the resulting shared object into the CMake output directory, so it
# is packaged into the APK as `libawg_tunnel.so`.
#
# Invoked from tunnel/tools/CMakeLists.txt (the `awg-tunnel-rust` target) with:
#
#   ANDROID_ABI         the NDK ABI name (arm64-v8a, armeabi-v7a, x86, x86_64)
#   ANDROID_ARCH_NAME   legacy Gradle ABI name (arm64, arm, x86, x86_64)
#   ANDROID_PACKAGE_NAME the application id (unused, kept for parity)
#   DESTDIR             where libawg_tunnel.so has to end up
#   BUILDDIR            scratch directory (for the downloaded toolchain)
#   CC / CFLAGS / LDFLAGS / SYSROOT / TARGET  as provided by the NDK toolchain
#
# Unlike the old Go build this script does not download a language toolchain on
# its own: it needs `cargo` (and the Rust target rustup component) to be present
# on PATH.  Set AWG_RUST_CARGO to point at a specific cargo binary.
# ---------------------------------------------------------------------------

set -eu

: "${DESTDIR:?DESTDIR is required}"

SRC_DIR="$(cd "$(dirname "$0")" && pwd)"
CARGO="${AWG_RUST_CARGO:-cargo}"

# The NDK exposes ANDROID_ABI (e.g. arm64-v8a); older Gradle setups pass
# ANDROID_ARCH_NAME (e.g. arm64).  Accept both.
ABI="${ANDROID_ABI:-${ANDROID_ARCH_NAME:-}}"
case "${ABI}" in
    arm64-v8a | arm64) RUST_TARGET="aarch64-linux-android" ;;
    armeabi-v7a | arm) RUST_TARGET="armv7-linux-androideabi" ;;
    i686 | x86)        RUST_TARGET="i686-linux-android" ;;
    x86_64)            RUST_TARGET="x86_64-linux-android" ;;
    *)
        echo "awg-tunnel: unsupported Android ABI '${ABI}'" >&2
        exit 1
        ;;
esac

if ! command -v "${CARGO}" >/dev/null 2>&1; then
    echo "awg-tunnel: cargo not found on PATH (set AWG_RUST_CARGO)" >&2
    exit 1
fi

# TARGET and SYSROOT come from the NDK toolchain via CMake.  If they are empty
# the script used to carry on and hand rustc `-clang` as the linker, which fails
# in a way that is hard to read, so fail loudly instead.
: "${TARGET:?TARGET (the NDK target triple) was not passed by CMake}"
: "${SYSROOT:?SYSROOT (the NDK sysroot) was not passed by CMake}"

# The NDK toolchain exported by CMake is what the Rust linker must use.
#
# The wrapper has to be named after the *clang* triple plus the API level
# (`aarch64-linux-android24-clang`). Do not build that name out of
# CMAKE_C_COMPILER_TARGET: the NDK sets it to the LLVM triple
# (`aarch64-none-linux-android`), which is not a file name, and it carries no
# API level. The ABI is authoritative instead. CMAKE_C_COMPILER points at the
# real clang, so its directory is the NDK's bin/ whatever the sysroot layout is.
case "${ABI}" in
    arm64-v8a | arm64) CLANG_TRIPLE="aarch64-linux-android" ;;
    armeabi-v7a | arm) CLANG_TRIPLE="armv7a-linux-androideabi" ;;
    i686 | x86)        CLANG_TRIPLE="i686-linux-android" ;;
    x86_64)            CLANG_TRIPLE="x86_64-linux-android" ;;
esac

API_LEVEL="${ANDROID_API_LEVEL:-21}"
CC_BIN="${CLANG_TRIPLE}${API_LEVEL}-clang"

LINKER=""
for DIR in "$(dirname "${CC:-/nonexistent}")" "${SYSROOT}/../bin" "${SYSROOT}/usr/bin"; do
    if [ -x "${DIR}/${CC_BIN}" ]; then
        LINKER="${DIR}/${CC_BIN}"
        break
    fi
done
if [ -z "${LINKER}" ]; then
    echo "awg-tunnel: no NDK clang wrapper named ${CC_BIN} (looked next to CC=${CC:-unset}, in ${SYSROOT}/../bin)" >&2
    exit 1
fi

CARGO_TARGET_ENV="CARGO_TARGET_$(echo "${RUST_TARGET}" | tr 'a-z-' 'A-Z_')_LINKER"
export "${CARGO_TARGET_ENV}=${LINKER}"

# `ring` (the engine's crypto) compiles C and assembly, so it needs the NDK
# toolchain as well and not just the linker: without these it falls back to the
# host `cc` and its build script fails. `cc` derives the archiver from the
# compiler path, but AR is set explicitly for the targets where it cannot.
NDK_BIN="$(dirname "${LINKER}")"
export CC="${LINKER}"
export AR="${NDK_BIN}/llvm-ar"
export RANLIB="${NDK_BIN}/llvm-ranlib"
[ -x "${AR}" ] || unset AR
[ -x "${RANLIB}" ] || unset RANLIB

echo "awg-tunnel: building ${RUST_TARGET} with ${LINKER}"

# The engine is the vendored `awgtun` crate (a BoringTun fork with the
# AmneziaWG extensions), so this build has third-party dependencies. Gradle
# runs CMake once per ABI, in parallel: let cargo lock the shared build
# directory itself instead of racing the other ABIs over it.
CARGO_FLAGS="--release --target ${RUST_TARGET}"
if [ -n "${AWG_CARGO_OFFLINE:-}" ]; then
    CARGO_FLAGS="${CARGO_FLAGS} --offline"
fi

"${CARGO}" build \
    --manifest-path "${SRC_DIR}/Cargo.toml" \
    ${CARGO_FLAGS}

mkdir -p "${DESTDIR}"
cp "${SRC_DIR}/target/${RUST_TARGET}/release/libawg_tunnel.so" "${DESTDIR}/libawg_tunnel.so"
echo "awg-tunnel: installed ${DESTDIR}/libawg_tunnel.so"
