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

# The NDK toolchain exported by CMake is what the Rust linker must use.
NDK_BIN="${SYSROOT}/usr/bin"
CC_BIN="${TARGET}-clang"
case "${TARGET}" in
    armv7a-linux-androideabi*) CC_BIN="armv7a-linux-androideabi${TARGET#armv7a-linux-androideabi}-clang" ;;
    *) CC_BIN="${TARGET}-clang" ;;
esac
if [ -x "${NDK_BIN}/${CC_BIN}" ]; then
    LINKER="${NDK_BIN}/${CC_BIN}"
else
    LINKER="${CC:-${CC_BIN}}"
fi

CARGO_TARGET_ENV="CARGO_TARGET_$(echo "${RUST_TARGET}" | tr 'a-z-' 'A-Z_')_LINKER"
export "${CARGO_TARGET_ENV}=${LINKER}"

echo "awg-tunnel: building ${RUST_TARGET} with ${LINKER}"

# `--offline` keeps CI hermetic; the crate has no dependencies.
"${CARGO}" build \
    --manifest-path "${SRC_DIR}/Cargo.toml" \
    --release \
    --target "${RUST_TARGET}" \
    --offline

mkdir -p "${DESTDIR}"
cp "${SRC_DIR}/target/${RUST_TARGET}/release/libawg_tunnel.so" "${DESTDIR}/libawg_tunnel.so"
echo "awg-tunnel: installed ${DESTDIR}/libawg_tunnel.so"
