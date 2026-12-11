# SPDX-License-Identifier: Apache-2.0
#
# Copyright © 2017-2023 WireGuard LLC. All Rights Reserved.

cmake_minimum_required(VERSION 3.4.1)
project("AmneziaWG")
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_LIBRARY_OUTPUT_DIRECTORY}")
add_link_options(LINKER:--build-id=none)
add_link_options(-Wl,-z,max-page-size=16384)
set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -Wl,-z,max-page-size=16384")
add_compile_options(-Wall -Werror)

add_executable(libwg-quick.so amneziawg-tools/src/wg-quick/android.c ndk-compat/compat.c)
target_compile_options(libwg-quick.so PUBLIC -std=gnu11 -include ${CMAKE_CURRENT_SOURCE_DIR}/ndk-compat/compat.h -DAWG_PACKAGE_NAME=\"${ANDROID_PACKAGE_NAME}\")
target_link_libraries(libwg-quick.so -ldl)

file(GLOB WG_SOURCES amneziawg-tools/src/*.c ndk-compat/compat.c)
add_executable(libwg.so ${WG_SOURCES})
target_include_directories(libwg.so PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/amneziawg-tools/src/uapi/linux/" "${CMAKE_CURRENT_SOURCE_DIR}/amneziawg-tools/src/")
target_compile_options(libwg.so PUBLIC -std=gnu11 -include ${CMAKE_CURRENT_SOURCE_DIR}/ndk-compat/compat.h -DRUNSTATEDIR=\"/data/data/${ANDROID_PACKAGE_NAME}/cache\")

# The userspace tunnel is written in Rust (tunnel/rust) and is produced as
# libawg_tunnel.so.  The target keeps its historical `libwg-go.so` name because
# Gradle requests that target explicitly (see tunnel/build.gradle.kts).  The Go
# sources under `tunnel/tools/libwg-go` are no longer built.
# `add_custom_target` has no way to pass environment variables. The old Go
# target got away with `X=${value}` because its Makefile happened to survive
# the extra argv entries, but a shell script does not: `TARGET=...` and
# `SYSROOT=...` are simply appended as arguments, so build-android.sh saw an
# empty TARGET and tried to use `-clang` as the linker. `cmake -E env` sets the
# variables for real. Its nested COMMAND list form is avoided too, because that
# is the syntax that silently accepted the bogus assignments above.
add_custom_target(libwg-go.so
    COMMENT "Building libawg_tunnel.so (Rust)"
    VERBATIM
    COMMAND "${CMAKE_COMMAND}" -E env
        "ANDROID_ABI=${ANDROID_ABI}"
        "ANDROID_ARCH_NAME=${ANDROID_ARCH_NAME}"
        "ANDROID_PACKAGE_NAME=${ANDROID_PACKAGE_NAME}"
        "ANDROID_API_LEVEL=${ANDROID_PLATFORM_LEVEL}"
        "GRADLE_USER_HOME=${GRADLE_USER_HOME}"
        "CC=${CMAKE_C_COMPILER}"
        "CFLAGS=${CMAKE_C_FLAGS}"
        "LDFLAGS=${CMAKE_SHARED_LINKER_FLAGS}"
        "SYSROOT=${CMAKE_SYSROOT}"
        "TARGET=${CMAKE_C_COMPILER_TARGET}"
        "DESTDIR=${CMAKE_LIBRARY_OUTPUT_DIRECTORY}"
        "BUILDDIR=${CMAKE_LIBRARY_OUTPUT_DIRECTORY}/../generated-src"
        sh "${CMAKE_CURRENT_SOURCE_DIR}/../rust/build-android.sh"
)

# Strip unwanted ELF sections to prevent DT_FLAGS_1 warnings on old Android versions
file(GLOB ELF_CLEANER_SOURCES elf-cleaner/*.c elf-cleaner/*.cpp)
add_custom_target(elf-cleaner COMMENT "Building elf-cleaner" VERBATIM COMMAND cc
        -O2 -DPACKAGE_NAME="elf-cleaner" -DPACKAGE_VERSION="" -DCOPYRIGHT=""
        -o "${CMAKE_CURRENT_BINARY_DIR}/elf-cleaner" ${ELF_CLEANER_SOURCES}
)
add_custom_command(TARGET libwg.so POST_BUILD VERBATIM COMMAND "${CMAKE_CURRENT_BINARY_DIR}/elf-cleaner"
        --api-level "${ANDROID_NATIVE_API_LEVEL}" "$<TARGET_FILE:libwg.so>")
add_dependencies(libwg.so elf-cleaner)
add_custom_command(TARGET libwg-quick.so POST_BUILD VERBATIM COMMAND "${CMAKE_CURRENT_BINARY_DIR}/elf-cleaner"
        --api-level "${ANDROID_NATIVE_API_LEVEL}" "$<TARGET_FILE:libwg-quick.so>")
add_dependencies(libwg-quick.so elf-cleaner)
