# Anbash NDK 交叉编译（可选路径；AOSP 树内优先用 Android.bp）
#   cmake -DCMAKE_TOOLCHAIN_FILE=$NDK/build/cmake/android.toolchain.cmake \
#         -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-28 -B build
#
# ANDROID_PLATFORM 必须 28+：bionic 的 glob(3) 是 __INTRODUCED_IN(28)，
# 用 android-24/26 目标编译会直接报 glob undeclared（实测，见 Android.bp 注释）。
#   cmake --build build
cmake_minimum_required(VERSION 3.10)
project(anbash C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

add_executable(anbash
    src/util.c
    src/lexer.c
    src/parser.c
    src/exec.c
    src/builtin.c
    src/lineedit.c
    src/android.c
    src/selapi.c
    src/rga.c
    src/bridge.c
    src/main.c
)
target_include_directories(anbash PRIVATE include)
target_compile_definitions(anbash PRIVATE _POSIX_C_SOURCE=200809L)
target_compile_options(anbash PRIVATE -Wall -Wextra -Wno-unused-parameter)
# 不 target_link_libraries：只用 Bionic libc（NDK 自动链接）
