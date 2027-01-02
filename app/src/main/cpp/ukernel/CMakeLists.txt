cmake_minimum_required(VERSION 3.10)
project(ukernel VERSION 1.0.0 LANGUAGES C)
set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)  # -std=c99 与树内冻结构建同口径 (GNU 面靠 _GNU_SOURCE)

# --- 模块收口 M3: 构建选项 ---
# x86 保持现状不删除 (2026-12-30 定版: 只取想要的, 不听外部删除建议):
# CLI 与 JNI 默认都编 src/uk_x86.c + UK_WITH_X86, 与 Android.mk/build_apk.sh
# 现状一致; 选项只是显式登记体积来源/可关, 默认开。
option(UK_WITH_X86 "Build CLI with x86-64 translation (src/uk_x86.c)" ON)
option(UK_BUILD_JNI "Build libukernel_jni.so JNI shared library" ON)
option(UK_BUILD_EMBED "Build libukernel.so C embed library (uk_context_* API)" ON)
option(UK_JNI_WITH_X86 "Build JNI library with x86-64 translation" ON)
option(UK_16KB_PAGE "Link JNI library with 16KB page alignment (max+common)" ON)
option(UK_OPTIMIZE "Compile with -O2 (OFF = -O0, 与树内冻结构建同口径)" ON)
if(UK_OPTIMIZE)
  set(UK_OPT_FLAG -O2)
else()
  set(UK_OPT_FLAG -O0)
endif()
set(UK_JNI_INCLUDE_DIRS "" CACHE STRING
    "Extra JNI include dirs (jni.h); empty = auto-detect (Android sysroot/JDK)")
set(UK_JNI_RUST_LIB
    "${CMAKE_SOURCE_DIR}/rust/target/aarch64-linux-android/release/libukernel_rust_poc.a"
    CACHE FILEPATH "Rust staticlib linked into JNI library on Android/aarch64")

add_custom_command(
  OUTPUT ${CMAKE_SOURCE_DIR}/src/uk_profiles.h
  COMMAND python3 ${CMAKE_SOURCE_DIR}/tools/gen_profiles.py ${CMAKE_SOURCE_DIR}/profiles.json ${CMAKE_SOURCE_DIR}/src/uk_profiles.h
  DEPENDS ${CMAKE_SOURCE_DIR}/profiles.json ${CMAKE_SOURCE_DIR}/tools/gen_profiles.py
  COMMENT "生成 Android 8~17 版本画像头文件")

find_package(Threads QUIET)

# --- CLI 可执行文件 ---
set(UK_CLI_SOURCES src/ukernel.c src/uk_arm64.c src/uk_arm64_asm.c
                   ${CMAKE_SOURCE_DIR}/src/uk_profiles.h)
if(UK_WITH_X86)
  list(APPEND UK_CLI_SOURCES src/uk_x86.c)
endif()
add_executable(ukernel ${UK_CLI_SOURCES})
target_include_directories(ukernel PRIVATE src)
target_compile_options(ukernel PRIVATE -Wall -Wextra ${UK_OPT_FLAG}
  -Wno-error=incompatible-pointer-types)  # 与树内冻结构建同口径
if(UK_WITH_X86)
  target_compile_definitions(ukernel PRIVATE UK_WITH_X86)
endif()
target_link_libraries(ukernel PRIVATE m)   # C99 libm: sqrt/fma 正确舍入
if(Threads_FOUND)
  target_link_libraries(ukernel PRIVATE Threads::Threads)
endif()

# --- C 嵌入库 libukernel.so (模块收口 M3 phase2) ---
# Prefab 头 ukernel_api.h 声明的 uk_context_* 此前只随 JNI 库交付, 而
# JNI 库导出面钉死 14 个 JNI 符号, C 消费者链不上。独立嵌入库只导出
# 头文件声明的 17 个函数 (src/ukernel_api.exports.map), 与 JNI 库分工:
# Java 面链 ukernel_jni, C 面链 ukernel。两库同进程 guest 仍串行。
# 构建树 include 垫片: 让 #include <ukernel/ukernel_api.h> 在 build 与
# install 两面同形。
configure_file(src/ukernel_api.h
  ${CMAKE_BINARY_DIR}/include/ukernel/ukernel_api.h COPYONLY)
if(UK_BUILD_EMBED)
  set(UK_EMBED_SOURCES src/ukernel.c src/uk_arm64.c src/uk_arm64_asm.c
                       ${CMAKE_SOURCE_DIR}/src/uk_profiles.h)
  if(UK_WITH_X86)
    list(APPEND UK_EMBED_SOURCES src/uk_x86.c)
  endif()
  add_library(ukernel_embed SHARED ${UK_EMBED_SOURCES})
  # 注意: 不能用 hidden visibility — C API 函数无 visibility 属性,
  # hidden 会压过 version script 的 global 名单致导出为空 (phase2 实测);
  # 导出收敛只靠 ukernel_api.exports.map 的 local:*。
  set_target_properties(ukernel_embed PROPERTIES
    OUTPUT_NAME ukernel
    EXPORT_NAME ukernel)
  target_include_directories(ukernel_embed
    PUBLIC $<BUILD_INTERFACE:${CMAKE_BINARY_DIR}/include>
           $<INSTALL_INTERFACE:include>
    PRIVATE src rust/include)
  target_compile_options(ukernel_embed PRIVATE -Wall -Wextra ${UK_OPT_FLAG} -fPIC
    -Wno-error=incompatible-pointer-types)
  target_compile_definitions(ukernel_embed PRIVATE
    _POSIX_C_SOURCE=200809L _GNU_SOURCE=1 main=ukernel_cli_main)
  if(UK_WITH_X86)
    target_compile_definitions(ukernel_embed PRIVATE UK_WITH_X86)
  endif()
  target_link_libraries(ukernel_embed PRIVATE m)
  if(Threads_FOUND)
    target_link_libraries(ukernel_embed PRIVATE Threads::Threads)
  endif()
  if(NOT APPLE AND NOT MSVC)
    target_link_options(ukernel_embed PRIVATE
      "LINKER:--version-script=${CMAKE_SOURCE_DIR}/src/ukernel_api.exports.map"
      "LINKER:--exclude-libs,ALL")
    if(UK_16KB_PAGE)
      target_link_options(ukernel_embed PRIVATE
        "LINKER:-z,max-page-size=16384"
        "LINKER:-z,common-page-size=16384")
    endif()
  endif()
  install(TARGETS ukernel_embed EXPORT ukernelTargets
          LIBRARY DESTINATION lib/${ANDROID_ABI})
  install(FILES src/ukernel_api.h DESTINATION include/ukernel)
endif()

# --- JNI 共享库 libukernel_jni.so (标准模块产物, Prefab/AAR 见 module/) ---
# jni/ukernel_jni.c 直接 include ../src/ukernel.c 复用内核层, 故不单列
# ukernel.c; -Dmain=ukernel_cli_main 避免与 JNI 库入口冲突。
# 导出面由 jni/exports.map version script 收敛 (恰 14 个: JNI_OnLoad/
# JNI_OnUnload + 12 个 Java_*, 模块收口 M1 已登记)。
if(UK_BUILD_JNI)
  set(UK_JNI_H_FOUND FALSE)
  if(UK_JNI_INCLUDE_DIRS)
    set(UK_JNI_H_FOUND TRUE)
  else()
    find_path(UK_JNI_AUTO_INCLUDE jni.h
              HINTS "$ENV{JAVA_HOME}/include"
                    "${CMAKE_SYSROOT}/usr/include")
    if(UK_JNI_AUTO_INCLUDE)
      set(UK_JNI_INCLUDE_DIRS "${UK_JNI_AUTO_INCLUDE}")
      # JDK 的 jni.h 还需要平台子目录 (linux/darwin/win32)
      foreach(_sub linux darwin win32)
        if(EXISTS "${UK_JNI_AUTO_INCLUDE}/${_sub}/jni_md.h")
          list(APPEND UK_JNI_INCLUDE_DIRS "${UK_JNI_AUTO_INCLUDE}/${_sub}")
        endif()
      endforeach()
      set(UK_JNI_H_FOUND TRUE)
    endif()
  endif()
  if(NOT UK_JNI_H_FOUND)
    message(WARNING
      "UK_BUILD_JNI=ON but jni.h not found; skipping ukernel_jni target. "
      "Pass -DUK_JNI_INCLUDE_DIRS=<dir containing jni.h> or use the "
      "Android NDK toolchain file.")
  else()
    set(UK_JNI_SOURCES jni/ukernel_jni.c src/uk_arm64.c src/uk_arm64_asm.c
                       ${CMAKE_SOURCE_DIR}/src/uk_profiles.h)
    if(UK_JNI_WITH_X86)
      list(APPEND UK_JNI_SOURCES src/uk_x86.c)
    endif()
    add_library(ukernel_jni SHARED ${UK_JNI_SOURCES})
    set_target_properties(ukernel_jni PROPERTIES
      OUTPUT_NAME ukernel_jni
      EXPORT_NAME ukernel_jni
      C_VISIBILITY_PRESET hidden)
    target_include_directories(ukernel_jni
      PUBLIC $<BUILD_INTERFACE:${CMAKE_BINARY_DIR}/include>
             $<INSTALL_INTERFACE:include>
      PRIVATE src rust/include ${UK_JNI_INCLUDE_DIRS})
    target_compile_options(ukernel_jni PRIVATE -Wall -Wextra ${UK_OPT_FLAG} -fPIC
      -Wno-error=incompatible-pointer-types)
    target_compile_definitions(ukernel_jni PRIVATE
      _POSIX_C_SOURCE=200809L _GNU_SOURCE=1 main=ukernel_cli_main)
    if(UK_JNI_WITH_X86)
      target_compile_definitions(ukernel_jni PRIVATE UK_WITH_X86)
    endif()
    target_link_libraries(ukernel_jni PRIVATE m)
    if(Threads_FOUND)
      target_link_libraries(ukernel_jni PRIVATE Threads::Threads)
    endif()
    # Rust JSON/UKP 层: 仅 Android/aarch64 目标链入预编译 staticlib
    # (宿主 x86_64 构建走 C 回退面, 不链 aarch64 .a)。
    if(EXISTS "${UK_JNI_RUST_LIB}" AND
       (ANDROID OR CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64"))
      target_compile_definitions(ukernel_jni PRIVATE UK_WITH_RUST_UKP)
      target_link_libraries(ukernel_jni PRIVATE "${UK_JNI_RUST_LIB}")
      message(STATUS "ukernel_jni: linking Rust staticlib ${UK_JNI_RUST_LIB}")
    else()
      message(STATUS
        "ukernel_jni: Rust staticlib not linked (host/non-aarch64 or "
        "missing ${UK_JNI_RUST_LIB}); C fallback JSON/UKP face")
    endif()
    if(NOT APPLE AND NOT MSVC)
      # 导出收敛 + 静态库符号不外泄 (与 jni/Android.mk 同口径)
      target_link_options(ukernel_jni PRIVATE
        "LINKER:--version-script=${CMAKE_SOURCE_DIR}/jni/exports.map"
        "LINKER:--exclude-libs,ALL")
      if(UK_16KB_PAGE)
        # 16KB 页: NDK r27 及以下官方要求 max+common 双参数齐全,
        # 只写 max-page-size 不够 (外部模块体检 2026-12-30)。
        target_link_options(ukernel_jni PRIVATE
          "LINKER:-z,max-page-size=16384"
          "LINKER:-z,common-page-size=16384")
      endif()
    endif()
    install(TARGETS ukernel_jni EXPORT ukernelTargets
            LIBRARY DESTINATION lib/${ANDROID_ABI})
    install(FILES src/ukernel_api.h DESTINATION include/ukernel)
  endif()
endif()

# --- CMake package config (find_package(ukernel), M3 phase2) ---
# 此前 module/README 的 find_package 示例只在 Prefab/AAR 消费面成立,
# 纯 CMake install 无 config 文件必然失败。现生成 ukernelConfig.cmake
# + 版本文件 + 导出目标 ukernel::ukernel / ukernel::ukernel_jni。
if(UK_BUILD_EMBED OR (UK_BUILD_JNI AND UK_JNI_H_FOUND))
  include(CMakePackageConfigHelpers)
  install(EXPORT ukernelTargets
          FILE ukernelTargets.cmake
          NAMESPACE ukernel::
          DESTINATION lib/cmake/ukernel)
  configure_package_config_file(
    ${CMAKE_SOURCE_DIR}/cmake/ukernelConfig.cmake.in
    ${CMAKE_BINARY_DIR}/ukernelConfig.cmake
    INSTALL_DESTINATION lib/cmake/ukernel)
  write_basic_package_version_file(
    ${CMAKE_BINARY_DIR}/ukernelConfigVersion.cmake
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion)
  install(FILES ${CMAKE_BINARY_DIR}/ukernelConfig.cmake
                ${CMAKE_BINARY_DIR}/ukernelConfigVersion.cmake
          DESTINATION lib/cmake/ukernel)
endif()

# --- 开发完整性补充: sanitizer 选项 + ctest 回归入口 ---
option(UK_SANITIZE "Build with ASan+UBSan" OFF)
if(UK_SANITIZE)
  target_compile_options(ukernel PRIVATE -fsanitize=address,undefined -fno-sanitize-recover=all -g)
  target_link_options(ukernel PRIVATE -fsanitize=address,undefined)
endif()
enable_testing()
add_test(NAME selftest COMMAND ukernel --selftest)
add_test(NAME regression COMMAND sh ${CMAKE_SOURCE_DIR}/tests/run_tests.sh $<TARGET_FILE:ukernel>
         WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
