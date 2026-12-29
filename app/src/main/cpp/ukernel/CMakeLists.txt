cmake_minimum_required(VERSION 3.10)
project(ukernel C)
set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
add_custom_command(
  OUTPUT ${CMAKE_SOURCE_DIR}/src/uk_profiles.h
  COMMAND python3 ${CMAKE_SOURCE_DIR}/tools/gen_profiles.py ${CMAKE_SOURCE_DIR}/profiles.json ${CMAKE_SOURCE_DIR}/src/uk_profiles.h
  DEPENDS ${CMAKE_SOURCE_DIR}/profiles.json ${CMAKE_SOURCE_DIR}/tools/gen_profiles.py
  COMMENT "生成 Android 8~17 版本画像头文件")
add_executable(ukernel src/ukernel.c src/uk_arm64.c src/uk_arm64_asm.c src/uk_x86.c
                       ${CMAKE_SOURCE_DIR}/src/uk_profiles.h)
target_include_directories(ukernel PRIVATE src)
target_compile_options(ukernel PRIVATE -Wall -Wextra -O2 -DUK_WITH_X86)
target_link_libraries(ukernel PRIVATE m)   # C99 libm: sqrt/fma 正确舍入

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
