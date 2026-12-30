LOCAL_PATH := $(call my-dir)
COMMON_SRC := ../src/uk_arm64.c ../src/uk_arm64_asm.c ../src/uk_x86.c

# (1) 与 build_android.sh 等价的静态 CLI 可执行文件 (adb shell 直接用)
include $(CLEAR_VARS)
LOCAL_MODULE     := ukernel_cli
LOCAL_SRC_FILES  := ../src/ukernel.c $(COMMON_SRC)
LOCAL_C_INCLUDES := $(LOCAL_PATH)/../src
LOCAL_CFLAGS     += -std=c99 -O2 -Wall -Wextra -D_POSIX_C_SOURCE=200809L -DUK_WITH_X86
LOCAL_LDFLAGS    += -static
LOCAL_LDLIBS     += -lm
include $(BUILD_EXECUTABLE)

# (2) JNI 共享库: libukernel_jni.so (供外部宿主按 JNI 调用)
#     ukernel_jni.c 直接 include ../src/ukernel.c 复用内核层 (uk_kernel/uk_sys/
#     a64_svc/uk_load_program), 故不单列 ukernel.c; -Dmain=ukernel_cli_main 避免
#     与 JNI 库的入口冲突。类名 org.ukernel.UkBridge, ABI 见 Application.mk。
# 阶段 3 第一步: JNI JSON 构建层走 Rust, 链入 aarch64-linux-android staticlib
# (由 tools/build_rust_ukp.sh 的 cargo build --target 产出)。
include $(CLEAR_VARS)
LOCAL_MODULE     := ukernel_rust_poc
LOCAL_SRC_FILES  := ../rust/target/aarch64-linux-android/release/libukernel_rust_poc.a
include $(PREBUILT_STATIC_LIBRARY)

include $(CLEAR_VARS)
LOCAL_MODULE     := ukernel_jni
LOCAL_SRC_FILES  := ukernel_jni.c $(COMMON_SRC)
LOCAL_C_INCLUDES := $(LOCAL_PATH)/../src $(LOCAL_PATH)/../rust/include
# 生产 .so 不定义 UK_JNI_DIAG: uk_jni_*_selftest 诊断入口不编入;
# -fvisibility=hidden 只管本工程 C 单元, Rust staticlib 默认可见性符号
# 靠 exports.map version script 在链接期收敛: dynsym 只导出
# JNI_OnLoad + 12 个 Java_* (JNI_OnLoad 缺席会被 local:* 隐藏)
# (pthread 在 bionic libc 内)。--exclude-libs,ALL 为第二道: 静态库符号
# 一律不导出, version script 漏登记新 JNI 方法时会链接期显形而非泄漏。
LOCAL_CFLAGS     += -std=c99 -O2 -Wall -Wextra -D_POSIX_C_SOURCE=200809L \
                    -fvisibility=hidden \
                    -Dmain=ukernel_cli_main -DUK_WITH_RUST_UKP -DUK_WITH_X86
# 16KB 页对齐钉死 (API35+ 16KB 页设备): NDK r27 及以下官方要求
# max-page-size 与 common-page-size 双参数齐全, 只写 max 不够 (M3)。
LOCAL_LDFLAGS    += -Wl,-z,max-page-size=16384 \
                    -Wl,-z,common-page-size=16384 \
                    -Wl,--version-script=$(LOCAL_PATH)/exports.map \
                    -Wl,--exclude-libs,ALL
LOCAL_STATIC_LIBRARIES := ukernel_rust_poc
LOCAL_LDLIBS     += -lm
include $(BUILD_SHARED_LIBRARY)
