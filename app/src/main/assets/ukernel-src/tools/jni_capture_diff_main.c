/* jni_capture_diff_main.c — 阶段 3 第二步: JNI 输出捕获层 C/Rust 对拍诊断入口。
 * 由 tools/rust_jni_capture_diff.py 自行编译并链接 Rust staticlib。
 */
#define main ukernel_cli_main
#include "../jni/ukernel_jni.c"
#undef main

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    return uk_jni_capture_selftest(argv[1]);
}
