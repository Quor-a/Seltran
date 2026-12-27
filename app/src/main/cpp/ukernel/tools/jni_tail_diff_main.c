/* jni_tail_diff_main.c — 阶段 3 第三步: JNI 尾部字段编排 C/Rust 对拍诊断入口。
 * 由 tools/rust_jni_tail_diff.py 自行编译并链接 Rust staticlib。
 */
#define main ukernel_cli_main
#include "../jni/ukernel_jni.c"
#undef main

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    return uk_jni_tail_selftest(argv[1]);
}
