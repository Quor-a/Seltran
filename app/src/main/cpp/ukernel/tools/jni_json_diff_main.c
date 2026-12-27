/* jni_json_diff_main.c — 阶段 3 第一步: JNI JSON 构建层 C/Rust 对拍诊断入口。
 * 把 ukernel_jni.c 整份 include 进来以访问其 static 的 *_c 裁判函数, 再用
 * -Dmain=ukernel_cli_main 让被 include 的 ukernel.c 的 main 改名, 本文件#undef
 * 后定义真正的 main 调用 dispatcher。
 * 由 tools/rust_jni_json_diff.py 自行编译并链接 Rust staticlib。
 */
#define main ukernel_cli_main
#include "../jni/ukernel_jni.c"
#undef main

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    return uk_jni_json_selftest(argv[1]);
}
