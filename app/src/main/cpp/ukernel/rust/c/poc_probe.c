/* poc_probe.c — 阶段 0 PoC 的 C 侧探针 (宿主 x86-64 与 AArch64 目标共用)。
 *
 * 用途: 链接 libukernel_rust_poc.a (Rust staticlib), 通过 C ABI 调用
 *   uint32_t uk_rust_poc_version(void);
 *   uint32_t uk_rust_poc_crc32(uint32_t acc, const uint8_t *data, size_t n);
 * 并对拍 ISO-HDLC / zlib 标准向量 CRC-32("123456789") = 0xCBF43926。
 * 还检查 NULL 指针错误码约定 (n>0 且 data=NULL -> u32::MAX), 不触发 panic。
 *
 * 构建 (宿主): gcc -O2 -I../include -o poc_probe poc_probe.c ../target/release/lib*.a -lm -lpthread -ldl
 * 构建 (安卓): aarch64-linux-android26-clang -O2 -static -o poc_probe \
 *              poc_probe.c -I../include <target>/libukernel_rust_poc.a ../../tools/arm64_tls_align.s -lm
 * 退出码 0=全部对拍通过, 1=语义不符。
 */
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include "ukernel_rust_poc.h"   /* 生成头: 由 gcc 编译 + 链接器验证签名一致性 */

int main(void) {
    const uint8_t v[] = "123456789";
    uint32_t r = uk_rust_poc_crc32(0xFFFFFFFFu, v, 9) ^ 0xFFFFFFFFu;
    uint32_t e = uk_rust_poc_crc32(0x12345678u, NULL, 4);
    uint32_t z = uk_rust_poc_crc32(0xDEADBEEFu, NULL, 0);
    uint32_t ver = uk_rust_poc_version();
    printf("version=%u crc=0x%08X null_err=0x%08X empty=0x%08X\n",
           ver, r, e, z);
    return (r == 0xCBF43926u && e == 0xFFFFFFFFu && z == 0xDEADBEEFu && ver == 1u) ? 0 : 1;
}
