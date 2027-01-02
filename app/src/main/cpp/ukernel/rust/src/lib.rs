//! 阶段 0 PoC: 验证 Rust -> C ABI 边界能被现有工程链接并给出正确语义。
//! 阶段 1 第一步: `ukp` 模块把 UKP v1 解析/校验搬进 Rust (见 ukp.rs)。
//!
//! 刻意选 CRC32 作为 PoC 语义载体, 因为它在本工程已有三方独立裁判:
//!   - zlib 标准向量 CRC-32("123456789") = 0xCBF43926
//!   - tools/gen_int_ops_asm.py 的 Python 模型 (arm_crc32)
//!   - QEMU 6.2 的 CRC32X/CB/CX 指令实跑
//! 因此 PoC 不是空壳: 有 cargo 的机器上 tools/rust_poc_check.py 会
//! 实际编译、链接、调用并与标准向量对拍。
//!
//! 边界约定 (见 upstream/RUST-REWRITE-AUDIT.md 第三节):
//!   - `extern "C"` 函数必须 catch_unwind, panic 不得越界 abort 宿主进程
//!   - 指针参数需 null 检查与长度约束, 返回值用错误码而非异常
//!   - 不跨边界传 Rust 所有权类型

mod asm;
mod enc;
mod enc2;
mod parse;
mod line;
mod prep;
mod sym;
mod mnem;
mod instr;
mod aloop;
mod vparse;
mod vparse2;
mod vparse3;
mod vparse4;
mod vparse5;
mod vparse6;
mod vparse7;
mod vparse8;
mod vparse9;
mod vparse10;
// mem 模块 phase1: 内存计算管理, 当前由单测与 C ABI 布局导出消费,
// guest 热路径接线待后续轮次, 与 ukp 同口径 allow dead_code。
#[allow(dead_code)]
mod mem;
mod jnijson;
mod jnicap;
mod jnitail;
// ukp 模块的若干字段是 UKP v1 格式的完整描述, 供阶段 1 后续切片
// (AVC 决策 / 条件表达式 / 上下文查找) 使用, 当前第一步只做解析与校验。
#[allow(dead_code)]
mod ukp;

/// 纯 Rust 语义, 与 FFI 无关, 可被 cargo test 直接测。
pub fn crc32_iso(acc: u32, data: &[u8]) -> u32 {
    let mut crc = acc;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mix = crc & 1;
            crc >>= 1;
            if mix != 0 {
                crc ^= 0xEDB8_8320;
            }
        }
    }
    crc
}

/// PoC 版本戳, 供 C 侧确认链接的是本 crate。
#[unsafe(no_mangle)]
pub extern "C" fn uk_rust_poc_version() -> u32 {
    1
}

/// C ABI: `uint32_t uk_rust_poc_crc32(uint32_t acc, const uint8_t *data, size_t n);`
/// 返回 `acc` 初始值的 CRC32 (ISO-HDLC / zlib 多项式, 反射输入, 无最终取反)。
/// `data` 为 NULL 且 `n > 0` 时返回 `u32::MAX` 作为错误码。
///
/// # Safety
/// `data` 必须指向至少 `n` 字节的有效可读内存, 或当 `n == 0` 时可为 NULL。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rust_poc_crc32(
    acc: u32,
    data: *const u8,
    n: usize,
) -> u32 {
    // Rust 1.81+ 起, 逃逸出 extern "C" 的 panic 会 abort 整个宿主进程;
    // APK 场景宿主就是整个 App, 必须在这里兜住。
    std::panic::catch_unwind(|| {
        if n == 0 {
            return acc;
        }
        if data.is_null() {
            return u32::MAX;
        }
        let slice = std::slice::from_raw_parts(data, n);
        crc32_iso(acc, slice)
    })
    .unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_vector() {
        assert_eq!(crc32_iso(0xFFFF_FFFF, b"123456789") ^ 0xFFFF_FFFF, 0xCBF4_3926);
    }

    #[test]
    fn empty_input_is_acc() {
        assert_eq!(crc32_iso(0x1234_5678, b""), 0x1234_5678);
    }
}
